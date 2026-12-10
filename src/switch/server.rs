//! Servidor TCP del switch.

use std::error::Error;
use std::io::{self, ErrorKind};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::Message;
use crate::framing::{read_frame, write_frame};

use super::administrative::key_management::KeyStore;
use super::{ReplayGuard, authorize_with_replay, error_response, persistence, validation};

/// Hilos que atienden conexiones cuando no se indica otra cosa.
pub const DEFAULT_WORKERS: usize = 4;

/// Conexiones que pueden esperar a que un worker quede libre.
///
/// Cuando la cola se llena, el `accept` deja de aceptar y las conexiones
/// nuevas esperan en el backlog del sistema operativo. Es backpressure real:
/// no acumulamos sockets sin límite en memoria.
pub const DEFAULT_QUEUE_CAPACITY: usize = 16;

/// Un cliente que no termina de enviar una trama no bloquea al worker para
/// siempre.
const READ_TIMEOUT: Duration = Duration::from_secs(60);

/// Estado compartido por todos los workers: llaves administrativas, registro
/// de operaciones vistas y, si se pidió, el archivo donde persistir las llaves.
///
/// El flujo administrativo es una secuencia de mensajes y una compra no debe
/// decidirse dos veces: si cada worker tuviera su propio estado, un `162` podría
/// no ver el `161` que atendió otro hilo y dos reenvíos concurrentes podrían
/// ejecutar la compra dos veces. El mutex se sujeta durante autenticación,
/// reclamo, decisión, firma, persistencia y finalización, pero no mientras se
/// espera al cliente.
struct SwitchState {
    keys: KeyStore,
    replay: ReplayGuard,
    state_file: Option<PathBuf>,
}

impl SwitchState {
    fn new() -> Self {
        Self {
            keys: KeyStore::new(),
            replay: ReplayGuard::new(),
            state_file: None,
        }
    }

    /// Carga el estado administrativo de `path` si el archivo existe.
    ///
    /// Un archivo ausente arranca con un [`KeyStore`] vacío; un archivo
    /// presente pero inválido falla cerrado antes de aceptar conexiones.
    fn with_state_file(path: PathBuf) -> io::Result<Self> {
        let keys = match persistence::load(&path) {
            Ok(keys) => keys,
            Err(error) if error.kind() == ErrorKind::NotFound => KeyStore::new(),
            Err(error) => {
                return Err(io::Error::new(
                    error.kind(),
                    format!("no se pudo cargar {}: {error}", path.display()),
                ));
            }
        };

        Ok(Self {
            keys,
            replay: ReplayGuard::new(),
            state_file: Some(path),
        })
    }

    /// Persiste el estado administrativo después de una secuencia `161`–`164`.
    ///
    /// Si la escritura falla, se restaura `previous` y se devuelve el error para
    /// que el cliente reciba un rechazo en vez de un avance que no sobreviviría
    /// al reinicio.
    fn persist(&mut self, previous: KeyStore) -> io::Result<()> {
        let Some(path) = self.state_file.as_deref() else {
            return Ok(());
        };

        if let Err(error) = persistence::save(path, &self.keys) {
            self.keys = previous;
            return Err(io::Error::new(
                error.kind(),
                format!("no se pudo guardar {}: {error}", path.display()),
            ));
        }
        Ok(())
    }
}

type SharedState = Arc<Mutex<SwitchState>>;

fn handle(mut stream: TcpStream, state: &SharedState) -> Result<(), Box<dyn Error + Send + Sync>> {
    stream.set_read_timeout(Some(READ_TIMEOUT))?;

    loop {
        let frame = match read_frame(&mut stream) {
            Ok(Some(frame)) => frame,
            Ok(None) => break,
            Err(error) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                eprintln!("timeout de lectura; cerrando conexión");
                break;
            }
            Err(error) => return Err(error.into()),
        };

        println!("trama recibida: {} bytes", frame.len());

        let msg = Message::decode(&frame)?;
        print!("{msg}");

        let decision: Result<Message, Box<dyn Error + Send + Sync>> = {
            // Un único bloqueo cubre autenticación, reclamo, decisión, firma y
            // persistencia. Así un duplicado concurrente no puede colarse entre
            // la comprobación y el registro.
            let mut guard = state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let state = &mut *guard;

            // Sólo `161`–`164` pueden cambiar el estado administrativo. Se
            // conserva una copia para no aceptar un avance que no se pudo
            // guardar en disco.
            let persist = validation::may_update_key_state(&msg) && state.state_file.is_some();
            let previous = persist.then(|| state.keys.clone());

            let outcome =
                authorize_with_replay(&msg, &mut state.keys, &mut state.replay, Instant::now());
            match outcome {
                Ok(response) => match previous {
                    Some(previous) => match state.persist(previous) {
                        Ok(()) => Ok(response),
                        Err(error) => {
                            eprintln!("{error}");
                            Err(Box::new(error) as Box<dyn Error + Send + Sync>)
                        }
                    },
                    None => Ok(response),
                },
                Err(error) => Err(Box::new(error) as Box<dyn Error + Send + Sync>),
            }
        };
        let response = match decision {
            Ok(response) => response,
            Err(error) => {
                eprintln!("no se pudo construir la respuesta: {error}");
                match error_response(&msg) {
                    Ok(response) => response,
                    Err(error) => {
                        eprintln!("no se pudo construir la respuesta de error: {error}");
                        return Err(error.into());
                    }
                }
            }
        };

        let bytes = response.encode()?;
        write_frame(&mut stream, &bytes)?;
        println!(
            "respuesta enviada: MTI {}, campo 39 = {:?}",
            response.mti(),
            response.field(39)
        );
    }

    println!("conexión cerrada");
    Ok(())
}

/// Bucle de un worker: saca conexiones de la cola y las atiende hasta terminarlas.
///
/// Al apagar el servidor, las conexiones que aún esperan en la cola se
/// descartan en vez de atenderse: no tiene sentido empezar a esperar 60 s por
/// un cliente que ya debería haberse ido.
fn worker_loop(
    receiver: Arc<Mutex<mpsc::Receiver<TcpStream>>>,
    stop: Arc<AtomicBool>,
    state: SharedState,
) {
    loop {
        // Sólo se sujeta el mutex mientras se espera una conexión. Al soltarlo,
        // otro worker puede recoger la siguiente mientras éste atiende la suya.
        let received = {
            let receiver = receiver
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            receiver.recv()
        };

        match received {
            Ok(stream) => {
                if stop.load(Ordering::SeqCst) {
                    drop(stream);
                    break;
                }

                if let Err(error) = handle(stream, &state) {
                    eprintln!("error al atender la conexión: {error}");
                }
            }
            // El emisor se cerró: no vendrán más conexiones.
            Err(_) => break,
        }
    }
}

/// Espera a todos los workers y reporta si cualquiera paniqueó.
///
/// Se espera a todos aunque el primero falle: así el switch no deja hilos
/// colgados y el llamador recibe un único error representativo.
fn join_workers(handles: Vec<JoinHandle<()>>) -> io::Result<()> {
    let mut panicked = false;
    for handle in handles {
        if handle.join().is_err() {
            panicked = true;
        }
    }

    if panicked {
        Err(io::Error::other("un worker del switch paniqueó"))
    } else {
        Ok(())
    }
}

/// Atiende conexiones para siempre con [`DEFAULT_WORKERS`] hilos.
///
/// # Errors
///
/// Devuelve error si no se puede arrancar el pool (por ejemplo, con `0`
/// workers) o si un worker paniquea.
pub fn serve(listener: TcpListener) -> io::Result<()> {
    serve_with_workers(listener, DEFAULT_WORKERS)
}

/// Atiende conexiones con un pool fijo de `workers` hilos.
///
/// Cada conexión completa (varias tramas) la atiende un único worker, así que
/// el framing sigue siendo persistente. El `accept` lo hace el hilo llamante.
/// Las conexiones esperan en una cola de [`DEFAULT_QUEUE_CAPACITY`]; si se
/// llena, el `accept` se bloquea hasta que un worker quede libre.
///
/// # Errors
///
/// Devuelve [`io::ErrorKind::InvalidInput`] si `workers` es `0`, propaga los
/// errores al crear o unir los hilos y devuelve un error si algún worker
/// paniquea.
pub fn serve_with_workers(listener: TcpListener, workers: usize) -> io::Result<()> {
    serve_with_stop(
        listener,
        workers,
        Arc::new(AtomicBool::new(false)),
        SwitchState::new(),
    )
}

/// Atiende conexiones persistiendo el estado administrativo en `path`.
///
/// El archivo se carga antes de aceptar conexiones: si existe y es inválido, la
/// función falla y no se atiende a nadie. Si no existe, se arranca con todas las
/// terminales en la generación inicial.
///
/// # Errors
///
/// Propaga los errores de lectura/escritura del archivo de estado, además de
/// los de [`serve_with_workers`].
pub fn serve_with_state_file(listener: TcpListener, path: impl AsRef<Path>) -> io::Result<()> {
    let state = SwitchState::with_state_file(path.as_ref().to_path_buf())?;
    serve_with_stop(
        listener,
        DEFAULT_WORKERS,
        Arc::new(AtomicBool::new(false)),
        state,
    )
}

/// Servidor en segundo plano con parada ordenada.
///
/// ```
/// use std::net::TcpListener;
/// use iso8583_sim::switch::Server;
///
/// let listener = TcpListener::bind("127.0.0.1:0").unwrap();
/// let server = Server::spawn(listener, 2).unwrap();
/// server.shutdown().unwrap();
/// ```
pub struct Server {
    handle: Option<JoinHandle<io::Result<()>>>,
    stop: Arc<AtomicBool>,
    wake_addr: SocketAddr,
}

impl Server {
    /// Arranca el pool en un hilo propio y devuelve el control enseguida.
    ///
    /// # Errors
    ///
    /// Devuelve [`io::ErrorKind::InvalidInput`] si `workers` es `0`, y propaga
    /// los errores de `local_addr` o de creación del hilo.
    pub fn spawn(listener: TcpListener, workers: usize) -> io::Result<Self> {
        Self::spawn_inner(listener, workers, SwitchState::new())
    }

    /// Como [`Server::spawn`], pero carga el estado administrativo de `path` y
    /// lo guarda tras cada secuencia `161`–`164`.
    ///
    /// La carga ocurre antes de lanzar el hilo: un archivo inválido devuelve
    /// error sin arrancar el pool. Un archivo ausente arranca con el estado
    /// inicial.
    ///
    /// # Errors
    ///
    /// Las mismas que [`Server::spawn`], más los errores al leer el archivo de
    /// estado.
    pub fn spawn_with_state_file(
        listener: TcpListener,
        workers: usize,
        path: impl AsRef<Path>,
    ) -> io::Result<Self> {
        let state = SwitchState::with_state_file(path.as_ref().to_path_buf())?;
        Self::spawn_inner(listener, workers, state)
    }

    fn spawn_inner(listener: TcpListener, workers: usize, state: SwitchState) -> io::Result<Self> {
        if workers == 0 {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "el switch necesita al menos un worker",
            ));
        }

        let wake_addr = listener.local_addr()?;
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop);

        let handle = thread::Builder::new()
            .name("switch-accept".into())
            .spawn(move || serve_with_stop(listener, workers, thread_stop, state))?;

        Ok(Self {
            handle: Some(handle),
            stop,
            wake_addr,
        })
    }

    /// Pide al accept que termine y espera a que los workers acaben.
    ///
    /// Las conexiones en curso terminan su trama actual; si un cliente sigue
    /// conectado y callado, la espera puede llegar hasta el timeout de lectura
    /// del servidor (60 s). Las conexiones que aún esperan en la cola se
    /// descartan.
    ///
    /// # Errors
    ///
    /// Devuelve el error del hilo del switch o si éste paniqueó.
    pub fn shutdown(mut self) -> io::Result<()> {
        self.stop_and_join()
    }

    fn stop_and_join(&mut self) -> io::Result<()> {
        let Some(handle) = self.handle.take() else {
            return Ok(());
        };

        self.stop.store(true, Ordering::SeqCst);
        // El `accept` está bloqueado: una conexión local lo despierta. El bucle
        // ve la bandera y sale antes de enviarla a ningún worker.
        let _ = TcpStream::connect(self.wake_addr);

        match handle.join() {
            Ok(result) => result,
            Err(_) => Err(io::Error::other("el hilo del switch paniqueó")),
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.stop_and_join();
    }
}

fn serve_with_stop(
    listener: TcpListener,
    workers: usize,
    stop: Arc<AtomicBool>,
    initial_state: SwitchState,
) -> io::Result<()> {
    if workers == 0 {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "el switch necesita al menos un worker",
        ));
    }

    let (sender, receiver) = mpsc::sync_channel::<TcpStream>(DEFAULT_QUEUE_CAPACITY);
    let receiver = Arc::new(Mutex::new(receiver));
    let state: SharedState = Arc::new(Mutex::new(initial_state));

    let mut handles = Vec::with_capacity(workers);
    for index in 0..workers {
        let receiver = Arc::clone(&receiver);
        let worker_stop = Arc::clone(&stop);
        let worker_state = Arc::clone(&state);
        handles.push(
            thread::Builder::new()
                .name(format!("switch-worker-{index}"))
                .spawn(move || worker_loop(receiver, worker_stop, worker_state))?,
        );
    }

    for stream in listener.incoming() {
        // La conexión de despertar se acepta sólo para romper el bloqueo.
        if stop.load(Ordering::SeqCst) {
            break;
        }

        let stream = match stream {
            Ok(stream) => stream,
            Err(error) => {
                eprintln!("error al aceptar conexión: {error}");
                continue;
            }
        };

        match stream.peer_addr() {
            Ok(peer) => println!("conectado: {peer}"),
            Err(error) => eprintln!("conectado: no se pudo obtener peer_addr: {error}"),
        }

        if sender.send(stream).is_err() {
            eprintln!("todos los workers terminaron; cerrando el switch");
            break;
        }
    }

    // Cerrar el canal hace que los workers salgan de `recv` y terminen.
    drop(sender);
    join_workers(handles)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    #[test]
    fn join_workers_is_ok_when_every_worker_finishes() {
        let handles = vec![thread::spawn(|| {}), thread::spawn(|| {})];

        assert!(join_workers(handles).is_ok());
    }

    #[test]
    fn join_workers_reports_a_panic() {
        let finished = Arc::new(AtomicUsize::new(0));
        let worker_finished = Arc::clone(&finished);
        let good = thread::spawn(move || {
            worker_finished.fetch_add(1, Ordering::SeqCst);
        });
        let bad = thread::spawn(|| panic!("fallo sintético"));

        let error = join_workers(vec![bad, good]).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Other);
        assert_eq!(finished.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn join_workers_waits_for_the_remaining_workers() {
        let (sender, receiver) = mpsc::channel();
        let finished = Arc::new(AtomicUsize::new(0));
        let worker_finished = Arc::clone(&finished);
        let good = thread::spawn(move || {
            let _ = receiver.recv();
            worker_finished.fetch_add(1, Ordering::SeqCst);
        });
        let bad = thread::spawn(|| panic!("fallo sintético"));

        sender.send(()).unwrap();
        assert!(join_workers(vec![bad, good]).is_err());
        assert_eq!(finished.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn worker_drops_a_queued_connection_when_stopping() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server_stream, _) = listener.accept().unwrap();

        let (sender, receiver) = mpsc::channel();
        sender.send(server_stream).unwrap();
        drop(sender);

        let receiver = Arc::new(Mutex::new(receiver));
        let stop = Arc::new(AtomicBool::new(true));
        let keys: SharedState = Arc::new(Mutex::new(SwitchState::new()));
        let (done_sender, done_receiver) = mpsc::channel();

        let worker = thread::spawn(move || {
            worker_loop(receiver, stop, keys);
            done_sender.send(()).unwrap();
        });

        assert!(
            done_receiver.recv_timeout(Duration::from_secs(1)).is_ok(),
            "el worker debería descartar la conexión en cola y salir"
        );
        worker.join().unwrap();
        drop(client);
    }
}
