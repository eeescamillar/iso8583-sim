//! Servidor TCP del switch.

use std::error::Error;
use std::io::{self, ErrorKind};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::Message;
use crate::framing::{read_frame, write_frame};

use super::administrative::key_management::KeyStore;
use super::validation::MacKeyManagementPolicy;
use super::{
    ReplayGuard, authorize_with_replay_and_policy, error_response, persistence, validation,
};

/// Hilos que atienden conexiones cuando no se indica otra cosa.
pub const DEFAULT_WORKERS: usize = 4;

/// Conexiones que pueden esperar a que un worker quede libre.
///
/// Cuando la cola se llena, el `accept` deja de aceptar y las conexiones
/// nuevas esperan en el backlog del sistema operativo. Es backpressure real:
/// no acumulamos sockets sin límite en memoria.
pub const DEFAULT_QUEUE_CAPACITY: usize = 16;

/// Tiempo máximo para completar una trama entrante.
pub const DEFAULT_READ_TIMEOUT: Duration = Duration::from_secs(60);

/// Tiempo máximo para completar una respuesta.
pub const DEFAULT_WRITE_TIMEOUT: Duration = Duration::from_secs(60);

/// Configuración del servidor.
///
/// Los valores por defecto reproducen el comportamiento histórico del switch.
/// [`Server::spawn`] y [`serve`] los usan; las variantes `*_with_config`
/// permiten fijar timeouts, cola y política MAC sin romper la API existente.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServerConfig {
    /// Hilos que atienden conexiones.
    pub workers: usize,
    /// Conexiones que pueden esperar en la cola antes de aplicar backpressure.
    pub queue_capacity: usize,
    /// Tiempo máximo para completar una lectura.
    pub read_timeout: Duration,
    /// Tiempo máximo para completar una escritura.
    pub write_timeout: Duration,
    /// Política MAC de la secuencia administrativa `161`–`164`.
    pub mac_key_management_policy: MacKeyManagementPolicy,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            workers: DEFAULT_WORKERS,
            queue_capacity: DEFAULT_QUEUE_CAPACITY,
            read_timeout: DEFAULT_READ_TIMEOUT,
            write_timeout: DEFAULT_WRITE_TIMEOUT,
            mac_key_management_policy: MacKeyManagementPolicy::Optional,
        }
    }
}

impl ServerConfig {
    /// Comprueba que la configuración se pueda aplicar.
    ///
    /// # Errors
    ///
    /// Devuelve [`io::ErrorKind::InvalidInput`] si no hay workers, la cola es
    /// cero o algún timeout es cero.
    pub fn validate(&self) -> io::Result<()> {
        if self.workers == 0 {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "el switch necesita al menos un worker",
            ));
        }
        if self.queue_capacity == 0 {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "la cola del switch necesita al menos un hueco",
            ));
        }
        if self.read_timeout.is_zero() {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "el timeout de lectura debe ser mayor que cero",
            ));
        }
        if self.write_timeout.is_zero() {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "el timeout de escritura debe ser mayor que cero",
            ));
        }
        Ok(())
    }
}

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

/// Estado compartido y mecanismo de parada de emergencia.
///
/// Si el mutex del estado se envenena (un worker paniqueó mientras lo tenía),
/// el servidor falla cerrado: marca la parada, despierta al `accept` y deja de
/// aceptar trabajo. No se recupera el estado con `into_inner`, porque hacerlo
/// continuaría operando sobre una transición que pudo quedar a medias.
struct SharedState {
    state: Mutex<SwitchState>,
    stop: Arc<AtomicBool>,
    wake_addr: SocketAddr,
    fatal: AtomicBool,
}

impl SharedState {
    fn lock(&self) -> io::Result<MutexGuard<'_, SwitchState>> {
        match self.state.lock() {
            Ok(guard) => Ok(guard),
            Err(_) => {
                self.fail_closed("el mutex del estado quedó envenenado");
                Err(io::Error::other("el estado del switch quedó envenenado"))
            }
        }
    }

    /// Detiene el servidor y despierta al `accept` bloqueado.
    fn fail_closed(&self, reason: &str) {
        eprintln!("{reason}; el switch deja de aceptar trabajo");
        self.fatal.store(true, Ordering::SeqCst);
        self.stop.store(true, Ordering::SeqCst);
        // El `accept` está bloqueado: una conexión local lo despierta. El bucle
        // ve la bandera y sale antes de enviarla a ningún worker.
        let _ = TcpStream::connect(self.wake_addr);
    }
}

type Shared = Arc<SharedState>;

/// Aplica los timeouts de la configuración a una conexión aceptada.
fn configure_stream(stream: &TcpStream, config: &ServerConfig) -> io::Result<()> {
    stream.set_read_timeout(Some(config.read_timeout))?;
    stream.set_write_timeout(Some(config.write_timeout))?;
    Ok(())
}

/// Dirección a la que conectar para despertar el `accept`.
///
/// Un listener en `0.0.0.0` o `::` no es una dirección de destino válida; se
/// sustituye por la loopback conservando el puerto.
fn wake_addr_for(local: SocketAddr) -> SocketAddr {
    match local.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), local.port())
        }
        IpAddr::V6(ip) if ip.is_unspecified() => {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), local.port())
        }
        _ => local,
    }
}

fn handle(
    mut stream: TcpStream,
    shared: &Shared,
    config: ServerConfig,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    configure_stream(&stream, &config)?;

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
            // la comprobación y el registro. Si el mutex se envenenó, `lock`
            // falla cerrado y detiene el servidor en vez de continuar.
            let mut guard = shared.lock()?;
            let state = &mut *guard;

            // Sólo `161`–`164` pueden cambiar el estado administrativo. Se
            // conserva una copia para no aceptar un avance que no se pudo
            // guardar en disco.
            let persist = validation::may_update_key_state(&msg) && state.state_file.is_some();
            let previous = persist.then(|| state.keys.clone());

            let outcome = authorize_with_replay_and_policy(
                &msg,
                &mut state.keys,
                &mut state.replay,
                Instant::now(),
                config.mac_key_management_policy,
            );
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
        if let Err(error) = write_frame(&mut stream, &bytes) {
            if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) {
                eprintln!("timeout de escritura; cerrando conexión");
                break;
            }
            return Err(error.into());
        }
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
/// descartan en vez de atenderse: no tiene sentido empezar a esperar por un
/// cliente que ya debería haberse ido.
fn worker_loop(
    receiver: Arc<Mutex<mpsc::Receiver<TcpStream>>>,
    state: Shared,
    config: ServerConfig,
) {
    loop {
        // Sólo se sujeta el mutex mientras se espera una conexión. Al soltarlo,
        // otro worker puede recoger la siguiente mientras éste atiende la suya.
        let received = {
            let receiver = match receiver.lock() {
                Ok(receiver) => receiver,
                Err(_) => {
                    state.fail_closed("el mutex de la cola quedó envenenado");
                    break;
                }
            };
            receiver.recv()
        };

        match received {
            Ok(stream) => {
                if state.stop.load(Ordering::SeqCst) {
                    drop(stream);
                    break;
                }

                if let Err(error) = handle(stream, &state, config) {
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
    serve_with_config(listener, ServerConfig::default())
}

/// Atiende conexiones con la configuración indicada.
///
/// # Errors
///
/// Propaga los errores de [`ServerConfig::validate`], de creación o unión de
/// hilos y de un worker que paniquee.
pub fn serve_with_config(listener: TcpListener, config: ServerConfig) -> io::Result<()> {
    serve_with_stop(
        listener,
        config,
        Arc::new(AtomicBool::new(false)),
        SwitchState::new(),
    )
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
    serve_with_config(
        listener,
        ServerConfig {
            workers,
            ..ServerConfig::default()
        },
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
/// los de [`serve_with_config`].
pub fn serve_with_state_file(listener: TcpListener, path: impl AsRef<Path>) -> io::Result<()> {
    serve_with_config_and_state_file(listener, ServerConfig::default(), path)
}

/// Como [`serve_with_state_file`], con configuración explícita.
///
/// # Errors
///
/// Las mismas que [`serve_with_state_file`].
pub fn serve_with_config_and_state_file(
    listener: TcpListener,
    config: ServerConfig,
    path: impl AsRef<Path>,
) -> io::Result<()> {
    config.validate()?;
    let state = SwitchState::with_state_file(path.as_ref().to_path_buf())?;
    serve_with_stop(listener, config, Arc::new(AtomicBool::new(false)), state)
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
        Self::spawn_with_config(
            listener,
            ServerConfig {
                workers,
                ..ServerConfig::default()
            },
        )
    }

    /// Como [`Server::spawn`], con configuración explícita.
    ///
    /// # Errors
    ///
    /// Las mismas que [`Server::spawn`], más las de [`ServerConfig::validate`].
    pub fn spawn_with_config(listener: TcpListener, config: ServerConfig) -> io::Result<Self> {
        config.validate()?;
        Self::spawn_inner(listener, config, SwitchState::new())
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
        Self::spawn_with_config_and_state_file(
            listener,
            ServerConfig {
                workers,
                ..ServerConfig::default()
            },
            path,
        )
    }

    /// Como [`Server::spawn_with_state_file`], con configuración explícita.
    ///
    /// # Errors
    ///
    /// Las mismas que [`Server::spawn_with_state_file`], más las de
    /// [`ServerConfig::validate`].
    pub fn spawn_with_config_and_state_file(
        listener: TcpListener,
        config: ServerConfig,
        path: impl AsRef<Path>,
    ) -> io::Result<Self> {
        config.validate()?;
        let state = SwitchState::with_state_file(path.as_ref().to_path_buf())?;
        Self::spawn_inner(listener, config, state)
    }

    fn spawn_inner(
        listener: TcpListener,
        config: ServerConfig,
        state: SwitchState,
    ) -> io::Result<Self> {
        config.validate()?;

        let wake_addr = wake_addr_for(listener.local_addr()?);
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop);

        let handle = thread::Builder::new()
            .name("switch-accept".into())
            .spawn(move || serve_with_stop(listener, config, thread_stop, state))?;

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
    /// del servidor. Las conexiones que aún esperan en la cola se descartan.
    ///
    /// # Errors
    ///
    /// Devuelve el error del hilo del switch o si éste paniqueó. También
    /// devuelve error si el servidor se detuvo porque el estado quedó
    /// envenenado.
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
    config: ServerConfig,
    stop: Arc<AtomicBool>,
    initial_state: SwitchState,
) -> io::Result<()> {
    config.validate()?;

    let (sender, receiver) = mpsc::sync_channel::<TcpStream>(config.queue_capacity);
    let receiver = Arc::new(Mutex::new(receiver));
    let state: Shared = Arc::new(SharedState {
        state: Mutex::new(initial_state),
        stop: Arc::clone(&stop),
        wake_addr: wake_addr_for(listener.local_addr()?),
        fatal: AtomicBool::new(false),
    });

    let mut handles = Vec::with_capacity(config.workers);
    for index in 0..config.workers {
        let receiver = Arc::clone(&receiver);
        let worker_state = Arc::clone(&state);
        handles.push(
            thread::Builder::new()
                .name(format!("switch-worker-{index}"))
                .spawn(move || worker_loop(receiver, worker_state, config))?,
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
    let joined = join_workers(handles);
    if state.fatal.load(Ordering::SeqCst) {
        return Err(match joined {
            Ok(()) => io::Error::other(
                "el estado del switch se envenenó; el servidor dejó de aceptar trabajo",
            ),
            Err(error) => io::Error::other(format!(
                "el estado del switch se envenenó; el servidor dejó de aceptar trabajo: {error}"
            )),
        });
    }
    joined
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
        let state: Shared = Arc::new(SharedState {
            state: Mutex::new(SwitchState::new()),
            stop: Arc::new(AtomicBool::new(true)),
            wake_addr: wake_addr_for(listener.local_addr().unwrap()),
            fatal: AtomicBool::new(false),
        });
        let (done_sender, done_receiver) = mpsc::channel();

        let worker = thread::spawn(move || {
            worker_loop(receiver, state, ServerConfig::default());
            done_sender.send(()).unwrap();
        });

        assert!(
            done_receiver.recv_timeout(Duration::from_secs(1)).is_ok(),
            "el worker debería descartar la conexión en cola y salir"
        );
        worker.join().unwrap();
        drop(client);
    }

    #[test]
    fn config_rejects_zero_workers_queue_and_timeouts() {
        assert!(
            ServerConfig {
                workers: 0,
                ..ServerConfig::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            ServerConfig {
                queue_capacity: 0,
                ..ServerConfig::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            ServerConfig {
                read_timeout: Duration::ZERO,
                ..ServerConfig::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            ServerConfig {
                write_timeout: Duration::ZERO,
                ..ServerConfig::default()
            }
            .validate()
            .is_err()
        );
    }

    #[test]
    fn configured_timeouts_are_applied_to_the_connection() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server_stream, _) = listener.accept().unwrap();
        let config = ServerConfig {
            read_timeout: Duration::from_millis(1500),
            write_timeout: Duration::from_millis(2500),
            ..ServerConfig::default()
        };

        configure_stream(&server_stream, &config).unwrap();

        assert_eq!(
            server_stream.read_timeout().unwrap(),
            Some(config.read_timeout)
        );
        assert_eq!(
            server_stream.write_timeout().unwrap(),
            Some(config.write_timeout)
        );
        drop(client);
    }

    #[test]
    fn wildcard_wake_addresses_use_loopback() {
        let v4: SocketAddr = "0.0.0.0:8583".parse().unwrap();
        assert_eq!(
            wake_addr_for(v4),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8583)
        );

        let v6: SocketAddr = "[::]:8583".parse().unwrap();
        assert_eq!(
            wake_addr_for(v6),
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 8583)
        );

        let loopback: SocketAddr = "127.0.0.1:1234".parse().unwrap();
        assert_eq!(wake_addr_for(loopback), loopback);
    }

    #[test]
    fn poisoned_state_fails_closed_and_sets_stop() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let state: Shared = Arc::new(SharedState {
            state: Mutex::new(SwitchState::new()),
            stop: Arc::new(AtomicBool::new(false)),
            wake_addr: wake_addr_for(listener.local_addr().unwrap()),
            fatal: AtomicBool::new(false),
        });

        let poisoned = Arc::clone(&state);
        let result = thread::spawn(move || {
            let _guard = poisoned.state.lock().unwrap();
            panic!("envenena el mutex");
        })
        .join();

        assert!(result.is_err(), "el hilo de prueba debe paniquear");
        assert!(state.lock().is_err(), "el estado envenenado falla cerrado");
        assert!(state.stop.load(Ordering::SeqCst));
        assert!(state.fatal.load(Ordering::SeqCst));
    }
}
