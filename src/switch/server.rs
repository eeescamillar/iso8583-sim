//! Servidor TCP del switch.

use std::error::Error;
use std::io::{self, ErrorKind};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::Message;
use crate::framing::{read_frame, write_frame};

use super::{authorize, error_response};

/// Hilos que atienden conexiones cuando no se indica otra cosa.
pub const DEFAULT_WORKERS: usize = 4;

/// Un cliente que no termina de enviar una trama no bloquea al worker para
/// siempre.
const READ_TIMEOUT: Duration = Duration::from_secs(60);

fn handle(mut stream: TcpStream) -> Result<(), Box<dyn Error + Send + Sync>> {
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

        let response = match authorize(&msg) {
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
fn worker_loop(receiver: Arc<Mutex<mpsc::Receiver<TcpStream>>>) {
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
                if let Err(error) = handle(stream) {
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
///
/// # Errors
///
/// Devuelve [`io::ErrorKind::InvalidInput`] si `workers` es `0`, propaga los
/// errores al crear o unir los hilos y devuelve un error si algún worker
/// paniquea.
pub fn serve_with_workers(listener: TcpListener, workers: usize) -> io::Result<()> {
    serve_with_stop(listener, workers, Arc::new(AtomicBool::new(false)))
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
            .spawn(move || serve_with_stop(listener, workers, thread_stop))?;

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
    /// del servidor (60 s).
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

fn serve_with_stop(listener: TcpListener, workers: usize, stop: Arc<AtomicBool>) -> io::Result<()> {
    if workers == 0 {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "el switch necesita al menos un worker",
        ));
    }

    let (sender, receiver) = mpsc::channel::<TcpStream>();
    let receiver = Arc::new(Mutex::new(receiver));

    let mut handles = Vec::with_capacity(workers);
    for index in 0..workers {
        let receiver = Arc::clone(&receiver);
        handles.push(
            thread::Builder::new()
                .name(format!("switch-worker-{index}"))
                .spawn(move || worker_loop(receiver))?,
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
}
