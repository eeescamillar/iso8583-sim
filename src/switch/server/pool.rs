//! Cola de conexiones y workers del servidor.

use std::io;
use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};

use tracing::{error, info, warn};

use super::config::ServerConfig;
use super::connection::handle;
use super::state::{Shared, SharedState, SwitchState};
use super::wake_addr_for;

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

                let peer_addr = stream.peer_addr().ok();
                if peer_addr.is_none() {
                    warn!("conexión sin dirección remota; se atenderá sin contexto de peer");
                }
                let worker_config = config.clone();
                if let Err(error) = handle(stream, peer_addr, &state, worker_config) {
                    warn!(peer = ?peer_addr, "error al atender la conexión: {error}");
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

/// Arranca el pool de workers y atiende conexiones hasta que se pida la parada.
pub(super) fn serve_with_stop(
    listener: std::net::TcpListener,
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
        let worker_config = config.clone();
        handles.push(
            thread::Builder::new()
                .name(format!("switch-worker-{index}"))
                .spawn(move || worker_loop(receiver, worker_state, worker_config))?,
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
                warn!("error al aceptar conexión: {error}");
                continue;
            }
        };

        match stream.peer_addr() {
            Ok(peer) => info!(peer = %peer, "conectado"),
            Err(error) => warn!("conectado: no se pudo obtener peer_addr: {error}"),
        }

        if sender.send(stream).is_err() {
            error!("todos los workers terminaron; cerrando el switch");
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
    use std::net::TcpListener;
    use std::sync::atomic::AtomicUsize;
    use std::time::Duration;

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
        assert_eq!(error.kind(), io::ErrorKind::Other);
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
            state: Mutex::new(SwitchState::with_policy(
                crate::switch::MacKeyManagementPolicy::Optional,
            )),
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
}
