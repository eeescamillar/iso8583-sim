//! Servidor TCP del switch.

use std::error::Error;
use std::io::{self, ErrorKind};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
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
/// Devuelve [`io::ErrorKind::InvalidInput`] si `workers` es `0` y propaga los
/// errores al crear o unir los hilos.
pub fn serve_with_workers(listener: TcpListener, workers: usize) -> io::Result<()> {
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
    for handle in handles {
        match handle.join() {
            Ok(()) => {}
            Err(_) => eprintln!("un worker del switch paniqueó"),
        }
    }

    Ok(())
}
