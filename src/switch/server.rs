//! Servidor TCP del switch.

use std::error::Error;
use std::io::ErrorKind;
use std::net::{TcpListener, TcpStream};
use std::time::Duration;

use crate::Message;
use crate::framing::{read_frame, write_frame};

use super::{authorize, error_response};

/// Un cliente que no termina de enviar una trama no bloquea el worker para
/// siempre.
const READ_TIMEOUT: Duration = Duration::from_secs(60);

fn handle(mut stream: TcpStream) -> Result<(), Box<dyn Error>> {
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

/// Atiende conexiones para siempre, una detrás de otra.
///
/// # Errors
///
/// Sólo devuelve error si el propio bucle no puede continuar; los errores de
/// un cliente se registran y no detienen el servidor.
pub fn serve(listener: TcpListener) -> Result<(), Box<dyn Error>> {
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

        if let Err(error) = handle(stream) {
            eprintln!("error al atender la conexión: {error}");
        }
    }

    Ok(())
}
