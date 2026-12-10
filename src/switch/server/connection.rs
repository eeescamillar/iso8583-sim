//! Lectura, decisión y escritura de una conexión aceptada.

use std::error::Error;
use std::io::{self, ErrorKind};
use std::net::TcpStream;
use std::time::Instant;

use crate::Message;
use crate::framing::{read_frame, write_frame};

use super::super::{authorize_with_replay_and_policy, error_response, validation};
use super::config::ServerConfig;
use super::state::Shared;

/// Aplica los timeouts de la configuración a una conexión aceptada.
fn configure_stream(stream: &TcpStream, config: &ServerConfig) -> io::Result<()> {
    stream.set_read_timeout(Some(config.read_timeout))?;
    stream.set_write_timeout(Some(config.write_timeout))?;
    Ok(())
}

pub(super) fn handle(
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::time::Duration;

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
}
