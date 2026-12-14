//! Lectura, decisión y escritura de una conexión aceptada.

use std::error::Error;
use std::io::{self, ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Instant;

use crate::Message;
use crate::framing::{read_frame, write_frame};
use tracing::{debug, info, warn};

use super::super::authorization::AuthorizationError;
use super::super::error_response;
use super::config::ServerConfig;
use super::state::{Shared, SwitchState};

/// Fallo al procesar un mensaje ya decodificado.
///
/// Un rechazo de negocio no es un error: vuelve como respuesta con su código
/// 39. Este tipo sólo cubre fallos de autorización o de persistencia.
#[derive(Debug, thiserror::Error)]
pub(super) enum ProcessError {
    #[error(transparent)]
    Authorization(#[from] AuthorizationError),
    #[error("no se pudo persistir el estado: {0}")]
    Persistence(#[from] io::Error),
}

/// Autentica, decide y, si corresponde, persiste bajo un único bloqueo.
///
/// El llamador debe sujetar el mutex sobre `state`; esta función no toma
/// bloqueos propios. Conserva la copia previa del [`KeyStore`] para deshacer el
/// avance administrativo si la escritura en disco falla.
///
/// # Errors
///
/// Devuelve [`ProcessError::Authorization`] si no se puede construir o firmar
/// la respuesta, y [`ProcessError::Persistence`] si el estado administrativo no
/// se pudo guardar.
pub(super) fn process(
    message: &Message,
    state: &mut SwitchState,
    now: Instant,
) -> Result<Message, ProcessError> {
    let previous = state.should_persist(message).then(|| state.keys().clone());
    let response = state.authorize(message, now)?;

    if let Some(previous) = previous {
        state.persist(previous)?;
    }

    Ok(response)
}

/// Aplica los timeouts de la configuración a una conexión aceptada.
fn configure_stream(stream: &TcpStream, config: &ServerConfig) -> io::Result<()> {
    stream.set_read_timeout(Some(config.read_timeout))?;
    stream.set_write_timeout(Some(config.write_timeout))?;
    Ok(())
}

pub(super) fn handle(
    mut stream: TcpStream,
    peer_addr: Option<SocketAddr>,
    shared: &Shared,
    config: ServerConfig,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    configure_stream(&stream, &config)?;
    handle_connection(&mut stream, peer_addr, shared)
}

/// Atiende las tramas de un flujo hasta EOF, timeout o error.
///
/// Es genérica para poder probar el orden entre el bloqueo del estado y la
/// escritura sin depender de un socket real.
fn handle_connection<S: Read + Write>(
    stream: &mut S,
    peer_addr: Option<SocketAddr>,
    shared: &Shared,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    loop {
        let frame = match read_frame(stream) {
            Ok(Some(frame)) => frame,
            Ok(None) => break,
            Err(error) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                warn!(peer = ?peer_addr, "timeout de lectura; cerrando conexión");
                break;
            }
            Err(error) => return Err(error.into()),
        };

        debug!(peer = ?peer_addr, bytes = frame.len(), "trama recibida");

        let msg = Message::decode(&frame)?;
        info!(peer = ?peer_addr, message = %msg, "mensaje decodificado");

        let decision = {
            // Un único bloqueo cubre autenticación, reclamo, decisión, firma y
            // persistencia. Así un duplicado concurrente no puede colarse entre
            // la comprobación y el registro. Si el mutex se envenenó, `lock`
            // falla cerrado y detiene el servidor en vez de continuar. El guard
            // se suelta al terminar este bloque, antes de escribir al socket.
            let mut guard = shared.lock()?;
            process(&msg, &mut guard, Instant::now())
        };
        let response = match decision {
            Ok(response) => response,
            Err(error) => {
                // Error recuperable: el cliente recibe un rechazo con código 30.
                // `worker_loop` no volverá a registrarlo porque `handle` retorna
                // `Ok(())`; aquí se anota una sola vez.
                warn!(
                    peer = ?peer_addr,
                    "no se pudo construir la respuesta: {error}"
                );
                error_response(&msg)?
            }
        };

        let bytes = response.encode()?;
        if let Err(error) = write_frame(stream, &bytes) {
            if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) {
                warn!(peer = ?peer_addr, "timeout de escritura; cerrando conexión");
                break;
            }
            return Err(error.into());
        }
        info!(
            peer = ?peer_addr,
            mti = %response.mti(),
            field_39 = ?response.field(39),
            "respuesta enviada"
        );
    }

    info!(peer = ?peer_addr, "conexión cerrada");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::state::SharedState;
    use super::super::wake_addr_for;
    use super::*;
    use crate::switch::MacKeyManagementPolicy;
    use crate::{MacField, SimulatedHsm};
    use std::io::Cursor;
    use std::net::{SocketAddr, TcpListener};
    use std::path::PathBuf;
    use std::sync::atomic::AtomicBool;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    fn signed_purchase() -> Message {
        let mut request = Message::new("0200").unwrap();
        request.set_field(3, "000000").unwrap();
        request.set_field(4, "000000010000").unwrap();
        request.set_field(7, "0101120000").unwrap();
        request.set_field(11, "000001").unwrap();
        request.set_field(41, "TERM0001").unwrap();
        let field = MacField::for_message(&request);
        SimulatedHsm::default()
            .authenticate(&mut request, field)
            .unwrap();
        request
    }

    fn change_request() -> Message {
        let mut request = Message::new("0800").unwrap();
        request.set_field(41, "TERM0001").unwrap();
        request.set_field(70, "161").unwrap();
        request.set_field(53, "0001000000000000").unwrap();
        request.set_field(123, "CSM(SIM/OK)").unwrap();
        request
    }

    fn temp_state_path(name: &str) -> PathBuf {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "iso8583-sim-process-{name}-{}-{unique}.state",
            std::process::id()
        ))
    }

    fn shared_with(state: SwitchState) -> Shared {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        Arc::new(SharedState {
            state: Mutex::new(state),
            stop: Arc::new(AtomicBool::new(false)),
            wake_addr: wake_addr_for(listener.local_addr().unwrap()),
            fatal: AtomicBool::new(false),
        })
    }

    struct ProbeStream {
        input: Cursor<Vec<u8>>,
        output: Vec<u8>,
        shared: Shared,
        lock_free_on_write: Vec<bool>,
    }

    impl ProbeStream {
        fn for_request(request: &Message, shared: &Shared) -> Self {
            let mut frame = Vec::new();
            write_frame(&mut frame, &request.encode().unwrap()).unwrap();
            Self {
                input: Cursor::new(frame),
                output: Vec::new(),
                shared: Arc::clone(shared),
                lock_free_on_write: Vec::new(),
            }
        }

        fn response(&self) -> Message {
            let mut output = Cursor::new(self.output.clone());
            let frame = read_frame(&mut output)
                .unwrap()
                .expect("el switch debería haber escrito una respuesta");
            Message::decode(&frame).unwrap()
        }
    }

    impl Read for ProbeStream {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.input.read(buf)
        }
    }

    impl Write for ProbeStream {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            // `try_lock` falla si el mismo hilo todavía tiene el mutex del
            // estado; registrarlo prueba el orden entre lock y escritura.
            let lock_free = self.shared.state.try_lock().is_ok();
            self.lock_free_on_write.push(lock_free);
            self.output.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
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
    fn process_persists_administrative_changes() {
        let path = temp_state_path("ok");
        let _ = std::fs::remove_file(&path);
        let mut state =
            SwitchState::with_state_file_and_policy(path.clone(), MacKeyManagementPolicy::Optional)
                .unwrap();

        let response = process(&change_request(), &mut state, Instant::now()).unwrap();

        assert_eq!(response.field(39), Some("00"));
        assert!(path.exists(), "el estado debería quedar persistido");
        assert!(
            state
                .keys()
                .snapshots()
                .iter()
                .any(|snapshot| { snapshot.terminal == "TERM0001" && snapshot.slot == "0001" })
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn process_restores_keys_when_persistence_fails() {
        // El directorio padre no existe, así que `save` falla después de que la
        // autorización ya avanzó el estado administrativo.
        let path = temp_state_path("missing").join("state");
        let mut state =
            SwitchState::with_state_file_and_policy(path, MacKeyManagementPolicy::Optional)
                .unwrap();
        let before = state.keys().snapshots();

        let error = process(&change_request(), &mut state, Instant::now()).unwrap_err();

        assert!(
            matches!(error, ProcessError::Persistence(_)),
            "error inesperado: {error}"
        );
        assert_eq!(
            state.keys().snapshots(),
            before,
            "la copia previa debe restaurarse"
        );
    }

    #[test]
    fn write_happens_after_the_state_lock_is_released() {
        let request = signed_purchase();
        let shared = shared_with(SwitchState::with_policy(MacKeyManagementPolicy::Optional));
        let mut probe = ProbeStream::for_request(&request, &shared);

        let peer_addr: Option<SocketAddr> = Some("127.0.0.1:12345".parse().unwrap());
        handle_connection(&mut probe, peer_addr, &shared).unwrap();

        assert!(
            !probe.lock_free_on_write.is_empty(),
            "debe escribirse una respuesta"
        );
        assert!(
            probe.lock_free_on_write.iter().all(|free| *free),
            "la escritura ocurrió con el mutex del estado todavía sujeto"
        );
        assert_eq!(probe.response().field(39), Some("00"));
    }

    #[test]
    fn connection_answers_a_persistence_failure_with_format_error() {
        let path = temp_state_path("handle-missing").join("state");
        let state = SwitchState::with_state_file_and_policy(path, MacKeyManagementPolicy::Optional)
            .unwrap();
        let shared = shared_with(state);
        let mut probe = ProbeStream::for_request(&change_request(), &shared);

        let peer_addr: Option<SocketAddr> = Some("127.0.0.1:12345".parse().unwrap());
        handle_connection(&mut probe, peer_addr, &shared).unwrap();

        assert_eq!(
            probe.response().field(39),
            Some("30"),
            "un fallo al persistir debe responderse como error de formato"
        );
        assert!(probe.lock_free_on_write.iter().all(|free| *free));
    }
}
