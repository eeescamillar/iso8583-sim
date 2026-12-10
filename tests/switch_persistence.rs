//! Persistencia del estado administrativo entre ejecuciones del switch.

use std::fs;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use iso8583_sim::framing::{read_frame, write_frame};
use iso8583_sim::switch::Server;
use iso8583_sim::{MacField, Message, SimulatedHsm, TestKey, TestKeyStore};

/// Archivo de estado temporal que se borra al terminar el test.
struct TempState {
    path: PathBuf,
}

impl TempState {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "iso8583-sim-switch-{name}-{}.state",
            std::process::id()
        ));
        let _ = fs::remove_file(&path);
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempState {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
        let mut temp = self.path.as_os_str().to_owned();
        temp.push(".tmp");
        let _ = fs::remove_file(PathBuf::from(temp));
    }
}

fn start(addr_path: &Path, workers: usize) -> (Server, SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = Server::spawn_with_state_file(listener, workers, addr_path).unwrap();
    (server, addr)
}

fn connect(addr: SocketAddr) -> TcpStream {
    let stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream
}

fn sign_with(key: TestKey, mut message: Message) -> Message {
    let field = MacField::for_message(&message);
    SimulatedHsm::new(TestKeyStore::new(key))
        .authenticate(&mut message, field)
        .unwrap();
    message
}

fn verify_with(key: TestKey, response: &Message) -> bool {
    let field = MacField::for_message(response);
    SimulatedHsm::new(TestKeyStore::new(key))
        .verify_in(response, field)
        .unwrap()
}

fn purchase(stan: &str, key: TestKey) -> Message {
    let mut request = Message::new("0200").unwrap();
    request.set_field(3, "000000").unwrap();
    request.set_field(4, "000000010000").unwrap();
    request.set_field(7, "0101120000").unwrap();
    request.set_field(11, stan).unwrap();
    request.set_field(41, "TERM0001").unwrap();
    sign_with(key, request)
}

fn key_message(slot: &str, code: &str, with_120: bool, with_123: bool) -> Message {
    let mut request = Message::new("0800").unwrap();
    request.set_field(41, "TERM0001").unwrap();
    request.set_field(70, code).unwrap();
    request
        .set_field(53, &format!("{slot}000000000000"))
        .unwrap();
    if with_120 {
        request.set_field(120, "CHECK1").unwrap();
    }
    if with_123 {
        request.set_field(123, "CSM(SIM/OK)").unwrap();
    }
    request
}

fn exchange(stream: &mut TcpStream, request: &Message) -> Message {
    write_frame(stream, &request.encode().unwrap()).unwrap();
    let bytes = read_frame(stream)
        .unwrap()
        .expect("el switch debería responder");
    Message::decode(&bytes).unwrap()
}

/// Rota outbound con la llave inicial y completa el `164`.
fn rotate_outbound(stream: &mut TcpStream) {
    for (code, with_120, with_123) in [
        ("161", false, true),
        ("162", true, true),
        ("164", true, false),
    ] {
        let request = sign_with(
            TestKey::synthetic(),
            key_message("0101", code, with_120, with_123),
        );
        let response = exchange(stream, &request);
        assert_eq!(response.field(39), Some("00"), "S-70 = {code}");
    }
}

#[test]
fn outbound_generation_survives_a_restart() {
    let state = TempState::new("restart");

    {
        let (server, addr) = start(state.path(), 2);
        let mut stream = connect(addr);
        rotate_outbound(&mut stream);
        drop(stream);
        server.shutdown().unwrap();
    }

    // El archivo debe existir y contener la generación completada.
    assert!(state.path().exists(), "el estado se guardó al rotar");

    let (server, addr) = start(state.path(), 2);
    let mut stream = connect(addr);

    let rotated = exchange(
        &mut stream,
        &purchase("000010", TestKey::synthetic_rotated()),
    );
    assert_eq!(rotated.field(39), Some("00"));
    assert!(verify_with(TestKey::synthetic(), &rotated));

    // La llave inicial ya no autentica compras en la generación persistida.
    let stale = exchange(&mut stream, &purchase("000011", TestKey::synthetic()));
    assert_eq!(stale.field(39), Some("30"));
    assert!(stale.field(64).is_none() && stale.field(128).is_none());

    drop(stream);
    server.shutdown().unwrap();
}

#[test]
fn intermediate_rotation_survives_restart_and_completes() {
    let state = TempState::new("intermediate");

    {
        let (server, addr) = start(state.path(), 2);
        let mut stream = connect(addr);

        for (code, with_120, with_123) in [("161", false, true), ("162", true, true)] {
            let request = sign_with(
                TestKey::synthetic(),
                key_message("0101", code, with_120, with_123),
            );
            let response = exchange(&mut stream, &request);
            assert_eq!(response.field(39), Some("00"), "S-70 = {code}");
            assert!(verify_with(TestKey::synthetic(), &response));
        }

        drop(stream);
        server.shutdown().unwrap();
    }

    // El servidor debe recuperar NewKeyReceived y aceptar el `164` con la
    // generación vieja; sólo después de completarlo se activa SIMKEY02.
    let (server, addr) = start(state.path(), 2);
    let mut stream = connect(addr);
    let verification = sign_with(
        TestKey::synthetic(),
        key_message("0101", "164", true, false),
    );
    let response = exchange(&mut stream, &verification);
    assert_eq!(response.field(39), Some("00"));
    assert!(verify_with(TestKey::synthetic(), &response));

    let rotated = exchange(
        &mut stream,
        &purchase("000021", TestKey::synthetic_rotated()),
    );
    assert_eq!(rotated.field(39), Some("00"));
    assert!(verify_with(TestKey::synthetic(), &rotated));

    let stale = exchange(&mut stream, &purchase("000022", TestKey::synthetic()));
    assert_eq!(stale.field(39), Some("30"));
    assert!(stale.field(64).is_none() && stale.field(128).is_none());

    drop(stream);
    server.shutdown().unwrap();
}

#[test]
fn an_invalid_state_file_fails_before_accepting_connections() {
    let state = TempState::new("invalid");
    fs::write(state.path(), "cabecera rota\n").unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let error = match Server::spawn_with_state_file(listener, 2, state.path()) {
        Ok(_) => panic!("un estado inválido no debe arrancar el servidor"),
        Err(error) => error,
    };

    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    assert!(
        error
            .to_string()
            .contains(state.path().to_string_lossy().as_ref()),
        "el error debe nombrar el archivo: {error}"
    );
}

#[test]
fn a_purchase_does_not_create_a_state_file() {
    let state = TempState::new("no-write");
    let (server, addr) = start(state.path(), 2);
    let mut stream = connect(addr);

    let response = exchange(&mut stream, &purchase("000020", TestKey::synthetic()));
    assert_eq!(response.field(39), Some("00"));
    assert!(
        !state.path().exists(),
        "sólo las rotaciones escriben el archivo"
    );

    drop(stream);
    server.shutdown().unwrap();
}

#[test]
fn missing_state_value_fails_before_listening() {
    let output = Command::new(env!("CARGO_BIN_EXE_switch"))
        .args(["--addr", "127.0.0.1:0", "--state"])
        .output()
        .expect("el switch debería ejecutarse");

    assert!(!output.status.success(), "un --state sin valor debe fallar");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("--state"), "error inesperado: {stderr}");
}

#[test]
fn corrupt_state_fails_the_binary() {
    let state = TempState::new("binary-invalid");
    fs::write(state.path(), "no es un estado\n").unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_switch"))
        .args([
            "--addr",
            "127.0.0.1:0",
            "--state",
            state.path().to_str().unwrap(),
        ])
        .output()
        .expect("el switch debería ejecutarse");

    assert!(!output.status.success(), "un estado inválido debe fallar");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains(state.path().to_string_lossy().as_ref()),
        "error inesperado: {stderr}"
    );
}
