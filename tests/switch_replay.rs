//! Anti-replay de proceso a través del servidor TCP.
//!
//! El registro vive en el estado compartido del switch, así que estas pruebas
//! cubren lo que los tests unitarios de `authorization` no pueden: varios
//! workers concurrentes sobre la misma operación y la re-firma de un duplicado
//! después de rotar la llave inbound.

use std::net::{SocketAddr, TcpListener, TcpStream};
use std::time::Duration;

use iso8583_sim::framing::{read_frame, write_frame};
use iso8583_sim::switch::Server;
use iso8583_sim::{MacField, Message, SimulatedHsm, TestKey, TestKeyStore};

const INBOUND_SLOT: &str = "0102";

fn start(workers: usize) -> (Server, SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = Server::spawn(listener, workers).unwrap();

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

/// Compra firmada con la outbound inicial (`SIMKEY01`).
fn purchase(amount: &str, stan: &str) -> Message {
    let mut request = Message::new("0200").unwrap();
    request.set_field(3, "000000").unwrap();
    request.set_field(4, amount).unwrap();
    request.set_field(7, "0101120000").unwrap();
    request.set_field(11, stan).unwrap();
    request.set_field(41, "TERM0001").unwrap();
    sign_with(TestKey::synthetic(), request)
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

/// Rota la llave inbound. Las peticiones se firman con la inbound vigente.
fn rotate_inbound(stream: &mut TcpStream) {
    for (code, with_120, with_123) in [
        ("161", false, true),
        ("162", true, true),
        ("164", true, false),
    ] {
        let request = sign_with(
            TestKey::synthetic(),
            key_message(INBOUND_SLOT, code, with_120, with_123),
        );
        let response = exchange(stream, &request);
        assert_eq!(response.field(39), Some("00"), "S-70 = {code}");
    }
}

#[test]
fn duplicate_purchase_returns_the_cached_decision() {
    let (server, addr) = start(2);
    let mut stream = connect(addr);
    let request = purchase("000000010000", "000001");

    let first = exchange(&mut stream, &request);
    assert_eq!(first.field(39), Some("00"));
    assert!(verify_with(TestKey::synthetic(), &first));

    // Reenvío exacto: misma decisión, firmada de nuevo por el switch.
    let second = exchange(&mut stream, &request);
    assert_eq!(second.field(39), Some("00"));
    assert!(verify_with(TestKey::synthetic(), &second));

    // Misma identidad (P-41, P-11, P-7) con otro contenido no es un reintento.
    let conflict = exchange(&mut stream, &purchase("000000020000", "000001"));
    assert_eq!(conflict.field(39), Some("30"));
    assert!(verify_with(TestKey::synthetic(), &conflict));

    drop(stream);
    server.shutdown().unwrap();
}

#[test]
fn concurrent_duplicates_are_all_answered_with_the_original_decision() {
    let (server, addr) = start(4);
    let request = purchase("000000010000", "000001");

    // Cuatro clientes envían el mismo mensaje antes de leer. Un solo worker
    // debe reclamar la operación y los demás deben verla completada; si el
    // reclamo no fuese atómico, alguno recibiría `39 = 30` por pendiente.
    let mut streams: Vec<TcpStream> = (0..4).map(|_| connect(addr)).collect();
    for stream in &mut streams {
        write_frame(stream, &request.encode().unwrap()).unwrap();
    }

    for stream in &mut streams {
        let bytes = read_frame(stream)
            .unwrap()
            .expect("el switch debería responder");
        let response = Message::decode(&bytes).unwrap();
        assert_eq!(response.field(39), Some("00"));
        assert!(verify_with(TestKey::synthetic(), &response));
    }

    drop(streams);
    server.shutdown().unwrap();
}

#[test]
fn duplicate_after_inbound_rotation_is_resigned_with_the_new_key() {
    let (server, addr) = start(2);
    let mut stream = connect(addr);
    let request = purchase("000000010000", "000001");

    let first = exchange(&mut stream, &request);
    assert_eq!(first.field(39), Some("00"));
    assert!(verify_with(TestKey::synthetic(), &first));

    rotate_inbound(&mut stream);

    // La outbound no cambió, así que el reenvío exacto sigue autenticando. La
    // respuesta cacheada se firma con la inbound vigente, no con la original.
    let duplicate = exchange(&mut stream, &request);
    assert_eq!(duplicate.field(39), Some("00"));
    assert!(verify_with(TestKey::synthetic_rotated(), &duplicate));
    assert!(!verify_with(TestKey::synthetic(), &duplicate));

    drop(stream);
    server.shutdown().unwrap();
}
