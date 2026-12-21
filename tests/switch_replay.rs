//! Anti-replay de proceso a través del servidor TCP.
//!
//! El registro vive en el estado compartido del switch, así que estas pruebas
//! cubren lo que los tests unitarios de `authorization` no pueden: varios
//! workers concurrentes sobre la misma operación y la re-firma de un duplicado
//! después de rotar la llave inbound.

use std::net::{SocketAddr, TcpListener, TcpStream};
use std::time::Duration;

use iso8583_sim::framing::{read_frame, write_frame};
use iso8583_sim::switch::{ReplayLimits, Server, ServerConfig};
use iso8583_sim::{MacField, Message, SimulatedHsm, TestKey, TestKeyStore};

const INBOUND_SLOT: &str = "0102";

fn start(workers: usize) -> (Server, SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = Server::spawn(
        listener,
        ServerConfig {
            workers,
            ..ServerConfig::default()
        },
    )
    .unwrap();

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

fn purchase_without_p7(amount: &str, stan: &str) -> Message {
    let mut request = Message::new("0200").unwrap();
    request.set_field(3, "000000").unwrap();
    request.set_field(4, amount).unwrap();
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

    // El conflicto no debe sustituir la decisión cacheada original.
    let original_again = exchange(&mut stream, &request);
    assert_eq!(original_again.field(39), Some("00"));
    assert!(verify_with(TestKey::synthetic(), &original_again));

    drop(stream);
    server.shutdown().unwrap();
}

#[test]
fn disabling_replay_over_tcp_reexecutes_conflicting_purchases() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = Server::spawn(
        listener,
        ServerConfig {
            replay: ReplayLimits {
                enabled: false,
                ..ReplayLimits::default()
            },
            ..ServerConfig::default()
        },
    )
    .unwrap();
    let mut stream = connect(addr);

    let first = exchange(&mut stream, &purchase("000000010000", "000001"));
    assert_eq!(first.field(39), Some("00"));

    // Misma identidad y contenido distinto: con replay activo sería `30`.
    let conflict = exchange(&mut stream, &purchase("000000020000", "000001"));
    assert_eq!(conflict.field(39), Some("00"));
    assert!(verify_with(TestKey::synthetic(), &conflict));

    drop(stream);
    server.shutdown().unwrap();
}

#[test]
fn rejected_authentication_does_not_consume_replay_identities() {
    let (server, addr) = start(2);
    let mut stream = connect(addr);

    // P-7 es obligatorio: el rechazo ocurre antes del reclamo.
    let missing_p7 = exchange(&mut stream, &purchase_without_p7("000000010000", "000101"));
    assert_eq!(missing_p7.field(39), Some("30"));
    assert!(missing_p7.field(64).is_none() && missing_p7.field(128).is_none());
    let valid_after_missing_p7 = exchange(&mut stream, &purchase("000000010000", "000101"));
    assert_eq!(valid_after_missing_p7.field(39), Some("00"));
    assert!(verify_with(TestKey::synthetic(), &valid_after_missing_p7));

    // Un MAC incorrecto tampoco debe reservar la identidad.
    let valid = purchase("000000010000", "000102");
    let mut tampered = valid.clone();
    tampered.set_field(4, "000000020000").unwrap();
    let invalid_mac = exchange(&mut stream, &tampered);
    assert_eq!(invalid_mac.field(39), Some("30"));
    assert!(invalid_mac.field(64).is_none() && invalid_mac.field(128).is_none());
    let valid_after_bad_mac = exchange(&mut stream, &valid);
    assert_eq!(valid_after_bad_mac.field(39), Some("00"));
    assert!(verify_with(TestKey::synthetic(), &valid_after_bad_mac));

    // La presencia simultánea de P-64 y S-128 se rechaza antes del reclamo.
    let valid = purchase("000000010000", "000103");
    let mut ambiguous_mac = valid.clone();
    ambiguous_mac.set_field(128, "0123456789ABCDEF").unwrap();
    let ambiguous = exchange(&mut stream, &ambiguous_mac);
    assert_eq!(ambiguous.field(39), Some("30"));
    assert!(ambiguous.field(64).is_none() && ambiguous.field(128).is_none());
    let valid_after_ambiguous = exchange(&mut stream, &valid);
    assert_eq!(valid_after_ambiguous.field(39), Some("00"));
    assert!(verify_with(TestKey::synthetic(), &valid_after_ambiguous));

    drop(stream);
    server.shutdown().unwrap();
}

#[test]
fn full_terminal_replay_partition_rejects_without_evicting_live_entries() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = Server::spawn(
        listener,
        ServerConfig {
            workers: 1,
            replay: ReplayLimits {
                max_entries_per_terminal: 3,
                max_entries: 6,
                max_terminals: 2,
                ..ReplayLimits::default()
            },
            ..ServerConfig::default()
        },
    )
    .unwrap();
    let mut stream = connect(addr);

    let approved: Vec<_> = ["000001", "000002", "000003"]
        .iter()
        .map(|stan| purchase("000000010000", stan))
        .collect();
    let mut approvals = Vec::new();
    for request in &approved {
        let response = exchange(&mut stream, request);
        assert_eq!(response.field(39), Some("00"));
        assert!(verify_with(TestKey::synthetic(), &response));
        approvals.push(response);
    }

    let full = exchange(&mut stream, &purchase("000000010000", "000004"));
    assert_eq!(full.field(39), Some("30"));
    assert!(verify_with(TestKey::synthetic(), &full));

    // Una entrada viva sigue siendo duplicado incluso después de alcanzar el
    // límite: el registro no desaloja operaciones para admitir la nueva.
    let replay = exchange(&mut stream, &approved[0]);
    assert_eq!(replay, approvals[0]);
    assert!(verify_with(TestKey::synthetic(), &replay));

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
