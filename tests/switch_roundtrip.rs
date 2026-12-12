#![allow(deprecated)]

use std::net::{TcpListener, TcpStream};

use iso8583_sim::framing::{read_frame, write_frame};
use iso8583_sim::switch::{MacKeyManagementPolicy, Server, ServerConfig};
use iso8583_sim::{MacField, Message, SimulatedHsm, TestKey, TestKeyStore};

fn purchase(amount: &str, stan: &str) -> Message {
    let mut request = Message::new("0200").unwrap();
    request.set_field(3, "000000").unwrap();
    request.set_field(4, amount).unwrap();
    request.set_field(7, "0101120000").unwrap();
    request.set_field(11, stan).unwrap();
    request.set_field(41, "TERM0001").unwrap();
    request.set_field(42, "MERCHANT0001").unwrap();
    request
}

fn signed(mut request: Message) -> Message {
    let field = MacField::for_message(&request);
    SimulatedHsm::default()
        .authenticate(&mut request, field)
        .unwrap();
    request
}

fn sign_with(key: TestKey, mut request: Message) -> Message {
    let field = MacField::for_message(&request);
    SimulatedHsm::new(TestKeyStore::new(key))
        .authenticate(&mut request, field)
        .unwrap();
    request
}

fn verify_with(key: TestKey, response: &Message) -> bool {
    SimulatedHsm::new(TestKeyStore::new(key))
        .verify(response)
        .unwrap()
}

fn send(request: &Message) -> Option<Message> {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = Server::spawn(
        listener,
        ServerConfig {
            workers: 2,
            ..ServerConfig::default()
        },
    )
    .unwrap();

    let mut stream = TcpStream::connect(addr).unwrap();
    write_frame(&mut stream, &request.encode().unwrap()).unwrap();

    let response_bytes = read_frame(&mut stream).unwrap();

    // Cerrar el cliente deja al worker ver EOF antes de pedir la parada.
    drop(stream);
    server.shutdown().unwrap();

    response_bytes.map(|bytes| Message::decode(&bytes).unwrap())
}

fn roundtrip(amount: &str, stan: &str) -> Message {
    send(&signed(purchase(amount, stan))).expect("el switch debería responder")
}

#[test]
fn approves_a_purchase_end_to_end() {
    let response = roundtrip("000000010000", "000001");
    assert_eq!(response.mti(), "0210");
    assert_eq!(response.field(39), Some("00"));
    assert_eq!(response.field(11), Some("000001"));
}

#[test]
fn signs_the_purchase_response_end_to_end() {
    let request = signed(purchase("000000010000", "000008"));
    let response = send(&request).expect("el switch debería responder");

    let field = MacField::for_message(&response);
    assert!(response.field(field.number()).is_some());
    assert!(SimulatedHsm::default().verify_in(&response, field).unwrap());
}

#[test]
fn declines_over_the_limit_end_to_end() {
    let response = roundtrip("000000060000", "000002");
    assert_eq!(response.field(39), Some("51"));

    let field = MacField::for_message(&response);
    assert!(SimulatedHsm::default().verify_in(&response, field).unwrap());
}

#[test]
fn rejects_an_unsupported_mti_end_to_end() {
    let request = signed(purchase("000000010000", "000003"));
    // Reemplazamos el MTI sin pasar por `Message::new` para simular un peer
    // que envía un mensaje que este switch no autoriza.
    let mut bytes = request.encode().unwrap();
    bytes[1] = b'1';
    let request = Message::decode(&bytes).unwrap();
    assert_eq!(request.mti(), "0100");

    let response = send(&request).expect("el switch debería responder");
    assert_eq!(response.mti(), "0110");
    assert_eq!(response.field(39), Some("12"));
}

#[test]
fn network_management_response_over_tcp() {
    let mut request = Message::new("0800").unwrap();
    request.set_field(70, "001").unwrap();

    let response = send(&request).expect("el switch debería responder");
    assert_eq!(response.mti(), "0810");
    assert_eq!(response.field(70), Some("001"));
    assert_eq!(response.field(39), Some("00"));
}

#[test]
fn logoff_and_echo_test_over_tcp() {
    for code in ["002", "301"] {
        let mut request = Message::new("0800").unwrap();
        request.set_field(70, code).unwrap();

        let response = send(&request).expect("el switch debería responder");
        assert_eq!(response.mti(), "0810");
        assert_eq!(response.field(70), Some(code));
        assert_eq!(response.field(39), Some("00"), "S-70 = {code}");
    }
}

#[test]
fn unknown_network_code_is_rejected_over_tcp() {
    let mut request = Message::new("0800").unwrap();
    request.set_field(70, "999").unwrap();

    let response = send(&request).expect("el switch debería responder");
    assert_eq!(response.mti(), "0810");
    assert_eq!(response.field(39), Some("12"));
}

fn key_message(code: &str, with_120: bool, with_123: bool) -> Message {
    key_message_for_slot("0001", code, with_120, with_123)
}

fn key_message_for_slot(slot: &str, code: &str, with_120: bool, with_123: bool) -> Message {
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

#[test]
fn key_rotation_sequence_over_tcp() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = Server::spawn(
        listener,
        ServerConfig {
            workers: 2,
            ..ServerConfig::default()
        },
    )
    .unwrap();
    let mut stream = TcpStream::connect(addr).unwrap();

    for (code, with_120, with_123) in [
        ("161", false, true),
        ("162", true, true),
        ("163", true, true),
        ("164", true, false),
    ] {
        let request = key_message(code, with_120, with_123);
        write_frame(&mut stream, &request.encode().unwrap()).unwrap();
        let bytes = read_frame(&mut stream)
            .unwrap()
            .expect("el switch debería responder");
        let response = Message::decode(&bytes).unwrap();

        assert_eq!(response.mti(), "0810");
        assert_eq!(response.field(70), Some(code));
        assert_eq!(response.field(39), Some("00"), "S-70 = {code}");
    }

    drop(stream);
    server.shutdown().unwrap();
}

#[test]
fn retried_164_after_completion_is_signed_with_the_old_key_over_tcp() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = Server::spawn(
        listener,
        ServerConfig {
            workers: 2,
            ..ServerConfig::default()
        },
    )
    .unwrap();
    let mut stream = TcpStream::connect(addr).unwrap();
    let old = TestKey::synthetic();
    let new = TestKey::synthetic_rotated();

    for (code, with_120, with_123) in [("161", false, true), ("162", true, true)] {
        let request = sign_with(old, key_message_for_slot("0103", code, with_120, with_123));
        write_frame(&mut stream, &request.encode().unwrap()).unwrap();
        let response = Message::decode(
            &read_frame(&mut stream)
                .unwrap()
                .expect("el switch debería responder"),
        )
        .unwrap();
        assert_eq!(response.field(39), Some("00"), "S-70 = {code}");
    }

    let confirmation = sign_with(old, key_message_for_slot("0103", "164", true, false));
    // Dos copias seguidas por la misma conexión: la primera completa la
    // rotación y su respuesta se descarta; la segunda modela el reintento de un
    // terminal que no llegó a leer la confirmación.
    write_frame(&mut stream, &confirmation.encode().unwrap()).unwrap();
    write_frame(&mut stream, &confirmation.encode().unwrap()).unwrap();

    for attempt in ["primera", "reintento"] {
        let response = Message::decode(
            &read_frame(&mut stream)
                .unwrap()
                .expect("el switch debería responder"),
        )
        .unwrap();
        assert_eq!(response.field(39), Some("00"), "{attempt} confirmación");
        assert!(
            verify_with(old, &response),
            "{attempt}: la confirmación se firma con la llave vieja"
        );
    }

    // La generación avanzó una sola vez: la compra usa SIMKEY02 en ambas
    // direcciones.
    let purchase = sign_with(new, purchase("000000010000", "000101"));
    write_frame(&mut stream, &purchase.encode().unwrap()).unwrap();
    let response = Message::decode(
        &read_frame(&mut stream)
            .unwrap()
            .expect("el switch debería responder"),
    )
    .unwrap();
    assert_eq!(response.field(39), Some("00"));
    assert!(verify_with(new, &response));

    drop(stream);
    server.shutdown().unwrap();
}

#[test]
fn out_of_sequence_new_key_is_rejected_over_tcp() {
    let request = key_message("162", true, true);
    let response = send(&request).expect("el switch debería responder");

    assert_eq!(response.mti(), "0810");
    assert_eq!(response.field(39), Some("30"));
}

#[test]
fn server_config_applies_the_administrative_mac_policy() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = Server::spawn_with_config(
        listener,
        ServerConfig {
            workers: 2,
            mac_key_management_policy: MacKeyManagementPolicy::Required,
            ..ServerConfig::default()
        },
    )
    .unwrap();
    let mut stream = TcpStream::connect(addr).unwrap();

    // `Required` exige MAC en 161–164; este 161 no lo trae.
    let request = key_message("161", false, true);
    write_frame(&mut stream, &request.encode().unwrap()).unwrap();
    let response = Message::decode(
        &read_frame(&mut stream)
            .unwrap()
            .expect("el switch responde"),
    )
    .unwrap();
    assert_eq!(response.field(39), Some("30"));
    assert!(response.field(64).is_none() && response.field(128).is_none());

    drop(stream);
    server.shutdown().unwrap();
}

#[test]
fn rejects_a_field_that_breaks_the_profile_rules_end_to_end() {
    let mut request = purchase("000000010000", "000004");
    request
        .set_field(48, "030MERCH001           GR1 R1  ")
        .unwrap();
    let request = signed(request);

    let response = send(&request).expect("el switch debería responder");
    assert_eq!(response.mti(), "0210");
    assert_eq!(response.field(39), Some("30"));
}

#[test]
fn purchase_with_secondary_mac_is_accepted_end_to_end() {
    let mut request = purchase("000000010000", "000007");
    request.set_field(123, "CSM(SIM/OK)").unwrap();
    request.set_field(124, "001001001").unwrap();
    let request = signed(request);

    assert!(request.field(64).is_none());
    assert!(request.field(128).is_some());

    let response = send(&request).expect("el switch debería responder");
    assert_eq!(response.mti(), "0210");
    assert_eq!(response.field(39), Some("00"));
}

#[test]
fn purchase_without_mac_is_rejected_end_to_end() {
    let response = send(&purchase("000000010000", "000005")).expect("el switch debería responder");

    assert_eq!(response.mti(), "0210");
    assert_eq!(response.field(39), Some("30"));
}

#[test]
fn tampered_signed_purchase_is_rejected_end_to_end() {
    let mut request = signed(purchase("000000010000", "000006"));
    request.set_field(4, "000000020000").unwrap();

    let response = send(&request).expect("el switch debería responder");
    assert_eq!(response.mti(), "0210");
    assert_eq!(response.field(39), Some("30"));
}
