use std::net::{TcpListener, TcpStream};

use iso8583_sim::Message;
use iso8583_sim::framing::{read_frame, write_frame};
use iso8583_sim::switch::Server;

fn purchase(amount: &str, stan: &str) -> Message {
    let mut request = Message::new("0200").unwrap();
    request.set_field(3, "000000").unwrap();
    request.set_field(4, amount).unwrap();
    request.set_field(11, stan).unwrap();
    request.set_field(41, "TERM0001").unwrap();
    request.set_field(42, "MERCHANT0001").unwrap();
    request
}

fn send(request: &Message) -> Option<Message> {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = Server::spawn(listener, 2).unwrap();

    let mut stream = TcpStream::connect(addr).unwrap();
    write_frame(&mut stream, &request.encode().unwrap()).unwrap();

    let response_bytes = read_frame(&mut stream).unwrap();

    // Cerrar el cliente deja al worker ver EOF antes de pedir la parada.
    drop(stream);
    server.shutdown().unwrap();

    response_bytes.map(|bytes| Message::decode(&bytes).unwrap())
}

fn roundtrip(amount: &str, stan: &str) -> Message {
    send(&purchase(amount, stan)).expect("el switch debería responder")
}

#[test]
fn approves_a_purchase_end_to_end() {
    let response = roundtrip("000000010000", "000001");
    assert_eq!(response.mti(), "0210");
    assert_eq!(response.field(39), Some("00"));
    assert_eq!(response.field(11), Some("000001"));
}

#[test]
fn declines_over_the_limit_end_to_end() {
    let response = roundtrip("000000060000", "000002");
    assert_eq!(response.field(39), Some("51"));
}

#[test]
fn rejects_an_unsupported_mti_end_to_end() {
    let request = purchase("000000010000", "000003");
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

#[test]
fn rejects_a_field_that_breaks_the_profile_rules_end_to_end() {
    let mut request = purchase("000000010000", "000004");
    request
        .set_field(48, "030MERCH001           GR1 R1  ")
        .unwrap();

    let response = send(&request).expect("el switch debería responder");
    assert_eq!(response.mti(), "0210");
    assert_eq!(response.field(39), Some("30"));
}
