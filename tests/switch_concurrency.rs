//! El pool de workers debe atender clientes en paralelo.

use std::io;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::time::Duration;

use iso8583_sim::framing::{read_frame, write_frame};
use iso8583_sim::switch::{Server, ServerConfig, serve};
use iso8583_sim::{MacField, Message, SimulatedHsm};

/// Arranca un switch en segundo plano y devuelve el servidor y su dirección.
///
/// El llamador debe cerrar sus clientes y llamar a `shutdown` al terminar, para
/// que el test no deje workers esperando una trama.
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

fn purchase(amount: &str, stan: &str) -> Message {
    let mut request = Message::new("0200").unwrap();
    request.set_field(3, "000000").unwrap();
    request.set_field(4, amount).unwrap();
    request.set_field(7, "0101120000").unwrap();
    request.set_field(11, stan).unwrap();
    request.set_field(41, "TERM0001").unwrap();
    let field = MacField::for_message(&request);
    SimulatedHsm::default()
        .authenticate(&mut request, field)
        .unwrap();
    request
}

fn send_and_receive(stream: &mut TcpStream, request: &Message) -> Message {
    write_frame(stream, &request.encode().unwrap()).unwrap();
    let bytes = read_frame(stream)
        .unwrap()
        .expect("el switch debería responder");
    Message::decode(&bytes).unwrap()
}

#[test]
fn zero_workers_is_rejected() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();

    let error = serve(
        listener,
        ServerConfig {
            workers: 0,
            ..ServerConfig::default()
        },
    )
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
}

#[test]
fn an_idle_client_does_not_block_another() {
    let (server, addr) = start(2);

    // A se conecta y no envía nada: su worker se queda esperando una trama.
    // Con un servidor secuencial, B no sería atendido hasta que A cerrase.
    let idle = TcpStream::connect(addr).unwrap();

    let mut stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();

    let response = send_and_receive(&mut stream, &purchase("000000010000", "000001"));
    assert_eq!(response.mti(), "0210");
    assert_eq!(response.field(39), Some("00"));

    // Cerrar los clientes libera a los workers antes del apagado.
    drop(idle);
    drop(stream);
    server.shutdown().unwrap();
}

#[test]
fn two_clients_get_their_own_responses() {
    let (server, addr) = start(2);

    let mut approved = TcpStream::connect(addr).unwrap();
    let mut declined = TcpStream::connect(addr).unwrap();
    approved
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    declined
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();

    // Enviamos antes de leer para que ambas peticiones convivan en el pool.
    let approved_request = purchase("000000010000", "000001");
    let declined_request = purchase("000000060000", "000002");
    write_frame(&mut approved, &approved_request.encode().unwrap()).unwrap();
    write_frame(&mut declined, &declined_request.encode().unwrap()).unwrap();

    let approved_response = Message::decode(&read_frame(&mut approved).unwrap().unwrap()).unwrap();
    let declined_response = Message::decode(&read_frame(&mut declined).unwrap().unwrap()).unwrap();

    assert_eq!(approved_response.field(11), Some("000001"));
    assert_eq!(approved_response.field(39), Some("00"));
    assert_eq!(declined_response.field(11), Some("000002"));
    assert_eq!(declined_response.field(39), Some("51"));

    drop(approved);
    drop(declined);
    server.shutdown().unwrap();
}

#[test]
fn one_connection_reuses_its_worker_for_more_frames() {
    let (server, addr) = start(2);
    let mut stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();

    let first = send_and_receive(&mut stream, &purchase("000000010000", "000001"));
    let second = send_and_receive(&mut stream, &purchase("000000020000", "000002"));

    assert_eq!(first.field(11), Some("000001"));
    assert_eq!(second.field(11), Some("000002"));
    assert_eq!(first.field(39), Some("00"));
    assert_eq!(second.field(39), Some("00"));

    drop(stream);
    server.shutdown().unwrap();
}
