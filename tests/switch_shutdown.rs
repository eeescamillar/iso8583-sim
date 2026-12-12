//! Parada ordenada del servidor en segundo plano.

use std::io;
use std::net::{TcpListener, TcpStream};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use iso8583_sim::framing::{read_frame, write_frame};
use iso8583_sim::switch::{Server, ServerConfig};
use iso8583_sim::{MacField, Message, SimulatedHsm};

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

#[test]
fn spawn_rejects_zero_workers() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();

    let error = match Server::spawn(
        listener,
        ServerConfig {
            workers: 0,
            ..ServerConfig::default()
        },
    ) {
        Ok(_) => panic!("0 workers debería fallar"),
        Err(error) => error,
    };
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
}

#[test]
fn shutdown_returns_without_clients() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let server = Server::spawn(
        listener,
        ServerConfig {
            workers: 1,
            ..ServerConfig::default()
        },
    )
    .unwrap();

    server.shutdown().unwrap();
}

#[test]
fn shutdown_wakes_a_wildcard_listener_through_loopback() {
    // Un listener en 0.0.0.0 no se puede despertar conectando a 0.0.0.0;
    // el servidor debe usar la loopback conservando el puerto.
    let listener = TcpListener::bind("0.0.0.0:0").unwrap();
    let server = Server::spawn(
        listener,
        ServerConfig {
            workers: 1,
            ..ServerConfig::default()
        },
    )
    .unwrap();

    server.shutdown().unwrap();
}

#[test]
fn shutdown_waits_for_a_client_that_already_finished() {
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
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();

    write_frame(
        &mut stream,
        &purchase("000000010000", "000001").encode().unwrap(),
    )
    .unwrap();
    let response = Message::decode(&read_frame(&mut stream).unwrap().unwrap()).unwrap();
    assert_eq!(response.field(39), Some("00"));

    // El cliente cierra antes de parar el servidor: el worker ve EOF y sale.
    drop(stream);
    server.shutdown().unwrap();
}

/// Documenta la espera del apagado: un cliente conectado y callado mantiene
/// ocupado a su worker hasta que cierra o vence el timeout de lectura.
#[test]
fn shutdown_waits_for_an_idle_connection_until_it_closes() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = Server::spawn(
        listener,
        ServerConfig {
            workers: 1,
            ..ServerConfig::default()
        },
    )
    .unwrap();

    let mut stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();

    // Handshake: tras esta respuesta el worker queda dedicado a la conexión.
    write_frame(
        &mut stream,
        &purchase("000000010000", "000001").encode().unwrap(),
    )
    .unwrap();
    let response = Message::decode(&read_frame(&mut stream).unwrap().unwrap()).unwrap();
    assert_eq!(response.field(39), Some("00"));

    // El cliente se queda callado: el worker bloquea esperando la próxima trama.
    let (closed_sender, closed_receiver) = mpsc::channel();
    let closer = thread::spawn(move || {
        thread::sleep(Duration::from_millis(200));
        drop(stream);
        let _ = closed_sender.send(());
    });

    let started = Instant::now();
    server.shutdown().unwrap();
    let elapsed = started.elapsed();

    assert!(
        closed_receiver.recv_timeout(Duration::from_secs(1)).is_ok(),
        "shutdown debería esperar a que el cliente inactivo cierre"
    );
    assert!(
        elapsed >= Duration::from_millis(150),
        "shutdown volvió antes de que el cliente inactivo cerrara: {elapsed:?}"
    );
    closer.join().unwrap();
}

#[test]
fn dropping_the_server_stops_it() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = Server::spawn(
        listener,
        ServerConfig {
            workers: 1,
            ..ServerConfig::default()
        },
    )
    .unwrap();

    // Una conexión que se cierra de inmediato deja al worker libre.
    drop(TcpStream::connect(addr).unwrap());
    drop(server);
}

#[test]
fn shutdown_then_drop_does_not_join_twice() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let server = Server::spawn(
        listener,
        ServerConfig {
            workers: 1,
            ..ServerConfig::default()
        },
    )
    .unwrap();

    // `shutdown` consume el servidor; su Drop posterior ya no tiene hilo que unir.
    server.shutdown().unwrap();
}
