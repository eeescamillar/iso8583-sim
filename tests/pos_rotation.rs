//! El binario POS mantiene su llave activa y completa la rotación por TCP.
//!
//! La prueba lanza el servidor real y ejecuta el POS como proceso. Así se
//! cubren el binario, el framing, el switch y la selección de llave, no sólo la
//! biblioteca.

use std::net::TcpListener;
use std::process::{Command, Output};

use iso8583_sim::switch::Server;

fn run_pos(addr: &str, rotate: bool) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_pos"));
    command.args([
        "--amount",
        "000000010000",
        "--stan",
        "000001",
        "--addr",
        addr,
    ]);
    if rotate {
        command.arg("--rotate");
    }
    command.output().expect("el POS debería ejecutarse")
}

#[test]
fn pos_rotates_and_buys_with_the_new_key() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = Server::spawn(listener, 2).unwrap();

    let rotated = run_pos(&addr.to_string(), true);
    assert!(
        rotated.status.success(),
        "el POS con --rotate falló: {}",
        String::from_utf8_lossy(&rotated.stderr)
    );

    let stdout = String::from_utf8_lossy(&rotated.stdout);
    assert!(
        stdout.contains("MTI: 0210"),
        "respuesta inesperada: {stdout}"
    );
    assert!(
        stdout.contains("39: \"00\""),
        "compra no aprobada: {stdout}"
    );

    // Una ejecución nueva vuelve a empezar con SIMKEY01; el switch ya exige
    // SIMKEY02, así que la compra no puede autenticarse.
    let stale = run_pos(&addr.to_string(), false);
    assert!(
        !stale.status.success(),
        "la llave vieja no debería seguir sirviendo tras la rotación"
    );

    server.shutdown().unwrap();
}
