//! El binario POS mantiene dos llaves y completa la rotación por TCP.
//!
//! La prueba lanza el servidor real y ejecuta el POS como proceso. Así se
//! cubren el binario, el framing, el switch y la selección de llave por
//! dirección, no sólo la biblioteca.

use std::net::TcpListener;
use std::process::{Command, Output};

use iso8583_sim::switch::{Server, ServerConfig};

fn run_pos(addr: &str, rotate: bool, slot: Option<&str>) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_pos"));
    // P-7 distinto por ejecución dentro del mismo servidor: un reenvío
    // accidental no debe convertir la prueba en un duplicado.
    let p7 = if rotate { "0101120001" } else { "0101120002" };
    command.args([
        "--amount",
        "000000010000",
        "--stan",
        "000001",
        "--addr",
        addr,
        "--p7",
        p7,
    ]);
    if rotate {
        command.arg("--rotate");
    }
    if let Some(slot) = slot {
        command.args(["--slot", slot]);
    }
    command.output().expect("el POS debería ejecutarse")
}

fn assert_approved(output: &Output) {
    assert!(
        output.status.success(),
        "el POS falló: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("MTI: 0210"),
        "respuesta inesperada: {stdout}"
    );
    assert!(
        stdout.contains("39: \"00\""),
        "compra no aprobada: {stdout}"
    );
}

fn assert_rejected(output: &Output) {
    assert!(
        !output.status.success(),
        "el POS no debería aceptar una llave vieja"
    );
}

#[test]
fn pos_rotates_and_buys_with_the_new_key() {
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

    let rotated = run_pos(&addr.to_string(), true, None);
    assert_approved(&rotated);

    // Una ejecución nueva vuelve a empezar con SIMKEY01; el switch ya exige
    // SIMKEY02, así que la compra no puede autenticarse.
    let stale = run_pos(&addr.to_string(), false, None);
    assert_rejected(&stale);

    server.shutdown().unwrap();
}

#[test]
fn pos_rotates_only_outbound() {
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

    // La compra posterior usa outbound SIMKEY02 y verifica la respuesta con
    // inbound SIMKEY01.
    let rotated = run_pos(&addr.to_string(), true, Some("0101"));
    assert_approved(&rotated);

    // Una ejecución nueva firma con outbound SIMKEY01 y ya no autentica.
    let stale = run_pos(&addr.to_string(), false, None);
    assert_rejected(&stale);

    server.shutdown().unwrap();
}

#[test]
fn pos_rotates_only_inbound() {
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

    // La compra sigue firmándose con outbound SIMKEY01, pero la respuesta se
    // verifica con inbound SIMKEY02.
    let rotated = run_pos(&addr.to_string(), true, Some("0102"));
    assert_approved(&rotated);

    // Una ejecución nueva envía una petición válida con outbound inicial, pero
    // no puede verificar la respuesta firmada con la inbound rotada.
    let stale = run_pos(&addr.to_string(), false, None);
    assert!(
        !stale.status.success(),
        "inbound rotada debe invalidar la respuesta"
    );
    let stderr = String::from_utf8_lossy(&stale.stderr);
    assert!(
        stderr.contains("MAC de la respuesta"),
        "error inesperado: {stderr}"
    );

    server.shutdown().unwrap();
}

#[test]
fn invalid_slot_fails_before_connecting() {
    // Puerto sin servidor: si se intentara conectar, el error sería de red.
    let output = run_pos("127.0.0.1:1", false, Some("0104"));

    assert!(!output.status.success(), "un --slot inválido debe fallar");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("--slot"), "error inesperado: {stderr}");
}

#[test]
fn missing_slot_value_fails_before_connecting() {
    let output = Command::new(env!("CARGO_BIN_EXE_pos"))
        .args([
            "--amount",
            "000000010000",
            "--stan",
            "000001",
            "--addr",
            "127.0.0.1:1",
            "--slot",
        ])
        .output()
        .expect("el POS debería ejecutarse");

    assert!(!output.status.success(), "un --slot sin valor debe fallar");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("--slot"), "error inesperado: {stderr}");
    assert!(
        !stderr.contains("Connection refused"),
        "no debería intentar conectar: {stderr}"
    );
}

#[test]
fn invalid_p7_fails_before_connecting() {
    // Longitud incorrecta y caracteres no numéricos: el campo ISO no debe
    // completar el valor con padding.
    for value in ["123", "01011200001", "0101ABCDEF"] {
        let output = Command::new(env!("CARGO_BIN_EXE_pos"))
            .args([
                "--amount",
                "000000010000",
                "--stan",
                "000001",
                "--addr",
                "127.0.0.1:1",
                "--p7",
                value,
            ])
            .output()
            .expect("el POS debería ejecutarse");

        assert!(!output.status.success(), "--p7={value} debe fallar");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("--p7"), "--p7={value}: {stderr}");
        assert!(
            !stderr.contains("Connection refused"),
            "no debería intentar conectar: {stderr}"
        );
    }
}

#[test]
fn missing_p7_value_fails_before_connecting() {
    let output = Command::new(env!("CARGO_BIN_EXE_pos"))
        .args([
            "--amount",
            "000000010000",
            "--stan",
            "000001",
            "--addr",
            "127.0.0.1:1",
            "--p7",
        ])
        .output()
        .expect("el POS debería ejecutarse");

    assert!(!output.status.success(), "un --p7 sin valor debe fallar");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("--p7"), "error inesperado: {stderr}");
    assert!(
        !stderr.contains("Connection refused"),
        "no debería intentar conectar: {stderr}"
    );
}
