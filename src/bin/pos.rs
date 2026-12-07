//! POS de prueba: compra contra el switch, opcionalmente tras rotar su llave.
//!
//! Uso:
//!   cargo run --quiet --bin switch                              # terminal 1
//!   cargo run --quiet --bin pos -- --amount 10000 --stan 1      # terminal 2
//!   cargo run --quiet --bin pos -- --amount 10000 --stan 2 --rotate
//!
//! El switch escucha en `127.0.0.1:8583` por defecto; ambos binarios aceptan
//! `--addr 127.0.0.1:9000` para cambiarlo.
//!
//! Con `--rotate` el POS ejecuta `161 → 162 → 164`, verifica cada respuesta con
//! la llave vigente y cambia a `SIMKEY02` sólo cuando el `164` se aprueba. La
//! compra posterior se firma con la llave nueva. La llave activa vive en el
//! proceso: una ejecución nueva del POS vuelve a empezar con `SIMKEY01`.

use std::error::Error;
use std::io::{self, ErrorKind};
use std::net::TcpStream;

use iso8583_sim::DEFAULT_ADDR;
use iso8583_sim::Message;
use iso8583_sim::framing::{read_frame, write_frame};
use iso8583_sim::{HsmError, MacField, SimulatedHsm, TestKey, TestKeyStore};

mod common;

use common::flag_value;

/// Terminal que ejecuta la rotación. P-41 particiona el estado del switch.
const TERMINAL: &str = "TERM0001";

/// Ranura P-53 de tipo MAC (`01`) y dirección bidireccional (`03`).
const MAC_SLOT: &str = "0103000000000000";

/// Códigos que ejecuta la rotación: petición, entrega y verificación.
const ROTATION_CODES: [&str; 3] = ["161", "162", "164"];

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let rotate = args.iter().any(|arg| arg == "--rotate");

    let amount = flag_value(&args, "--amount")
        .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "falta --amount"))?;
    let stan = flag_value(&args, "--stan")
        .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "falta --stan"))?;
    let addr = flag_value(&args, "--addr").unwrap_or_else(|| DEFAULT_ADDR.to_string());

    let mut stream = TcpStream::connect(&addr)?;
    let mut active_key = TestKey::synthetic();

    if rotate {
        rotate_mac_key(&mut stream, &mut active_key)?;
    }

    let request = purchase(&amount, &stan)?;
    let response = exchange(&mut stream, active_key, request)?;
    print!("{response}");

    Ok(())
}

/// Compra mínima que el switch puede autorizar.
fn purchase(amount: &str, stan: &str) -> Result<Message, Box<dyn Error>> {
    let mut request = Message::new("0200")?;
    request.set_field(3, "000000")?;
    request.set_field(4, amount)?;
    request.set_field(11, stan)?;
    request.set_field(41, TERMINAL)?;
    request.set_field(42, "MERCHANT0001")?;
    Ok(request)
}

/// Mensaje administrativo de la secuencia de rotación.
fn rotation_message(code: &str) -> Result<Message, Box<dyn Error>> {
    let mut request = Message::new("0800")?;
    request.set_field(41, TERMINAL)?;
    request.set_field(70, code)?;
    request.set_field(53, MAC_SLOT)?;

    match code {
        "161" => request.set_field(123, "CSM(SIM/OK)")?,
        "162" => {
            request.set_field(120, "CHECK1")?;
            request.set_field(123, "CSM(SIM/OK)")?;
        }
        "164" => request.set_field(120, "CHECK1")?,
        _ => unreachable!("sólo se envía 161, 162 y 164"),
    }

    Ok(request)
}

/// Firma la petición, la envía y verifica el MAC de la respuesta.
///
/// La respuesta se comprueba con la misma llave que firmó la petición. En el
/// `164` que completa la rotación esa llave todavía es la vieja, porque el
/// switch cambia de generación después de responder.
fn exchange(
    stream: &mut TcpStream,
    key: TestKey,
    mut request: Message,
) -> Result<Message, Box<dyn Error>> {
    let field = MacField::for_message(&request);
    hsm(key).authenticate(&mut request, field)?;

    let bytes = request.encode()?;
    write_frame(stream, &bytes)?;

    let response_bytes = read_frame(stream)?
        .ok_or_else(|| io::Error::new(ErrorKind::UnexpectedEof, "el switch cerró sin responder"))?;
    let response = Message::decode(&response_bytes)?;

    // La respuesta a una petición autenticada también debe venir firmada.
    let field = MacField::for_message(&response);
    match hsm(key).verify_in(&response, field) {
        Ok(true) => {}
        Ok(false) => {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "el MAC de la respuesta no es válido",
            )
            .into());
        }
        Err(HsmError::MissingMac) => {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "la respuesta no vino firmada; la llave activa del POS no coincide con la del switch",
            )
            .into());
        }
        Err(error) => return Err(error.into()),
    }

    Ok(response)
}

/// Ejecuta `161 → 162 → 164` y activa `SIMKEY02` sólo si todo se aprueba.
fn rotate_mac_key(stream: &mut TcpStream, active_key: &mut TestKey) -> Result<(), Box<dyn Error>> {
    for code in ROTATION_CODES {
        let response = exchange(stream, *active_key, rotation_message(code)?)?;

        if response.field(39) != Some("00") {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                format!("el switch rechazó {code}: 39={:?}", response.field(39)),
            )
            .into());
        }
    }

    // El 164 se autenticó y se respondió con la llave vieja. A partir del
    // siguiente mensaje el switch espera SIMKEY02.
    *active_key = TestKey::synthetic_rotated();
    Ok(())
}

fn hsm(key: TestKey) -> SimulatedHsm {
    SimulatedHsm::new(TestKeyStore::new(key))
}
