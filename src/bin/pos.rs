//! POS de prueba: envía un 0200 al switch y pinta la respuesta enmascarada.
//!
//! Uso:
//!   cargo run --quiet --bin switch                              # terminal 1
//!   cargo run --quiet --bin pos -- --amount 10000 --stan 1      # terminal 2
//!
//! El switch escucha en `127.0.0.1:8583` por defecto; ambos binarios aceptan
//! `--addr 127.0.0.1:9000` para cambiarlo.

use std::error::Error;
use std::io::{self, ErrorKind};
use std::net::TcpStream;

use iso8583_sim::DEFAULT_ADDR;
use iso8583_sim::Message;
use iso8583_sim::framing::{read_frame, write_frame};
use iso8583_sim::{MacField, SimulatedHsm};

mod common;

use common::flag_value;

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();

    let amount = flag_value(&args, "--amount")
        .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "falta --amount"))?;
    let stan = flag_value(&args, "--stan")
        .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "falta --stan"))?;
    let addr = flag_value(&args, "--addr").unwrap_or_else(|| DEFAULT_ADDR.to_string());

    let mut request = Message::new("0200")?;
    request.set_field(3, "000000")?;
    request.set_field(4, &amount)?;
    request.set_field(11, &stan)?;
    request.set_field(41, "TERM0001")?;
    request.set_field(42, "MERCHANT0001")?;

    // El switch exige MAC en las compras. El POS usa la misma llave sintética
    // que el HSM por defecto del simulador.
    let mac_field = MacField::for_message(&request);
    SimulatedHsm::default().authenticate(&mut request, mac_field)?;

    let mut stream = TcpStream::connect(&addr)?;
    let bytes = request.encode()?;
    write_frame(&mut stream, &bytes)?;

    let response_bytes = read_frame(&mut stream)?
        .ok_or_else(|| io::Error::new(ErrorKind::UnexpectedEof, "el switch cerró sin responder"))?;
    let response = Message::decode(&response_bytes)?;

    // La respuesta a una compra firmada también debe venir firmada.
    let mac_field = MacField::for_message(&response);
    if !SimulatedHsm::default().verify_in(&response, mac_field)? {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "el MAC de la respuesta no es válido",
        )
        .into());
    }

    print!("{response}");

    Ok(())
}
