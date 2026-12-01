//! POS de prueba: envía un 0200 al switch y pinta la respuesta enmascarada.
//!
//! Uso:
//!   cargo run --quiet --bin switch                              # terminal 1
//!   cargo run --quiet --bin pos -- --amount 10000 --stan 1      # terminal 2

use std::error::Error;
use std::io::{self, ErrorKind};
use std::net::TcpStream;

use iso8583_sim::framing::{read_frame, write_frame};
use iso8583_sim::{Message, mask_field};

const ADDR: &str = "127.0.0.1:8583";

fn flag_value(args: &[String], name: &str) -> Option<String> {
    let pos = args.iter().position(|arg| arg == name)?;
    args.get(pos + 1).cloned()
}

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();

    let amount = flag_value(&args, "--amount")
        .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "falta --amount"))?;
    let stan = flag_value(&args, "--stan")
        .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "falta --stan"))?;

    let mut request = Message::new("0200")?;
    request.set_field(3, "000000")?;
    request.set_field(4, &amount)?;
    request.set_field(11, &stan)?;
    request.set_field(41, "TERM0001")?;
    request.set_field(42, "MERCHANT0001")?;

    let mut stream = TcpStream::connect(ADDR)?;
    let bytes = request.encode()?;
    write_frame(&mut stream, &bytes)?;

    let response_bytes = read_frame(&mut stream)?
        .ok_or_else(|| io::Error::new(ErrorKind::UnexpectedEof, "el switch cerró sin responder"))?;
    let response = Message::decode(&response_bytes)?;

    println!("MTI: {}", response.mti());
    for (field, value) in response.fields() {
        println!("campo {field:3}: {:?}", mask_field(field, value));
    }

    Ok(())
}
