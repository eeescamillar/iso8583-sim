//! Codifica una petición 0200 de ejemplo usando **solo datos sintéticos**.
//!
//! El perfil de campos es genérico; los valores son inventados (PAN de prueba,
//! comercio de prueba, MAC calculado por el HSM simulado). No reproducen
//! ninguna captura real.
//!
//! Usage:
//!   cargo run --quiet --example real_0200 | rhexdump
//!   cargo run --quiet --example real_0200 | cargo run --quiet --example decode
//!   cargo run --quiet --example real_0200 -- --framed | nc -N 127.0.0.1 8583

use std::io::{self, Write};

use iso8583_sim::framing::write_frame;
use iso8583_sim::{MacField, Message, SimulatedHsm};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut msg = Message::new("0200")?;

    msg.set_field(3, "000000")?; // compra
    msg.set_field(4, "000000010000")?; // 100.00
    msg.set_field(7, "0101123456")?; // MMDDhhmmss sintético
    msg.set_field(11, "000001")?; // STAN de prueba
    msg.set_field(12, "123456")?; // HHMMSS
    msg.set_field(13, "0101")?; // MMDD
    msg.set_field(17, "0101")?; // MMDD de captura
    msg.set_field(32, "00000000123")?; // adquirente (LLVAR 11)
    msg.set_field(35, "4111111111111111=25122001123456789000")?; // track 2 de prueba
    msg.set_field(37, "000000000123")?; // RRN de prueba
    msg.set_field(41, "TERM0001")?; // terminal (mín. 8 con ceros, total 16)
    msg.set_field(42, "COMERCIO PRUEBA")?; // comercio sintético (15)
    msg.set_field(43, "COMERCIO DE PRUEBA SINTETICO")?; // nombre/localización
    msg.set_field(49, "840")?; // moneda de prueba
    msg.set_field(60, "PRUEBA0000000001")?; // datos terminal
    let field61 = format!("{}{}", " ".repeat(8), "0".repeat(11));
    msg.set_field(61, &field61)?; // campo privado en blanco en un 0200
    msg.set_field(123, "CSM(SIM/0200)")?; // CSM sintético, sin criptografía
    msg.set_field(124, "001001001")?; // batch/shift

    // Campos > 64: la cobertura pide S-128. El MAC se calcula después de
    // rellenar todos los campos, así que el ejemplo llega al switch válido.
    let mac_field = MacField::for_message(&msg);
    SimulatedHsm::default().authenticate(&mut msg, mac_field)?;

    let bytes = msg.encode()?;
    eprintln!("{} bytes", bytes.len()); // stderr, para no contaminar stdout

    let mut stdout = io::stdout().lock();
    if std::env::args().skip(1).any(|arg| arg == "--framed") {
        write_frame(&mut stdout, &bytes)?; // para el switch: [len][trama]
    } else {
        stdout.write_all(&bytes)?; // para `decode` / `rhexdump`
    }
    Ok(())
}
