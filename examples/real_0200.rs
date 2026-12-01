//! Encode a realistic 0200 purchase request using the documented field profile.
//!
//! The values follow the PRUEBA capture: no field 2 (no PAN), MTI 0200, and the
//! same numeric fields (3, 4, 7, 11, 12, 13, 17, 32, 35, 37...).
//!
//! Usage:
//!   cargo run --quiet --example real_0200 | ../rhexdump/target/debug/rhexdump

use std::io::{self, Write};

use iso8583_sim::Message;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut msg = Message::new("0200")?;

    msg.set_field(3, "000000")?; // compra
    msg.set_field(4, "000000010000")?; // 100.00
    msg.set_field(7, "0101123456")?; // MMDDhhmmss: 14 nov 15:40:32
    msg.set_field(11, "000001")?; // STAN
    msg.set_field(12, "123456")?; // HHMMSS
    msg.set_field(13, "1114")?; // MMDD
    msg.set_field(17, "1115")?; // captura MMDD
    msg.set_field(32, "00000000123")?; // adquirente (LLVAR 11)
    msg.set_field(35, "4111111111111111=25122001123456789000")?; // track 2 (37)
    msg.set_field(37, "000000000123")?; // RRN
    msg.set_field(41, "TERM0001")?; // terminal (mín. 8 con ceros, total 16)
    msg.set_field(42, "COMERCIO PRUEBA")?; // comercio
    msg.set_field(43, "COMERCIO DE PRUEBA SINTETICO")?; // nombre/localización
    msg.set_field(49, "170")?; // COP
    msg.set_field(60, "PRUEBA0000000001")?; // datos terminal PRUEBA
    let field61 = format!("{}{}", " ".repeat(8), "0".repeat(11));
    msg.set_field(61, &field61)?; // FIID/red en blanco en un 0200
    msg.set_field(123, "PRUEBA PRUEBA")?; // invoice data
    msg.set_field(124, "001001001")?; // batch/shift
    msg.set_field(128, "A1B2C3D4E5F60718")?; // MAC

    let bytes = msg.encode()?;
    eprintln!("{} bytes", bytes.len()); // stderr, para no contaminar stdout
    io::stdout().write_all(&bytes)?;
    Ok(())
}
