//! Encode one ISO 8583 message and write the raw bytes to stdout.
//!
//! Usage:
//!   cargo run --quiet --example encode | ../rhexdump/target/debug/rhexdump
//!   cargo run --quiet --example encode | hexdump -C

use std::io::{self, Write};

use iso8583_sim::Message;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut msg = Message::new("0200")?;
    msg.set_field(2, "4111111111111111")?;
    msg.set_field(3, "000000")?;
    msg.set_field(4, "000000010000")?;
    msg.set_field(7, "1130183000")?;
    msg.set_field(11, "000001")?;
    msg.set_field(37, "ABC123DEF456")?;
    msg.set_field(41, "TERM0001")?;
    msg.set_field(42, "SHOP00000000001")?;

    let bytes = msg.encode()?;
    io::stdout().write_all(&bytes)?;
    Ok(())
}
