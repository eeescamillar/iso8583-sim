//! Decode an ISO 8583 frame from stdin and print its fields.
//!
//! Usage:
//!   cargo run --quiet --example real_0200 2>/dev/null | cargo run --quiet --example decode

use std::io::{self, Read};

use iso8583_sim::Message;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut bytes = Vec::new();
    io::stdin().read_to_end(&mut bytes)?;

    let msg = Message::decode(&bytes)?;

    println!("{} bytes", bytes.len());
    println!("MTI: {}", msg.mti());

    for field in 2..=128u8 {
        if let Some(value) = msg.field(field) {
            println!("campo {field:3}: {value:?}");
        }
    }

    Ok(())
}
