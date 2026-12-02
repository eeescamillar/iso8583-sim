//! Decode an ISO 8583 frame from stdin and print its fields.
//!
//! Sensitive fields (track 2, PIN block and MAC) are masked, even when the
//! values are synthetic.
//!
//! Usage:
//!   cargo run --quiet --example real_0200 | cargo run --quiet --example decode
//!
//! To inspect the raw bytes first:
//!   cargo run --quiet --example real_0200 | rhexdump

use std::io::{self, Read};

use iso8583_sim::Message;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut bytes = Vec::new();
    io::stdin().read_to_end(&mut bytes)?;

    let msg = Message::decode(&bytes)?;

    println!("{} bytes", bytes.len());
    print!("{msg}");

    Ok(())
}
