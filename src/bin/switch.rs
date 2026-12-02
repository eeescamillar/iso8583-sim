//! Switch mínimo: escucha en TCP y delega en `iso8583_sim::switch::serve`.
//!
//! Prueba rápida, en otra terminal (según tu `nc`, usa `-N` o `-q 1`):
//!   cargo run --quiet --example real_0200 -- --framed | nc -N 127.0.0.1 8583
//!
//! Escucha en `127.0.0.1:8583` por defecto; `--addr 127.0.0.1:9000` lo cambia.

use std::error::Error;
use std::net::TcpListener;

use iso8583_sim::DEFAULT_ADDR;
use iso8583_sim::switch::serve;

mod common;

use common::flag_value;

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let addr = flag_value(&args, "--addr").unwrap_or_else(|| DEFAULT_ADDR.to_string());

    let listener = TcpListener::bind(&addr)?;
    println!("switch escuchando en {addr}");
    serve(listener)?;
    Ok(())
}
