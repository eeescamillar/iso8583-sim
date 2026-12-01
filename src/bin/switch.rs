//! Switch mínimo: escucha en TCP y delega en `iso8583_sim::switch::serve`.
//!
//! Prueba rápida, en otra terminal (según tu `nc`, usa `-N` o `-q 1`):
//!   cargo run --quiet --example real_0200 -- --framed | nc -N 127.0.0.1 8583

use std::error::Error;
use std::net::TcpListener;

use iso8583_sim::switch::serve;

const ADDR: &str = "127.0.0.1:8583";

fn main() -> Result<(), Box<dyn Error>> {
    let listener = TcpListener::bind(ADDR)?;
    println!("switch escuchando en {ADDR}");
    serve(listener)
}
