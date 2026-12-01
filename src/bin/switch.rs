//! Switch mínimo: escucha en TCP, lee tramas ISO 8583 y las imprime enmascaradas.
//!
//! Micro-paso 1: transporte + decodificación + log.
//! Micro-paso 2 (pendiente): construir y enviar la respuesta (0210/0810).
//!
//! Prueba rápida, en otra terminal (según tu `nc`, usa `-N` o `-q 1`):
//!   cargo run --quiet --example real_0200 -- --framed | nc -N 127.0.0.1 8583

use std::error::Error;
use std::net::TcpStream;

use iso8583_sim::framing::read_frame;
use iso8583_sim::{Message, mask_field};

const ADDR: &str = "127.0.0.1:8583";

/// Atiende una conexión mientras el cliente siga enviando tramas.
fn handle(mut stream: TcpStream) -> Result<(), Box<dyn Error>> {
    while let Some(frame) = read_frame(&mut stream)? {
        println!("trama recibida: {} bytes", frame.len());

        let msg = Message::decode(&frame)?;
        println!("MTI: {}", msg.mti());

        for (field, value) in msg.fields() {
            println!("campo {field:3}: {:?}", mask_field(field, value));
        }
    }

    println!("cliente cerró la conexión");
    Ok(())
}

fn main() -> Result<(), Box<dyn Error>> {
    let listener = std::net::TcpListener::bind(ADDR)?;
    println!("switch escuchando en {ADDR}");

    for stream in listener.incoming() {
        let stream = stream?;
        println!("conectado: {}", stream.peer_addr()?);

        if let Err(error) = handle(stream) {
            eprintln!("error al atender la conexión: {error}");
        }
    }

    Ok(())
}
