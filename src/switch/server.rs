//! Servidor TCP del switch.

use std::error::Error;
use std::net::{TcpListener, TcpStream};

use crate::Message;
use crate::framing::{read_frame, write_frame};

use super::authorize;

fn handle(mut stream: TcpStream) -> Result<(), Box<dyn Error>> {
    while let Some(frame) = read_frame(&mut stream)? {
        println!("trama recibida: {} bytes", frame.len());

        let msg = Message::decode(&frame)?;
        print!("{msg}");

        let response = match authorize(&msg) {
            Ok(response) => response,
            Err(error) => {
                eprintln!("no se pudo construir la respuesta: {error}");
                continue;
            }
        };

        let bytes = response.encode()?;
        write_frame(&mut stream, &bytes)?;
        println!(
            "respuesta enviada: MTI {}, campo 39 = {:?}",
            response.mti(),
            response.field(39)
        );
    }

    println!("cliente cerró la conexión");
    Ok(())
}

pub fn serve(listener: TcpListener) -> Result<(), Box<dyn Error>> {
    for stream in listener.incoming() {
        let stream = stream?;
        println!("conectado: {}", stream.peer_addr()?);

        if let Err(error) = handle(stream) {
            eprintln!("error al atender la conexión: {error}");
        }
    }

    Ok(())
}
