//! Switch mínimo: escucha en TCP, lee una trama ISO 8583 y la imprime enmascarada.
//!
//! Micro-paso 1: transporte + decodificación + log.
//! Micro-paso 2 (pendiente): construir y enviar la respuesta (0210/0810).
//!
//! Prueba rápida, en otra terminal:
//!   cargo run --quiet --example real_0200 | nc 127.0.0.1 8583

use std::error::Error;
use std::io::{self, ErrorKind, Read};
use std::net::TcpListener;

use iso8583_sim::{Message, mask_field};

const ADDR: &str = "127.0.0.1:8583";
/// Un mensaje ISO con el campo 126 lleno cabe en 4096 bytes; más es sospechoso.
const MAX_FRAME: usize = 4096;

/// TCP es un flujo de bytes: necesitamos un prefijo de 2 bytes con la longitud.
/// Lee `LL` binario en big-endian y después exactamente ese número de bytes.
fn read_frame(reader: &mut impl Read) -> io::Result<Vec<u8>> {
    let mut header = [0u8; 2];
    reader.read_exact(&mut header)?;

    let length = usize::from(u16::from_be_bytes(header));
    if length > MAX_FRAME {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            format!("frame too long: {length} bytes"),
        ));
    }

    let mut frame = vec![0u8; length];
    reader.read_exact(&mut frame)?;
    Ok(frame)
}

/// Atiende una conexión: una trama por conexión, por ahora.
fn handle(mut stream: std::net::TcpStream) -> Result<(), Box<dyn Error>> {
    let frame = read_frame(&mut stream)?;
    println!("trama recibida: {} bytes", frame.len());

    let msg = Message::decode(&frame)?;
    println!("MTI: {}", msg.mti());

    for (field, value) in msg.fields() {
        println!("campo {field:3}: {:?}", mask_field(field, value));
    }

    Ok(())
}

fn main() -> Result<(), Box<dyn Error>> {
    let listener = TcpListener::bind(ADDR)?;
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

#[cfg(test)]
mod tests {
    use super::read_frame;
    use std::io::{Cursor, ErrorKind};

    #[test]
    fn reads_one_length_prefixed_frame() {
        let wire = [0x00, 0x03, b'A', b'B', b'C'];
        let mut cursor = Cursor::new(wire);

        assert_eq!(read_frame(&mut cursor).unwrap(), b"ABC");
        assert_eq!(cursor.position(), 5);
    }

    #[test]
    fn rejects_a_short_header() {
        let mut cursor = Cursor::new([0x00]);
        assert_eq!(
            read_frame(&mut cursor).unwrap_err().kind(),
            ErrorKind::UnexpectedEof
        );
    }

    #[test]
    fn rejects_a_short_body() {
        let mut cursor = Cursor::new([0x00, 0x05, b'A', b'B']);
        assert_eq!(
            read_frame(&mut cursor).unwrap_err().kind(),
            ErrorKind::UnexpectedEof
        );
    }

    #[test]
    fn rejects_an_oversized_frame() {
        let mut cursor = Cursor::new([0x10, 0x01]); // 4097
        assert_eq!(
            read_frame(&mut cursor).unwrap_err().kind(),
            ErrorKind::InvalidData
        );
    }
}
