use std::io::{self, ErrorKind, Read, Write};

/// El mensaje más grande del perfil cabe en 4096 bytes (ver el test).
pub const MAX_FRAME: usize = 4096;

/// Lee `[longitud][trama]`. `None` significa cierre limpio del cliente
/// antes del primer byte; un EOF a mitad de cabecera o cuerpo sí es error.
pub fn read_frame(reader: &mut impl Read) -> io::Result<Option<Vec<u8>>> {
    let mut first = [0u8; 1];
    if reader.read(&mut first)? == 0 {
        return Ok(None);
    }

    let mut second = [0u8; 1];
    reader.read_exact(&mut second)?;

    let length = usize::from(u16::from_be_bytes([first[0], second[0]]));
    if length > MAX_FRAME {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            format!("frame too long: {length} bytes"),
        ));
    }

    let mut frame = vec![0u8; length];
    reader.read_exact(&mut frame)?;
    Ok(Some(frame))
}

/// Escribe `[longitud][trama]` en big-endian.
pub fn write_frame(writer: &mut impl Write, frame: &[u8]) -> io::Result<()> {
    if frame.len() > MAX_FRAME {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("frame too long: {} bytes", frame.len()),
        ));
    }

    let length = u16::try_from(frame.len())
        .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "frame does not fit in a u16"))?;
    writer.write_all(&length.to_be_bytes())?;
    writer.write_all(frame)
}

#[cfg(test)]
mod tests {
    use super::{MAX_FRAME, read_frame, write_frame};
    use crate::{Length, spec};
    use std::io::{Cursor, ErrorKind};

    #[test]
    fn reads_one_length_prefixed_frame() {
        let wire = [0x00, 0x03, b'A', b'B', b'C'];
        let mut cursor = Cursor::new(wire);

        assert_eq!(read_frame(&mut cursor).unwrap(), Some(b"ABC".to_vec()));
        assert_eq!(cursor.position(), 5);
    }

    #[test]
    fn clean_eof_is_not_an_error() {
        assert_eq!(read_frame(&mut Cursor::new([])).unwrap(), None);
    }

    #[test]
    fn one_byte_header_is_truncated() {
        assert_eq!(
            read_frame(&mut Cursor::new([0x00])).unwrap_err().kind(),
            ErrorKind::UnexpectedEof
        );
    }

    #[test]
    fn short_body_is_truncated() {
        assert_eq!(
            read_frame(&mut Cursor::new([0x00, 0x05, b'A', b'B']))
                .unwrap_err()
                .kind(),
            ErrorKind::UnexpectedEof
        );
    }

    #[test]
    fn oversized_frame_is_rejected() {
        assert_eq!(
            read_frame(&mut Cursor::new([0x10, 0x01]))
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidData
        );
    }

    #[test]
    fn write_frame_prepends_the_length() {
        let mut out = Vec::new();
        write_frame(&mut out, b"ABC").unwrap();
        assert_eq!(out, [0x00, 0x03, b'A', b'B', b'C']);
    }

    #[test]
    fn the_largest_possible_message_fits_in_max_frame() {
        let fields: usize = (0..=u8::MAX)
            .filter_map(spec)
            .map(|field| match field.length {
                Length::Fixed(n) => n,
                Length::LlVar(n) => n + 2,
                Length::LllVar(n) => n + 3,
            })
            .sum();

        // 4 de MTI + 16 de bitmap + todos los campos a su máximo.
        assert!(
            4 + 16 + fields < MAX_FRAME,
            "message would need {} bytes",
            4 + 16 + fields
        );
    }
}
