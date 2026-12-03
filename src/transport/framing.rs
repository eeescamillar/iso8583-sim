use std::io::{self, ErrorKind, Read, Write};

/// El mensaje más grande del perfil cabe en 4096 bytes (ver el test).
pub const MAX_FRAME: usize = 4096;

/// Lee `[longitud][trama]`. `None` significa cierre limpio del cliente
/// antes del primer byte; un EOF a mitad de cabecera o cuerpo sí es error.
///
/// # Errors
///
/// Devuelve [`io::Error`] con `UnexpectedEof` si la trama queda corta y con
/// `InvalidData` si la longitud supera [`MAX_FRAME`].
pub fn read_frame(reader: &mut impl Read) -> io::Result<Option<Vec<u8>>> {
    let mut first = [0u8; 1];
    loop {
        match reader.read(&mut first) {
            Ok(0) => return Ok(None),
            Ok(_) => break,
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }

    let mut second = [0u8; 1];
    reader.read_exact(&mut second)?;

    let length = usize::from(u16::from_be_bytes([first[0], second[0]]));
    if length > MAX_FRAME {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            format!("trama demasiado larga: {length} bytes"),
        ));
    }

    let mut frame = vec![0u8; length];
    reader.read_exact(&mut frame)?;
    Ok(Some(frame))
}

/// Escribe `[longitud][trama]` en big-endian.
///
/// # Errors
///
/// Devuelve [`io::Error`] con `InvalidInput` si la trama supera
/// [`MAX_FRAME`] o no cabe en un `u16`, y propaga los errores de escritura.
pub fn write_frame(writer: &mut impl Write, frame: &[u8]) -> io::Result<()> {
    if frame.len() > MAX_FRAME {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("trama demasiado larga: {} bytes", frame.len()),
        ));
    }

    let length = u16::try_from(frame.len())
        .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "la trama no cabe en un u16"))?;

    // Una sola escritura: cabecera y cuerpo viajan en el mismo buffer.
    let mut packet = Vec::with_capacity(2 + frame.len());
    packet.extend_from_slice(&length.to_be_bytes());
    packet.extend_from_slice(frame);
    writer.write_all(&packet)
}

#[cfg(test)]
mod tests {
    use super::{MAX_FRAME, read_frame, write_frame};
    use crate::{Length, spec};
    use std::io::{self, Cursor, ErrorKind, Read, Write};

    struct InterruptedOnce {
        interrupted: bool,
        inner: Cursor<Vec<u8>>,
    }

    impl Read for InterruptedOnce {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if !self.interrupted {
                self.interrupted = true;
                return Err(io::Error::from(ErrorKind::Interrupted));
            }
            self.inner.read(buf)
        }
    }

    struct CountingWriter {
        calls: usize,
        bytes: Vec<u8>,
    }

    impl Write for CountingWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.calls += 1;
            self.bytes.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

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
    fn retries_an_interrupted_first_read() {
        let mut reader = InterruptedOnce {
            interrupted: false,
            inner: Cursor::new(vec![0x00, 0x03, b'A', b'B', b'C']),
        };

        assert_eq!(read_frame(&mut reader).unwrap(), Some(b"ABC".to_vec()));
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
    fn write_frame_uses_a_single_write() {
        let mut writer = CountingWriter {
            calls: 0,
            bytes: Vec::new(),
        };

        write_frame(&mut writer, b"ABC").unwrap();

        assert_eq!(writer.calls, 1);
        assert_eq!(writer.bytes, [0x00, 0x03, b'A', b'B', b'C']);
    }

    #[test]
    fn the_largest_possible_message_fits_in_max_frame() {
        let fields: usize = (0..=u8::MAX)
            .filter_map(spec)
            .map(|field| match field.length() {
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
