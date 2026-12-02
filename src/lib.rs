use std::collections::BTreeMap;

mod codec;
mod error;
mod field;
mod security;
mod transport;

use codec::{canonical, decode_bitmap, decode_field, encode_bitmap, encode_field};
use field::{allows_empty, validate_field};

pub use error::{DecodeError, EncodeError, SemanticError};
pub use field::{FieldSpec, Kind, Length, spec};
pub use security::mask_field;
pub use transport::framing;

/// Campos que el switch devuelve tal cual en la respuesta. Incluyo el 70
/// porque en un 0800 es justo lo que hay que hacer eco.
const ECHO_FIELDS: &[u8] = &[3, 4, 7, 11, 12, 13, 37, 41, 42, 70];

pub mod semantic;

pub mod switch {
    use std::error::Error;
    use std::net::{TcpListener, TcpStream};

    use crate::framing::{read_frame, write_frame};
    use crate::{EncodeError, Message, mask_field};

    const APPROVAL_LIMIT: u64 = 50_000;
    const REQUIRED_0200: &[u8] = &[3, 4, 11, 41];

    pub fn authorize(request: &Message) -> Result<Message, EncodeError> {
        let mut response = request.response()?;

        // Un 0800 es gestión de red: no hay monto que autorizar.
        if request.mti() == "0800" {
            response.set_field(39, "00")?;
            return Ok(response);
        }

        // Sin estos campos no hay suficiente información para autorizar.
        if REQUIRED_0200
            .iter()
            .any(|field| request.field(*field).is_none())
        {
            response.set_field(39, "30")?;
            return Ok(response);
        }

        // Sólo soportamos compra (`000000`).
        if request.field(3) != Some("000000") {
            response.set_field(39, "12")?;
            return Ok(response);
        }

        // El campo 4 son centavos con ceros a la izquierda. Ya sabemos que existe.
        let amount: u64 = request.field(4).unwrap_or("0").parse().unwrap_or(0);
        if amount > APPROVAL_LIMIT {
            response.set_field(39, "51")?;
            return Ok(response);
        }

        response.set_field(39, "00")?;
        Ok(response)
    }

    fn handle(mut stream: TcpStream) -> Result<(), Box<dyn Error>> {
        while let Some(frame) = read_frame(&mut stream)? {
            println!("trama recibida: {} bytes", frame.len());

            let msg = Message::decode(&frame)?;
            println!("MTI: {}", msg.mti());

            for (field, value) in msg.fields() {
                println!("campo {field:3}: {:?}", mask_field(field, value));
            }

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

    #[cfg(test)]
    mod tests {
        use super::authorize;
        use crate::Message;

        fn purchase(amount: &str, code: &str) -> Message {
            let mut msg = Message::new("0200").unwrap();
            msg.set_field(3, code).unwrap();
            msg.set_field(4, amount).unwrap();
            msg.set_field(11, "000001").unwrap();
            msg.set_field(41, "TERM0001").unwrap();
            msg
        }

        #[test]
        fn approves_a_normal_purchase() {
            let response = authorize(&purchase("000000010000", "000000")).unwrap();

            assert_eq!(response.mti(), "0210");
            assert_eq!(response.field(39), Some("00"));
            assert_eq!(response.field(11), Some("000001"));
            assert_eq!(response.field(41), Some("TERM0001        "));
        }

        #[test]
        fn declines_over_the_limit() {
            let response = authorize(&purchase("000000060000", "000000")).unwrap();
            assert_eq!(response.field(39), Some("51"));
        }

        #[test]
        fn rejects_a_missing_required_field() {
            let mut request = Message::new("0200").unwrap();
            request.set_field(3, "000000").unwrap();
            request.set_field(4, "000000010000").unwrap();
            request.set_field(11, "000001").unwrap();

            let response = authorize(&request).unwrap();
            assert_eq!(response.field(39), Some("30"));
        }

        #[test]
        fn rejects_an_unsupported_processing_code() {
            let response = authorize(&purchase("000000010000", "123456")).unwrap();
            assert_eq!(response.field(39), Some("12"));
        }

        #[test]
        fn echoes_network_management_on_0800() {
            let mut request = Message::new("0800").unwrap();
            request.set_field(70, "001").unwrap();

            let response = authorize(&request).unwrap();
            assert_eq!(response.mti(), "0810");
            assert_eq!(response.field(70), Some("001"));
            assert_eq!(response.field(39), Some("00"));
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct Message {
    mti: String,
    // BTreeMap mantiene las claves ordenadas: perfecto para bitmap y para codificar.
    fields: BTreeMap<u8, String>,
}

impl std::fmt::Debug for Message {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let masked: BTreeMap<u8, String> = self
            .fields()
            .map(|(number, value)| (number, mask_field(number, value)))
            .collect();

        f.debug_struct("Message")
            .field("mti", &self.mti)
            .field("fields", &masked)
            .finish()
    }
}

impl Message {
    /// Constructor: valida el MTI para que el mensaje nunca nazca inválido.
    pub fn new(mti: &str) -> Result<Self, EncodeError> {
        if mti.len() != 4 || !mti.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(EncodeError::InvalidMti(mti.to_string()));
        }
        Ok(Self {
            mti: mti.to_string(),
            fields: BTreeMap::new(),
        })
    }

    /// MTI de 4 dígitos del mensaje.
    pub fn mti(&self) -> &str {
        &self.mti
    }

    /// Valor de un campo en su forma canónica (ya rellena), si está presente.
    pub fn field(&self, field: u8) -> Option<&str> {
        self.fields.get(&field).map(String::as_str)
    }

    /// Añade un campo validando especificación, longitud y caracteres.
    /// `Fixed(n)` es un máximo: se guarda la forma canónica ya rellena.
    pub fn set_field(&mut self, field: u8, value: &str) -> Result<(), EncodeError> {
        let spec = spec(field).ok_or(EncodeError::UnknownField(field))?;
        validate_field(field, spec, value)?;
        self.fields.insert(field, canonical(spec, value));
        Ok(())
    }

    /// Inserta un valor tal como viene en la trama (ya con su padding).
    /// Aquí los espacios de un `AN` fijo son relleno, no datos: se permiten,
    /// incluido el caso de un campo completamente en blanco. `canonical` es
    /// idempotente, así que guardar la forma de cable no rompe el round-trip.
    fn insert_wire(&mut self, field: u8, spec: FieldSpec, wire: &str) -> Result<(), EncodeError> {
        let max = match spec.length {
            Length::Fixed(n) | Length::LlVar(n) | Length::LllVar(n) => n,
        };
        let actual = wire.chars().count();
        if actual > max {
            return Err(EncodeError::InvalidLength { field, max, actual });
        }

        if wire.is_empty() && !allows_empty(spec) {
            return Err(EncodeError::EmptyField(field));
        }

        let invalid = wire.chars().find(|character| match spec.kind {
            Kind::N => !character.is_ascii_digit(),
            // En la trama un AN puede traer espacios de padding (o estar vacío).
            Kind::AN => !character.is_ascii_alphanumeric() && *character != ' ',
            Kind::ANS => !character.is_ascii_graphic() && *character != ' ',
            Kind::Z => !character.is_ascii_digit() && *character != '=' && *character != 'D',
            Kind::Hex => !character.is_ascii_hexdigit(),
        });
        if let Some(character) = invalid {
            return Err(EncodeError::InvalidCharacter {
                field,
                character,
                kind: spec.kind,
            });
        }

        self.fields.insert(field, canonical(spec, wire));
        Ok(())
    }

    /// Los campos presentes, en orden ascendente, con su forma canónica.
    pub fn fields(&self) -> impl Iterator<Item = (u8, &str)> {
        self.fields
            .iter()
            .map(|(&number, value)| (number, value.as_str()))
    }

    /// Encode the whole message: MTI + bitmap + fields in ascending order.
    ///
    /// ```
    /// use iso8583_sim::Message;
    ///
    /// let mut msg = Message::new("0200").unwrap();
    /// msg.set_field(3, "000000").unwrap();
    /// msg.set_field(11, "000001").unwrap();
    ///
    /// let bytes = msg.encode().unwrap();
    /// assert_eq!(&bytes[..4], b"0200");
    /// assert_eq!(bytes.len(), 24); // 4 MTI + 8 bitmap + 6 + 6
    /// ```
    pub fn encode(&self) -> Result<Vec<u8>, EncodeError> {
        let mut bytes = self.mti.as_bytes().to_vec();

        let bitmap = encode_bitmap(self.fields.keys().copied())?;
        bytes.extend(bitmap);

        for (&field, value) in &self.fields {
            let spec = spec(field).ok_or(EncodeError::UnknownField(field))?;
            bytes.extend(encode_field(spec, value));
        }

        Ok(bytes)
    }

    /// Decode a complete frame: MTI + bitmap + every marked field.
    ///
    /// ```
    /// use iso8583_sim::Message;
    ///
    /// let mut msg = Message::new("0200").unwrap();
    /// msg.set_field(3, "000000").unwrap();
    /// msg.set_field(11, "000001").unwrap();
    ///
    /// let decoded = Message::decode(&msg.encode().unwrap()).unwrap();
    /// assert_eq!(decoded, msg);
    /// ```
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        if bytes.len() < 4 {
            return Err(DecodeError::TooShort {
                needed: 4,
                actual: bytes.len(),
            });
        }

        let mti = String::from_utf8_lossy(&bytes[..4]).into_owned();
        let mut msg = match Message::new(&mti) {
            Ok(msg) => msg,
            Err(_) => return Err(DecodeError::InvalidMti(mti)),
        };

        let (fields, bitmap_len) = decode_bitmap(&bytes[4..])?;
        let mut pos = 4 + bitmap_len;

        for field in fields {
            let field_spec = spec(field).ok_or(DecodeError::UnknownField(field))?;
            let (value, next) = decode_field(field, field_spec, bytes, pos)?;

            msg.insert_wire(field, field_spec, &value)
                .map_err(|source| DecodeError::InvalidField { field, source })?;
            pos = next;
        }

        if pos != bytes.len() {
            return Err(DecodeError::TrailingBytes(bytes.len() - pos));
        }

        Ok(msg)
    }

    /// Construye la respuesta cambiando sólo el dígito de función del MTI:
    /// `0 → 1` (request → response) y `2 → 3` (advice → advice response).
    /// Copia los campos de eco; quien decide el campo 39 es el switch.
    ///
    /// ```
    /// use iso8583_sim::Message;
    ///
    /// let mut request = Message::new("0200").unwrap();
    /// request.set_field(11, "000001").unwrap();
    ///
    /// let response = request.response().unwrap();
    /// assert_eq!(response.mti(), "0210");
    /// assert_eq!(response.field(11), Some("000001"));
    /// ```
    pub fn response(&self) -> Result<Message, EncodeError> {
        // El MTI siempre tiene 4 bytes ASCII validados por `Message::new`,
        // así que `as_bytes()[2]` y los slices son seguros.
        let function = self.mti.as_bytes()[2];
        let response_function = match function {
            b'0' => b'1',
            b'2' => b'3',
            b'1' => return Err(EncodeError::AlreadyAResponse(self.mti.clone())),
            _ => return Err(EncodeError::InvalidMti(self.mti.clone())),
        };

        let response_mti = format!(
            "{}{}{}",
            &self.mti[..2],
            char::from(response_function),
            &self.mti[3..]
        );
        let mut response = Message::new(&response_mti)?;

        for field in ECHO_FIELDS {
            if let Some(value) = self.field(*field) {
                response.set_field(*field, value)?;
            }
        }

        Ok(response)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_does_not_leak_sensitive_fields() {
        let mut msg = Message::new("0200").unwrap();
        msg.set_field(4, "000000010000").unwrap();
        msg.set_field(35, "4111111111111111=25122001123456789000")
            .unwrap();
        msg.set_field(52, "DEADBEEFDEADBEEF").unwrap();
        msg.set_field(128, "A1B2C3D4E5F60718").unwrap();

        let debug = format!("{msg:?}");
        assert!(debug.contains("000000010000"));
        assert!(!debug.contains("4111111111111111"));
        assert!(!debug.contains("25122001123456789000"));
        assert!(!debug.contains("DEADBEEF"));
        assert!(!debug.contains("A1B2C3D4E5F60718"));
    }

    #[test]
    fn constructor_validates_mti() {
        assert!(Message::new("0200").is_ok());
        assert!(matches!(
            Message::new("020"),
            Err(EncodeError::InvalidMti(_))
        ));
        assert!(matches!(
            Message::new("02A0"),
            Err(EncodeError::InvalidMti(_))
        ));
    }

    #[test]
    fn exposes_mti_and_fields() {
        let mut msg = Message::new("0200").unwrap();
        msg.set_field(11, "000001").unwrap();

        assert_eq!(msg.mti(), "0200");
        assert_eq!(msg.field(11), Some("000001"));
        assert_eq!(msg.field(3), None);
    }

    #[test]
    fn fields_iterator_is_sorted() {
        let mut msg = Message::new("0200").unwrap();
        msg.set_field(11, "000001").unwrap();
        msg.set_field(3, "000000").unwrap();

        assert_eq!(
            msg.fields().collect::<Vec<_>>(),
            vec![(3, "000000"), (11, "000001")]
        );
    }

    #[test]
    fn fields_are_stored_in_order() {
        let mut msg = Message::new("0200").unwrap();
        msg.set_field(11, "000001").unwrap();
        msg.set_field(3, "000000").unwrap();
        msg.set_field(4, "000000010000").unwrap();

        let keys: Vec<u8> = msg.fields.keys().copied().collect();
        assert_eq!(keys, vec![3, 4, 11]); // BTreeMap ordena solo
        assert_eq!(msg.fields.get(&11).unwrap(), "000001");
    }

    #[test]
    fn rejects_unknown_field() {
        let mut msg = Message::new("0200").unwrap();
        assert!(matches!(
            msg.set_field(200, "x"),
            Err(EncodeError::UnknownField(200))
        ));
    }

    #[test]
    fn rejects_wrong_length() {
        let mut msg = Message::new("0200").unwrap();
        assert!(matches!(
            msg.set_field(4, "0000000100001"), // 13 dígitos, máximo 12
            Err(EncodeError::InvalidLength {
                field: 4,
                max: 12,
                actual: 13
            })
        ));
        assert!(matches!(
            msg.set_field(32, &"1".repeat(12)), // institución adquirente: máximo 11
            Err(EncodeError::InvalidLength {
                field: 32,
                max: 11,
                actual: 12
            })
        ));
    }

    #[test]
    fn rejects_invalid_characters() {
        let mut msg = Message::new("0200").unwrap();
        assert!(matches!(
            msg.set_field(32, "0000000012A"), // N con letra
            Err(EncodeError::InvalidCharacter { .. })
        ));
    }

    #[test]
    fn non_ascii_is_a_character_error_not_a_length_error() {
        let mut msg = Message::new("0200").unwrap();
        // "ñ" ocupa 2 bytes en UTF-8: debe fallar por carácter, no por longitud.
        assert!(matches!(
            msg.set_field(37, "PEÑA"),
            Err(EncodeError::InvalidCharacter { .. })
        ));
    }

    #[test]
    fn empty_values_are_consistent_with_decode() {
        let mut msg = Message::new("0200").unwrap();

        // Un LLVAR vacío viaja como "00" y debe poder reconstruirse con set_field.
        msg.set_field(32, "").unwrap();
        assert_eq!(msg.field(32), Some(""));
        let bytes = msg.encode().unwrap();
        assert_eq!(&bytes[12..14], b"00");

        // Los campos numéricos fijos sí siguen exigiendo un valor.
        assert!(matches!(
            msg.set_field(4, ""),
            Err(EncodeError::EmptyField(4))
        ));
    }

    #[test]
    fn decode_accepts_an_empty_variable_field() {
        let mut frame = b"0200".to_vec();
        frame.extend([0, 0, 0, 0x01, 0, 0, 0, 0]); // solo el campo 32
        frame.extend(b"00");

        let msg = Message::decode(&frame).unwrap();
        assert_eq!(msg.field(32), Some(""));
        assert_eq!(msg.encode().unwrap(), frame);
    }

    #[test]
    fn accepts_an_with_digits() {
        let mut msg = Message::new("0200").unwrap();
        assert!(msg.set_field(37, "ABC123DEF456").is_ok()); // AN de 12 con dígitos
        assert!(msg.set_field(39, "00").is_ok()); // código de respuesta AN2
    }

    #[test]
    fn set_field_stores_the_canonical_form() {
        let mut msg = Message::new("0200").unwrap();
        msg.set_field(4, "100").unwrap();
        msg.set_field(37, "ABC123").unwrap();

        assert_eq!(msg.field(4), Some("000000000100"));
        assert_eq!(msg.field(37), Some("ABC123      "));
    }

    #[test]
    fn short_an_field_is_padded_with_spaces_and_encodes() {
        let mut msg = Message::new("0200").unwrap();
        msg.set_field(37, "ABC123").unwrap();

        // No debe fallar en encode por los espacios del padding de AN.
        let bytes = msg.encode().unwrap();
        assert_eq!(&bytes[12..], b"ABC123      ");
    }

    #[test]
    fn accepts_short_fixed_values_for_padding() {
        let mut msg = Message::new("0200").unwrap();
        assert!(msg.set_field(4, "100").is_ok()); // se rellenará a 12 con ceros
        assert!(msg.set_field(41, "T1").is_ok()); // ceros a 8 y luego espacios a 16
    }

    #[test]
    fn accepts_ans_with_spaces() {
        let mut msg = Message::new("0200").unwrap();
        assert!(msg.set_field(41, "TERM  01").is_ok()); // ANS 16 con espacios
    }

    #[test]
    fn accepts_track_two_with_equals_and_d() {
        let mut msg = Message::new("0200").unwrap();
        let track2 = "4111111111111111=25122001123456789000";
        assert_eq!(track2.len(), 37);
        assert!(msg.set_field(35, track2).is_ok());
        assert_eq!(msg.field(35), Some(track2));
    }

    #[test]
    fn accepts_hex_mac() {
        let mut msg = Message::new("0200").unwrap();
        assert!(msg.set_field(128, "A1B2C3D4E5F60718").is_ok());
        assert_eq!(msg.field(128), Some("A1B2C3D4E5F60718"));
    }

    #[test]
    fn rejects_invalid_hex_mac() {
        let mut msg = Message::new("0200").unwrap();
        assert!(matches!(
            msg.set_field(128, "ZZZZ"),
            Err(EncodeError::InvalidCharacter { .. })
        ));
    }

    #[test]
    fn response_code_stays_two_chars() {
        let mut msg = Message::new("0200").unwrap();
        msg.set_field(39, "00").unwrap();
        assert_eq!(msg.field(39), Some("00"));
    }

    #[test]
    fn encodes_message_without_fields() {
        let msg = Message::new("0200").unwrap();
        let bytes = msg.encode().unwrap();

        assert_eq!(bytes.len(), 12);
        assert_eq!(bytes, b"0200\0\0\0\0\0\0\0\0".to_vec());
    }

    #[test]
    fn encodes_message_with_fields_3_4_11() {
        let mut msg = Message::new("0200").unwrap();
        msg.set_field(3, "000000").unwrap();
        msg.set_field(4, "000000010000").unwrap();
        msg.set_field(11, "000001").unwrap();

        let bytes = msg.encode().unwrap();
        assert_eq!(bytes.len(), 36);
        assert_eq!(&bytes[..4], b"0200");
        assert_eq!(&bytes[4..12], &[0x30, 0x20, 0, 0, 0, 0, 0, 0]);
        assert_eq!(&bytes[12..18], b"000000");
        assert_eq!(&bytes[18..30], b"000000010000");
        assert_eq!(&bytes[30..], b"000001");
    }

    #[test]
    fn encodes_message_with_llvar_issuer() {
        let mut msg = Message::new("0200").unwrap();
        msg.set_field(32, "00000000123").unwrap();
        msg.set_field(3, "000000").unwrap();

        let bytes = msg.encode().unwrap();
        assert_eq!(bytes.len(), 31);
        assert_eq!(&bytes[..4], b"0200");
        assert_eq!(&bytes[4..12], &[0x20, 0, 0, 0x01, 0, 0, 0, 0]);
        assert_eq!(&bytes[12..18], b"000000");
        assert_eq!(&bytes[18..20], b"11");
        assert_eq!(&bytes[20..31], b"00000000123");
    }

    #[test]
    fn encodes_message_with_secondary_bitmap() {
        let mut msg = Message::new("0800").unwrap();
        msg.set_field(70, "001").unwrap();

        let bytes = msg.encode().unwrap();
        assert_eq!(bytes.len(), 23);
        assert_eq!(&bytes[..4], b"0800");
        assert_eq!(
            &bytes[4..20],
            &[0x80, 0, 0, 0, 0, 0, 0, 0, 0x04, 0, 0, 0, 0, 0, 0, 0]
        );
        assert_eq!(&bytes[20..], b"001");
    }

    #[test]
    fn decode_reverses_encode() {
        let mut msg = Message::new("0200").unwrap();
        msg.set_field(3, "000000").unwrap();
        msg.set_field(4, "000000010000").unwrap();
        msg.set_field(11, "000001").unwrap();
        msg.set_field(35, "4111111111111111=25122001123456789000")
            .unwrap();
        msg.set_field(37, "000000000123").unwrap();
        msg.set_field(41, "TERM0001").unwrap();
        msg.set_field(42, "COMERCIO PRUEBA").unwrap();
        msg.set_field(48, "ABC").unwrap();
        msg.set_field(52, "1234").unwrap(); // AN fijo: se rellena con espacios
        msg.set_field(58, "ABC").unwrap();
        msg.set_field(60, "PRUEBA0000000001").unwrap();
        msg.set_field(125, "SETTLEMENT").unwrap();
        msg.set_field(126, "X").unwrap();
        msg.set_field(128, "A1B2C3D4E5F60718").unwrap();

        let bytes = msg.encode().unwrap();
        assert_eq!(Message::decode(&bytes).unwrap(), msg);
    }

    #[test]
    fn decode_rejects_unknown_bitmap_field() {
        // Bitmap con el bit 2 encendido: ese campo no está en el perfil.
        let mut frame = b"0200".to_vec();
        frame.extend([0x40, 0, 0, 0, 0, 0, 0, 0]);

        assert!(matches!(
            Message::decode(&frame),
            Err(DecodeError::UnknownField(2))
        ));
    }

    #[test]
    fn decode_rejects_trailing_bytes() {
        let mut msg = Message::new("0200").unwrap();
        msg.set_field(3, "000000").unwrap();
        let mut frame = msg.encode().unwrap();
        frame.push(b'X');

        assert!(matches!(
            Message::decode(&frame),
            Err(DecodeError::TrailingBytes(1))
        ));
    }

    #[test]
    fn decode_rejects_truncated_fields() {
        let mut msg = Message::new("0200").unwrap();
        msg.set_field(3, "000000").unwrap();
        msg.set_field(4, "000000010000").unwrap();
        let mut frame = msg.encode().unwrap();
        frame.pop();

        assert!(matches!(
            Message::decode(&frame),
            Err(DecodeError::Truncated {
                field: 4,
                needed: 12,
                remaining: 11
            })
        ));
    }

    #[test]
    fn decode_rejects_bad_length_prefix() {
        let mut frame = b"0200".to_vec();
        frame.extend([0, 0, 0, 0x01, 0, 0, 0, 0]); // solo el campo 32
        frame.extend(b"AA"); // prefijo LL no numérico

        assert!(matches!(
            Message::decode(&frame),
            Err(DecodeError::InvalidLengthPrefix { field: 32, .. })
        ));
    }

    #[test]
    fn decode_rejects_too_large_length() {
        let mut frame = b"0200".to_vec();
        frame.extend([0, 0, 0, 0x01, 0, 0, 0, 0]); // solo el campo 32
        frame.extend(b"99"); // el máximo del campo 32 es 11

        assert!(matches!(
            Message::decode(&frame),
            Err(DecodeError::LengthTooLarge {
                field: 32,
                length: 99,
                max: 11
            })
        ));
    }

    #[test]
    fn decode_rejects_signed_length_prefix() {
        let mut frame = b"0200".to_vec();
        frame.extend([0, 0, 0, 0x01, 0, 0, 0, 0]); // solo el campo 32
        frame.extend(b"+512345"); // `parse::<usize>()` aceptaría el '+'

        assert!(matches!(
            Message::decode(&frame),
            Err(DecodeError::InvalidLengthPrefix { field: 32, .. })
        ));
    }

    #[test]
    fn decode_accepts_blank_an_field() {
        let mut frame = b"0200".to_vec();
        frame.extend([0, 0, 0, 0, 0x04, 0, 0, 0]); // solo el campo 38
        frame.extend(b"      "); // AN fijo en blanco

        let msg = Message::decode(&frame).unwrap();
        assert_eq!(msg.field(38), Some("      "));
    }

    #[test]
    fn decode_accepts_an_field_with_internal_spaces() {
        let mut frame = b"0200".to_vec();
        frame.extend([0, 0, 0, 0, 0x04, 0, 0, 0]); // solo el campo 38
        frame.extend(b"AB CD "); // AN fijo con espacio interior y padding

        let msg = Message::decode(&frame).unwrap();
        assert_eq!(msg.field(38), Some("AB CD "));
    }

    #[test]
    fn decode_rejects_invalid_field_value() {
        let mut frame = b"0200".to_vec();
        frame.extend([0x20, 0, 0, 0, 0, 0, 0, 0]); // solo el campo 3
        frame.extend(b"00A000"); // el campo 3 es N

        assert!(matches!(
            Message::decode(&frame),
            Err(DecodeError::InvalidField { field: 3, .. })
        ));
    }

    #[test]
    fn decode_rejects_invalid_mti() {
        assert!(matches!(
            Message::decode(b"02A0\0\0\0\0\0\0\0\0"),
            Err(DecodeError::InvalidMti(_))
        ));
    }

    #[test]
    fn decode_rejects_short_messages() {
        assert!(matches!(
            Message::decode(b"020"),
            Err(DecodeError::TooShort {
                needed: 4,
                actual: 3
            })
        ));
        assert!(matches!(
            Message::decode(b"0200"),
            Err(DecodeError::TooShort {
                needed: 8,
                actual: 0
            })
        ));
    }

    #[test]
    fn response_copies_the_echo_fields() {
        let mut request = Message::new("0200").unwrap();
        request.set_field(3, "000000").unwrap();
        request.set_field(4, "000000010000").unwrap();
        request.set_field(11, "000001").unwrap();
        request.set_field(41, "TERM0001").unwrap();
        request.set_field(43, "NO DEBE HACER ECO").unwrap();

        let response = request.response().unwrap();
        assert_eq!(response.mti(), "0210");
        assert_eq!(response.field(4), Some("000000010000"));
        assert_eq!(response.field(11), Some("000001"));
        assert_eq!(response.field(41), Some("TERM0001        "));
        assert_eq!(response.field(43), None);
    }

    #[test]
    fn response_maps_network_and_advice_mtis() {
        assert_eq!(
            Message::new("0800").unwrap().response().unwrap().mti(),
            "0810"
        );
        assert_eq!(
            Message::new("0220").unwrap().response().unwrap().mti(),
            "0230"
        );
    }

    #[test]
    fn response_refuses_an_already_response_mti() {
        let already = Message::new("0210").unwrap();
        assert!(matches!(
            already.response(),
            Err(EncodeError::AlreadyAResponse(_))
        ));
    }
}
