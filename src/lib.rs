use std::collections::BTreeMap;

/// Tipo de dato de un campo: numérico, alfanumérico o alfanumérico+especiales.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Kind {
    N,
    AN,
    ANS,
    /// Track 2: dígitos, `=` y `D`.
    Z,
    /// Hexadecimal ASCII (0-9, A-F).
    Hex,
}

/// Longitud de un campo: fija, variable con prefijo de 2 dígitos o de 3.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Length {
    Fixed(usize),
    LlVar(usize), // máximo permitido
    LllVar(usize),
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct FieldSpec {
    pub kind: Kind,
    pub length: Length,
    /// Ancho mínimo que se rellena con ceros a la izquierda antes del padding
    /// normal. `0` significa "sin mínimo".
    pub min_len: usize,
}

impl FieldSpec {
    const fn new(kind: Kind, length: Length) -> Self {
        Self {
            kind,
            length,
            min_len: 0,
        }
    }

    const fn with_min_len(kind: Kind, length: Length, min_len: usize) -> Self {
        Self {
            kind,
            length,
            min_len,
        }
    }
}

/// Tabla estática del simulador. `None` significa "campo desconocido".
pub fn spec(field: u8) -> Option<FieldSpec> {
    use Kind::{AN, ANS, Hex, N, Z};
    use Length::{Fixed, LlVar, LllVar};

    match field {
        3 => Some(FieldSpec::new(N, Fixed(6))),   // código de proceso
        4 => Some(FieldSpec::new(N, Fixed(12))),  // monto
        7 => Some(FieldSpec::new(N, Fixed(10))),  // fecha/hora
        11 => Some(FieldSpec::new(N, Fixed(6))),  // STAN
        12 => Some(FieldSpec::new(N, Fixed(6))),  // hora local
        13 => Some(FieldSpec::new(N, Fixed(4))),  // fecha local
        17 => Some(FieldSpec::new(N, Fixed(4))),  // fecha de captura
        22 => Some(FieldSpec::new(N, Fixed(3))),  // modo de entrada
        25 => Some(FieldSpec::new(N, Fixed(2))),  // condición POS
        32 => Some(FieldSpec::new(N, LlVar(11))), // institución adquirente
        35 => Some(FieldSpec::new(Z, LlVar(37))), // track 2
        37 => Some(FieldSpec::new(AN, Fixed(12))), // RRN
        38 => Some(FieldSpec::new(AN, Fixed(6))), // autorización
        39 => Some(FieldSpec::new(AN, Fixed(2))), // respuesta
        41 => Some(FieldSpec::with_min_len(ANS, Fixed(16), 8)), // terminal
        42 => Some(FieldSpec::new(ANS, Fixed(15))), // comercio
        43 => Some(FieldSpec::new(ANS, Fixed(40))), // nombre/localización
        48 => Some(FieldSpec::new(ANS, LllVar(47))), // datos privados (máximo del perfil)
        49 => Some(FieldSpec::new(N, Fixed(3))),  // moneda
        52 => Some(FieldSpec::new(AN, Fixed(16))), // PIN block
        53 => Some(FieldSpec::new(N, Fixed(16))), // control de seguridad
        58 => Some(FieldSpec::new(ANS, Fixed(11))), // datos privados
        60 => Some(FieldSpec::new(ANS, LllVar(16))), // datos terminal
        61 => Some(FieldSpec::new(ANS, LllVar(19))), // emisor/categoría
        63 => Some(FieldSpec::new(ANS, LllVar(977))), // datos adicionales/tokens
        64 => Some(FieldSpec::new(Hex, Fixed(16))), // MAC primario
        70 => Some(FieldSpec::new(N, Fixed(3))),  // gestión de red
        90 => Some(FieldSpec::new(N, Fixed(42))), // datos originales
        95 => Some(FieldSpec::new(N, Fixed(42))), // montos de reemplazo
        100 => Some(FieldSpec::new(N, LlVar(11))), // institución receptora
        120 => Some(FieldSpec::new(ANS, LllVar(6))), // gestión de llaves
        123 => Some(FieldSpec::new(ANS, LllVar(168))), // invoice/settlement
        124 => Some(FieldSpec::new(ANS, LllVar(9))), // batch/shift
        125 => Some(FieldSpec::new(ANS, LllVar(267))), // settlement
        126 => Some(FieldSpec::new(ANS, LllVar(998))), // datos privados
        128 => Some(FieldSpec::new(Hex, Fixed(16))), // MAC
        _ => None,
    }
}

/// Campos que pueden mostrarse en claro en un log. Todo lo demás se oculta:
/// es más seguro mantener una lista de campos seguros que una de campos
/// sensibles, porque un campo nuevo no se imprime por defecto.
const SAFE_FIELDS: &[u8] = &[3, 4, 7, 11, 12, 13, 17, 37, 38, 39, 41, 42, 49, 70, 124];

/// Campos que el switch devuelve tal cual en la respuesta. Incluyo el 70
/// porque en un 0800 es justo lo que hay que hacer eco.
const ECHO_FIELDS: &[u8] = &[3, 4, 7, 11, 12, 13, 37, 41, 42, 70];

/// Devuelve un valor seguro para logs: los campos de `SAFE_FIELDS` se muestran
/// tal cual y el resto se sustituye por asteriscos. El campo 35 (track 2), el
/// PIN block y el MAC quedan ocultos por completo, incluida la parte detrás de `=`.
pub fn mask_field(field: u8, value: &str) -> String {
    if SAFE_FIELDS.contains(&field) {
        value.to_string()
    } else {
        "*".repeat(value.chars().count())
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum SemanticError {
    #[error("field {field}: {reason}")]
    InvalidField { field: u8, reason: String },
}

pub mod semantic {
    use crate::{Message, SemanticError};

    /// Valida reglas de perfil. No reemplaza la validación sintáctica del wire.
    pub fn validate(msg: &Message) -> Result<(), SemanticError> {
        if let Some(value) = msg.field(125) {
            validate_125(value)?;
        }
        if let Some(value) = msg.field(48) {
            validate_48(value)?;
        }
        if let Some(value) = msg.field(53) {
            validate_53(value)?;
        }
        if let Some(value) = msg.field(123) {
            validate_123(msg, value)?;
        }
        Ok(())
    }

    fn invalid(field: u8, reason: impl Into<String>) -> SemanticError {
        SemanticError::InvalidField {
            field,
            reason: reason.into(),
        }
    }

    const SETTLEMENT_ORIGINATOR: &str = "SW1 ";
    const SETTLEMENT_DESTINATION: &str = "SW1 ";

    fn validate_125(value: &str) -> Result<(), SemanticError> {
        if value.len() != 15 {
            return Err(invalid(125, "length must be 15"));
        }
        if &value[0..3] != "012" {
            return Err(invalid(125, "inner length must be 012"));
        }
        if &value[3..5] != "  " {
            return Err(invalid(125, "service must be spaces"));
        }
        if &value[5..9] != SETTLEMENT_ORIGINATOR {
            return Err(invalid(125, "unexpected originator"));
        }
        if &value[9..13] != SETTLEMENT_DESTINATION {
            return Err(invalid(125, "unexpected destination"));
        }
        if &value[13..14] != "1" {
            return Err(invalid(125, "capture flag must be '1'"));
        }
        if &value[14..15] != " " {
            return Err(invalid(125, "settlement flag must be space"));
        }
        Ok(())
    }

    const RETAILER_INNER_LENGTH: &str = "027";

    /// Un trozo ANS debe empezar por su dato (ajustado a la izquierda)
    /// y tener al menos un carácter que no sea espacio.
    fn left_justified_non_blank(part: &str) -> bool {
        !part.starts_with(' ') && !part.trim().is_empty()
    }

    fn validate_48(value: &str) -> Result<(), SemanticError> {
        if value.len() != 30 {
            return Err(invalid(48, "length must be 30"));
        }
        if &value[0..3] != RETAILER_INNER_LENGTH {
            return Err(invalid(48, "inner length must be 027"));
        }
        if !left_justified_non_blank(&value[3..22]) {
            return Err(invalid(
                48,
                "identificación must be left-justified and non-empty",
            ));
        }
        if !left_justified_non_blank(&value[22..26]) {
            return Err(invalid(48, "grupo must be left-justified and non-empty"));
        }
        if !left_justified_non_blank(&value[26..30]) {
            return Err(invalid(48, "región must be left-justified and non-empty"));
        }
        Ok(())
    }

    const KEY_TYPES: &[&str] = &["00", "01"]; // PIN, MAC
    const KEY_DIRECTIONS: &[&str] = &["01", "02", "03"]; // outbound, inbound, both

    fn validate_53(value: &str) -> Result<(), SemanticError> {
        if value.len() != 16 {
            return Err(invalid(53, "length must be 16"));
        }

        let key_type = &value[0..2];
        if !KEY_TYPES.contains(&key_type) {
            return Err(invalid(53, "key type must be 00 (PIN) or 01 (MAC)"));
        }

        let direction = &value[2..4];
        if !KEY_DIRECTIONS.contains(&direction) {
            return Err(invalid(53, "key direction must be 01, 02 or 03"));
        }

        Ok(())
    }

    const INVOICE_INNER_LENGTH: &str = "020";

    /// El perfil usa un único formato de 23 posiciones para el 123:
    /// 3 de longitud interna y 20 de contenido. En 0800/0810 el contenido
    /// se interpreta como un CSM simulado; en el resto, como número de factura.
    fn validate_123(msg: &Message, value: &str) -> Result<(), SemanticError> {
        if value.len() != 23 {
            return Err(invalid(123, "length must be 23"));
        }
        if &value[0..3] != INVOICE_INNER_LENGTH {
            return Err(invalid(123, "inner length must be 020"));
        }

        let payload = &value[3..23];
        if !left_justified_non_blank(payload) {
            return Err(invalid(123, "payload must be left-justified and non-empty"));
        }

        if msg.mti() == "0800" || msg.mti() == "0810" {
            let csm = payload.trim_end();
            if !csm.starts_with("CSM(") || !csm.ends_with(')') {
                return Err(invalid(123, "CSM must look like CSM(...)"));
            }
        }

        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::validate;
        use crate::{Message, SemanticError};

        fn msg_with_125(value: &str) -> Message {
            let mut msg = Message::new("0210").unwrap();
            msg.set_field(125, value).unwrap();
            msg
        }

        #[test]
        fn accepts_valid_settlement_data() {
            let msg = msg_with_125("012  SW1 SW1 1 ");
            assert_eq!(validate(&msg), Ok(()));
        }

        #[test]
        fn rejects_wrong_inner_length() {
            let msg = msg_with_125("015  SW1 SW1 1 ");
            assert!(matches!(
                validate(&msg),
                Err(SemanticError::InvalidField { field: 125, .. })
            ));
        }

        #[test]
        fn rejects_wrong_capture_flag() {
            let msg = msg_with_125("012  SW1 SW1 0 ");
            assert!(validate(&msg).is_err());
        }

        #[test]
        fn rejects_wrong_originator() {
            let msg = msg_with_125("012  XXX SW1 1 ");
            assert!(validate(&msg).is_err());
        }

        fn msg_with_48(value: &str) -> Message {
            let mut msg = Message::new("0200").unwrap();
            msg.set_field(48, value).unwrap();
            msg
        }

        #[test]
        fn accepts_valid_retailer_data() {
            let msg = msg_with_48("027MERCH001           GR1 R1  ");
            assert_eq!(validate(&msg), Ok(()));
        }

        #[test]
        fn rejects_wrong_retailer_inner_length() {
            let msg = msg_with_48("030MERCH001           GR1 R1  ");
            assert!(validate(&msg).is_err());
        }

        #[test]
        fn rejects_right_justified_merchant() {
            let msg = msg_with_48("027   MERCH001        GR1 R1  ");
            assert!(validate(&msg).is_err());
        }

        #[test]
        fn rejects_blank_group() {
            let msg = msg_with_48("027MERCH001               R1  ");
            assert!(validate(&msg).is_err());
        }

        fn msg_with_53(value: &str) -> Message {
            let mut msg = Message::new("0800").unwrap();
            msg.set_field(53, value).unwrap();
            msg
        }

        #[test]
        fn accepts_pin_outbound_key_control() {
            let msg = msg_with_53("0001000000000000");
            assert_eq!(validate(&msg), Ok(()));
        }

        #[test]
        fn accepts_mac_both_directions() {
            let msg = msg_with_53("0103000000000000");
            assert_eq!(validate(&msg), Ok(()));
        }

        #[test]
        fn rejects_unknown_key_type() {
            let msg = msg_with_53("0201000000000000");
            assert!(validate(&msg).is_err());
        }

        #[test]
        fn rejects_unknown_key_direction() {
            let msg = msg_with_53("0004000000000000");
            assert!(validate(&msg).is_err());
        }

        #[test]
        fn field_64_pads_a_short_mac_with_zeros() {
            let mut msg = Message::new("0200").unwrap();
            msg.set_field(64, "78AFAF68").unwrap();
            assert_eq!(msg.field(64), Some("78AFAF6800000000"));
        }

        fn msg_with_123(mti: &str, value: &str) -> Message {
            let mut msg = Message::new(mti).unwrap();
            msg.set_field(123, value).unwrap();
            msg
        }

        #[test]
        fn accepts_valid_invoice_data() {
            let msg = msg_with_123("0200", "02000000033140000003314");
            assert_eq!(validate(&msg), Ok(()));
        }

        #[test]
        fn accepts_valid_csm_data() {
            let msg = msg_with_123("0800", "020CSM(SIM/OK)         ");
            assert_eq!(validate(&msg), Ok(()));
        }

        #[test]
        fn rejects_invoice_with_wrong_inner_length() {
            let msg = msg_with_123("0200", "02100000033140000003314");
            assert!(validate(&msg).is_err());
        }

        #[test]
        fn rejects_csm_without_csm_prefix() {
            let msg = msg_with_123("0800", "020NOTACSMMESSAGE      ");
            assert!(validate(&msg).is_err());
        }

        #[test]
        fn rejects_123_with_wrong_total_length() {
            let msg = msg_with_123("0200", "020123");
            assert!(validate(&msg).is_err());
        }
    }
}

/// Transporte compartido por el switch y el POS. TCP no tiene límites de
/// mensaje, así que cada trama viaja precedida por 2 bytes de longitud.
pub mod framing {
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
}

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

#[derive(Debug, thiserror::Error)]
pub enum EncodeError {
    #[error("unknown field {0}")]
    UnknownField(u8),

    #[error("invalid MTI {0:?}: expected 4 ASCII digits")]
    InvalidMti(String),

    #[error("MTI {0:?} is already a response")]
    AlreadyAResponse(String),

    #[error("field {0}: value must not be empty")]
    EmptyField(u8),

    #[error("field {field}: at most {max} characters allowed, got {actual}")]
    InvalidLength {
        field: u8,
        max: usize,
        actual: usize,
    },

    #[error("field {field}: invalid character {character:?} for kind {kind:?}")]
    InvalidCharacter {
        field: u8,
        character: char,
        kind: Kind,
    },

    #[error("invalid bitmap field {0}: expected a data field from 2 to 128")]
    InvalidBitmapField(u8),
}

/// Errores al decodificar una trama ISO 8583.
#[derive(Debug, thiserror::Error)]
pub enum DecodeError {
    #[error("message too short: need at least {needed} bytes, got {actual}")]
    TooShort { needed: usize, actual: usize },

    #[error("invalid MTI {0:?}: expected 4 ASCII digits")]
    InvalidMti(String),

    #[error("bitmap marks field {0}, which is not in the profile")]
    UnknownField(u8),

    #[error("field {field}: invalid length prefix {prefix:?}")]
    InvalidLengthPrefix { field: u8, prefix: String },

    #[error("field {field}: declared length {length} exceeds maximum {max}")]
    LengthTooLarge {
        field: u8,
        length: usize,
        max: usize,
    },

    #[error("field {field}: truncated value (need {needed} bytes, {remaining} left)")]
    Truncated {
        field: u8,
        needed: usize,
        remaining: usize,
    },

    #[error("field {field}: value is not valid ASCII")]
    InvalidEncoding { field: u8 },

    #[error("field {field}: {source}")]
    InvalidField {
        field: u8,
        #[source]
        source: EncodeError,
    },

    #[error("{0} trailing bytes after the last field")]
    TrailingBytes(usize),
}

/// Los campos variables pueden venir vacíos (`00` / `000` en el prefijo) y un
/// `AN`/`ANS` fijo en blanco es sólo padding. Los numéricos fijos siguen
/// exigiendo un valor.
fn allows_empty(spec: FieldSpec) -> bool {
    matches!(spec.kind, Kind::AN | Kind::ANS)
        || matches!(spec.length, Length::LlVar(_) | Length::LllVar(_))
}

/// Check characters first, then length, so a non-ASCII value fails with a
/// precise `InvalidCharacter` instead of a confusing byte-based length error.
fn validate_field(field: u8, spec: FieldSpec, value: &str) -> Result<(), EncodeError> {
    if value.is_empty() && !allows_empty(spec) {
        return Err(EncodeError::EmptyField(field));
    }

    let invalid = value.chars().find(|character| match spec.kind {
        Kind::N => !character.is_ascii_digit(),
        Kind::AN => !character.is_ascii_alphanumeric(),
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

    let actual = value.chars().count();
    let max = match spec.length {
        Length::Fixed(n) | Length::LlVar(n) | Length::LllVar(n) => n,
    };
    if actual > max {
        return Err(EncodeError::InvalidLength { field, max, actual });
    }

    Ok(())
}

/// Value as it travels on the wire, without the LL/LLL prefix.
/// Idempotent: applying it twice produces the same string.
fn canonical(spec: FieldSpec, value: &str) -> String {
    match spec.length {
        Length::Fixed(n) => {
            // Algunos campos ANS tienen un ancho mínimo que se rellena con
            // ceros a la izquierda antes del padding normal (p. ej. el 41).
            // La regla vive en la spec, no en esta función.
            let value = if spec.min_len > value.len() {
                format!("{value:0>min$}", min = spec.min_len)
            } else {
                value.to_string()
            };

            match spec.kind {
                Kind::N => format!("{value:0>n$}"),
                Kind::Hex => format!("{value:0<n$}"),
                _ => format!("{value:<n$}"),
            }
        }
        Length::LlVar(_) | Length::LllVar(_) => value.to_string(),
    }
}

/// Build the ASCII bytes of one canonical field. Fixed fields already carry
/// their padding; variable fields get an LL (2 digits) or LLL (3 digits) prefix.
fn encode_field(spec: FieldSpec, value: &str) -> Vec<u8> {
    let body = canonical(spec, value);
    let prefix = match spec.length {
        Length::Fixed(_) => String::new(),
        Length::LlVar(_) => format!("{:02}", body.len()),
        Length::LllVar(_) => format!("{:03}", body.len()),
    };
    [prefix.as_bytes(), body.as_bytes()].concat()
}

/// Build the bitmap for a set of field numbers.
/// Returns 8 bytes if all fields fit in the primary bitmap, or 16 when a
/// secondary bitmap is needed (bit 1 of the primary is then turned on).
fn encode_bitmap(fields: impl IntoIterator<Item = u8>) -> Result<Vec<u8>, EncodeError> {
    let mut bitmap = [0u8; 16];
    let mut has_secondary = false;

    for field in fields {
        if !(2..=128).contains(&field) {
            return Err(EncodeError::InvalidBitmapField(field));
        }

        let bit_index = usize::from(field - 1);
        let byte_index = bit_index / 8;
        let bit_mask = 0x80 >> (bit_index % 8);
        bitmap[byte_index] |= bit_mask;
        has_secondary |= field > 64;
    }

    if has_secondary {
        bitmap[0] |= 0x80;
        Ok(bitmap.to_vec())
    } else {
        Ok(bitmap[..8].to_vec())
    }
}

/// Read the primary bitmap and, when bit 1 is on, the secondary bitmap.
/// Returns the present data fields (2..=128) and the bytes consumed (8 or 16).
fn decode_bitmap(bytes: &[u8]) -> Result<(Vec<u8>, usize), DecodeError> {
    if bytes.len() < 8 {
        return Err(DecodeError::TooShort {
            needed: 8,
            actual: bytes.len(),
        });
    }

    let has_secondary = bytes[0] & 0x80 != 0;
    let total = if has_secondary { 16 } else { 8 };
    if bytes.len() < total {
        return Err(DecodeError::TooShort {
            needed: total,
            actual: bytes.len(),
        });
    }

    let mut fields = Vec::new();
    for index in 0..total * 8 {
        let byte = bytes[index / 8];
        let mask = 0x80 >> (index % 8);
        if byte & mask == 0 {
            continue;
        }

        let field = (index + 1) as u8;
        if field != 1 {
            fields.push(field);
        }
    }

    Ok((fields, total))
}

/// Read an LL (2 digits) or LLL (3 digits) prefix and return its numeric value.
fn decode_prefix(field: u8, bytes: &[u8], pos: usize, digits: usize) -> Result<usize, DecodeError> {
    let slice = bytes.get(pos..pos + digits).ok_or(DecodeError::Truncated {
        field,
        needed: digits,
        remaining: bytes.len().saturating_sub(pos),
    })?;

    // `str::parse::<usize>()` acepta un `+` inicial; aquí solo queremos dígitos.
    if !slice.iter().all(u8::is_ascii_digit) {
        return Err(DecodeError::InvalidLengthPrefix {
            field,
            prefix: String::from_utf8_lossy(slice).into_owned(),
        });
    }

    Ok(slice
        .iter()
        .fold(0usize, |acc, &byte| acc * 10 + usize::from(byte - b'0')))
}

/// Read one field at `pos` (including its prefix) and return the value plus the
/// position right after it.
fn decode_field(
    field: u8,
    spec: FieldSpec,
    bytes: &[u8],
    pos: usize,
) -> Result<(String, usize), DecodeError> {
    let (length, body_start) = match spec.length {
        Length::Fixed(n) => (n, pos),
        Length::LlVar(max) => {
            let length = decode_prefix(field, bytes, pos, 2)?;
            if length > max {
                return Err(DecodeError::LengthTooLarge { field, length, max });
            }
            (length, pos + 2)
        }
        Length::LllVar(max) => {
            let length = decode_prefix(field, bytes, pos, 3)?;
            if length > max {
                return Err(DecodeError::LengthTooLarge { field, length, max });
            }
            (length, pos + 3)
        }
    };

    let end = body_start + length;
    let slice = bytes.get(body_start..end).ok_or(DecodeError::Truncated {
        field,
        needed: length,
        remaining: bytes.len().saturating_sub(body_start),
    })?;

    let value = std::str::from_utf8(slice)
        .map_err(|_| DecodeError::InvalidEncoding { field })?
        .to_string();

    Ok((value, end))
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
    fn spec_knows_the_table() {
        assert_eq!(spec(3), Some(FieldSpec::new(Kind::N, Length::Fixed(6))));
        assert_eq!(spec(32), Some(FieldSpec::new(Kind::N, Length::LlVar(11))));
        assert_eq!(spec(2), None); // sin información de ese campo
        assert_eq!(spec(70), Some(FieldSpec::new(Kind::N, Length::Fixed(3))));
        assert_eq!(spec(35), Some(FieldSpec::new(Kind::Z, Length::LlVar(37))));
        assert_eq!(
            spec(63),
            Some(FieldSpec::new(Kind::ANS, Length::LllVar(977)))
        );
        assert_eq!(
            spec(128),
            Some(FieldSpec::new(Kind::Hex, Length::Fixed(16)))
        );
        assert_eq!(spec(200), None);
    }

    #[test]
    fn spec_knows_the_private_fields() {
        for (field, kind, length) in [
            (48, Kind::ANS, Length::LllVar(47)),
            (52, Kind::AN, Length::Fixed(16)),
            (58, Kind::ANS, Length::Fixed(11)),
            (125, Kind::ANS, Length::LllVar(267)),
            (126, Kind::ANS, Length::LllVar(998)),
        ] {
            assert_eq!(
                spec(field),
                Some(FieldSpec::new(kind, length)),
                "field {field}"
            );
        }
    }

    #[test]
    fn field_41_minimum_width_lives_in_the_spec() {
        assert_eq!(spec(41).unwrap().min_len, 8);
        assert_eq!(spec(42).unwrap().min_len, 0);
    }

    #[test]
    fn mask_uses_an_allow_list() {
        let track = "4111111111111111=25122001123456789000";
        assert_eq!(mask_field(35, track), "*".repeat(track.len()));
        assert_eq!(mask_field(52, "DEADBEEF"), "********");
        assert_eq!(mask_field(128, "A1B2C3D4E5F60718"), "****************");
        assert_eq!(mask_field(32, "00000000123"), "***********");
        assert_eq!(mask_field(43, "COMERCIO PRUEBA"), "***************");

        assert_eq!(mask_field(4, "000000010000"), "000000010000");
        assert_eq!(mask_field(39, "00"), "00");
    }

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
    fn table_lengths_fit_their_prefix() {
        for field in 0..=u8::MAX {
            if let Some(spec) = spec(field) {
                match spec.length {
                    Length::LlVar(max) => assert!(max <= 99, "field {field}: LlVar({max})"),
                    Length::LllVar(max) => assert!(max <= 999, "field {field}: LllVar({max})"),
                    Length::Fixed(_) => {}
                }
            }
        }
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
    fn pads_numeric_field_with_leading_zeros() {
        assert_eq!(
            encode_field(spec(4).unwrap(), "100"),
            b"000000000100".to_vec()
        );
    }

    #[test]
    fn pads_alphanumeric_field_with_trailing_spaces() {
        assert_eq!(
            encode_field(spec(37).unwrap(), "ABC123"),
            b"ABC123      ".to_vec()
        );
    }

    #[test]
    fn field_41_pads_with_zeros_then_spaces() {
        assert_eq!(
            encode_field(spec(41).unwrap(), "2519"),
            b"00002519        ".to_vec()
        );
        assert_eq!(
            encode_field(spec(41).unwrap(), "000D2519"),
            b"000D2519        ".to_vec()
        );
        assert_eq!(
            encode_field(spec(41).unwrap(), "006800020537"),
            b"006800020537    ".to_vec()
        );
    }

    #[test]
    fn field_128_pads_with_trailing_zeros() {
        assert_eq!(
            encode_field(spec(128).unwrap(), "A1B2"),
            b"A1B2000000000000".to_vec()
        );
    }

    #[test]
    fn private_fields_use_their_prefix_and_padding() {
        assert_eq!(encode_field(spec(48).unwrap(), "ABC"), b"003ABC".to_vec());
        assert_eq!(
            encode_field(spec(125).unwrap(), "SETTLEMENT"),
            b"010SETTLEMENT".to_vec()
        );
        assert_eq!(encode_field(spec(126).unwrap(), "X"), b"001X".to_vec());

        let pin = "DEADBEEFDEADBEEF";
        assert_eq!(encode_field(spec(52).unwrap(), pin), pin.as_bytes());
        assert_eq!(
            encode_field(spec(58).unwrap(), "ABC"),
            b"ABC        ".to_vec()
        );
    }

    #[test]
    fn llvar_prefix_is_two_ascii_digits() {
        let bytes = encode_field(spec(32).unwrap(), "00000000123");
        assert_eq!(&bytes[..2], &b"11"[..]);
        assert_eq!(&bytes[2..], &b"00000000123"[..]);
        assert_eq!(bytes.len(), 13);
    }

    #[test]
    fn lllvar_prefix_is_three_ascii_digits() {
        let custom = FieldSpec::new(Kind::AN, Length::LllVar(999));
        assert_eq!(encode_field(custom, "AB"), b"002AB".to_vec());
    }

    #[test]
    fn canonical_form_is_idempotent() {
        let numeric = canonical(spec(4).unwrap(), "100");
        assert_eq!(numeric, "000000000100");
        assert_eq!(canonical(spec(4).unwrap(), &numeric), numeric);

        let alpha = canonical(spec(37).unwrap(), "ABC123");
        assert_eq!(alpha, "ABC123      ");
        assert_eq!(canonical(spec(37).unwrap(), &alpha), alpha);

        let terminal = canonical(spec(41).unwrap(), "2519");
        assert_eq!(terminal, "00002519        ");
        assert_eq!(canonical(spec(41).unwrap(), &terminal), terminal);

        let mac = canonical(spec(128).unwrap(), "A1B2");
        assert_eq!(mac, "A1B2000000000000");
        assert_eq!(canonical(spec(128).unwrap(), &mac), mac);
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
    fn bitmap_marks_fields_3_4_and_11() {
        assert_eq!(
            encode_bitmap([3, 4, 11]).unwrap(),
            vec![0x30, 0x20, 0, 0, 0, 0, 0, 0]
        );
    }

    #[test]
    fn bitmap_marks_fields_2_and_3() {
        assert_eq!(
            encode_bitmap([2, 3]).unwrap(),
            vec![0x60, 0, 0, 0, 0, 0, 0, 0]
        );
    }

    #[test]
    fn bitmap_with_field_70_uses_secondary() {
        assert_eq!(
            encode_bitmap([70]).unwrap(),
            vec![0x80, 0, 0, 0, 0, 0, 0, 0, 0x04, 0, 0, 0, 0, 0, 0, 0]
        );
    }

    #[test]
    fn bitmap_handles_primary_and_secondary_boundaries() {
        assert_eq!(
            encode_bitmap([64]).unwrap(),
            vec![0, 0, 0, 0, 0, 0, 0, 0x01]
        );
        assert_eq!(
            encode_bitmap([65]).unwrap(),
            vec![0x80, 0, 0, 0, 0, 0, 0, 0, 0x80, 0, 0, 0, 0, 0, 0, 0]
        );
        assert_eq!(
            encode_bitmap([128]).unwrap(),
            vec![0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01]
        );
    }

    #[test]
    fn bitmap_rejects_reserved_or_out_of_range_fields() {
        assert!(matches!(
            encode_bitmap([1]),
            Err(EncodeError::InvalidBitmapField(1))
        ));
        assert!(matches!(
            encode_bitmap([129]),
            Err(EncodeError::InvalidBitmapField(129))
        ));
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
    fn decode_bitmap_reads_primary_fields() {
        let (fields, consumed) = decode_bitmap(&[0x30, 0x20, 0, 0, 0, 0, 0, 0]).unwrap();
        assert_eq!(fields, vec![3, 4, 11]);
        assert_eq!(consumed, 8);
    }

    #[test]
    fn decode_bitmap_reads_secondary_fields() {
        let (fields, consumed) =
            decode_bitmap(&[0x80, 0, 0, 0, 0, 0, 0, 0, 0x04, 0, 0, 0, 0, 0, 0, 0]).unwrap();
        assert_eq!(fields, vec![70]);
        assert_eq!(consumed, 16);
    }

    #[test]
    fn decode_bitmap_needs_the_secondary_bytes() {
        assert!(matches!(
            decode_bitmap(&[0x80, 0, 0, 0, 0, 0, 0, 0]),
            Err(DecodeError::TooShort { needed: 16, .. })
        ));
    }

    #[test]
    fn decode_bitmap_needs_eight_bytes() {
        assert!(matches!(
            decode_bitmap(&[0x30, 0x20]),
            Err(DecodeError::TooShort {
                needed: 8,
                actual: 2
            })
        ));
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
