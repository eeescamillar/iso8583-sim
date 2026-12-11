//! Modelo de mensaje ISO 8583.

use std::collections::BTreeMap;

use crate::codec::{canonical, decode_bitmap, decode_field, encode_bitmap, encode_field};
use crate::error::{DecodeError, MessageError};
use crate::field::{
    FieldSpec, Profile, allows_empty, first_invalid_character, max_length, spec, validate_field,
};

use super::Mti;

#[derive(Clone)]
pub struct Message {
    mti: Mti,
    // BTreeMap mantiene las claves ordenadas: perfecto para bitmap y para codificar.
    fields: BTreeMap<u8, Field>,
}

#[derive(Clone)]
struct Field {
    value: String,
    spec: FieldSpec,
}

impl PartialEq for Message {
    fn eq(&self, other: &Self) -> bool {
        self.mti == other.mti && self.fields().eq(other.fields())
    }
}

impl Eq for Message {}

impl std::fmt::Debug for Message {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let masked: BTreeMap<u8, String> = self
            .fields
            .iter()
            .map(|(&number, field)| (number, field.spec.sensitivity().mask(&field.value)))
            .collect();

        f.debug_struct("Message")
            .field("mti", &self.mti)
            .field("fields", &masked)
            .finish()
    }
}

impl std::fmt::Display for Message {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        writeln!(f, "MTI: {}", self.mti)?;
        for (&number, field) in &self.fields {
            writeln!(
                f,
                "campo {number:3}: {:?}",
                field.spec.sensitivity().mask(&field.value)
            )?;
        }
        Ok(())
    }
}

impl Message {
    /// Constructor: valida el MTI para que el mensaje nunca nazca inválido.
    ///
    /// # Errors
    ///
    /// Devuelve [`MessageError::InvalidMti`] si el MTI no son 4 dígitos ASCII.
    pub fn new(mti: &str) -> Result<Self, MessageError> {
        Ok(Self {
            mti: Mti::new(mti)?,
            fields: BTreeMap::new(),
        })
    }

    /// MTI de 4 dígitos del mensaje.
    pub fn mti(&self) -> &Mti {
        &self.mti
    }

    /// Valor de un campo en su forma canónica (ya rellena), si está presente.
    ///
    /// # Seguridad
    ///
    /// Devuelve el valor real, **sin enmascarar**: incluye el track 2, el PIN
    /// block o el MAC si están presentes. El enmascarado de
    /// [`Debug`](std::fmt::Debug)/[`Display`](std::fmt::Display) sólo protege
    /// la impresión del mensaje, no este acceso. Para logs, usa
    /// `Debug`/`Display` del mensaje, que aplican la sensibilidad del perfil
    /// con el que se insertó o decodificó cada campo.
    pub fn field(&self, field: u8) -> Option<&str> {
        self.fields.get(&field).map(|field| field.value.as_str())
    }

    /// Añade un campo validando especificación, longitud y caracteres.
    /// `Fixed(n)` es un máximo: se guarda la forma canónica ya rellena.
    ///
    /// Usa el perfil por defecto; para uno propio, [`Message::set_field_with`].
    ///
    /// # Errors
    ///
    /// - [`MessageError::UnknownField`] si el campo no está en el perfil.
    /// - [`MessageError::EmptyField`] si un campo obligatorio viene vacío.
    /// - [`MessageError::InvalidLength`] si supera el máximo del perfil.
    /// - [`MessageError::InvalidCharacter`] si no encaja con su tipo.
    pub fn set_field(&mut self, field: u8, value: &str) -> Result<(), MessageError> {
        self.insert_field(field, value, spec)
    }

    /// Como [`Message::set_field`], pero consultando `profile` en vez de la
    /// tabla por defecto.
    ///
    /// # Errors
    ///
    /// Las mismas que [`Message::set_field`], con `UnknownField` referido al
    /// perfil recibido.
    pub fn set_field_with(
        &mut self,
        profile: &Profile,
        field: u8,
        value: &str,
    ) -> Result<(), MessageError> {
        self.insert_field(field, value, |number| profile.spec(number))
    }

    fn insert_field(
        &mut self,
        field: u8,
        value: &str,
        lookup: impl Fn(u8) -> Option<FieldSpec>,
    ) -> Result<(), MessageError> {
        let spec = lookup(field).ok_or(MessageError::UnknownField(field))?;
        validate_field(field, spec, value)?;
        self.fields.insert(
            field,
            Field {
                value: canonical(spec, value),
                spec,
            },
        );
        Ok(())
    }

    /// Inserta un valor ya canónico usando el perfil por defecto.
    ///
    /// Es el camino que usa `response()` al hacer eco: el valor ya pasó por
    /// `set_field`, así que no hay que volver a validarlo como entrada del
    /// usuario. En particular, un `AN` fijo puede traer espacios de padding.
    pub(crate) fn set_wire_field(&mut self, field: u8, wire: &str) -> Result<(), MessageError> {
        let spec = spec(field).ok_or(MessageError::UnknownField(field))?;
        self.insert_wire(field, spec, wire)
    }

    /// Como [`Message::set_wire_field`], con un perfil propio.
    pub(crate) fn set_wire_field_with(
        &mut self,
        profile: &Profile,
        field: u8,
        wire: &str,
    ) -> Result<(), MessageError> {
        let spec = profile
            .spec(field)
            .ok_or(MessageError::UnknownField(field))?;
        self.insert_wire(field, spec, wire)
    }

    /// Inserta un valor tal como viene en la trama (ya con su padding).
    /// Comparte con [`validate_field`] la longitud máxima y la aceptación de
    /// caracteres. Aquí los espacios de un `AN` fijo son relleno, no datos: se
    /// permiten, incluido el caso de un campo completamente en blanco.
    /// `canonical` es idempotente, así que guardar la forma de cable no rompe
    /// el round-trip.
    fn insert_wire(&mut self, field: u8, spec: FieldSpec, wire: &str) -> Result<(), MessageError> {
        let max = max_length(spec);
        let actual = wire.chars().count();
        if actual > max {
            return Err(MessageError::InvalidLength { field, max, actual });
        }

        if wire.is_empty() && !allows_empty(spec) {
            return Err(MessageError::EmptyField(field));
        }

        if let Some(character) = first_invalid_character(spec, wire, true) {
            return Err(MessageError::InvalidCharacter {
                field,
                character,
                kind: spec.kind(),
            });
        }

        self.fields.insert(
            field,
            Field {
                value: canonical(spec, wire),
                spec,
            },
        );
        Ok(())
    }

    /// Los campos presentes, en orden ascendente, con su forma canónica.
    pub fn fields(&self) -> impl Iterator<Item = (u8, &str)> {
        self.fields
            .iter()
            .map(|(&number, field)| (number, field.value.as_str()))
    }

    /// Codifica el mensaje completo: MTI + bitmap + campos en orden ascendente.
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
    ///
    /// # Errors
    ///
    /// Devuelve [`MessageError::UnknownField`] si algún campo guardado no está
    /// en el perfil; `set_field` ya lo impide, así que en la práctica no falla.
    /// También falla con [`MessageError::InvalidBitmapField`] si un campo no
    /// cabe en el bitmap (fuera de `2..=128`).
    pub fn encode(&self) -> Result<Vec<u8>, MessageError> {
        self.encode_with_lookup(spec)
    }

    /// Como [`Message::encode`], pero con las especificaciones de `profile`.
    ///
    /// Es un envoltorio compatible de [`Profile::encode`].
    ///
    /// # Errors
    ///
    /// Las mismas que [`Message::encode`], con `UnknownField` referido al
    /// perfil recibido.
    pub fn encode_with(&self, profile: &Profile) -> Result<Vec<u8>, MessageError> {
        profile.encode(self)
    }

    pub(crate) fn encode_with_lookup(
        &self,
        lookup: impl Fn(u8) -> Option<FieldSpec>,
    ) -> Result<Vec<u8>, MessageError> {
        self.encode_with_lookup_excluding(lookup, &[])
    }

    /// Codifica el mensaje omitiendo los valores de `excluded`, pero mantiene
    /// sus bits en el bitmap. Es lo que necesita el MAC: el bitmap forma parte
    /// de lo autenticado, aunque el valor del campo MAC no.
    pub(crate) fn encode_without_fields(&self, excluded: &[u8]) -> Result<Vec<u8>, MessageError> {
        self.encode_with_lookup_excluding(spec, excluded)
    }

    fn encode_with_lookup_excluding(
        &self,
        lookup: impl Fn(u8) -> Option<FieldSpec>,
        excluded: &[u8],
    ) -> Result<Vec<u8>, MessageError> {
        let mut bytes = self.mti.as_bytes().to_vec();

        let bitmap = encode_bitmap(self.fields.keys().copied())?;
        bytes.extend(bitmap);

        for (&field, stored) in &self.fields {
            if excluded.contains(&field) {
                continue;
            }
            let spec = lookup(field).ok_or(MessageError::UnknownField(field))?;
            bytes.extend(encode_field(spec, &stored.value));
        }

        Ok(bytes)
    }

    /// Decodifica una trama completa: MTI + bitmap + cada campo marcado.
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
    ///
    /// # Errors
    ///
    /// Devuelve [`DecodeError`] si la trama está truncada, el MTI no son 4
    /// dígitos, el bitmap marca un campo desconocido, un prefijo de longitud
    /// es inválido, un campo no es ASCII o sobran bytes al final.
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        Self::decode_with_lookup(bytes, spec)
    }

    /// Como [`Message::decode`], pero con las especificaciones de `profile`.
    ///
    /// Es un envoltorio compatible de [`Profile::decode`].
    ///
    /// # Errors
    ///
    /// Las mismas que [`Message::decode`], con `UnknownField` referido al
    /// perfil recibido.
    pub fn decode_with(bytes: &[u8], profile: &Profile) -> Result<Self, DecodeError> {
        profile.decode(bytes)
    }

    pub(crate) fn decode_with_lookup(
        bytes: &[u8],
        lookup: impl Fn(u8) -> Option<FieldSpec>,
    ) -> Result<Self, DecodeError> {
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
            let field_spec = lookup(field).ok_or(DecodeError::UnknownField(field))?;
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Kind, Length, Sensitivity};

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
    fn display_masks_sensitive_fields() {
        let mut msg = Message::new("0200").unwrap();
        msg.set_field(4, "000000010000").unwrap();
        msg.set_field(35, "4111111111111111=25122001123456789000")
            .unwrap();
        msg.set_field(52, "DEADBEEFDEADBEEF").unwrap();
        msg.set_field(128, "A1B2C3D4E5F60718").unwrap();

        let display = msg.to_string();
        assert!(display.contains("MTI: 0200"));
        assert!(display.contains("000000010000"));
        assert!(!display.contains("4111111111111111"));
        assert!(!display.contains("25122001123456789000"));
        assert!(!display.contains("DEADBEEF"));
        assert!(!display.contains("A1B2C3D4E5F60718"));
    }

    #[test]
    fn custom_profile_sensitivity_applies_to_set_and_decode() {
        let profile = Profile::simulator()
            .with_field(
                3,
                FieldSpec::new(Kind::N, Length::Fixed(6)).with_sensitivity(Sensitivity::Masked),
            )
            .unwrap();
        let mut message = Message::new("0200").unwrap();
        message.set_field_with(&profile, 3, "411111").unwrap();

        assert_eq!(message.field(3), Some("411111"));
        assert!(!format!("{message:?}").contains("411111"));
        assert!(!message.to_string().contains("411111"));

        let decoded =
            Message::decode_with(&message.encode_with(&profile).unwrap(), &profile).unwrap();
        assert_eq!(decoded.field(3), Some("411111"));
        assert!(!format!("{decoded:?}").contains("411111"));
        assert!(!decoded.to_string().contains("411111"));
    }

    #[test]
    fn default_profile_keeps_its_existing_plain_fields() {
        let mut message = Message::new("0200").unwrap();
        message.set_field(3, "000000").unwrap();

        assert!(format!("{message:?}").contains("000000"));
        assert!(message.to_string().contains("000000"));
    }

    #[test]
    fn message_equality_ignores_presentation_sensitivity() {
        let visible = Profile::simulator();
        let masked = visible
            .clone()
            .with_field(
                3,
                FieldSpec::new(Kind::N, Length::Fixed(6)).with_sensitivity(Sensitivity::Masked),
            )
            .unwrap();
        let mut plain_message = Message::new("0200").unwrap();
        plain_message.set_field_with(&visible, 3, "000000").unwrap();
        let mut masked_message = Message::new("0200").unwrap();
        masked_message.set_field_with(&masked, 3, "000000").unwrap();

        assert_eq!(plain_message, masked_message);
        assert_ne!(format!("{plain_message:?}"), format!("{masked_message:?}"));
    }

    #[test]
    fn constructor_validates_mti() {
        assert!(Message::new("0200").is_ok());
        assert!(matches!(
            Message::new("020"),
            Err(MessageError::InvalidMti(_))
        ));
        assert!(matches!(
            Message::new("02A0"),
            Err(MessageError::InvalidMti(_))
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
    fn encode_without_fields_keeps_the_bitmap() {
        let mut msg = Message::new("0800").unwrap();
        msg.set_field(3, "000000").unwrap();
        msg.set_field(64, "A1B2C3D4E5F60718").unwrap();

        let full = msg.encode().unwrap();
        let without_mac = msg.encode_without_fields(&[64]).unwrap();

        // MTI (4) + bitmap (8) no cambian; solo desaparecen los 16 caracteres
        // del valor del campo 64.
        assert_eq!(&full[..12], &without_mac[..12]);
        assert_eq!(without_mac.len(), full.len() - 16);
        assert_eq!(&without_mac[12..], b"000000");
    }

    #[test]
    fn fields_are_stored_in_order() {
        let mut msg = Message::new("0200").unwrap();
        msg.set_field(11, "000001").unwrap();
        msg.set_field(3, "000000").unwrap();
        msg.set_field(4, "000000010000").unwrap();

        let keys: Vec<u8> = msg.fields.keys().copied().collect();
        assert_eq!(keys, vec![3, 4, 11]); // BTreeMap ordena solo
        assert_eq!(msg.fields.get(&11).unwrap().value, "000001");
    }

    #[test]
    fn rejects_unknown_field() {
        let mut msg = Message::new("0200").unwrap();
        assert!(matches!(
            msg.set_field(200, "x"),
            Err(MessageError::UnknownField(200))
        ));
    }

    #[test]
    fn rejects_wrong_length() {
        let mut msg = Message::new("0200").unwrap();
        assert!(matches!(
            msg.set_field(4, "0000000100001"), // 13 dígitos, máximo 12
            Err(MessageError::InvalidLength {
                field: 4,
                max: 12,
                actual: 13
            })
        ));
        assert!(matches!(
            msg.set_field(32, &"1".repeat(12)), // institución adquirente: máximo 11
            Err(MessageError::InvalidLength {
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
            Err(MessageError::InvalidCharacter { .. })
        ));
    }

    #[test]
    fn non_ascii_is_a_character_error_not_a_length_error() {
        let mut msg = Message::new("0200").unwrap();
        // "ñ" ocupa 2 bytes en UTF-8: debe fallar por carácter, no por longitud.
        assert!(matches!(
            msg.set_field(37, "PEÑA"),
            Err(MessageError::InvalidCharacter { .. })
        ));
    }

    #[test]
    fn user_and_wire_share_max_length_validation() {
        let mut msg = Message::new("0200").unwrap();
        let too_long = "A".repeat(13); // campo 37 es AN(12)

        assert!(matches!(
            msg.set_field(37, &too_long),
            Err(MessageError::InvalidLength {
                field: 37,
                max: 12,
                actual: 13
            })
        ));
        assert!(matches!(
            msg.set_wire_field(37, &too_long),
            Err(MessageError::InvalidLength {
                field: 37,
                max: 12,
                actual: 13
            })
        ));
    }

    #[test]
    fn user_and_wire_share_character_validation() {
        let mut msg = Message::new("0200").unwrap();

        assert!(matches!(
            msg.set_field(3, "00A000"),
            Err(MessageError::InvalidCharacter {
                field: 3,
                character: 'A',
                kind: Kind::N,
            })
        ));
        assert!(matches!(
            msg.set_wire_field(3, "00A000"),
            Err(MessageError::InvalidCharacter {
                field: 3,
                character: 'A',
                kind: Kind::N,
            })
        ));
    }

    #[test]
    fn an_padding_spaces_are_only_accepted_on_the_wire() {
        let mut msg = Message::new("0200").unwrap();

        assert!(matches!(
            msg.set_field(37, "ABC 123"),
            Err(MessageError::InvalidCharacter {
                field: 37,
                character: ' ',
                kind: Kind::AN,
            })
        ));
        msg.set_wire_field(37, "ABC123      ").unwrap();
        assert_eq!(msg.field(37), Some("ABC123      "));

        // `ANS` admite espacios en ambos caminos.
        msg.set_field(41, "TERM  01").unwrap();
        msg.set_wire_field(41, "TERM  01        ").unwrap();
    }

    #[test]
    fn user_and_wire_share_empty_rules() {
        let mut msg = Message::new("0200").unwrap();

        // Un numérico fijo vacío sigue siendo inválido en ambos caminos.
        assert!(matches!(
            msg.set_field(4, ""),
            Err(MessageError::EmptyField(4))
        ));
        assert!(matches!(
            msg.set_wire_field(4, ""),
            Err(MessageError::EmptyField(4))
        ));

        // Un variable vacío es válido en ambos.
        msg.set_field(32, "").unwrap();
        msg.set_wire_field(32, "").unwrap();
        assert_eq!(msg.field(32), Some(""));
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
            Err(MessageError::EmptyField(4))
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
            Err(MessageError::InvalidCharacter { .. })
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
}
