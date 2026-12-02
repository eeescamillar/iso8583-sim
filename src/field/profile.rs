//! Perfil configurable: mapa de campos a su especificación.

use std::collections::BTreeMap;

use super::spec::SIMULATOR_FIELDS;
use super::types::FieldSpec;

/// Conjunto de campos que un mensaje puede usar.
///
/// El perfil por defecto es [`Profile::simulator`]; `Message::set_field`,
/// `encode` y `decode` lo usan sin que tengas que pasarlo. Para un perfil
/// propio, constrúyelo y usa las variantes `*_with`:
///
/// ```
/// use iso8583_sim::{FieldSpec, Kind, Length, Message, Profile};
///
/// let profile = Profile::new()
///     .with_field(3, FieldSpec::new(Kind::N, Length::Fixed(6)))
///     .with_field(11, FieldSpec::new(Kind::N, Length::Fixed(6)));
///
/// let mut msg = Message::new("0200").unwrap();
/// msg.set_field_with(&profile, 3, "000000").unwrap();
/// msg.set_field_with(&profile, 11, "000001").unwrap();
///
/// let bytes = msg.encode_with(&profile).unwrap();
/// assert_eq!(Message::decode_with(&bytes, &profile).unwrap(), msg);
/// ```
///
/// Un `Profile` vacío no acepta ningún campo (`UnknownField`). Los campos
/// fuera de `2..=128` no caben en el bitmap, así que `encode` los rechaza
/// aunque estén en el perfil.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Profile {
    fields: BTreeMap<u8, FieldSpec>,
}

impl Default for Profile {
    /// Igual que [`Profile::simulator`].
    fn default() -> Self {
        Self::simulator()
    }
}

impl Profile {
    /// Perfil vacío: no conoce ningún campo.
    pub fn new() -> Self {
        Self {
            fields: BTreeMap::new(),
        }
    }

    /// Perfil del simulador: la tabla estática que usan los binarios y tests.
    pub fn simulator() -> Self {
        Self {
            fields: SIMULATOR_FIELDS.iter().copied().collect(),
        }
    }

    /// Añade o reemplaza la especificación de un campo.
    ///
    /// Es un constructor encadenable, no un `&mut self`, para que el perfil
    /// se pueda declarar de una vez:
    /// `Profile::new().with_field(4, spec)`.
    pub fn with_field(mut self, field: u8, spec: FieldSpec) -> Self {
        self.fields.insert(field, spec);
        self
    }

    /// Especificación del campo, o `None` si este perfil no lo conoce.
    pub fn spec(&self, field: u8) -> Option<FieldSpec> {
        self.fields.get(&field).copied()
    }

    /// Campos del perfil en orden ascendente.
    pub fn fields(&self) -> impl Iterator<Item = (u8, FieldSpec)> + '_ {
        self.fields.iter().map(|(&field, &spec)| (field, spec))
    }

    /// Cuántos campos define el perfil.
    pub fn len(&self) -> usize {
        self.fields.len()
    }

    /// `true` si no define ningún campo.
    pub fn is_empty(&self) -> bool {
        self.fields.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::field::{Kind, Length, spec};
    use crate::{DecodeError, Message, MessageError};

    #[test]
    fn simulator_profile_matches_the_static_table() {
        let profile = Profile::simulator();

        assert_eq!(profile.len(), SIMULATOR_FIELDS.len());
        for (field, expected) in SIMULATOR_FIELDS {
            assert_eq!(profile.spec(*field), Some(*expected), "field {field}");
            assert_eq!(spec(*field), Some(*expected), "field {field}");
        }
        assert_eq!(profile.spec(2), None);
    }

    #[test]
    fn default_profile_is_the_simulator_one() {
        assert_eq!(Profile::default(), Profile::simulator());
    }

    #[test]
    fn a_custom_profile_only_knows_its_fields() {
        let profile = Profile::new()
            .with_field(3, FieldSpec::new(Kind::N, Length::Fixed(6)))
            .with_field(11, FieldSpec::new(Kind::N, Length::Fixed(6)));

        assert_eq!(profile.len(), 2);
        assert_eq!(profile.spec(3).unwrap().length, Length::Fixed(6));
        assert_eq!(profile.spec(4), None);
    }

    #[test]
    fn with_field_replaces_an_existing_spec() {
        let profile = Profile::simulator().with_field(4, FieldSpec::new(Kind::N, Length::Fixed(6)));

        assert_eq!(profile.spec(4).unwrap().length, Length::Fixed(6));
        assert_eq!(profile.len(), SIMULATOR_FIELDS.len());
    }

    #[test]
    fn empty_profile_rejects_every_field() {
        let mut msg = Message::new("0200").unwrap();
        let profile = Profile::new();

        assert!(matches!(
            msg.set_field_with(&profile, 3, "000000"),
            Err(MessageError::UnknownField(3))
        ));
    }

    #[test]
    fn custom_profile_round_trips() {
        let profile = Profile::new()
            .with_field(3, FieldSpec::new(Kind::N, Length::Fixed(6)))
            .with_field(11, FieldSpec::new(Kind::N, Length::Fixed(6)));

        let mut msg = Message::new("0200").unwrap();
        msg.set_field_with(&profile, 3, "000000").unwrap();
        msg.set_field_with(&profile, 11, "000001").unwrap();

        let bytes = msg.encode_with(&profile).unwrap();
        assert_eq!(Message::decode_with(&bytes, &profile).unwrap(), msg);
    }

    #[test]
    fn decode_with_rejects_a_field_outside_the_profile() {
        // La trama trae el campo 3, pero el perfil sólo conoce el 11.
        let profile = Profile::new().with_field(11, FieldSpec::new(Kind::N, Length::Fixed(6)));
        let mut frame = b"0200".to_vec();
        frame.extend([0x20, 0, 0, 0, 0, 0, 0, 0]);
        frame.extend(b"000000");

        assert!(matches!(
            Message::decode_with(&frame, &profile),
            Err(DecodeError::UnknownField(3))
        ));
    }

    #[test]
    fn encode_with_uses_the_custom_spec() {
        // El campo 4 es N(12) en el simulador, pero aquí es AN(4): el padding
        // cambia y la trama debe medir lo que dice el perfil, no la tabla base.
        let profile =
            Profile::simulator().with_field(4, FieldSpec::new(Kind::AN, Length::Fixed(4)));

        let mut msg = Message::new("0200").unwrap();
        msg.set_field_with(&profile, 4, "12").unwrap();

        assert_eq!(msg.field(4), Some("12  "));
        let bytes = msg.encode_with(&profile).unwrap();
        assert_eq!(&bytes[12..], b"12  ");
    }
}
