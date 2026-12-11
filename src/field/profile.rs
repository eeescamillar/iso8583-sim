//! Perfil configurable: mapa de campos a su especificación.

use std::collections::BTreeMap;

use super::spec::SIMULATOR_FIELDS;
use super::types::{FieldSpec, Length};
use crate::{DecodeError, Message, MessageError, ProfileError};

/// Conjunto de campos que un mensaje puede usar.
///
/// El perfil por defecto es [`Profile::simulator`]; `Message::set_field`,
/// `encode` y `decode` lo usan sin que tengas que pasarlo. Para un perfil
/// propio, constrúyelo y usa las variantes `*_with`:
/// La sensibilidad de cada `FieldSpec` se conserva en el mensaje para que
/// `Debug` y `Display` la apliquen incluso después de decodificarlo.
///
/// ```
/// use iso8583_sim::{FieldSpec, Kind, Length, Message, Profile};
///
/// let profile = Profile::new()
///     .with_field(3, FieldSpec::new(Kind::N, Length::Fixed(6)))
///     .unwrap()
///     .with_field(11, FieldSpec::new(Kind::N, Length::Fixed(6)))
///     .unwrap();
///
/// let mut msg = Message::new("0200").unwrap();
/// msg.set_field_with(&profile, 3, "000000").unwrap();
/// msg.set_field_with(&profile, 11, "000001").unwrap();
///
/// let bytes = profile.encode(&msg).unwrap();
/// assert_eq!(profile.decode(&bytes).unwrap(), msg);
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
    /// `Profile::new().with_field(4, spec)?`.
    ///
    /// # Errors
    ///
    /// Devuelve [`ProfileError`] si el campo no cabe en el bitmap o si la
    /// especificación no se puede representar en el wire:
    /// `Fixed(0)`, `LlVar` fuera de `1..=99`, `LllVar` fuera de `1..=999`
    /// o `min_len` mayor que la longitud máxima.
    pub fn with_field(mut self, field: u8, spec: FieldSpec) -> Result<Self, ProfileError> {
        validate(field, spec)?;
        self.fields.insert(field, spec);
        Ok(self)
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

    /// Codifica `message` usando las especificaciones de este perfil.
    ///
    /// Es la entrada directa cuando ya tienes el perfil a mano;
    /// [`Message::encode_with`] sigue disponible como envoltorio compatible.
    ///
    /// ```
    /// use iso8583_sim::{FieldSpec, Kind, Length, Message, Profile};
    ///
    /// let profile = Profile::new()
    ///     .with_field(3, FieldSpec::new(Kind::N, Length::Fixed(6)))
    ///     .unwrap()
    ///     .with_field(11, FieldSpec::new(Kind::N, Length::Fixed(6)))
    ///     .unwrap();
    ///
    /// let mut msg = Message::new("0200").unwrap();
    /// msg.set_field_with(&profile, 3, "000000").unwrap();
    /// msg.set_field_with(&profile, 11, "000001").unwrap();
    ///
    /// let bytes = profile.encode(&msg).unwrap();
    /// assert_eq!(profile.decode(&bytes).unwrap(), msg);
    /// ```
    ///
    /// # Errors
    ///
    /// Las mismas que [`Message::encode`], con `UnknownField` referido a este
    /// perfil: falla si el mensaje guarda un campo que el perfil no conoce.
    pub fn encode(&self, message: &Message) -> Result<Vec<u8>, MessageError> {
        message.encode_with_lookup(|field| self.spec(field))
    }

    /// Decodifica una trama completa con las especificaciones de este perfil.
    ///
    /// La sensibilidad de cada [`FieldSpec`] queda asociada a los campos del
    /// mensaje devuelto, igual que al insertarlos con
    /// [`Message::set_field_with`]. [`Message::decode_with`] sigue disponible
    /// como envoltorio compatible.
    ///
    /// # Errors
    ///
    /// Las mismas que [`Message::decode`], con `UnknownField` referido a este
    /// perfil: falla si el bitmap marca un campo que el perfil no conoce.
    pub fn decode(&self, bytes: &[u8]) -> Result<Message, DecodeError> {
        Message::decode_with_lookup(bytes, |field| self.spec(field))
    }
}

/// Comprueba que el campo y su especificación se puedan representar en el wire.
fn validate(field: u8, spec: FieldSpec) -> Result<(), ProfileError> {
    if !(2..=128).contains(&field) {
        return Err(ProfileError::InvalidFieldNumber { field });
    }

    let max = match spec.length() {
        Length::Fixed(0) => return Err(ProfileError::ZeroFixedLength { field }),
        Length::Fixed(max) => max,
        Length::LlVar(max) if (1..=99).contains(&max) => max,
        Length::LlVar(max) => return Err(ProfileError::InvalidLlVarLength { field, max }),
        Length::LllVar(max) if (1..=999).contains(&max) => max,
        Length::LllVar(max) => return Err(ProfileError::InvalidLllVarLength { field, max }),
    };

    if spec.min_len() > max {
        return Err(ProfileError::MinLenTooLarge {
            field,
            min_len: spec.min_len(),
            max,
        });
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::field::{Kind, Length, Sensitivity, spec};
    use crate::{DecodeError, Message, MessageError, ProfileError};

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
            .unwrap()
            .with_field(11, FieldSpec::new(Kind::N, Length::Fixed(6)))
            .unwrap();

        assert_eq!(profile.len(), 2);
        assert_eq!(profile.spec(3).unwrap().length(), Length::Fixed(6));
        assert_eq!(profile.spec(4), None);
    }

    #[test]
    fn with_field_replaces_an_existing_spec() {
        let profile = Profile::simulator()
            .with_field(4, FieldSpec::new(Kind::N, Length::Fixed(6)))
            .unwrap();

        assert_eq!(profile.spec(4).unwrap().length(), Length::Fixed(6));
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
            .unwrap()
            .with_field(11, FieldSpec::new(Kind::N, Length::Fixed(6)))
            .unwrap();

        let mut msg = Message::new("0200").unwrap();
        msg.set_field_with(&profile, 3, "000000").unwrap();
        msg.set_field_with(&profile, 11, "000001").unwrap();

        let bytes = msg.encode_with(&profile).unwrap();
        assert_eq!(Message::decode_with(&bytes, &profile).unwrap(), msg);
    }

    #[test]
    fn profile_is_the_direct_codec_entry_point() {
        // El campo 4 es N(12) en el simulador, pero aquí es AN(4): la trama
        // debe medir lo que dice este perfil.
        let profile = Profile::simulator()
            .with_field(4, FieldSpec::new(Kind::AN, Length::Fixed(4)))
            .unwrap();

        let mut msg = Message::new("0200").unwrap();
        msg.set_field_with(&profile, 4, "12").unwrap();

        let bytes = profile.encode(&msg).unwrap();
        assert_eq!(&bytes[12..], b"12  ");

        let decoded = profile.decode(&bytes).unwrap();
        assert_eq!(decoded, msg);
        assert_eq!(decoded.field(4), Some("12  "));
    }

    #[test]
    fn profile_round_trip_preserves_the_custom_sensitivity() {
        let profile = Profile::simulator()
            .with_field(
                3,
                FieldSpec::new(Kind::N, Length::Fixed(6)).with_sensitivity(Sensitivity::Masked),
            )
            .unwrap();

        let mut msg = Message::new("0200").unwrap();
        msg.set_field_with(&profile, 3, "411111").unwrap();

        let decoded = profile.decode(&profile.encode(&msg).unwrap()).unwrap();

        assert_eq!(decoded.field(3), Some("411111"));
        assert!(!format!("{decoded:?}").contains("411111"));
        assert!(!decoded.to_string().contains("411111"));
    }

    #[test]
    fn message_wrappers_match_the_profile_methods() {
        let profile = Profile::new()
            .with_field(3, FieldSpec::new(Kind::N, Length::Fixed(6)))
            .unwrap()
            .with_field(11, FieldSpec::new(Kind::N, Length::Fixed(6)))
            .unwrap();
        let mut msg = Message::new("0200").unwrap();
        msg.set_field_with(&profile, 3, "000000").unwrap();
        msg.set_field_with(&profile, 11, "000001").unwrap();

        let bytes = profile.encode(&msg).unwrap();
        assert_eq!(msg.encode_with(&profile).unwrap(), bytes);
        assert_eq!(
            Message::decode_with(&bytes, &profile).unwrap(),
            profile.decode(&bytes).unwrap()
        );
    }

    #[test]
    fn decode_with_rejects_a_field_outside_the_profile() {
        // La trama trae el campo 3, pero el perfil sólo conoce el 11.
        let profile = Profile::new()
            .with_field(11, FieldSpec::new(Kind::N, Length::Fixed(6)))
            .unwrap();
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
        let profile = Profile::simulator()
            .with_field(4, FieldSpec::new(Kind::AN, Length::Fixed(4)))
            .unwrap();

        let mut msg = Message::new("0200").unwrap();
        msg.set_field_with(&profile, 4, "12").unwrap();

        assert_eq!(msg.field(4), Some("12  "));
        let bytes = msg.encode_with(&profile).unwrap();
        assert_eq!(&bytes[12..], b"12  ");
    }

    #[test]
    fn with_field_rejects_field_numbers_outside_the_bitmap() {
        for field in [1, 129] {
            let result =
                Profile::new().with_field(field, FieldSpec::new(Kind::N, Length::Fixed(1)));
            assert!(
                matches!(
                    result,
                    Err(ProfileError::InvalidFieldNumber { field: rejected })
                        if rejected == field
                ),
                "field {field}"
            );
        }
    }

    #[test]
    fn with_field_rejects_a_zero_fixed_length() {
        assert!(matches!(
            Profile::new().with_field(3, FieldSpec::new(Kind::N, Length::Fixed(0))),
            Err(ProfileError::ZeroFixedLength { field: 3 })
        ));
    }

    #[test]
    fn with_field_rejects_llvar_lengths_that_do_not_fit_two_digits() {
        for max in [0, 100] {
            let result = Profile::new().with_field(3, FieldSpec::new(Kind::N, Length::LlVar(max)));
            assert!(
                matches!(
                    result,
                    Err(ProfileError::InvalidLlVarLength { field: 3, max: rejected })
                        if rejected == max
                ),
                "LlVar({max})"
            );
        }
    }

    #[test]
    fn with_field_rejects_lllvar_lengths_that_do_not_fit_three_digits() {
        for max in [0, 1000] {
            let result = Profile::new().with_field(3, FieldSpec::new(Kind::N, Length::LllVar(max)));
            assert!(
                matches!(
                    result,
                    Err(ProfileError::InvalidLllVarLength { field: 3, max: rejected })
                        if rejected == max
                ),
                "LllVar({max})"
            );
        }
    }

    #[test]
    fn with_field_rejects_a_min_len_above_the_maximum() {
        let spec = FieldSpec::with_min_len(Kind::ANS, Length::Fixed(6), 10);

        assert!(matches!(
            Profile::new().with_field(41, spec),
            Err(ProfileError::MinLenTooLarge {
                field: 41,
                min_len: 10,
                max: 6
            })
        ));
    }

    #[test]
    fn with_field_accepts_the_length_boundaries() {
        let profile = Profile::new()
            .with_field(3, FieldSpec::new(Kind::N, Length::LlVar(99)))
            .unwrap()
            .with_field(4, FieldSpec::new(Kind::ANS, Length::LllVar(999)))
            .unwrap()
            .with_field(5, FieldSpec::with_min_len(Kind::ANS, Length::Fixed(6), 6))
            .unwrap();

        assert_eq!(profile.spec(3).unwrap().length(), Length::LlVar(99));
        assert_eq!(profile.spec(4).unwrap().length(), Length::LllVar(999));
        assert_eq!(profile.spec(5).unwrap().min_len(), 6);
    }

    #[test]
    fn the_simulator_profile_is_valid() {
        for (field, spec) in SIMULATOR_FIELDS {
            assert!(
                validate(*field, *spec).is_ok(),
                "field {field}: {spec:?} no debería estar en la tabla"
            );
        }
    }
}
