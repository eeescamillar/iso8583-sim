//! Validación sintáctica de valores contra su especificación.

use super::{FieldSpec, Kind, Length};
use crate::MessageError;

/// Los campos variables pueden venir vacíos (`00` / `000` en el prefijo) y un
/// `AN`/`ANS` fijo en blanco es sólo padding. Los numéricos fijos siguen
/// exigiendo un valor.
pub(crate) fn allows_empty(spec: FieldSpec) -> bool {
    matches!(spec.kind(), Kind::AN | Kind::ANS)
        || matches!(spec.length(), Length::LlVar(_) | Length::LllVar(_))
}

/// Check characters first, then length, so a non-ASCII value fails with a
/// precise `InvalidCharacter` instead of a confusing byte-based length error.
pub(crate) fn validate_field(field: u8, spec: FieldSpec, value: &str) -> Result<(), MessageError> {
    if value.is_empty() && !allows_empty(spec) {
        return Err(MessageError::EmptyField(field));
    }

    let invalid = value.chars().find(|character| match spec.kind() {
        Kind::N => !character.is_ascii_digit(),
        Kind::AN => !character.is_ascii_alphanumeric(),
        Kind::ANS => !character.is_ascii_graphic() && *character != ' ',
        Kind::Z => !character.is_ascii_digit() && *character != '=' && *character != 'D',
        Kind::Hex => !character.is_ascii_hexdigit(),
    });

    if let Some(character) = invalid {
        return Err(MessageError::InvalidCharacter {
            field,
            character,
            kind: spec.kind(),
        });
    }

    let actual = value.chars().count();
    let max = match spec.length() {
        Length::Fixed(n) | Length::LlVar(n) | Length::LllVar(n) => n,
    };
    if actual > max {
        return Err(MessageError::InvalidLength { field, max, actual });
    }

    Ok(())
}
