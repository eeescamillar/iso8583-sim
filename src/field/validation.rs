//! Validación sintáctica de valores contra su especificación.
//!
//! Los dos caminos comparten la longitud máxima y la aceptación de caracteres.
//! La diferencia deliberada es el padding: la entrada del usuario no admite
//! espacios en un `AN`, mientras que el wire sí porque pueden ser relleno.

use super::{FieldSpec, Kind, Length};
use crate::MessageError;

/// Los campos variables pueden venir vacíos (`00` / `000` en el prefijo) y un
/// `AN`/`ANS` fijo en blanco es sólo padding. Los numéricos fijos siguen
/// exigiendo un valor.
pub(crate) fn allows_empty(spec: FieldSpec) -> bool {
    matches!(spec.kind(), Kind::AN | Kind::ANS)
        || matches!(spec.length(), Length::LlVar(_) | Length::LllVar(_))
}

/// Longitud máxima declarada por la especificación.
///
/// Es común a la entrada del usuario y al wire: `Fixed(n)` es un máximo, no
/// una longitud exacta.
pub(crate) fn max_length(spec: FieldSpec) -> usize {
    match spec.length() {
        Length::Fixed(n) | Length::LlVar(n) | Length::LllVar(n) => n,
    }
}

/// Primer carácter que no encaja con el tipo del campo.
///
/// `allow_padding_space` distingue los caminos: el usuario no puede enviar
/// espacios en un `AN`, pero en el wire son padding válido. `ANS` admite
/// espacio en ambos casos.
pub(crate) fn first_invalid_character(
    spec: FieldSpec,
    value: &str,
    allow_padding_space: bool,
) -> Option<char> {
    value.chars().find(|character| match spec.kind() {
        Kind::N => !character.is_ascii_digit(),
        Kind::AN => {
            !character.is_ascii_alphanumeric() && !(allow_padding_space && *character == ' ')
        }
        Kind::ANS => !character.is_ascii_graphic() && *character != ' ',
        Kind::Z => !character.is_ascii_digit() && *character != '=' && *character != 'D',
        Kind::Hex => !character.is_ascii_hexdigit(),
    })
}

/// Valida la entrada del usuario: vacío primero, luego caracteres y longitud.
///
/// Comprobar los caracteres antes que la longitud hace que un valor no ASCII
/// falle con `InvalidCharacter` en vez de con un error de longitud confuso.
pub(crate) fn validate_field(field: u8, spec: FieldSpec, value: &str) -> Result<(), MessageError> {
    if value.is_empty() && !allows_empty(spec) {
        return Err(MessageError::EmptyField(field));
    }

    if let Some(character) = first_invalid_character(spec, value, false) {
        return Err(MessageError::InvalidCharacter {
            field,
            character,
            kind: spec.kind(),
        });
    }

    let actual = value.chars().count();
    let max = max_length(spec);
    if actual > max {
        return Err(MessageError::InvalidLength { field, max, actual });
    }

    Ok(())
}
