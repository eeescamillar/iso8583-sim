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

/// Indica si un carácter es válido para el tipo de campo.
///
/// La lógica es positiva: devuelve `true` cuando el carácter encaja, lo que
/// permite escribir `first_invalid_character` sin booleanos negados.
fn is_valid_character(character: char, kind: Kind, allow_padding_space: bool) -> bool {
    match kind {
        Kind::N => character.is_ascii_digit(),
        Kind::AN => character.is_ascii_alphanumeric() || (allow_padding_space && character == ' '),
        Kind::ANS => character.is_ascii_graphic() || character == ' ',
        Kind::Z => character.is_ascii_digit() || character == '=' || character == 'D',
        Kind::Hex => character.is_ascii_hexdigit(),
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
    value
        .chars()
        .find(|character| !is_valid_character(*character, spec.kind(), allow_padding_space))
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

#[cfg(test)]
mod tests {
    use super::*;

    fn spec_for(kind: Kind) -> FieldSpec {
        FieldSpec::new(kind, Length::Fixed(16))
    }

    #[test]
    fn first_invalid_character_covers_all_kinds() {
        // N: solo dígitos son válidos.
        assert_eq!(
            first_invalid_character(spec_for(Kind::N), "1234567890", false),
            None
        );
        assert_eq!(
            first_invalid_character(spec_for(Kind::N), "12A456", false).unwrap(),
            'A'
        );
        assert_eq!(
            first_invalid_character(spec_for(Kind::N), "12 456", false).unwrap(),
            ' '
        );

        // AN: alfanuméricos sin espacios (sin padding).
        assert_eq!(
            first_invalid_character(spec_for(Kind::AN), "ABC123", false),
            None
        );
        assert_eq!(
            first_invalid_character(spec_for(Kind::AN), "ABC 123", false).unwrap(),
            ' '
        );
        assert_eq!(
            first_invalid_character(spec_for(Kind::AN), "ABC\t123", false).unwrap(),
            '\t'
        );

        // AN con padding (wire): los espacios son válidos.
        assert_eq!(
            first_invalid_character(spec_for(Kind::AN), "ABC 123", true),
            None
        );
        assert_eq!(
            first_invalid_character(spec_for(Kind::AN), "ABC\t123", true).unwrap(),
            '\t'
        );

        // ANS: gráficos y espacio, sin tabuladores.
        assert_eq!(
            first_invalid_character(spec_for(Kind::ANS), "ABC 123", false),
            None
        );
        assert_eq!(
            first_invalid_character(spec_for(Kind::ANS), "ABC\t123", false).unwrap(),
            '\t'
        );

        // Z: dígitos, '=' y 'D'.
        assert_eq!(
            first_invalid_character(spec_for(Kind::Z), "123=D45", false),
            None
        );
        assert_eq!(
            first_invalid_character(spec_for(Kind::Z), "12A45", false).unwrap(),
            'A'
        );

        // Hex: dígitos hexadecimales.
        assert_eq!(
            first_invalid_character(spec_for(Kind::Hex), "0123456789ABCDEF", false),
            None
        );
        assert_eq!(
            first_invalid_character(spec_for(Kind::Hex), "012G456", false).unwrap(),
            'G'
        );
    }

    #[test]
    fn first_invalid_character_returns_the_first_bad_character() {
        let spec = spec_for(Kind::N);
        assert_eq!(first_invalid_character(spec, "12A3B4", false).unwrap(), 'A');
    }
}
