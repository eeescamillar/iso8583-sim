//! Identidad lógica de un terminal, derivada de P-41.
//!
//! Es la clave de partición del estado administrativo. Se normaliza quitando
//! los espacios ASCII de relleno de la derecha del campo `ANS`, de modo que la
//! misma terminal no genere dos particiones por un padding distinto. No se
//! cambian mayúsculas ni minúsculas.
//!
//! El contrato de P-41 es `ANS Fixed(16)` con mínimo 8: tras recortar el
//! relleno deben quedar entre 8 y 16 caracteres, todos ASCII imprimibles o
//! espacios. La misma regla se aplica a los mensajes y a las filas del archivo
//! de estado.
//!
//! No es una identidad autenticada: sólo dice qué compartimento del simulador
//! se usa. La confianza sigue viniendo del MAC.

use crate::Message;

use super::rotation::KeyManagementError;

/// Longitud mínima de la identidad después de recortar el relleno de P-41.
const MIN_TERMINAL_LEN: usize = 8;
/// Longitud máxima de P-41.
const MAX_TERMINAL_LEN: usize = 16;

/// Identidad lógica de un terminal, derivada de P-41.
///
/// Es la clave de partición del estado administrativo. Se normaliza quitando
/// los espacios ASCII de relleno de la derecha del campo `ANS`, de modo que la
/// misma terminal no genere dos particiones por un padding distinto. No se
/// cambian mayúsculas ni minúsculas.
///
/// El contrato de P-41 es `ANS Fixed(16)` con mínimo 8: tras recortar el
/// relleno deben quedar entre 8 y 16 caracteres, todos ASCII imprimibles o
/// espacios. La misma regla se aplica a los mensajes y a las filas del archivo
/// de estado.
///
/// No es una identidad autenticada: sólo dice qué compartimento del simulador
/// se usa. La confianza sigue viniendo del MAC.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct TerminalId(String);

impl TerminalId {
    /// Construye una identidad a partir del valor de P-41.
    ///
    /// Devuelve `None` si, tras quitar el relleno, no quedan entre 8 y 16
    /// caracteres o si aparece un carácter fuera de `ANS`.
    pub(crate) fn new(value: &str) -> Option<Self> {
        let trimmed = value.trim_end_matches(' ');
        if !(MIN_TERMINAL_LEN..=MAX_TERMINAL_LEN).contains(&trimmed.len()) {
            return None;
        }
        if !trimmed
            .chars()
            .all(|character| character.is_ascii_graphic() || character == ' ')
        {
            return None;
        }
        Some(Self(trimmed.to_string()))
    }

    /// Identidad del terminal que envía `message`, si trae P-41 utilizable.
    pub(crate) fn from_message(message: &Message) -> Option<Self> {
        message.field(41).and_then(Self::new)
    }

    /// Valor normalizado, sin el relleno de P-41.
    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }

    /// Como [`TerminalId::from_message`], pero exige que P-41 esté presente.
    pub(crate) fn required_from_message(message: &Message) -> Result<Self, KeyManagementError> {
        Self::from_message(message).ok_or(KeyManagementError::MissingField(41))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terminal_id_enforces_the_p41_contract() {
        for value in [
            "TERM0001",
            "TERM 001",
            "TERM0001        ",
            "1234567890123456",
        ] {
            assert!(
                TerminalId::new(value).is_some(),
                "{value:?} debe ser una identidad válida"
            );
        }

        for value in [
            "",
            "        ",
            "TERM001",
            "TERM0001234567890",
            "TERM\t001",
            "ÑERM0001",
        ] {
            assert!(
                TerminalId::new(value).is_none(),
                "{value:?} debe rechazarse"
            );
        }
    }

    #[test]
    fn terminal_id_trims_only_trailing_spaces_and_keeps_case() {
        assert_eq!(TerminalId::new("term0001   ").unwrap().as_str(), "term0001");
        assert_eq!(TerminalId::new("TERM  01").unwrap().as_str(), "TERM  01");
    }
}
