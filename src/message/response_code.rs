//! Códigos de respuesta del campo 39.

use std::fmt;

use crate::MessageError;

use super::Message;

/// Valores del campo 39 que entiende este simulador.
///
/// En lugar de repartir `"00"`, `"12"`, `"30"` y `"51"` por el código, el
/// compilador comprueba que sólo se usan códigos conocidos.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResponseCode {
    /// `00`: transacción aprobada.
    Approved,
    /// `12`: transacción inválida o no soportada.
    InvalidTransaction,
    /// `30`: error de formato.
    FormatError,
    /// `51`: fondos insuficientes.
    InsufficientFunds,
}

impl ResponseCode {
    /// Representación de dos caracteres que viaja en el campo 39.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Approved => "00",
            Self::InvalidTransaction => "12",
            Self::FormatError => "30",
            Self::InsufficientFunds => "51",
        }
    }
}

impl fmt::Display for ResponseCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Message {
    /// Escribe el campo 39 a partir de un código tipado.
    ///
    /// # Errors
    ///
    /// Devuelve [`MessageError`] si el campo 39 no está en el perfil o si el
    /// valor no encaja con su especificación (no debería ocurrir).
    pub fn set_response_code(&mut self, code: ResponseCode) -> Result<(), MessageError> {
        self.set_field(39, code.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::ResponseCode;
    use crate::Message;

    #[test]
    fn every_code_is_two_characters() {
        let codes = [
            ResponseCode::Approved,
            ResponseCode::InvalidTransaction,
            ResponseCode::FormatError,
            ResponseCode::InsufficientFunds,
        ];

        for code in codes {
            assert_eq!(code.as_str().len(), 2);
            assert_eq!(code.to_string(), code.as_str());
        }
    }

    #[test]
    fn maps_to_the_expected_field_values() {
        assert_eq!(ResponseCode::Approved.as_str(), "00");
        assert_eq!(ResponseCode::InvalidTransaction.as_str(), "12");
        assert_eq!(ResponseCode::FormatError.as_str(), "30");
        assert_eq!(ResponseCode::InsufficientFunds.as_str(), "51");
    }

    #[test]
    fn writes_field_39() {
        let mut msg = Message::new("0210").unwrap();
        msg.set_response_code(ResponseCode::Approved).unwrap();

        assert_eq!(msg.field(39), Some("00"));
    }
}
