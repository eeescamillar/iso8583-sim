//! Códigos de respuesta del campo 39.

use std::fmt;

use crate::MessageError;

use super::Message;

/// Valores del campo 39 que entiende este simulador.
///
/// En lugar de repartir cadenas por el código, el compilador comprueba que
/// sólo se usan códigos conocidos.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResponseCode {
    /// `00`: transacción aprobada.
    Approved,
    /// `12`: transacción inválida o no soportada.
    InvalidTransaction,
    /// `14`: número de tarjeta inválido (PAN no registrado).
    InvalidCardNumber,
    /// `30`: error de formato.
    FormatError,
    /// `51`: fondos insuficientes.
    InsufficientFunds,
    /// `54`: tarjeta vencida.
    ExpiredCard,
    /// `57`: transacción no permitida para la tarjeta/cuenta.
    TransactionNotPermitted,
    /// `58`: transacción no permitida para la terminal/comercio.
    TerminalNotPermitted,
    /// `96`: falla del sistema.
    ///
    /// Se usa ante errores internos (por ejemplo DB). No debe persistirse como
    /// decisión durable de negocio.
    SystemMalfunction,
}

impl ResponseCode {
    /// Representación de dos caracteres que viaja en el campo 39.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Approved => "00",
            Self::InvalidTransaction => "12",
            Self::InvalidCardNumber => "14",
            Self::FormatError => "30",
            Self::InsufficientFunds => "51",
            Self::ExpiredCard => "54",
            Self::TransactionNotPermitted => "57",
            Self::TerminalNotPermitted => "58",
            Self::SystemMalfunction => "96",
        }
    }

    /// Interpreta un código P-39 conocido.
    pub fn from_code(code: &str) -> Option<Self> {
        match code {
            "00" => Some(Self::Approved),
            "12" => Some(Self::InvalidTransaction),
            "14" => Some(Self::InvalidCardNumber),
            "30" => Some(Self::FormatError),
            "51" => Some(Self::InsufficientFunds),
            "54" => Some(Self::ExpiredCard),
            "57" => Some(Self::TransactionNotPermitted),
            "58" => Some(Self::TerminalNotPermitted),
            "96" => Some(Self::SystemMalfunction),
            _ => None,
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
            ResponseCode::InvalidCardNumber,
            ResponseCode::FormatError,
            ResponseCode::InsufficientFunds,
            ResponseCode::ExpiredCard,
            ResponseCode::TransactionNotPermitted,
            ResponseCode::TerminalNotPermitted,
            ResponseCode::SystemMalfunction,
        ];

        for code in codes {
            assert_eq!(code.as_str().len(), 2);
            assert_eq!(code.to_string(), code.as_str());
            assert_eq!(ResponseCode::from_code(code.as_str()), Some(code));
        }
    }

    #[test]
    fn maps_to_the_expected_field_values() {
        assert_eq!(ResponseCode::Approved.as_str(), "00");
        assert_eq!(ResponseCode::InvalidTransaction.as_str(), "12");
        assert_eq!(ResponseCode::InvalidCardNumber.as_str(), "14");
        assert_eq!(ResponseCode::FormatError.as_str(), "30");
        assert_eq!(ResponseCode::InsufficientFunds.as_str(), "51");
        assert_eq!(ResponseCode::ExpiredCard.as_str(), "54");
        assert_eq!(ResponseCode::TransactionNotPermitted.as_str(), "57");
        assert_eq!(ResponseCode::TerminalNotPermitted.as_str(), "58");
        assert_eq!(ResponseCode::SystemMalfunction.as_str(), "96");
    }

    #[test]
    fn unknown_code_returns_none() {
        assert_eq!(ResponseCode::from_code("99"), None);
        assert_eq!(ResponseCode::from_code(""), None);
    }

    #[test]
    fn writes_field_39() {
        let mut msg = Message::new("0210").unwrap();
        msg.set_response_code(ResponseCode::Approved).unwrap();

        assert_eq!(msg.field(39), Some("00"));
    }
}
