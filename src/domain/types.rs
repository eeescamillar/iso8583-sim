//! Tipos de valor y enumeraciones del catálogo financiero.
//!
//! Los identificadores se guardan como `i64`; los textos que tienen un
//! contrato (BIN, PAN, P-41 y nombres) se validan aquí. Las enumeraciones se
//! serializan con sus nombres canónicos para que la base de datos pueda
//! imponer las mismas restricciones con `CHECK`.

use std::fmt;

use super::error::DomainError;

/// Nombre obligatorio de un emisor o comercio.
///
/// Se recortan los espacios de ambos extremos; el valor almacenado nunca queda
/// vacío.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Name(String);

impl Name {
    /// Valida y normaliza un nombre.
    ///
    /// # Errors
    ///
    /// Devuelve [`DomainError::EmptyName`] si el texto queda vacío al recortar
    /// espacios.
    pub fn new(value: impl Into<String>) -> Result<Self, DomainError> {
        let trimmed = value.into().trim().to_owned();
        if trimmed.is_empty() {
            return Err(DomainError::EmptyName);
        }
        Ok(Self(trimmed))
    }

    /// Devuelve el nombre normalizado.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Name {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Prefijo BIN sintético.
///
/// Se conserva como texto para no perder ceros iniciales. Debe contener entre
/// uno y ocho dígitos ASCII.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct BinPrefix(String);

impl BinPrefix {
    /// Valida un prefijo BIN.
    ///
    /// # Errors
    ///
    /// Devuelve [`DomainError::InvalidBinPrefix`] si está vacío, supera ocho
    /// caracteres o contiene algo distinto de dígitos ASCII.
    pub fn new(value: impl Into<String>) -> Result<Self, DomainError> {
        let value = value.into();
        if !(1..=8).contains(&value.len()) || !value.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(DomainError::InvalidBinPrefix);
        }
        Ok(Self(value))
    }

    /// Devuelve el prefijo tal como se almacena.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for BinPrefix {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Identificador de terminal P-41.
///
/// Aplica la misma identidad que el switch: sólo se recortan los espacios ASCII
/// finales y deben quedar entre 8 y 16 caracteres ASCII imprimibles o espacios.
/// No se cambia la caja ni se recortan espacios iniciales.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TerminalId41(String);

impl TerminalId41 {
    /// Valida y normaliza un identificador P-41.
    ///
    /// # Errors
    ///
    /// Devuelve [`DomainError::InvalidTerminalId`] si, tras recortar los
    /// espacios finales, no mide entre 8 y 16 caracteres imprimibles.
    pub fn new(value: impl Into<String>) -> Result<Self, DomainError> {
        let binding = value.into();
        let trimmed = binding.trim_end_matches(' ');
        if !(8..=16).contains(&trimmed.len())
            || !trimmed.bytes().all(|byte| (b' '..=b'~').contains(&byte))
        {
            return Err(DomainError::InvalidTerminalId);
        }
        Ok(Self(trimmed.to_owned()))
    }

    /// Devuelve el identificador normalizado.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for TerminalId41 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// PAN sintético completo.
///
/// No se aplica Luhn: las tarjetas son sintéticas y sólo se exige que sea texto
/// de entre 12 y 19 dígitos ASCII.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Pan(String);

impl Pan {
    /// Valida un PAN sintético.
    ///
    /// # Errors
    ///
    /// Devuelve [`DomainError::InvalidPan`] si no mide entre 12 y 19 caracteres
    /// o contiene algo distinto de dígitos ASCII.
    pub fn new(value: impl Into<String>) -> Result<Self, DomainError> {
        let value = value.into();
        if !(12..=19).contains(&value.len()) || !value.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(DomainError::InvalidPan);
        }
        Ok(Self(value))
    }

    /// Devuelve el PAN tal como se almacena.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Pan {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Vencimiento sintético de una tarjeta.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CardExpiry {
    year: u16,
    month: u8,
}

impl CardExpiry {
    /// Valida año y mes de vencimiento.
    ///
    /// # Errors
    ///
    /// Devuelve [`DomainError::InvalidExpiryYear`] fuera de `2000..=2099` y
    /// [`DomainError::InvalidExpiryMonth`] fuera de `1..=12`.
    pub fn new(year: u16, month: u8) -> Result<Self, DomainError> {
        if !(2000..=2099).contains(&year) {
            return Err(DomainError::InvalidExpiryYear);
        }
        if !(1..=12).contains(&month) {
            return Err(DomainError::InvalidExpiryMonth);
        }
        Ok(Self { year, month })
    }

    /// Año de vencimiento.
    pub fn year(self) -> u16 {
        self.year
    }

    /// Mes de vencimiento.
    pub fn month(self) -> u8 {
        self.month
    }
}

macro_rules! text_enum {
    ($name:ident, $error:ident, { $($variant:ident => $text:literal),+ $(,)? }) => {
        impl $name {
            /// Devuelve el nombre canónico que se guarda en la base de datos.
            pub fn as_str(&self) -> &'static str {
                match self {
                    $(Self::$variant => $text),+
                }
            }
        }

        impl TryFrom<&str> for $name {
            type Error = DomainError;

            fn try_from(value: &str) -> Result<Self, Self::Error> {
                match value {
                    $($text => Ok(Self::$variant),)+
                    _ => Err(DomainError::$error),
                }
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str(self.as_str())
            }
        }
    };
}

/// Moneda del catálogo. De momento sólo se admite COP.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Currency {
    /// Peso colombiano, siempre en centavos enteros.
    Cop,
}

text_enum!(Currency, InvalidCurrency, {
    Cop => "COP",
});

/// Tipo de cuenta financiera.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AccountType {
    /// Cuenta de ahorros.
    Savings,
    /// Cuenta corriente.
    Checking,
    /// Línea de crédito.
    Credit,
}

text_enum!(AccountType, InvalidAccountType, {
    Savings => "SAVINGS",
    Checking => "CHECKING",
    Credit => "CREDIT",
});

/// Estado de una cuenta.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AccountStatus {
    /// La cuenta puede operar.
    Active,
    /// La cuenta está bloqueada.
    Blocked,
    /// La cuenta está cerrada.
    Closed,
}

text_enum!(AccountStatus, InvalidAccountStatus, {
    Active => "ACTIVE",
    Blocked => "BLOCKED",
    Closed => "CLOSED",
});

/// Estado de una tarjeta.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CardStatus {
    /// La tarjeta puede operar.
    Active,
    /// La tarjeta está bloqueada.
    Blocked,
    /// La tarjeta está vencida.
    Expired,
}

text_enum!(CardStatus, InvalidCardStatus, {
    Active => "ACTIVE",
    Blocked => "BLOCKED",
    Expired => "EXPIRED",
});

/// Comprueba que una referencia interna sea positiva.
pub(crate) fn positive_id(id: i64) -> Result<i64, DomainError> {
    if id > 0 {
        Ok(id)
    } else {
        Err(DomainError::InvalidReferenceId)
    }
}
