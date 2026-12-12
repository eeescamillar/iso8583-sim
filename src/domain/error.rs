//! Errores de validación del catálogo financiero.
//!
//! El dominio no conoce SQLite: estos errores describen datos inválidos y la
//! capa de base de datos los envuelve en su propio error.

use thiserror::Error;

/// Motivo por el que un dato del dominio financiero no es válido.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum DomainError {
    /// Un nombre obligatorio quedó vacío después de recortar espacios.
    #[error("el nombre no puede estar vacío")]
    EmptyName,
    /// El prefijo BIN no es una cadena de entre 1 y 8 dígitos.
    #[error("el prefijo BIN debe tener entre 1 y 8 dígitos")]
    InvalidBinPrefix,
    /// El identificador P-41 no cumple el contrato del switch.
    #[error("el identificador de terminal P-41 no es válido")]
    InvalidTerminalId,
    /// El PAN sintético no tiene entre 12 y 19 dígitos.
    #[error("el PAN sintético debe tener entre 12 y 19 dígitos")]
    InvalidPan,
    /// El tipo de cuenta no es SAVINGS, CHECKING ni CREDIT.
    #[error("el tipo de cuenta no es válido")]
    InvalidAccountType,
    /// La moneda no está soportada por el simulador.
    #[error("la moneda no es válida")]
    InvalidCurrency,
    /// El estado de cuenta no es ACTIVE, BLOCKED ni CLOSED.
    #[error("el estado de cuenta no es válido")]
    InvalidAccountStatus,
    /// El estado de tarjeta no es ACTIVE, BLOCKED ni EXPIRED.
    #[error("el estado de tarjeta no es válido")]
    InvalidCardStatus,
    /// Un balance llegó como un entero negativo.
    #[error("los balances deben ser enteros no negativos")]
    NegativeBalance,
    /// El límite de crédito llegó como un entero negativo.
    #[error("el límite de crédito debe ser un entero no negativo")]
    NegativeCreditLimit,
    /// Una cuenta de crédito no trae límite.
    #[error("una cuenta de crédito requiere un límite no negativo")]
    MissingCreditLimit,
    /// Una cuenta que no es de crédito trae límite.
    #[error("solo las cuentas de crédito pueden tener límite")]
    UnexpectedCreditLimit,
    /// El año de vencimiento quedó fuera del rango simulado.
    #[error("el año de vencimiento debe estar entre 2000 y 2099")]
    InvalidExpiryYear,
    /// El mes de vencimiento no es 1..=12.
    #[error("el mes de vencimiento debe estar entre 1 y 12")]
    InvalidExpiryMonth,
    /// Una referencia interna no es un identificador positivo.
    #[error("la referencia interna debe ser un identificador positivo")]
    InvalidReferenceId,
}
