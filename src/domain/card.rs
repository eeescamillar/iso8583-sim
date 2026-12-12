//! Tarjeta sintética asociada a un BIN y a una cuenta.

use super::error::DomainError;
use super::types::{CardExpiry, CardStatus, Pan, positive_id};

/// Tarjeta ya persistida.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Card {
    /// Identificador interno.
    pub id: i64,
    /// PAN sintético completo.
    pub pan: Pan,
    /// BIN asociado.
    pub bin_id: i64,
    /// Cuenta asociada.
    pub account_id: i64,
    /// Estado.
    pub status: CardStatus,
    /// Vencimiento.
    pub expiry: CardExpiry,
}

/// Datos necesarios para crear una tarjeta.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewCard {
    pan: Pan,
    bin_id: i64,
    account_id: i64,
    status: CardStatus,
    expiry: CardExpiry,
}

impl NewCard {
    /// Valida una tarjeta nueva.
    ///
    /// # Errors
    ///
    /// Propaga los errores de [`Pan::new`] y rechaza referencias que no sean
    /// identificadores positivos.
    pub fn new(
        pan: impl Into<String>,
        bin_id: i64,
        account_id: i64,
        status: CardStatus,
        expiry: CardExpiry,
    ) -> Result<Self, DomainError> {
        Ok(Self {
            pan: Pan::new(pan)?,
            bin_id: positive_id(bin_id)?,
            account_id: positive_id(account_id)?,
            status,
            expiry,
        })
    }

    /// PAN validado.
    pub fn pan(&self) -> &Pan {
        &self.pan
    }

    /// BIN asociado.
    pub fn bin_id(&self) -> i64 {
        self.bin_id
    }

    /// Cuenta asociada.
    pub fn account_id(&self) -> i64 {
        self.account_id
    }

    /// Estado.
    pub fn status(&self) -> CardStatus {
        self.status
    }

    /// Vencimiento.
    pub fn expiry(&self) -> CardExpiry {
        self.expiry
    }
}
