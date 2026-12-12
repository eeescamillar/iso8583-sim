//! BIN sintético asociado a un emisor.

use super::error::DomainError;
use super::types::{BinPrefix, positive_id};

/// BIN ya persistido.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bin {
    /// Identificador interno.
    pub id: i64,
    /// Prefijo sintético, conservando ceros iniciales.
    pub prefix: BinPrefix,
    /// Emisor propietario.
    pub issuer_id: i64,
}

/// Datos necesarios para crear un BIN.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewBin {
    prefix: BinPrefix,
    issuer_id: i64,
}

impl NewBin {
    /// Valida un BIN nuevo.
    ///
    /// # Errors
    ///
    /// Propaga los errores de [`BinPrefix::new`] y rechaza un emisor que no sea
    /// un identificador positivo.
    pub fn new(prefix: impl Into<String>, issuer_id: i64) -> Result<Self, DomainError> {
        Ok(Self {
            prefix: BinPrefix::new(prefix)?,
            issuer_id: positive_id(issuer_id)?,
        })
    }

    /// Prefijo validado.
    pub fn prefix(&self) -> &BinPrefix {
        &self.prefix
    }

    /// Emisor propietario.
    pub fn issuer_id(&self) -> i64 {
        self.issuer_id
    }
}
