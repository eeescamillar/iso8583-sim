//! Comercio sintético.

use super::error::DomainError;
use super::types::Name;

/// Comercio ya persistido.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Merchant {
    /// Identificador interno.
    pub id: i64,
    /// Nombre normalizado.
    pub name: Name,
}

/// Datos necesarios para crear un comercio.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewMerchant {
    name: Name,
}

impl NewMerchant {
    /// Valida un comercio nuevo.
    ///
    /// # Errors
    ///
    /// Propaga los errores de [`Name::new`].
    pub fn new(name: impl Into<String>) -> Result<Self, DomainError> {
        Ok(Self {
            name: Name::new(name)?,
        })
    }

    /// Nombre normalizado.
    pub fn name(&self) -> &Name {
        &self.name
    }
}
