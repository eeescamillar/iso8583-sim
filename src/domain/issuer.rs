//! Emisor sintético de tarjetas.

use super::error::DomainError;
use super::types::Name;

/// Emisor ya persistido.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Issuer {
    /// Identificador interno.
    pub id: i64,
    /// Nombre normalizado.
    pub name: Name,
}

/// Datos necesarios para crear un emisor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewIssuer {
    name: Name,
}

impl NewIssuer {
    /// Valida un emisor nuevo.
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
