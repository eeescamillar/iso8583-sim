//! Terminal sintética asociada a un comercio.

use super::error::DomainError;
use super::types::{TerminalId41, positive_id};

/// Terminal ya persistida.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Terminal {
    /// Identificador interno.
    pub id: i64,
    /// Identidad P-41 normalizada.
    pub terminal_id: TerminalId41,
    /// Comercio propietario.
    pub merchant_id: i64,
}

/// Datos necesarios para crear una terminal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewTerminal {
    terminal_id: TerminalId41,
    merchant_id: i64,
}

impl NewTerminal {
    /// Valida una terminal nueva.
    ///
    /// # Errors
    ///
    /// Propaga los errores de [`TerminalId41::new`] y rechaza un comercio que no
    /// sea un identificador positivo.
    pub fn new(terminal_id: impl Into<String>, merchant_id: i64) -> Result<Self, DomainError> {
        Ok(Self {
            terminal_id: TerminalId41::new(terminal_id)?,
            merchant_id: positive_id(merchant_id)?,
        })
    }

    /// Identidad P-41 validada.
    pub fn terminal_id(&self) -> &TerminalId41 {
        &self.terminal_id
    }

    /// Comercio propietario.
    pub fn merchant_id(&self) -> i64 {
        self.merchant_id
    }
}
