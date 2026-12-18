//! Modelo financiero mínimo del simulador.
//!
//! El dominio no conoce SQLite ni el wire ISO 8583. Sólo describe emisores,
//! BINs, comercios, terminales, cuentas y tarjetas con invariantes pequeñas y
//! verificables. Los importes siempre son centavos enteros; de momento la única
//! moneda es COP.
//!
//! Las tarjetas, cuentas, PAN y comercios son sintéticos. Este catálogo no está
//! pensado para datos reales ni para operar con dinero real.

pub mod account;
pub mod bin;
pub mod card;
pub mod error;
pub mod issuer;
pub mod merchant;
pub mod purchase;
pub mod terminal;
pub mod types;

pub use account::{Account, NewAccount};
pub use bin::{Bin, NewBin};
pub use card::{Card, NewCard};
pub use error::DomainError;
pub use issuer::{Issuer, NewIssuer};
pub use merchant::{Merchant, NewMerchant};
pub use purchase::{
    DeclineReason, LedgerError, PurchaseLedger, PurchaseOutcome, PurchaseRequest, UnixSeconds,
};
pub use terminal::{NewTerminal, Terminal};
pub use types::{
    AccountStatus, AccountType, BinPrefix, CardExpiry, CardStatus, Currency, Name, Pan,
    TerminalId41,
};

#[cfg(test)]
mod tests;
