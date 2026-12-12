//! Cuenta financiera sintética en centavos.

use super::error::DomainError;
use super::types::{AccountStatus, AccountType, Currency};

/// Cuenta ya persistida.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    /// Identificador interno.
    pub id: i64,
    /// Tipo de cuenta.
    pub account_type: AccountType,
    /// Moneda.
    pub currency: Currency,
    /// Estado.
    pub status: AccountStatus,
    /// Saldo contable en centavos.
    pub balance_cents: i64,
    /// Saldo disponible en centavos.
    pub available_cents: i64,
    /// Límite en centavos; sólo existe en cuentas de crédito.
    pub credit_limit_cents: Option<i64>,
}

/// Datos necesarios para crear una cuenta.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewAccount {
    account_type: AccountType,
    currency: Currency,
    status: AccountStatus,
    balance_cents: i64,
    available_cents: i64,
    credit_limit_cents: Option<i64>,
}

impl NewAccount {
    /// Valida una cuenta nueva.
    ///
    /// # Errors
    ///
    /// Devuelve [`DomainError::NegativeBalance`] si algún saldo es negativo,
    /// [`DomainError::NegativeCreditLimit`] si el límite es negativo,
    /// [`DomainError::MissingCreditLimit`] si es de crédito y no trae límite, y
    /// [`DomainError::UnexpectedCreditLimit`] si no es de crédito y lo trae.
    pub fn new(
        account_type: AccountType,
        currency: Currency,
        status: AccountStatus,
        balance_cents: i64,
        available_cents: i64,
        credit_limit_cents: Option<i64>,
    ) -> Result<Self, DomainError> {
        if balance_cents < 0 || available_cents < 0 {
            return Err(DomainError::NegativeBalance);
        }

        match (account_type, credit_limit_cents) {
            (AccountType::Credit, None) => return Err(DomainError::MissingCreditLimit),
            (AccountType::Credit, Some(limit)) if limit < 0 => {
                return Err(DomainError::NegativeCreditLimit);
            }
            (AccountType::Savings | AccountType::Checking, Some(_)) => {
                return Err(DomainError::UnexpectedCreditLimit);
            }
            _ => {}
        }

        Ok(Self {
            account_type,
            currency,
            status,
            balance_cents,
            available_cents,
            credit_limit_cents,
        })
    }

    /// Tipo de cuenta.
    pub fn account_type(&self) -> AccountType {
        self.account_type
    }

    /// Moneda.
    pub fn currency(&self) -> Currency {
        self.currency
    }

    /// Estado.
    pub fn status(&self) -> AccountStatus {
        self.status
    }

    /// Saldo contable en centavos.
    pub fn balance_cents(&self) -> i64 {
        self.balance_cents
    }

    /// Saldo disponible en centavos.
    pub fn available_cents(&self) -> i64 {
        self.available_cents
    }

    /// Límite de crédito en centavos.
    pub fn credit_limit_cents(&self) -> Option<i64> {
        self.credit_limit_cents
    }
}
