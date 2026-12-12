//! Repositorio de cuentas.

use rusqlite::{OptionalExtension, params};

use crate::domain::{Account, AccountStatus, AccountType, Currency, NewAccount};
use crate::infrastructure::database::{Database, DatabaseError};

type AccountRow = (i64, String, String, String, i64, i64, Option<i64>);

/// Inserta una cuenta y devuelve la fila creada.
///
/// # Errors
///
/// Devuelve [`DatabaseError::Constraint`] si los `CHECK` de tipo, moneda,
/// saldos o límite rechazan la fila.
pub fn create(db: &Database, new: NewAccount) -> Result<Account, DatabaseError> {
    let connection = db.connection();
    connection
        .execute(
            "INSERT INTO accounts (
                account_type, currency, status, balance_cents, available_cents, credit_limit_cents
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                new.account_type().as_str(),
                new.currency().as_str(),
                new.status().as_str(),
                new.balance_cents(),
                new.available_cents(),
                new.credit_limit_cents(),
            ],
        )
        .map_err(DatabaseError::from_sqlite)?;
    Ok(Account {
        id: connection.last_insert_rowid(),
        account_type: new.account_type(),
        currency: new.currency(),
        status: new.status(),
        balance_cents: new.balance_cents(),
        available_cents: new.available_cents(),
        credit_limit_cents: new.credit_limit_cents(),
    })
}

/// Busca una cuenta por identificador.
///
/// # Errors
///
/// Devuelve [`DatabaseError`] si falla la consulta o si una fila almacenada no
/// cumple el dominio.
pub fn get(db: &Database, id: i64) -> Result<Option<Account>, DatabaseError> {
    let connection = db.connection();
    let row = connection
        .query_row(
            "SELECT
                id, account_type, currency, status, balance_cents, available_cents,
                credit_limit_cents
             FROM accounts WHERE id = ?1",
            params![id],
            read_account,
        )
        .optional()
        .map_err(DatabaseError::from_sqlite)?;

    row.map(convert_account).transpose()
}

/// Lista las cuentas ordenadas por identificador.
///
/// # Errors
///
/// Devuelve [`DatabaseError`] si falla la consulta o si una fila almacenada no
/// cumple el dominio.
pub fn list(db: &Database) -> Result<Vec<Account>, DatabaseError> {
    let connection = db.connection();
    let mut statement = connection
        .prepare(
            "SELECT
                id, account_type, currency, status, balance_cents, available_cents,
                credit_limit_cents
             FROM accounts ORDER BY id",
        )
        .map_err(DatabaseError::from_sqlite)?;
    let rows = statement
        .query_map([], read_account)
        .map_err(DatabaseError::from_sqlite)?;

    let mut accounts = Vec::new();
    for row in rows {
        accounts.push(convert_account(row.map_err(DatabaseError::from_sqlite)?)?);
    }
    Ok(accounts)
}

fn read_account(row: &rusqlite::Row<'_>) -> rusqlite::Result<AccountRow> {
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
        row.get(5)?,
        row.get(6)?,
    ))
}

fn convert_account(raw: AccountRow) -> Result<Account, DatabaseError> {
    Ok(Account {
        id: raw.0,
        account_type: AccountType::try_from(raw.1.as_str())?,
        currency: Currency::try_from(raw.2.as_str())?,
        status: AccountStatus::try_from(raw.3.as_str())?,
        balance_cents: raw.4,
        available_cents: raw.5,
        credit_limit_cents: raw.6,
    })
}
