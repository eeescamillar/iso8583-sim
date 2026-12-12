//! Repositorio de tarjetas.

use rusqlite::{OptionalExtension, params};

use crate::domain::{Card, CardExpiry, CardStatus, NewCard, Pan};
use crate::infrastructure::database::{Database, DatabaseError};

type CardRow = (i64, String, i64, i64, String, i64, i64);

/// Inserta una tarjeta y devuelve la fila creada.
///
/// Exige que el PAN empiece por el prefijo del BIN asociado. Las referencias
/// deben existir; las claves foráneas lo comprueban.
///
/// # Errors
///
/// Devuelve [`DatabaseError::NotFound`] si el BIN no existe,
/// [`DatabaseError::PanBinMismatch`] si el PAN no corresponde al prefijo y
/// [`DatabaseError::Constraint`] si el PAN está repetido, la cuenta no existe o
/// algún `CHECK` rechaza la fila.
pub fn create(db: &Database, new: NewCard) -> Result<Card, DatabaseError> {
    let connection = db.connection();
    let prefix: Option<String> = connection
        .query_row(
            "SELECT prefix FROM bins WHERE id = ?1",
            params![new.bin_id()],
            |row| row.get(0),
        )
        .optional()
        .map_err(DatabaseError::from_sqlite)?;

    let Some(prefix) = prefix else {
        return Err(DatabaseError::not_found("BIN", new.bin_id()));
    };
    if !new.pan().as_str().starts_with(&prefix) {
        return Err(DatabaseError::PanBinMismatch);
    }

    connection
        .execute(
            "INSERT INTO cards (pan, bin_id, account_id, status, expiry_year, expiry_month)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                new.pan().as_str(),
                new.bin_id(),
                new.account_id(),
                new.status().as_str(),
                new.expiry().year(),
                new.expiry().month(),
            ],
        )
        .map_err(DatabaseError::from_sqlite)?;

    Ok(Card {
        id: connection.last_insert_rowid(),
        pan: new.pan().clone(),
        bin_id: new.bin_id(),
        account_id: new.account_id(),
        status: new.status(),
        expiry: new.expiry(),
    })
}

/// Busca una tarjeta por identificador interno.
///
/// # Errors
///
/// Devuelve [`DatabaseError`] si falla la consulta o si una fila almacenada no
/// cumple el dominio.
pub fn get(db: &Database, id: i64) -> Result<Option<Card>, DatabaseError> {
    let connection = db.connection();
    let row = connection
        .query_row(
            "SELECT id, pan, bin_id, account_id, status, expiry_year, expiry_month
             FROM cards WHERE id = ?1",
            params![id],
            read_card,
        )
        .optional()
        .map_err(DatabaseError::from_sqlite)?;

    row.map(convert_card).transpose()
}

/// Busca una tarjeta por PAN completo.
///
/// # Errors
///
/// Devuelve [`DatabaseError`] si falla la consulta o si una fila almacenada no
/// cumple el dominio.
pub fn find_by_pan(db: &Database, pan: &Pan) -> Result<Option<Card>, DatabaseError> {
    let connection = db.connection();
    let row = connection
        .query_row(
            "SELECT id, pan, bin_id, account_id, status, expiry_year, expiry_month
             FROM cards WHERE pan = ?1",
            params![pan.as_str()],
            read_card,
        )
        .optional()
        .map_err(DatabaseError::from_sqlite)?;

    row.map(convert_card).transpose()
}

/// Lista las tarjetas ordenadas por identificador.
///
/// # Errors
///
/// Devuelve [`DatabaseError`] si falla la consulta o si una fila almacenada no
/// cumple el dominio.
pub fn list(db: &Database) -> Result<Vec<Card>, DatabaseError> {
    let connection = db.connection();
    let mut statement = connection
        .prepare(
            "SELECT id, pan, bin_id, account_id, status, expiry_year, expiry_month
             FROM cards ORDER BY id",
        )
        .map_err(DatabaseError::from_sqlite)?;
    let rows = statement
        .query_map([], read_card)
        .map_err(DatabaseError::from_sqlite)?;

    let mut cards = Vec::new();
    for row in rows {
        cards.push(convert_card(row.map_err(DatabaseError::from_sqlite)?)?);
    }
    Ok(cards)
}

fn read_card(row: &rusqlite::Row<'_>) -> rusqlite::Result<CardRow> {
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

fn convert_card(raw: CardRow) -> Result<Card, DatabaseError> {
    let year = u16::try_from(raw.5).map_err(|_| crate::domain::DomainError::InvalidExpiryYear)?;
    let month = u8::try_from(raw.6).map_err(|_| crate::domain::DomainError::InvalidExpiryMonth)?;

    Ok(Card {
        id: raw.0,
        pan: Pan::new(raw.1)?,
        bin_id: raw.2,
        account_id: raw.3,
        status: CardStatus::try_from(raw.4.as_str())?,
        expiry: CardExpiry::new(year, month)?,
    })
}
