//! Repositorio de BINs.

use rusqlite::{OptionalExtension, params};

use crate::domain::{Bin, BinPrefix, NewBin, Pan};
use crate::infrastructure::database::{Database, DatabaseError};

/// Inserta un BIN y devuelve la fila creada.
///
/// # Errors
///
/// Devuelve [`DatabaseError::Constraint`] si el prefijo está repetido o el
/// emisor no existe.
pub fn create(db: &Database, new: NewBin) -> Result<Bin, DatabaseError> {
    let connection = db.connection();
    connection
        .execute(
            "INSERT INTO bins (prefix, issuer_id) VALUES (?1, ?2)",
            params![new.prefix().as_str(), new.issuer_id()],
        )
        .map_err(DatabaseError::from_sqlite)?;
    Ok(Bin {
        id: connection.last_insert_rowid(),
        prefix: new.prefix().clone(),
        issuer_id: new.issuer_id(),
    })
}

/// Busca un BIN por identificador.
///
/// # Errors
///
/// Devuelve [`DatabaseError`] si falla la consulta o si una fila almacenada no
/// cumple el dominio.
pub fn get(db: &Database, id: i64) -> Result<Option<Bin>, DatabaseError> {
    let connection = db.connection();
    let row = connection
        .query_row(
            "SELECT id, prefix, issuer_id FROM bins WHERE id = ?1",
            params![id],
            read_bin,
        )
        .optional()
        .map_err(DatabaseError::from_sqlite)?;

    row.map(convert_bin).transpose()
}

/// Busca un BIN por prefijo exacto.
///
/// # Errors
///
/// Devuelve [`DatabaseError`] si falla la consulta o si una fila almacenada no
/// cumple el dominio.
pub fn find_by_prefix(db: &Database, prefix: &BinPrefix) -> Result<Option<Bin>, DatabaseError> {
    let connection = db.connection();
    let row = connection
        .query_row(
            "SELECT id, prefix, issuer_id FROM bins WHERE prefix = ?1",
            params![prefix.as_str()],
            read_bin,
        )
        .optional()
        .map_err(DatabaseError::from_sqlite)?;

    row.map(convert_bin).transpose()
}

/// Busca el BIN cuyo prefijo sea el más largo que coincida con el inicio del
/// `pan`.
///
/// El `pan` ya debe estar validado como [`Pan`]; esta función no repite la
/// validación de dominio, solo lo usa como clave de búsqueda.
///
/// Esto permite resolver un PAN sintético al BIN más específico aunque existan
/// prefijos más cortos también válidos (por ejemplo, `4` y `400000`).
///
/// # Errors
///
/// Devuelve [`DatabaseError`] si falla la consulta o si una fila almacenada no
/// cumple el dominio.
pub fn find_by_prefix_longest(db: &Database, pan: &Pan) -> Result<Option<Bin>, DatabaseError> {
    let connection = db.connection();
    let row = connection
        .query_row(
            "SELECT id, prefix, issuer_id FROM bins
             WHERE ?1 LIKE prefix || '%'
             ORDER BY length(prefix) DESC
             LIMIT 1",
            params![pan.as_str()],
            read_bin,
        )
        .optional()
        .map_err(DatabaseError::from_sqlite)?;

    row.map(convert_bin).transpose()
}

/// Lista los BINs ordenados por identificador.
///
/// # Errors
///
/// Devuelve [`DatabaseError`] si falla la consulta o si una fila almacenada no
/// cumple el dominio.
pub fn list(db: &Database) -> Result<Vec<Bin>, DatabaseError> {
    let connection = db.connection();
    let mut statement = connection
        .prepare("SELECT id, prefix, issuer_id FROM bins ORDER BY id")
        .map_err(DatabaseError::from_sqlite)?;
    let rows = statement
        .query_map([], read_bin)
        .map_err(DatabaseError::from_sqlite)?;

    let mut bins = Vec::new();
    for row in rows {
        bins.push(convert_bin(row.map_err(DatabaseError::from_sqlite)?)?);
    }
    Ok(bins)
}

fn read_bin(row: &rusqlite::Row<'_>) -> rusqlite::Result<(i64, String, i64)> {
    Ok((row.get(0)?, row.get(1)?, row.get(2)?))
}

fn convert_bin(raw: (i64, String, i64)) -> Result<Bin, DatabaseError> {
    Ok(Bin {
        id: raw.0,
        prefix: BinPrefix::new(raw.1)?,
        issuer_id: raw.2,
    })
}
