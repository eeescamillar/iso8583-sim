//! Repositorio de terminales.

use rusqlite::{OptionalExtension, params};

use crate::domain::{NewTerminal, Terminal, TerminalId41};
use crate::infrastructure::database::{Database, DatabaseError};

/// Inserta una terminal y devuelve la fila creada.
///
/// # Errors
///
/// Devuelve [`DatabaseError::Constraint`] si el P-41 está repetido o el
/// comercio no existe.
pub fn create(db: &Database, new: NewTerminal) -> Result<Terminal, DatabaseError> {
    let connection = db.connection();
    connection
        .execute(
            "INSERT INTO terminals (terminal_id_41, merchant_id) VALUES (?1, ?2)",
            params![new.terminal_id().as_str(), new.merchant_id()],
        )
        .map_err(DatabaseError::from_sqlite)?;
    Ok(Terminal {
        id: connection.last_insert_rowid(),
        terminal_id: new.terminal_id().clone(),
        merchant_id: new.merchant_id(),
    })
}

/// Busca una terminal por identificador interno.
///
/// # Errors
///
/// Devuelve [`DatabaseError`] si falla la consulta o si una fila almacenada no
/// cumple el dominio.
pub fn get(db: &Database, id: i64) -> Result<Option<Terminal>, DatabaseError> {
    let connection = db.connection();
    let row = connection
        .query_row(
            "SELECT id, terminal_id_41, merchant_id FROM terminals WHERE id = ?1",
            params![id],
            read_terminal,
        )
        .optional()
        .map_err(DatabaseError::from_sqlite)?;

    row.map(convert_terminal).transpose()
}

/// Busca una terminal por su identidad P-41 exacta.
///
/// # Errors
///
/// Devuelve [`DatabaseError`] si falla la consulta o si una fila almacenada no
/// cumple el dominio.
pub fn find_by_terminal_id(
    db: &Database,
    terminal_id: &TerminalId41,
) -> Result<Option<Terminal>, DatabaseError> {
    let connection = db.connection();
    let row = connection
        .query_row(
            "SELECT id, terminal_id_41, merchant_id FROM terminals WHERE terminal_id_41 = ?1",
            params![terminal_id.as_str()],
            read_terminal,
        )
        .optional()
        .map_err(DatabaseError::from_sqlite)?;

    row.map(convert_terminal).transpose()
}

/// Lista las terminales ordenadas por identificador.
///
/// # Errors
///
/// Devuelve [`DatabaseError`] si falla la consulta o si una fila almacenada no
/// cumple el dominio.
pub fn list(db: &Database) -> Result<Vec<Terminal>, DatabaseError> {
    let connection = db.connection();
    let mut statement = connection
        .prepare("SELECT id, terminal_id_41, merchant_id FROM terminals ORDER BY id")
        .map_err(DatabaseError::from_sqlite)?;
    let rows = statement
        .query_map([], read_terminal)
        .map_err(DatabaseError::from_sqlite)?;

    let mut terminals = Vec::new();
    for row in rows {
        terminals.push(convert_terminal(row.map_err(DatabaseError::from_sqlite)?)?);
    }
    Ok(terminals)
}

fn read_terminal(row: &rusqlite::Row<'_>) -> rusqlite::Result<(i64, String, i64)> {
    Ok((row.get(0)?, row.get(1)?, row.get(2)?))
}

fn convert_terminal(raw: (i64, String, i64)) -> Result<Terminal, DatabaseError> {
    Ok(Terminal {
        id: raw.0,
        terminal_id: TerminalId41::new(raw.1)?,
        merchant_id: raw.2,
    })
}
