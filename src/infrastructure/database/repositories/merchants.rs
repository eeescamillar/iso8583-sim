//! Repositorio de comercios.

use rusqlite::{OptionalExtension, params};

use crate::domain::{Merchant, Name, NewMerchant};
use crate::infrastructure::database::{Database, DatabaseError};

/// Inserta un comercio y devuelve la fila creada.
///
/// # Errors
///
/// Devuelve [`DatabaseError::Constraint`] si el nombre ya existe.
pub fn create(db: &Database, new: NewMerchant) -> Result<Merchant, DatabaseError> {
    let connection = db.connection();
    connection
        .execute(
            "INSERT INTO merchants (name) VALUES (?1)",
            params![new.name().as_str()],
        )
        .map_err(DatabaseError::from_sqlite)?;
    Ok(Merchant {
        id: connection.last_insert_rowid(),
        name: new.name().clone(),
    })
}

/// Busca un comercio por identificador.
///
/// # Errors
///
/// Devuelve [`DatabaseError`] si falla la consulta o si una fila almacenada no
/// cumple el dominio.
pub fn get(db: &Database, id: i64) -> Result<Option<Merchant>, DatabaseError> {
    let connection = db.connection();
    let row = connection
        .query_row(
            "SELECT id, name FROM merchants WHERE id = ?1",
            params![id],
            |row| Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?)),
        )
        .optional()
        .map_err(DatabaseError::from_sqlite)?;

    row.map(|(id, name)| {
        Ok(Merchant {
            id,
            name: Name::new(name)?,
        })
    })
    .transpose()
}

/// Lista los comercios ordenados por identificador.
///
/// # Errors
///
/// Devuelve [`DatabaseError`] si falla la consulta o si una fila almacenada no
/// cumple el dominio.
pub fn list(db: &Database) -> Result<Vec<Merchant>, DatabaseError> {
    let connection = db.connection();
    let mut statement = connection
        .prepare("SELECT id, name FROM merchants ORDER BY id")
        .map_err(DatabaseError::from_sqlite)?;
    let rows = statement
        .query_map([], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
        })
        .map_err(DatabaseError::from_sqlite)?;

    let mut merchants = Vec::new();
    for row in rows {
        let (id, name) = row.map_err(DatabaseError::from_sqlite)?;
        merchants.push(Merchant {
            id,
            name: Name::new(name)?,
        });
    }
    Ok(merchants)
}
