//! Migraciones versionadas del catálogo.
//!
//! El SQL vive en archivos dentro de `migrations/`. Cada versión se aplica en
//! su propia transacción y se registra en `schema_migrations` junto con un
//! checksum del SQL, de modo que aplicar una versión ya registrada verifica
//! que el archivo no haya sido modificado.
//! Repetir `apply` no vuelve a ejecutar una versión ya aplicada.

use rusqlite::{Connection, params};

use crate::infrastructure::database::connection::DatabaseError;

/// FNV-1a de 32 bits sobre los bytes del SQL de la migración.
///
/// No es criptográfico: sirve solo para detectar cambios accidentales o
/// maliciosos en el archivo de migración ya registrado.
pub(crate) fn sql_checksum(sql: &str) -> u32 {
    let mut hash: u32 = 0x811c_9dc5;
    for byte in sql.bytes() {
        hash ^= byte as u32;
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}

struct Migration {
    version: i64,
    name: &'static str,
    sql: &'static str,
}

const MIGRATIONS: &[Migration] = &[Migration {
    version: 1,
    name: "catalogo financiero inicial",
    sql: include_str!("migrations/0001_catalog.sql"),
}];

/// Crea la tabla de control y aplica las versiones pendientes.
///
/// Si una versión ya está registrada, se compara su checksum almacenado con el
/// del archivo actual; si difieren, se devuelve
/// [`DatabaseError::MigrationMismatch`] para no aplicar en silencio una
/// migración alterada.
///
/// # Errors
///
/// Devuelve un error de base de datos si falla la tabla de control, una
/// migración o si el checksum de una versión ya aplicada no coincide.
pub(super) fn apply(connection: &mut Connection) -> Result<(), DatabaseError> {
    connection
        .execute_batch(
            "CREATE TABLE IF NOT EXISTS schema_migrations (
                version INTEGER PRIMARY KEY,
                name TEXT NOT NULL,
                sql_checksum TEXT NOT NULL,
                applied_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );",
        )
        .map_err(DatabaseError::from_sqlite)?;

    let current: i64 = connection
        .query_row(
            "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
            [],
            |row| row.get(0),
        )
        .map_err(DatabaseError::from_sqlite)?;

    for migration in MIGRATIONS
        .iter()
        .filter(|migration| migration.version > current)
    {
        let checksum = format!("{:08x}", sql_checksum(migration.sql));
        let transaction = connection
            .transaction()
            .map_err(DatabaseError::from_sqlite)?;
        transaction
            .execute_batch(migration.sql)
            .map_err(DatabaseError::from_sqlite)?;
        transaction
            .execute(
                "INSERT INTO schema_migrations (version, name, sql_checksum) VALUES (?1, ?2, ?3)",
                params![migration.version, migration.name, checksum],
            )
            .map_err(DatabaseError::from_sqlite)?;
        transaction.commit().map_err(DatabaseError::from_sqlite)?;
    }

    // Verificar que ninguna versión ya aplicada haya sido modificada.
    let mut statement = connection
        .prepare("SELECT version, name, sql_checksum FROM schema_migrations ORDER BY version")
        .map_err(DatabaseError::from_sqlite)?;
    let rows = statement
        .query_map([], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
            ))
        })
        .map_err(DatabaseError::from_sqlite)?;

    for row in rows {
        let (version, _name, stored_checksum) = row.map_err(DatabaseError::from_sqlite)?;
        let migration = MIGRATIONS
            .iter()
            .find(|m| m.version == version)
            .ok_or_else(|| DatabaseError::MigrationMismatch {
                version,
                message: "no se encuentra la definición de la migración".into(),
            })?;
        let current_checksum = format!("{:08x}", sql_checksum(migration.sql));
        if current_checksum != stored_checksum {
            return Err(DatabaseError::MigrationMismatch {
                version,
                message: "sql_checksum mismatch: el archivo de migración fue modificado".into(),
            });
        }
    }

    Ok(())
}
