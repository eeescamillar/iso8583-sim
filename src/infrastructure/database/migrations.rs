//! Migraciones versionadas del catálogo.
//!
//! El SQL vive en archivos dentro de `migrations/`. Cada versión se aplica en
//! su propia transacción y se registra en `schema_migrations` junto con un
//! checksum del SQL, de modo que aplicar una versión ya registrada verifica
//! que el archivo no haya sido modificado.
//! Repetir `apply` no vuelve a ejecutar una versión ya aplicada.
//! Si la tabla de control ya existía sin la columna `sql_checksum` (formato
//! previo), se agrega la columna y se completan los checksums de las versiones
//! ya registradas.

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

const MIGRATIONS: &[Migration] = &[
    Migration {
        version: 1,
        name: "catalogo financiero inicial",
        sql: include_str!("migrations/0001_catalog.sql"),
    },
    Migration {
        version: 2,
        name: "autorizaciones de compra y reservas",
        sql: include_str!("migrations/0002_authorizations.sql"),
    },
    Migration {
        version: 3,
        name: "razones tipadas de declinación de compra",
        sql: include_str!("migrations/0003_purchase_decline_reasons.sql"),
    },
    Migration {
        version: 4,
        name: "índices adicionales de autorización de compra",
        sql: include_str!("migrations/0004_purchase_indexes.sql"),
    },
];

/// Devuelve `true` si la tabla `schema_migrations` ya tiene la columna
/// `sql_checksum`.
fn has_sql_checksum_column(connection: &mut Connection) -> rusqlite::Result<bool> {
    let mut statement = connection.prepare("PRAGMA table_info(schema_migrations)")?;
    let rows = statement.query_map([], |row| row.get::<_, String>(1))?;
    for row in rows {
        if row? == "sql_checksum" {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Asegura que la tabla de control exista y tenga la columna `sql_checksum`.
///
/// Si la tabla fue creada en un formato previo sin esa columna, se agrega con
/// `ALTER TABLE ... ADD COLUMN`.
fn ensure_schema_migrations_table(connection: &mut Connection) -> rusqlite::Result<()> {
    connection.execute_batch(
        "CREATE TABLE IF NOT EXISTS schema_migrations (
            version INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            sql_checksum TEXT NOT NULL,
            applied_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        );",
    )?;

    if !has_sql_checksum_column(connection)? {
        connection.execute_batch("ALTER TABLE schema_migrations ADD COLUMN sql_checksum TEXT;")?;
    }

    Ok(())
}

/// Completa los checksums nulos o vacíos de las versiones ya registradas.
fn backfill_sql_checksums(connection: &mut Connection) -> Result<(), DatabaseError> {
    let mut statement = connection
        .prepare(
            "SELECT version FROM schema_migrations WHERE sql_checksum IS NULL OR sql_checksum = ''",
        )
        .map_err(DatabaseError::from_sqlite)?;
    let rows = statement
        .query_map([], |row| row.get::<_, i64>(0))
        .map_err(DatabaseError::from_sqlite)?;

    let mut pending = Vec::new();
    for row in rows {
        pending.push(row.map_err(DatabaseError::from_sqlite)?);
    }

    for version in pending {
        let migration = MIGRATIONS
            .iter()
            .find(|m| m.version == version)
            .ok_or_else(|| DatabaseError::MigrationMismatch {
                version,
                message: "no se encuentra la definición de la migración".into(),
            })?;
        let checksum = format!("{:08x}", sql_checksum(migration.sql));
        connection
            .execute(
                "UPDATE schema_migrations SET sql_checksum = ?1 WHERE version = ?2",
                params![checksum, version],
            )
            .map_err(DatabaseError::from_sqlite)?;
    }

    Ok(())
}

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
    ensure_schema_migrations_table(connection).map_err(DatabaseError::from_sqlite)?;
    backfill_sql_checksums(connection)?;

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
