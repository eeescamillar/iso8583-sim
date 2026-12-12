//! Conexión SQLite compartida por los repositorios.

use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use rusqlite::{Connection, ErrorCode};
use thiserror::Error;

use crate::domain::DomainError;

use super::migrations;

/// Tiempo máximo que SQLite espera si otra conexión mantiene el bloqueo.
const BUSY_TIMEOUT: Duration = Duration::from_secs(5);

/// Error de la capa de base de datos.
#[derive(Debug, Error)]
pub enum DatabaseError {
    /// Error nativo de SQLite.
    #[error("error de SQLite: {0}")]
    Sqlite(#[from] rusqlite::Error),
    /// Una restricción de la base de datos rechazó la operación.
    #[error("restricción de la base de datos: {0}")]
    Constraint(String),
    /// Un dato no cumple las reglas del dominio.
    #[error("dato de dominio inválido: {0}")]
    Domain(#[from] DomainError),
    /// El PAN no empieza por el prefijo del BIN asociado.
    #[error("el PAN no empieza por el prefijo del BIN indicado")]
    PanBinMismatch,
    /// Un archivo de migración ya aplicado fue modificado después de aplicarse.
    #[error("la migración {version} fue alterada: {message}")]
    MigrationMismatch {
        /// Versión de la migración.
        version: i64,
        /// Motivo del desajuste.
        message: String,
    },
    /// Se pidió una entidad que no existe.
    #[error("no existe {entity} con clave {key}")]
    NotFound {
        /// Nombre de la entidad.
        entity: &'static str,
        /// Clave buscada.
        key: String,
    },
}

impl DatabaseError {
    /// Separa una violación de restricción del resto de errores de SQLite.
    pub(crate) fn from_sqlite(error: rusqlite::Error) -> Self {
        match &error {
            rusqlite::Error::SqliteFailure(code, _)
                if code.code == ErrorCode::ConstraintViolation =>
            {
                Self::Constraint(error.to_string())
            }
            _ => Self::Sqlite(error),
        }
    }

    /// Construye un error de referencia inexistente.
    pub(crate) fn not_found(entity: &'static str, key: impl ToString) -> Self {
        Self::NotFound {
            entity,
            key: key.to_string(),
        }
    }
}

/// Catálogo financiero sobre una única conexión SQLite.
///
/// La conexión vive detrás de un `Mutex` propio, separado del mutex que el
/// switch usa para su estado administrativo. Los repositorios son la única ruta
/// pública al SQL; la conexión cruda queda dentro de esta capa.
pub struct Database {
    connection: Mutex<Connection>,
}

impl Database {
    /// Abre o crea una base en `path` y aplica las migraciones pendientes.
    ///
    /// Activa claves foráneas, `busy_timeout` y WAL. En una base en memoria WAL
    /// no aplica; SQLite mantiene su modo `memory`.
    ///
    /// # Errors
    ///
    /// Devuelve [`DatabaseError`] si la ruta no se puede abrir, si SQLite
    /// rechaza la configuración o si falla una migración.
    pub fn open(path: impl AsRef<std::path::Path>) -> Result<Self, DatabaseError> {
        let connection = Connection::open(path)?;
        Self::from_connection(connection)
    }

    /// Abre una base vacía en memoria y aplica las migraciones.
    ///
    /// # Errors
    ///
    /// Devuelve [`DatabaseError`] si SQLite no puede configurarse o si falla una
    /// migración.
    pub fn open_in_memory() -> Result<Self, DatabaseError> {
        let connection = Connection::open_in_memory()?;
        Self::from_connection(connection)
    }

    fn from_connection(connection: Connection) -> Result<Self, DatabaseError> {
        configure(&connection)?;
        let database = Self {
            connection: Mutex::new(connection),
        };
        database.migrate()?;
        Ok(database)
    }

    /// Aplica las migraciones pendientes.
    ///
    /// Es seguro repetirla: una versión ya registrada en `schema_migrations` no
    /// se vuelve a ejecutar.
    ///
    /// # Errors
    ///
    /// Devuelve [`DatabaseError`] si falla una migración o su registro.
    pub fn migrate(&self) -> Result<(), DatabaseError> {
        let mut connection = self.connection();
        migrations::apply(&mut connection)
    }

    /// Bloquea y devuelve la conexión.
    ///
    /// Un pánico con el mutex tomado no deja la base en un estado parcial: cada
    /// migración y cada escritura transaccional se confirma o se revierte. Por
    /// eso se recupera el contenido envenenado en vez de propagar el pánico.
    pub(crate) fn connection(&self) -> MutexGuard<'_, Connection> {
        match self.connection.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }
}

fn configure(connection: &Connection) -> Result<(), DatabaseError> {
    connection.pragma_update(None, "foreign_keys", true)?;
    connection.busy_timeout(BUSY_TIMEOUT)?;
    connection.execute_batch("PRAGMA journal_mode = WAL;")?;
    Ok(())
}
