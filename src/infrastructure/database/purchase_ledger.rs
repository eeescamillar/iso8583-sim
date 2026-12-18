//! Adaptador del puerto `PurchaseLedger` sobre el registro SQLite.
//!
//! No contiene SQL ni reglas: delega en la operación transaccional existente y
//! se limita a traducir los errores de infraestructura a un tipo del dominio
//! que no expone `rusqlite`.

use crate::domain::{LedgerError, PurchaseLedger, PurchaseOutcome, PurchaseRequest, UnixSeconds};

use super::{Database, DatabaseError, purchase::authorize_purchase};

impl PurchaseLedger for Database {
    fn authorize_purchase(
        &self,
        request: &PurchaseRequest,
        now: UnixSeconds,
    ) -> Result<PurchaseOutcome, LedgerError> {
        authorize_purchase(self, request, now.0).map_err(LedgerError::from)
    }
}

impl From<DatabaseError> for LedgerError {
    fn from(error: DatabaseError) -> Self {
        match error {
            DatabaseError::Constraint(message) => Self::Constraint(message),
            DatabaseError::Domain(source) => Self::InvalidData(source.to_string()),
            DatabaseError::PanBinMismatch => Self::InvalidData(error.to_string()),
            DatabaseError::NotFound { entity, key } => Self::NotFound { entity, key },
            DatabaseError::Sqlite(source) => Self::Unavailable {
                detail: format!("fallo de SQLite: {source}"),
            },
            DatabaseError::MigrationMismatch { version, message } => Self::Unavailable {
                detail: format!("migración {version} alterada: {message}"),
            },
        }
    }
}
