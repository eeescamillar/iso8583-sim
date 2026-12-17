//! Datos sintéticos de demostración.
//!
//! Las filas usan identificadores fijos y `INSERT OR IGNORE`, así que repetir
//! [`seed_synthetic`] no duplica ni sobrescribe datos. Están pensadas para
//! pruebas: ningún PAN, nombre o comercio representa a una persona o entidad
//! real.

use crate::infrastructure::database::{Database, DatabaseError};

const SEED_SQL: &str = "
INSERT OR IGNORE INTO issuers (id, name) VALUES
    (1, 'Banco Sintético Andino');

INSERT OR IGNORE INTO bins (id, prefix, issuer_id) VALUES
    (1, '000001', 1),
    (2, '400000', 1),
    (3, '539999', 1);

INSERT OR IGNORE INTO merchants (id, name) VALUES
    (1, 'Café Sintético Central'),
    (2, 'Mercado de Pruebas');

-- Completa P-42 solo para filas sintéticas conocidas que aún no lo tienen.
UPDATE merchants SET merchant_code_42 = 'MERCHANT0001'
    WHERE id = 1 AND name = 'Café Sintético Central' AND merchant_code_42 IS NULL;
UPDATE merchants SET merchant_code_42 = 'MERCHANT0002'
    WHERE id = 2 AND name = 'Mercado de Pruebas' AND merchant_code_42 IS NULL;

INSERT OR IGNORE INTO terminals (id, terminal_id_41, merchant_id) VALUES
    (1, 'TERM0001', 1),
    (2, 'TERM0002', 2),
    (3, 'TERM0003', 2);

INSERT OR IGNORE INTO accounts (
    id, account_type, currency, status, balance_cents, available_cents, credit_limit_cents
) VALUES
    (1, 'SAVINGS', 'COP', 'ACTIVE', 1000000, 1000000, NULL),
    (2, 'CHECKING', 'COP', 'ACTIVE', 250000, 250000, NULL),
    (3, 'CREDIT', 'COP', 'ACTIVE', 0, 2000000, 2000000);

INSERT OR IGNORE INTO cards (
    id, pan, bin_id, account_id, status, expiry_year, expiry_month
) VALUES
    (1, '0000010000000001', 1, 1, 'ACTIVE', 2030, 12),
    (2, '4000000000000002', 2, 2, 'ACTIVE', 2029, 6),
    (3, '5399990000000003', 3, 3, 'ACTIVE', 2031, 1);
";

/// Carga el catálogo sintético.
///
/// Es idempotente: las filas ya presentes se conservan. Debe llamarse después
/// de abrir la base, porque [`Database::open`] y
/// [`Database::open_in_memory`](Database::open_in_memory) ya aplican las
/// migraciones.
///
/// # Errors
///
/// Devuelve [`DatabaseError`] si falla la transacción o si SQLite rechaza
/// alguna fila.
pub fn seed_synthetic(db: &Database) -> Result<(), DatabaseError> {
    let mut connection = db.connection();
    let transaction = connection
        .transaction()
        .map_err(DatabaseError::from_sqlite)?;
    transaction
        .execute_batch(SEED_SQL)
        .map_err(DatabaseError::from_sqlite)?;
    transaction.commit().map_err(DatabaseError::from_sqlite)
}
