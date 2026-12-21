//! Helpers compartidos por los módulos de pruebas de la capa de base de datos.
//!
//! Contiene la base de datos temporal, los datos sembrados, las solicitudes
//! base y las utilidades de inserción en filas de autorización. Es el único
//! módulo que los demás módulos de prueba consumen a través de `tests.rs`.

use std::path::{Path, PathBuf};
use std::process;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::domain::{NewIssuer, NewMerchant, PurchaseLedger, UnixSeconds};
use crate::infrastructure::database::{
    Database, PurchaseOutcome, PurchaseRequest, authorize_purchase,
    repositories::{issuers, merchants},
    seed,
};
use rusqlite::params;

/// Abre una base vacía en memoria y aplica las migraciones.
pub(crate) fn temp_db() -> Database {
    Database::open_in_memory().unwrap()
}

/// Siembra un emisor y devuelve su id.
pub(crate) fn seed_issuer(db: &Database) -> i64 {
    issuers::create(db, NewIssuer::new("Banco Sintético").unwrap())
        .unwrap()
        .id
}

/// Siembra un comercio y devuelve su id.
pub(crate) fn seed_merchant(db: &Database) -> i64 {
    merchants::create(db, NewMerchant::new("Comercio Sintético").unwrap())
        .unwrap()
        .id
}

/// Conexión cruda en memoria con claves foráneas activas.
pub(crate) fn raw_conn_with_fk() -> rusqlite::Connection {
    let conn = rusqlite::Connection::open_in_memory().unwrap();
    conn.pragma_update(None, "foreign_keys", true).unwrap();
    conn.busy_timeout(std::time::Duration::from_secs(5))
        .unwrap();
    conn
}

/// Aplica únicamente la migración v1 sobre una conexión cruda.
pub(crate) fn apply_v1_only(conn: &mut rusqlite::Connection) {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS schema_migrations (
            version INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            sql_checksum TEXT NOT NULL,
            applied_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        );",
    )
    .unwrap();
    conn.execute_batch(include_str!("../migrations/0001_catalog.sql"))
        .unwrap();
    let checksum = format!(
        "{:08x}",
        crate::infrastructure::database::migrations::sql_checksum(include_str!(
            "../migrations/0001_catalog.sql"
        ))
    );
    conn.execute(
        "INSERT INTO schema_migrations (version, name, sql_checksum) VALUES (1, 'catalogo financiero inicial', ?1)",
        rusqlite::params![checksum],
    )
    .unwrap();
}

/// Ruta única de archivo de base de datos temporal para pruebas con disco.
pub(crate) fn temp_db_path(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join("iso8583-sim-tests");
    std::fs::create_dir_all(&dir).unwrap();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    dir.join(format!("{name}-{}-{nanos}.db", process::id()))
}

/// Siembra el catálogo legacy v1 sobre una conexión cruda.
pub(crate) fn insert_legacy_seed_v1(conn: &rusqlite::Connection) {
    conn.execute_batch(
        "INSERT INTO issuers (id, name) VALUES (1, 'Banco Sintético Andino');
         INSERT INTO bins (id, prefix, issuer_id) VALUES (1, '000001', 1),(2,'400000',1),(3,'539999',1);
         INSERT INTO merchants (id, name) VALUES (1, 'Café Sintético Central'), (2, 'Mercado de Pruebas');
         INSERT INTO terminals (id, terminal_id_41, merchant_id) VALUES (1,'TERM0001',1),(2,'TERM0002',2),(3,'TERM0003',2);
         INSERT INTO accounts (id, account_type, currency, status, balance_cents, available_cents, credit_limit_cents) VALUES
            (1,'SAVINGS','COP','ACTIVE',1000000,1000000,NULL),
            (2,'CHECKING','COP','ACTIVE',250000,250000,NULL),
            (3,'CREDIT','COP','ACTIVE',0,2000000,2000000);
         INSERT INTO cards (id, pan, bin_id, account_id, status, expiry_year, expiry_month) VALUES
            (1,'0000010000000001',1,1,'ACTIVE',2030,12),
            (2,'4000000000000002',2,2,'ACTIVE',2029,6),
            (3,'5399990000000003',3,3,'ACTIVE',2031,1);",
    )
    .unwrap();
}

/// Inserta los requisitos previos del esquema v2 para pruebas de autorización.
pub(crate) fn insert_v2_prereqs(conn: &rusqlite::Connection) {
    conn.execute(
        "INSERT INTO issuers (id, name) VALUES (1, 'Banco Sintético Andino')",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO bins (id, prefix, issuer_id) VALUES (1, '000001', 1)",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO merchants (id, name, merchant_code_42) VALUES (1, 'Café Sintético Central', 'MERCHANT0001')",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO terminals (id, terminal_id_41, merchant_id) VALUES (1, 'TERM0001', 1)",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO accounts (id, account_type, currency, status, balance_cents, available_cents, credit_limit_cents)
         VALUES (1, 'SAVINGS', 'COP', 'ACTIVE', 100000, 100000, NULL)",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO cards (id, pan, bin_id, account_id, status, expiry_year, expiry_month)
         VALUES (1, '0000010000000001', 1, 1, 'ACTIVE', 2030, 12)",
        [],
    )
    .unwrap();
}

/// Fila de autorización para inserción directa en pruebas.
pub(crate) struct TestAuthRow<'a> {
    pub(crate) id: i64,
    pub(crate) stan: &'a str,
    pub(crate) response_code: &'a str,
    pub(crate) terminal_id: Option<i64>,
    pub(crate) merchant_id: Option<i64>,
    pub(crate) card_id: Option<i64>,
    pub(crate) account_id: Option<i64>,
    pub(crate) amount_cents: i64,
}

/// Inserta una fila de autorización directamente en la tabla.
pub(crate) fn insert_authorization(conn: &rusqlite::Connection, row: TestAuthRow<'_>) {
    conn.execute(
        "INSERT INTO purchase_authorizations (
            id, terminal_id_41, mti, stan, transmission_dt, processing_code,
            amount_cents, currency, merchant_code_42, terminal_id, merchant_id,
            card_id, account_id, content_fingerprint, fingerprint_version,
            response_code, created_at
        ) VALUES (?1, 'TERM0001', '0200', ?2, '0101120000', '000000',
            ?3, 'COP', 'MERCHANT0001', ?4, ?5, ?6, ?7, ?8, 1, ?9, 1000)",
        rusqlite::params![
            row.id,
            row.stan,
            row.amount_cents,
            row.terminal_id,
            row.merchant_id,
            row.card_id,
            row.account_id,
            vec![row.id as u8; 32],
            row.response_code
        ],
    )
    .unwrap();
}

/// Siembra el catálogo sintético sobre una base de datos.
pub(crate) fn seed_purchase_catalog(db: &Database) {
    seed::seed_synthetic(db).unwrap();
}

/// Solicitud de compra base válida para pruebas de autorización.
pub(crate) fn base_purchase_request() -> PurchaseRequest {
    PurchaseRequest {
        terminal_id_41: "TERM0001".to_string(),
        mti: "0200".to_string(),
        stan: "000001".to_string(),
        transmission_dt: "0101120000".to_string(),
        processing_code: "000000".to_string(),
        amount_cents: 10_000,
        currency_49: "170".to_string(),
        merchant_code_42: "MERCHANT0001".to_string(),
        pan: "0000010000000001".to_string(),
        content_fingerprint: [7u8; 32],
        fingerprint_version: 1,
    }
}

/// Cuenta las filas de una tabla.
pub(crate) fn count_rows(db: &Database, table: &str) -> i64 {
    let conn = db.connection();
    conn.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
        .unwrap()
}

/// Devuelve el disponible de una cuenta.
pub(crate) fn account_available(db: &Database, id: i64) -> i64 {
    let conn = db.connection();
    conn.query_row(
        "SELECT available_cents FROM accounts WHERE id = ?1",
        params![id],
        |r| r.get(0),
    )
    .unwrap()
}

/// Prepara una autorización previa a v3 sobre una base de datos con disco.
pub(crate) fn prepare_pre_v3_authorization(path: &Path, decline_reason_id: Option<&str>) {
    let mut conn = rusqlite::Connection::open(path).unwrap();
    conn.pragma_update(None, "foreign_keys", true).unwrap();
    apply_v1_only(&mut conn);
    conn.execute_batch(include_str!("../migrations/0002_authorizations.sql"))
        .unwrap();
    let v2_checksum = format!(
        "{:08x}",
        crate::infrastructure::database::migrations::sql_checksum(include_str!(
            "../migrations/0002_authorizations.sql"
        ))
    );
    conn.execute(
        "INSERT INTO schema_migrations (version, name, sql_checksum) VALUES (2, 'autorizaciones de compra y reservas', ?1)",
        params![v2_checksum],
    )
    .unwrap();

    if decline_reason_id.is_some() {
        conn.execute_batch(
            "ALTER TABLE purchase_authorizations ADD COLUMN decline_reason_id TEXT;",
        )
        .unwrap();
        let v3_checksum = format!(
            "{:08x}",
            crate::infrastructure::database::migrations::sql_checksum(include_str!(
                "../migrations/0003_purchase_decline_reasons.sql"
            ))
        );
        conn.execute(
            "INSERT INTO schema_migrations (version, name, sql_checksum) VALUES (3, 'razones tipadas de declinación de compra', ?1)",
            params![v3_checksum],
        )
        .unwrap();
    }

    if let Some(id) = decline_reason_id {
        conn.execute(
            "INSERT INTO purchase_authorizations (
                id, terminal_id_41, mti, stan, transmission_dt, processing_code,
                amount_cents, currency, merchant_code_42, terminal_id, merchant_id,
                card_id, account_id, content_fingerprint, fingerprint_version,
                response_code, decline_reason_id, created_at
            ) VALUES (1, 'TERM0001', '0200', '000001', '0101120000', '000000',
                10000, 'COP', 'MERCHANT0001', NULL, NULL, NULL, NULL, ?1, 1, '58', ?2, 100)",
            params![vec![7u8; 32], id],
        )
        .unwrap();
    } else {
        conn.execute(
            "INSERT INTO purchase_authorizations (
                id, terminal_id_41, mti, stan, transmission_dt, processing_code,
                amount_cents, currency, merchant_code_42, terminal_id, merchant_id,
                card_id, account_id, content_fingerprint, fingerprint_version,
                response_code, created_at
            ) VALUES (1, 'TERM0001', '0200', '000001', '0101120000', '000000',
                10000, 'COP', 'MERCHANT0001', NULL, NULL, NULL, NULL, ?1, 1, '58', 100)",
            params![vec![7u8; 32]],
        )
        .unwrap();
    }
}

/// Limpia los archivos de una base de datos temporal con disco.
pub(crate) fn cleanup_temp_db(path: &Path) {
    for suffix in ["", "-wal", "-shm"] {
        let mut candidate = path.as_os_str().to_os_string();
        candidate.push(suffix);
        let _ = std::fs::remove_file(PathBuf::from(candidate));
    }
}

/// Crea dos bases de datos con el catálogo sembrado para comparar APIs.
pub(crate) fn seeded_purchase_pair() -> (Database, Database) {
    let api = temp_db();
    let ledger = temp_db();
    seed_purchase_catalog(&api);
    seed_purchase_catalog(&ledger);
    (api, ledger)
}

/// Ejecuta una compra en ambas APIs y afirma que los resultados coinciden.
pub(crate) fn assert_same_purchase_result(
    api: &Database,
    ledger: &Database,
    req: &PurchaseRequest,
    now: i64,
) -> PurchaseOutcome {
    let from_api = authorize_purchase(api, req, now).unwrap();
    let from_ledger = ledger.authorize_purchase(req, UnixSeconds(now)).unwrap();
    assert_eq!(from_api, from_ledger);
    assert_eq!(account_available(api, 1), account_available(ledger, 1));
    assert_eq!(
        count_rows(api, "purchase_authorizations"),
        count_rows(ledger, "purchase_authorizations")
    );
    assert_eq!(
        count_rows(api, "reservations"),
        count_rows(ledger, "reservations")
    );
    from_api
}
