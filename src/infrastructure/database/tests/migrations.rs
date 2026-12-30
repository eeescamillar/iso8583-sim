//! Pruebas de migraciones del esquema.

use super::{apply_v1_only, insert_legacy_seed_v1, raw_conn_with_fk, temp_db, temp_db_path};
use crate::infrastructure::database::{DatabaseError, repositories::issuers, seed};
use rusqlite::params;

#[test]
fn open_in_memory_applies_migrations_and_can_reapply() {
    let db = temp_db();
    db.migrate().unwrap();
    db.migrate().unwrap();

    assert_eq!(issuers::list(&db).unwrap().len(), 0);
}

#[test]
fn sql_checksum_is_deterministic() {
    use crate::infrastructure::database::migrations::sql_checksum;

    let sql = "CREATE TABLE t (id INTEGER);";
    assert_eq!(sql_checksum(sql), sql_checksum(sql));
    assert_ne!(
        sql_checksum("CREATE TABLE t (id INTEGER);"),
        sql_checksum("CREATE TABLE t (id TEXT);")
    );
}

#[test]
fn migration_mismatch_detects_altered_checksum() {
    let db = temp_db();
    // Las migraciones se aplican limpiamente en una base vacía.
    db.migrate().unwrap();

    // Manipular el checksum almacenado de la versión 1.
    {
        let connection = db.connection();
        let checksum: String = connection
            .query_row(
                "SELECT sql_checksum FROM schema_migrations WHERE version = 1",
                [],
                |row| row.get(0),
            )
            .unwrap();
        let flipped = u32::from_str_radix(&checksum, 16).unwrap() ^ 0xffff_ffff;
        connection
            .execute(
                "UPDATE schema_migrations SET sql_checksum = ?1 WHERE version = 1",
                params![format!("{:08x}", flipped)],
            )
            .unwrap();
    } // se suelta el guard del mutex antes de volver a bloquearlo

    // apply debe detectar el desajuste y devolver MigrationMismatch.
    let err = db.migrate().unwrap_err();
    assert!(matches!(
        err,
        DatabaseError::MigrationMismatch { version: 1, .. }
    ));
}

#[test]
fn legacy_v1_without_checksum_is_backfilled_and_migrations_remain_idempotent() {
    let mut connection = raw_conn_with_fk();
    // Formato heredado: sin columna sql_checksum.
    connection
        .execute_batch(
            "CREATE TABLE schema_migrations (
                version INTEGER PRIMARY KEY,
                name TEXT NOT NULL,
                applied_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );",
        )
        .unwrap();
    // Catálogo v1 ya aplicado por una versión anterior del código.
    connection
        .execute_batch(include_str!("../migrations/0001_catalog.sql"))
        .unwrap();
    connection
        .execute(
            "INSERT INTO schema_migrations (version, name) VALUES (1, 'catalogo financiero inicial')",
            [],
        )
        .unwrap();

    crate::infrastructure::database::migrations::apply(&mut connection).unwrap();

    let (version, checksum): (i64, String) = connection
        .query_row(
            "SELECT version, sql_checksum FROM schema_migrations WHERE version = 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!(version, 1);
    let expected = format!(
        "{:08x}",
        crate::infrastructure::database::migrations::sql_checksum(include_str!(
            "../migrations/0001_catalog.sql"
        ))
    );
    assert_eq!(checksum, expected);

    // v2 se aplica como migración pendiente y no se duplica al reaplicar.
    let v2_checksum: String = connection
        .query_row(
            "SELECT sql_checksum FROM schema_migrations WHERE version = 2",
            [],
            |row| row.get(0),
        )
        .unwrap();
    let expected_v2 = format!(
        "{:08x}",
        crate::infrastructure::database::migrations::sql_checksum(include_str!(
            "../migrations/0002_authorizations.sql"
        ))
    );
    assert_eq!(v2_checksum, expected_v2);

    crate::infrastructure::database::migrations::apply(&mut connection).unwrap();
    let count: i64 = connection
        .query_row("SELECT COUNT(*) FROM schema_migrations", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(count, 4);
}

#[test]
fn legacy_unknown_version_without_checksum_returns_migration_mismatch() {
    let mut connection = raw_conn_with_fk();
    connection
        .execute_batch(
            "CREATE TABLE schema_migrations (
                version INTEGER PRIMARY KEY,
                name TEXT NOT NULL,
                applied_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );",
        )
        .unwrap();
    connection
        .execute(
            "INSERT INTO schema_migrations (version, name) VALUES (999, 'misteriosa')",
            [],
        )
        .unwrap();

    let err = crate::infrastructure::database::migrations::apply(&mut connection).unwrap_err();
    assert!(matches!(
        err,
        DatabaseError::MigrationMismatch { version: 999, .. }
    ));
}

#[test]
fn new_db_applies_v1_v2_and_v3() {
    let db = temp_db();
    let conn = db.connection();
    let versions: Vec<i64> = {
        let mut stmt = conn
            .prepare("SELECT version FROM schema_migrations ORDER BY version")
            .unwrap();
        let rows = stmt.query_map([], |row| row.get(0)).unwrap();
        rows.map(|r| r.unwrap()).collect()
    };
    assert_eq!(versions, vec![1, 2, 3, 4]);

    let tables: Vec<String> = {
        let mut stmt = conn
            .prepare("SELECT name FROM sqlite_master WHERE type='table' AND name IN ('purchase_authorizations','reservations') ORDER BY name")
            .unwrap();
        let rows = stmt.query_map([], |row| row.get(0)).unwrap();
        rows.map(|r| r.unwrap()).collect()
    };
    assert_eq!(tables, vec!["purchase_authorizations", "reservations"]);
}

#[test]
fn v1_db_migrates_to_v3_preserving_catalog_data() {
    let mut conn = raw_conn_with_fk();
    apply_v1_only(&mut conn);
    conn.execute(
        "INSERT INTO merchants (id, name) VALUES (1, 'Café Sintético Central')",
        [],
    )
    .unwrap();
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

    crate::infrastructure::database::migrations::apply(&mut conn).unwrap();

    let (id, name, code): (i64, String, Option<String>) = conn
        .query_row(
            "SELECT id, name, merchant_code_42 FROM merchants WHERE id = 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap();
    assert_eq!(id, 1);
    assert_eq!(name, "Café Sintético Central");
    assert_eq!(
        code, None,
        "v2 no debe inventar códigos para datos existentes"
    );

    let issuer_count: i64 = conn
        .query_row("SELECT COUNT(*) FROM issuers", [], |row| row.get(0))
        .unwrap();
    assert_eq!(issuer_count, 1);
    let bin_count: i64 = conn
        .query_row("SELECT COUNT(*) FROM bins", [], |row| row.get(0))
        .unwrap();
    assert_eq!(bin_count, 1);

    // Idempotente
    crate::infrastructure::database::migrations::apply(&mut conn).unwrap();
    let versions: i64 = conn
        .query_row("SELECT COUNT(*) FROM schema_migrations", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(versions, 4);
}

#[test]
fn seed_backfills_legacy_merchant_codes_and_preserves_custom_values() {
    let path = temp_db_path("legacy-seed");
    {
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.pragma_update(None, "foreign_keys", true).unwrap();
        conn.execute_batch(
            "CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL, sql_checksum TEXT NOT NULL, applied_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);",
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
        insert_legacy_seed_v1(&conn);
    }

    let db = crate::infrastructure::database::Database::open(&path).unwrap(); // aplica v2
    seed::seed_synthetic(&db).unwrap();
    seed::seed_synthetic(&db).unwrap();

    {
        let conn = db.connection();
        let rows: Vec<(i64, String, Option<String>)> = {
            let mut stmt = conn
                .prepare("SELECT id, name, merchant_code_42 FROM merchants ORDER BY id")
                .unwrap();
            stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
                .unwrap()
                .map(|r| r.unwrap())
                .collect()
        };
        assert_eq!(
            rows,
            vec![
                (
                    1,
                    "Café Sintético Central".to_string(),
                    Some("MERCHANT0001".to_string()),
                ),
                (
                    2,
                    "Mercado de Pruebas".to_string(),
                    Some("MERCHANT0002".to_string()),
                ),
            ]
        );

        // No sobrescribe un código ya configurado distinto.
        conn.execute(
            "UPDATE merchants SET merchant_code_42 = 'CUSTOM0001' WHERE id = 1 AND name = 'Café Sintético Central'",
            [],
        )
        .unwrap();
    }
    seed::seed_synthetic(&db).unwrap();
    let code: String = {
        let conn = db.connection();
        conn.query_row(
            "SELECT merchant_code_42 FROM merchants WHERE id = 1",
            [],
            |r| r.get(0),
        )
        .unwrap()
    };
    assert_eq!(code, "CUSTOM0001");

    drop(db);
    for suffix in ["", "-wal", "-shm"] {
        let mut p = path.as_os_str().to_os_string();
        p.push(suffix);
        let _ = std::fs::remove_file(std::path::PathBuf::from(p));
    }
}
