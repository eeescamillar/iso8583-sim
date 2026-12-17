//! Pruebas de la capa de base de datos: migraciones, restricciones y repositorios.

use crate::domain::{
    AccountStatus, AccountType, BinPrefix, CardExpiry, CardStatus, Currency, DomainError,
    NewAccount, NewBin, NewCard, NewIssuer, NewMerchant, NewTerminal, Pan, TerminalId41,
};
use crate::infrastructure::database::{
    Database, DatabaseError,
    repositories::{accounts, bins, cards, issuers, merchants, terminals},
    seed,
};
use rusqlite::params;

fn temp_db() -> Database {
    Database::open_in_memory().unwrap()
}

fn seed_issuer(db: &Database) -> i64 {
    issuers::create(db, NewIssuer::new("Banco Sintético").unwrap())
        .unwrap()
        .id
}

fn seed_merchant(db: &Database) -> i64 {
    merchants::create(db, NewMerchant::new("Comercio Sintético").unwrap())
        .unwrap()
        .id
}

#[test]
fn open_in_memory_applies_migrations_and_can_reapply() {
    let db = temp_db();
    db.migrate().unwrap();
    db.migrate().unwrap();

    assert_eq!(issuers::list(&db).unwrap().len(), 0);
}

#[test]
fn create_and_list_issuers() {
    let db = temp_db();
    let id = issuers::create(&db, NewIssuer::new("Banco Uno").unwrap())
        .unwrap()
        .id;
    let id2 = issuers::create(&db, NewIssuer::new("Banco Dos").unwrap())
        .unwrap()
        .id;

    let all = issuers::list(&db).unwrap();
    assert_eq!(all.len(), 2);
    assert_eq!(all[0].id, id);
    assert_eq!(all[1].id, id2);

    let found = issuers::get(&db, id).unwrap().unwrap();
    assert_eq!(found.name.as_str(), "Banco Uno");
    assert_eq!(issuers::get(&db, 999).unwrap(), None);
}

#[test]
fn issuer_name_must_not_be_empty_and_is_unique() {
    let db = temp_db();
    issuers::create(&db, NewIssuer::new("Banco").unwrap()).unwrap();
    assert!(matches!(
        issuers::create(&db, NewIssuer::new("Banco").unwrap()).unwrap_err(),
        DatabaseError::Constraint(_)
    ));
    assert_eq!(NewIssuer::new("   ").unwrap_err(), DomainError::EmptyName);
}

#[test]
fn create_and_list_bins() {
    let db = temp_db();
    let issuer = seed_issuer(&db);
    let id = bins::create(&db, NewBin::new("000001", issuer).unwrap())
        .unwrap()
        .id;
    bins::create(&db, NewBin::new("400000", issuer).unwrap()).unwrap();

    let all = bins::list(&db).unwrap();
    assert_eq!(all.len(), 2);
    assert_eq!(all[0].id, id);
    assert_eq!(all[0].prefix.as_str(), "000001");

    let found = bins::get(&db, id).unwrap().unwrap();
    assert_eq!(found.prefix.as_str(), "000001");
    assert_eq!(bins::get(&db, 999).unwrap(), None);
}

#[test]
fn bin_prefix_is_unique_digits_only_and_non_empty() {
    let db = temp_db();
    let issuer = seed_issuer(&db);
    bins::create(&db, NewBin::new("400000", issuer).unwrap()).unwrap();
    assert!(matches!(
        bins::create(&db, NewBin::new("400000", issuer).unwrap()).unwrap_err(),
        DatabaseError::Constraint(_)
    ));
    assert_eq!(
        NewBin::new("", issuer).unwrap_err(),
        DomainError::InvalidBinPrefix
    );
    assert_eq!(
        NewBin::new("40A000", issuer).unwrap_err(),
        DomainError::InvalidBinPrefix
    );
    assert_eq!(
        NewBin::new("123456789", issuer).unwrap_err(),
        DomainError::InvalidBinPrefix
    );
}

#[test]
fn bin_requires_existing_issuer_foreign_key() {
    let db = temp_db();
    assert!(matches!(
        bins::create(&db, NewBin::new("400000", 999).unwrap()).unwrap_err(),
        DatabaseError::Constraint(_)
    ));
}

#[test]
fn find_bin_by_prefix() {
    let db = temp_db();
    let issuer = seed_issuer(&db);
    bins::create(&db, NewBin::new("000001", issuer).unwrap()).unwrap();

    let found = bins::find_by_prefix(&db, &BinPrefix::new("000001").unwrap())
        .unwrap()
        .unwrap();
    assert_eq!(found.prefix.as_str(), "000001");
    assert!(
        bins::find_by_prefix(&db, &BinPrefix::new("999999").unwrap())
            .unwrap()
            .is_none()
    );
}

#[test]
fn create_and_list_merchants() {
    let db = temp_db();
    let id = merchants::create(&db, NewMerchant::new("Comercio Uno").unwrap())
        .unwrap()
        .id;
    merchants::create(&db, NewMerchant::new("Comercio Dos").unwrap()).unwrap();

    let all = merchants::list(&db).unwrap();
    assert_eq!(all.len(), 2);
    assert_eq!(all[0].id, id);
    assert!(merchants::get(&db, 999).unwrap().is_none());
}

#[test]
fn merchant_name_must_not_be_empty_and_is_unique() {
    let db = temp_db();
    merchants::create(&db, NewMerchant::new("Comercio").unwrap()).unwrap();
    assert!(matches!(
        merchants::create(&db, NewMerchant::new("Comercio").unwrap()).unwrap_err(),
        DatabaseError::Constraint(_)
    ));
    assert_eq!(NewMerchant::new("   ").unwrap_err(), DomainError::EmptyName);
}

#[test]
fn create_and_list_terminals() {
    let db = temp_db();
    let merchant = seed_merchant(&db);
    let id = terminals::create(&db, NewTerminal::new("TERM0001", merchant).unwrap())
        .unwrap()
        .id;
    terminals::create(&db, NewTerminal::new("TERM0002", merchant).unwrap()).unwrap();

    let all = terminals::list(&db).unwrap();
    assert_eq!(all.len(), 2);
    assert_eq!(all[0].id, id);
    assert_eq!(all[0].terminal_id.as_str(), "TERM0001");

    let found = terminals::get(&db, id).unwrap().unwrap();
    assert_eq!(found.merchant_id, merchant);
    assert!(terminals::get(&db, 999).unwrap().is_none());
}

#[test]
fn terminal_id_is_unique_and_follows_p41() {
    let db = temp_db();
    let merchant = seed_merchant(&db);
    terminals::create(&db, NewTerminal::new("TERM0001", merchant).unwrap()).unwrap();
    assert!(matches!(
        terminals::create(&db, NewTerminal::new("TERM0001", merchant).unwrap()).unwrap_err(),
        DatabaseError::Constraint(_)
    ));
    assert_eq!(
        NewTerminal::new("SHORT", merchant).unwrap_err(),
        DomainError::InvalidTerminalId
    );
    assert!(matches!(
        terminals::create(&db, NewTerminal::new("TERM0001", 999).unwrap()).unwrap_err(),
        DatabaseError::Constraint(_)
    ));
}

#[test]
fn find_terminal_by_id() {
    let db = temp_db();
    let merchant = seed_merchant(&db);
    terminals::create(&db, NewTerminal::new("TERM0001", merchant).unwrap()).unwrap();

    let found = terminals::find_by_terminal_id(&db, &TerminalId41::new("TERM0001").unwrap())
        .unwrap()
        .unwrap();
    assert_eq!(found.terminal_id.as_str(), "TERM0001");
    assert!(
        terminals::find_by_terminal_id(&db, &TerminalId41::new("TERMZZZZ").unwrap())
            .unwrap()
            .is_none()
    );
}

#[test]
fn create_and_list_accounts() {
    let db = temp_db();
    let savings = accounts::create(
        &db,
        NewAccount::new(
            AccountType::Savings,
            Currency::Cop,
            AccountStatus::Active,
            1_000_000,
            800_000,
            None,
        )
        .unwrap(),
    )
    .unwrap();
    let _credit = accounts::create(
        &db,
        NewAccount::new(
            AccountType::Credit,
            Currency::Cop,
            AccountStatus::Active,
            0,
            2_000_000,
            Some(2_000_000),
        )
        .unwrap(),
    )
    .unwrap();

    let all = accounts::list(&db).unwrap();
    assert_eq!(all.len(), 2);
    assert_eq!(all[0].id, savings.id);
    assert_eq!(all[1].credit_limit_cents, Some(2_000_000));
    assert_eq!(
        accounts::get(&db, savings.id)
            .unwrap()
            .unwrap()
            .account_type,
        AccountType::Savings
    );
    assert!(accounts::get(&db, 999).unwrap().is_none());
}

#[test]
fn account_domain_validation() {
    assert_eq!(
        NewAccount::new(
            AccountType::Savings,
            Currency::Cop,
            AccountStatus::Active,
            -1,
            0,
            None
        )
        .unwrap_err(),
        DomainError::NegativeBalance
    );
    assert_eq!(
        NewAccount::new(
            AccountType::Credit,
            Currency::Cop,
            AccountStatus::Active,
            0,
            0,
            None
        )
        .unwrap_err(),
        DomainError::MissingCreditLimit
    );
    assert_eq!(
        NewAccount::new(
            AccountType::Credit,
            Currency::Cop,
            AccountStatus::Active,
            0,
            0,
            Some(-1)
        )
        .unwrap_err(),
        DomainError::NegativeCreditLimit
    );
    assert_eq!(
        NewAccount::new(
            AccountType::Savings,
            Currency::Cop,
            AccountStatus::Active,
            0,
            0,
            Some(100)
        )
        .unwrap_err(),
        DomainError::UnexpectedCreditLimit
    );
}

#[test]
fn account_check_constraints_reject_invalid_rows() {
    let db = temp_db();
    let conn = db.connection();
    // Un balance negativo viola el CHECK de la base de datos directamente.
    let err = conn.execute(
        "INSERT INTO accounts (account_type, currency, status, balance_cents, available_cents, credit_limit_cents)
         VALUES ('SAVINGS', 'COP', 'ACTIVE', -1, 0, NULL)",
        [],
    );
    assert!(err.is_err());
}

#[test]
fn account_check_constraints_require_credit_limit_for_credit() {
    let db = temp_db();
    let conn = db.connection();
    // Una cuenta de crédito sin límite viola el CHECK de la base de datos.
    let err = conn.execute(
        "INSERT INTO accounts (account_type, currency, status, balance_cents, available_cents, credit_limit_cents)
         VALUES ('CREDIT', 'COP', 'ACTIVE', 0, 0, NULL)",
        [],
    );
    assert!(err.is_err());
}

#[test]
fn accounts_store_cents_without_real() {
    let db = temp_db();
    let acc = accounts::create(
        &db,
        NewAccount::new(
            AccountType::Checking,
            Currency::Cop,
            AccountStatus::Blocked,
            123456,
            123456,
            None,
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(acc.balance_cents, 123456);
    assert_eq!(acc.available_cents, 123456);
    assert_eq!(acc.currency, Currency::Cop);
}

#[test]
fn create_and_list_cards() {
    let db = temp_db();
    let issuer = seed_issuer(&db);
    let bin = bins::create(&db, NewBin::new("000001", issuer).unwrap()).unwrap();
    let account = accounts::create(
        &db,
        NewAccount::new(
            AccountType::Savings,
            Currency::Cop,
            AccountStatus::Active,
            1_000_000,
            1_000_000,
            None,
        )
        .unwrap(),
    )
    .unwrap();
    let expiry = CardExpiry::new(2030, 12).unwrap();
    let id = cards::create(
        &db,
        NewCard::new(
            "0000010000000001",
            bin.id,
            account.id,
            CardStatus::Active,
            expiry,
        )
        .unwrap(),
    )
    .unwrap()
    .id;

    let all = cards::list(&db).unwrap();
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].id, id);
    assert_eq!(all[0].pan.as_str(), "0000010000000001");
    assert_eq!(all[0].expiry.year(), 2030);

    let found = cards::get(&db, id).unwrap().unwrap();
    assert_eq!(found.account_id, account.id);
    assert!(cards::get(&db, 999).unwrap().is_none());
}

#[test]
fn pan_is_unique_and_must_match_bin_prefix() {
    let db = temp_db();
    let issuer = seed_issuer(&db);
    let bin = bins::create(&db, NewBin::new("000001", issuer).unwrap()).unwrap();
    let account = accounts::create(
        &db,
        NewAccount::new(
            AccountType::Savings,
            Currency::Cop,
            AccountStatus::Active,
            1_000_000,
            1_000_000,
            None,
        )
        .unwrap(),
    )
    .unwrap();
    let expiry = CardExpiry::new(2030, 12).unwrap();

    cards::create(
        &db,
        NewCard::new(
            "0000010000000001",
            bin.id,
            account.id,
            CardStatus::Active,
            expiry,
        )
        .unwrap(),
    )
    .unwrap();
    assert!(matches!(
        cards::create(
            &db,
            NewCard::new(
                "0000010000000001",
                bin.id,
                account.id,
                CardStatus::Active,
                expiry
            )
            .unwrap(),
        ),
        Err(DatabaseError::Constraint(_))
    ));
    assert!(matches!(
        cards::create(
            &db,
            NewCard::new(
                "4000000000000002",
                bin.id,
                account.id,
                CardStatus::Active,
                expiry,
            )
            .unwrap(),
        ),
        Err(DatabaseError::PanBinMismatch)
    ));
    assert!(matches!(
        cards::create(
            &db,
            NewCard::new(
                "0000010000000003",
                999,
                account.id,
                CardStatus::Active,
                expiry
            )
            .unwrap()
        ),
        Err(DatabaseError::NotFound { .. })
    ));
}

#[test]
fn find_card_by_pan() {
    let db = temp_db();
    let issuer = seed_issuer(&db);
    let bin = bins::create(&db, NewBin::new("000001", issuer).unwrap()).unwrap();
    let account = accounts::create(
        &db,
        NewAccount::new(
            AccountType::Savings,
            Currency::Cop,
            AccountStatus::Active,
            1_000_000,
            1_000_000,
            None,
        )
        .unwrap(),
    )
    .unwrap();
    let expiry = CardExpiry::new(2030, 12).unwrap();
    cards::create(
        &db,
        NewCard::new(
            "0000010000000001",
            bin.id,
            account.id,
            CardStatus::Active,
            expiry,
        )
        .unwrap(),
    )
    .unwrap();

    let found = cards::find_by_pan(&db, &Pan::new("0000010000000001").unwrap())
        .unwrap()
        .unwrap();
    assert_eq!(found.pan.as_str(), "0000010000000001");
    assert!(
        cards::find_by_pan(&db, &Pan::new("0000010000000002").unwrap())
            .unwrap()
            .is_none()
    );
}

#[test]
fn card_expiry_check_constraints() {
    let db = temp_db();
    let issuer = seed_issuer(&db);
    let bin = bins::create(&db, NewBin::new("000001", issuer).unwrap()).unwrap();
    let account = accounts::create(
        &db,
        NewAccount::new(
            AccountType::Savings,
            Currency::Cop,
            AccountStatus::Active,
            1_000_000,
            1_000_000,
            None,
        )
        .unwrap(),
    )
    .unwrap();
    let conn = db.connection();
    // El CHECK de la base de datos acota el año de vencimiento directamente.
    for (year, month) in [(1999, 12), (2100, 1)] {
        let err = conn.execute(
            "INSERT INTO cards (pan, bin_id, account_id, status, expiry_year, expiry_month)
             VALUES (?1, ?2, ?3, 'ACTIVE', ?4, ?5)",
            params![
                format!("000001000000000{year}"),
                bin.id,
                account.id,
                year,
                month
            ],
        );
        assert!(err.is_err(), "año {year} no debería ser válido");
    }
    // Un año dentro del rango no viola el CHECK.
    conn.execute(
        "INSERT INTO cards (pan, bin_id, account_id, status, expiry_year, expiry_month)
         VALUES ('0000010000000009', ?1, ?2, 'ACTIVE', 2030, 12)",
        params![bin.id, account.id],
    )
    .unwrap();
}

#[test]
fn seed_synthetic_is_reproducible_and_idempotent() {
    let db = temp_db();
    seed::seed_synthetic(&db).unwrap();

    assert_eq!(issuers::list(&db).unwrap().len(), 1);
    assert_eq!(bins::list(&db).unwrap().len(), 3);
    assert_eq!(merchants::list(&db).unwrap().len(), 2);
    assert_eq!(terminals::list(&db).unwrap().len(), 3);
    assert_eq!(accounts::list(&db).unwrap().len(), 3);
    assert_eq!(cards::list(&db).unwrap().len(), 3);

    // Repetir la siembra no duplica filas.
    seed::seed_synthetic(&db).unwrap();
    assert_eq!(cards::list(&db).unwrap().len(), 3);

    let card = cards::find_by_pan(&db, &Pan::new("0000010000000001").unwrap())
        .unwrap()
        .unwrap();
    assert_eq!(card.account_id, 1);
    assert_eq!(card.status, CardStatus::Active);
    assert_eq!(card.expiry.year(), 2030);
}

#[test]
fn empty_database_starts_with_no_rows() {
    let db = temp_db();
    assert_eq!(issuers::list(&db).unwrap().len(), 0);
    assert_eq!(bins::list(&db).unwrap().len(), 0);
    assert_eq!(merchants::list(&db).unwrap().len(), 0);
    assert_eq!(terminals::list(&db).unwrap().len(), 0);
    assert_eq!(accounts::list(&db).unwrap().len(), 0);
    assert_eq!(cards::list(&db).unwrap().len(), 0);
}

#[test]
fn bin_longest_prefix_resolution() {
    let db = temp_db();
    let issuer = seed_issuer(&db);
    bins::create(&db, NewBin::new("4", issuer).unwrap()).unwrap();
    bins::create(&db, NewBin::new("400000", issuer).unwrap()).unwrap();
    bins::create(&db, NewBin::new("4000001", issuer).unwrap()).unwrap();

    let pan = |s: &str| Pan::new(s).unwrap();
    let found = bins::find_by_prefix_longest(&db, &pan("4000001234567890"))
        .unwrap()
        .unwrap();
    assert_eq!(found.prefix.as_str(), "4000001");

    let found = bins::find_by_prefix_longest(&db, &pan("4000009999999999"))
        .unwrap()
        .unwrap();
    assert_eq!(found.prefix.as_str(), "400000");

    let found = bins::find_by_prefix_longest(&db, &pan("4999999999999999"))
        .unwrap()
        .unwrap();
    assert_eq!(found.prefix.as_str(), "4");

    assert!(
        bins::find_by_prefix_longest(&db, &pan("5999999999999999"))
            .unwrap()
            .is_none()
    );
}

#[test]
fn account_debit_available_cannot_exceed_balance() {
    let db = temp_db();
    let conn = db.connection();
    let err = conn.execute(
        "INSERT INTO accounts (account_type, currency, status, balance_cents, available_cents, credit_limit_cents)
         VALUES ('SAVINGS', 'COP', 'ACTIVE', 1000, 2000, NULL)",
        [],
    );
    assert!(
        err.is_err(),
        "disponible mayor que saldo no debería ser válido"
    );
}

#[test]
fn account_credit_available_cannot_exceed_limit() {
    let db = temp_db();
    let conn = db.connection();
    let err = conn.execute(
        "INSERT INTO accounts (account_type, currency, status, balance_cents, available_cents, credit_limit_cents)
         VALUES ('CREDIT', 'COP', 'ACTIVE', 0, 3000, 2000)",
        [],
    );
    assert!(
        err.is_err(),
        "disponible mayor que límite no debería ser válido"
    );
}

#[test]
fn card_pan_trigger_rejects_wrong_prefix() {
    let db = temp_db();
    let issuer = seed_issuer(&db);
    let bin = bins::create(&db, NewBin::new("000001", issuer).unwrap()).unwrap();
    let account = accounts::create(
        &db,
        NewAccount::new(
            AccountType::Savings,
            Currency::Cop,
            AccountStatus::Active,
            1_000_000,
            1_000_000,
            None,
        )
        .unwrap(),
    )
    .unwrap();
    let conn = db.connection();
    // Un PAN que no empiece por el prefijo del BIN debe ser rechazado por el
    // trigger, aunque la fila sea sintácticamente válida.
    let err = conn.execute(
        "INSERT INTO cards (pan, bin_id, account_id, status, expiry_year, expiry_month)
         VALUES ('4000000000000002', ?1, ?2, 'ACTIVE', 2030, 12)",
        params![bin.id, account.id],
    );
    assert!(
        err.is_err(),
        "PAN sin prefijo del BIN no debería ser válido"
    );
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
    let mut connection = rusqlite::Connection::open_in_memory().unwrap();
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
        .execute_batch(include_str!("migrations/0001_catalog.sql"))
        .unwrap();
    connection
        .execute(
            "INSERT INTO schema_migrations (version, name) VALUES (1, 'catalogo financiero inicial')",
            [],
        )
        .unwrap();

    super::migrations::apply(&mut connection).unwrap();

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
        super::migrations::sql_checksum(include_str!("migrations/0001_catalog.sql"))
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
        super::migrations::sql_checksum(include_str!("migrations/0002_authorizations.sql"))
    );
    assert_eq!(v2_checksum, expected_v2);

    super::migrations::apply(&mut connection).unwrap();
    let count: i64 = connection
        .query_row("SELECT COUNT(*) FROM schema_migrations", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(count, 2);
}

#[test]
fn legacy_unknown_version_without_checksum_returns_migration_mismatch() {
    let mut connection = rusqlite::Connection::open_in_memory().unwrap();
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

    let err = super::migrations::apply(&mut connection).unwrap_err();
    assert!(matches!(
        err,
        DatabaseError::MigrationMismatch { version: 999, .. }
    ));
}

fn raw_conn_with_fk() -> rusqlite::Connection {
    let conn = rusqlite::Connection::open_in_memory().unwrap();
    conn.pragma_update(None, "foreign_keys", true).unwrap();
    conn.busy_timeout(std::time::Duration::from_secs(5))
        .unwrap();
    conn
}

fn apply_v1_only(conn: &mut rusqlite::Connection) {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS schema_migrations (
            version INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            sql_checksum TEXT NOT NULL,
            applied_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        );",
    )
    .unwrap();
    conn.execute_batch(include_str!("migrations/0001_catalog.sql"))
        .unwrap();
    let checksum = format!(
        "{:08x}",
        super::migrations::sql_checksum(include_str!("migrations/0001_catalog.sql"))
    );
    conn.execute(
        "INSERT INTO schema_migrations (version, name, sql_checksum) VALUES (1, 'catalogo financiero inicial', ?1)",
        rusqlite::params![checksum],
    )
    .unwrap();
}

#[test]
fn new_db_applies_v1_and_v2() {
    let db = temp_db();
    let conn = db.connection();
    let versions: Vec<i64> = {
        let mut stmt = conn
            .prepare("SELECT version FROM schema_migrations ORDER BY version")
            .unwrap();
        let rows = stmt.query_map([], |row| row.get(0)).unwrap();
        rows.map(|r| r.unwrap()).collect()
    };
    assert_eq!(versions, vec![1, 2]);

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
fn v1_db_migrates_to_v2_preserving_catalog_data() {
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

    super::migrations::apply(&mut conn).unwrap();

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
    super::migrations::apply(&mut conn).unwrap();
    let versions: i64 = conn
        .query_row("SELECT COUNT(*) FROM schema_migrations", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(versions, 2);
}

fn temp_db_path(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join("iso8583-sim-tests");
    std::fs::create_dir_all(&dir).unwrap();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    dir.join(format!("{name}-{}-{nanos}.db", std::process::id()))
}

fn insert_legacy_seed_v1(conn: &rusqlite::Connection) {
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
        conn.execute_batch(include_str!("migrations/0001_catalog.sql"))
            .unwrap();
        let checksum = format!(
            "{:08x}",
            super::migrations::sql_checksum(include_str!("migrations/0001_catalog.sql"))
        );
        conn.execute(
            "INSERT INTO schema_migrations (version, name, sql_checksum) VALUES (1, 'catalogo financiero inicial', ?1)",
            rusqlite::params![checksum],
        )
        .unwrap();
        insert_legacy_seed_v1(&conn);
    }

    let db = Database::open(&path).unwrap(); // aplica v2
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

fn insert_v2_prereqs(conn: &rusqlite::Connection) {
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

struct TestAuthRow<'a> {
    id: i64,
    stan: &'a str,
    response_code: &'a str,
    terminal_id: Option<i64>,
    merchant_id: Option<i64>,
    card_id: Option<i64>,
    account_id: Option<i64>,
    amount_cents: i64,
}

fn insert_authorization(conn: &rusqlite::Connection, row: TestAuthRow<'_>) {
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

#[test]
fn merchant_code_42_constraints() {
    let db = temp_db();
    let conn = db.connection();
    conn.execute(
        "INSERT INTO merchants (id, name) VALUES (1, 'Comercio A')",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO merchants (id, name) VALUES (2, 'Comercio B')",
        [],
    )
    .unwrap();

    conn.execute(
        "UPDATE merchants SET merchant_code_42 = 'MERC0001' WHERE id = 1",
        [],
    )
    .unwrap();
    let dup = conn.execute(
        "UPDATE merchants SET merchant_code_42 = 'MERC0001' WHERE id = 2",
        [],
    );
    assert!(dup.is_err(), "código duplicado debe fallar");

    conn.execute(
        "UPDATE merchants SET merchant_code_42 = NULL WHERE id = 1",
        [],
    )
    .unwrap();
    conn.execute(
        "UPDATE merchants SET merchant_code_42 = NULL WHERE id = 2",
        [],
    )
    .unwrap();

    let trailing = conn.execute(
        "UPDATE merchants SET merchant_code_42 = 'MERC0001 ' WHERE id = 1",
        [],
    );
    assert!(trailing.is_err(), "padding final no permitido");

    let non_ascii = conn.execute(
        "UPDATE merchants SET merchant_code_42 = 'MERC\t001' WHERE id = 1",
        [],
    );
    assert!(non_ascii.is_err(), "control chars no permitidos");

    let empty = conn.execute(
        "UPDATE merchants SET merchant_code_42 = '' WHERE id = 1",
        [],
    );
    assert!(empty.is_err());
    let too_long = conn.execute(
        "UPDATE merchants SET merchant_code_42 = '1234567890123456' WHERE id = 1",
        [],
    );
    assert!(too_long.is_err());
}

#[test]
fn purchase_authorization_constraints() {
    let db = temp_db();
    let conn = db.connection();
    insert_v2_prereqs(&conn);

    insert_authorization(
        &conn,
        TestAuthRow {
            id: 1,
            stan: "000001",
            response_code: "00",
            terminal_id: Some(1),
            merchant_id: Some(1),
            card_id: Some(1),
            account_id: Some(1),
            amount_cents: 1000,
        },
    );

    // unicidad de identidad durable
    let dup = conn.execute(
        "INSERT INTO purchase_authorizations (
            id, terminal_id_41, mti, stan, transmission_dt, processing_code,
            amount_cents, currency, merchant_code_42, terminal_id, merchant_id,
            card_id, account_id, content_fingerprint, fingerprint_version,
            response_code, created_at
        ) VALUES (2, 'TERM0001', '0200', '000001', '0101120000', '000000',
            1000, 'COP', 'MERCHANT0001', 1, 1, 1, 1, ?1, 1, '00', 1000)",
        rusqlite::params![vec![9u8; 32]],
    );
    assert!(dup.is_err());

    // MTI solo 0200
    let bad_mti = conn.execute(
        "INSERT INTO purchase_authorizations (
            id, terminal_id_41, mti, stan, transmission_dt, processing_code,
            amount_cents, currency, merchant_code_42, terminal_id, merchant_id,
            card_id, account_id, content_fingerprint, fingerprint_version,
            response_code, created_at
        ) VALUES (3, 'TERM0001', '0100', '000002', '0101120000', '000000',
            1000, 'COP', 'MERCHANT0001', NULL, NULL, NULL, NULL, ?1, 1, '12', 1000)",
        rusqlite::params![vec![2u8; 32]],
    );
    assert!(bad_mti.is_err());

    // monto > 0
    let zero_amount = conn.execute(
        "INSERT INTO purchase_authorizations (
            id, terminal_id_41, mti, stan, transmission_dt, processing_code,
            amount_cents, currency, merchant_code_42, terminal_id, merchant_id,
            card_id, account_id, content_fingerprint, fingerprint_version,
            response_code, created_at
        ) VALUES (4, 'TERM0001', '0200', '000003', '0101120000', '000000',
            0, 'COP', 'MERCHANT0001', NULL, NULL, NULL, NULL, ?1, 1, '12', 1000)",
        rusqlite::params![vec![3u8; 32]],
    );
    assert!(zero_amount.is_err());

    // moneda COP
    let bad_currency = conn.execute(
        "INSERT INTO purchase_authorizations (
            id, terminal_id_41, mti, stan, transmission_dt, processing_code,
            amount_cents, currency, merchant_code_42, terminal_id, merchant_id,
            card_id, account_id, content_fingerprint, fingerprint_version,
            response_code, created_at
        ) VALUES (5, 'TERM0001', '0200', '000004', '0101120000', '000000',
            1000, 'USD', 'MERCHANT0001', NULL, NULL, NULL, NULL, ?1, 1, '12', 1000)",
        rusqlite::params![vec![4u8; 32]],
    );
    assert!(bad_currency.is_err());

    // 96 no durable
    let bad_96 = conn.execute(
        "INSERT INTO purchase_authorizations (
            id, terminal_id_41, mti, stan, transmission_dt, processing_code,
            amount_cents, currency, merchant_code_42, terminal_id, merchant_id,
            card_id, account_id, content_fingerprint, fingerprint_version,
            response_code, created_at
        ) VALUES (6, 'TERM0001', '0200', '000005', '0101120000', '000000',
            1000, 'COP', 'MERCHANT0001', NULL, NULL, NULL, NULL, ?1, 1, '96', 1000)",
        rusqlite::params![vec![5u8; 32]],
    );
    assert!(bad_96.is_err());

    // P-3 limitado
    let bad_p3 = conn.execute(
        "INSERT INTO purchase_authorizations (
            id, terminal_id_41, mti, stan, transmission_dt, processing_code,
            amount_cents, currency, merchant_code_42, terminal_id, merchant_id,
            card_id, account_id, content_fingerprint, fingerprint_version,
            response_code, created_at
        ) VALUES (7, 'TERM0001', '0200', '000006', '0101120000', '999999',
            1000, 'COP', 'MERCHANT0001', NULL, NULL, NULL, NULL, ?1, 1, '12', 1000)",
        rusqlite::params![vec![6u8; 32]],
    );
    assert!(bad_p3.is_err());

    // P-41 usa rtrim (no trim): el padding final se rechaza...
    let trailing_p41 = conn.execute(
        "INSERT INTO purchase_authorizations (
            id, terminal_id_41, mti, stan, transmission_dt, processing_code,
            amount_cents, currency, merchant_code_42, terminal_id, merchant_id,
            card_id, account_id, content_fingerprint, fingerprint_version,
            response_code, created_at
        ) VALUES (8, 'TERM0001 ', '0200', '000007', '0101120000', '000000',
            1000, 'COP', 'MERCHANT0001', NULL, NULL, NULL, NULL, ?1, 1, '12', 1000)",
        rusqlite::params![vec![7u8; 32]],
    );
    assert!(
        trailing_p41.is_err(),
        "padding final en P-41 debe rechazarse"
    );

    // ...pero un espacio inicial se conserva (rtrim no lo quita).
    conn.execute(
        "INSERT INTO purchase_authorizations (
            id, terminal_id_41, mti, stan, transmission_dt, processing_code,
            amount_cents, currency, merchant_code_42, terminal_id, merchant_id,
            card_id, account_id, content_fingerprint, fingerprint_version,
            response_code, created_at
        ) VALUES (12, ' TERM0001', '0200', '000011', '0101120000', '000000',
            1000, 'COP', 'MERCHANT0001', NULL, NULL, NULL, NULL, ?1, 1, '12', 1000)",
        rusqlite::params![vec![12u8; 32]],
    )
    .unwrap();
    let stored: String = conn
        .query_row(
            "SELECT terminal_id_41 FROM purchase_authorizations WHERE id = 12",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(stored, " TERM0001");

    // P-42 debe estar normalizado (sin padding final)
    let bad_p42 = conn.execute(
        "INSERT INTO purchase_authorizations (
            id, terminal_id_41, mti, stan, transmission_dt, processing_code,
            amount_cents, currency, merchant_code_42, terminal_id, merchant_id,
            card_id, account_id, content_fingerprint, fingerprint_version,
            response_code, created_at
        ) VALUES (11, 'TERM0001', '0200', '000010', '0101120000', '000000',
            1000, 'COP', 'MERCHANT0001 ', NULL, NULL, NULL, NULL, ?1, 1, '12', 1000)",
        rusqlite::params![vec![11u8; 32]],
    );
    assert!(bad_p42.is_err());

    // P-42 en autorizaciones también exige ASCII imprimible
    let bad_p42_ascii = conn.execute(
        "INSERT INTO purchase_authorizations (
            id, terminal_id_41, mti, stan, transmission_dt, processing_code,
            amount_cents, currency, merchant_code_42, terminal_id, merchant_id,
            card_id, account_id, content_fingerprint, fingerprint_version,
            response_code, created_at
        ) VALUES (13, 'TERM0001', '0200', '000012', '0101120000', '000000',
            1000, 'COP', 'MERC\t0001', NULL, NULL, NULL, NULL, ?1, 1, '12', 1000)",
        rusqlite::params![vec![13u8; 32]],
    );
    assert!(bad_p42_ascii.is_err(), "P-42 con control char debe fallar");

    // aprobación requiere refs completas
    let incomplete_approval = conn.execute(
        "INSERT INTO purchase_authorizations (
            id, terminal_id_41, mti, stan, transmission_dt, processing_code,
            amount_cents, currency, merchant_code_42, terminal_id, merchant_id,
            card_id, account_id, content_fingerprint, fingerprint_version,
            response_code, created_at
        ) VALUES (9, 'TERM0001', '0200', '000008', '0101120000', '000000',
            1000, 'COP', 'MERCHANT0001', 1, 1, NULL, 1, ?1, 1, '00', 1000)",
        rusqlite::params![vec![8u8; 32]],
    );
    assert!(incomplete_approval.is_err());

    // rechazo temprano con refs NULL permitido
    conn.execute(
        "INSERT INTO purchase_authorizations (
            id, terminal_id_41, mti, stan, transmission_dt, processing_code,
            amount_cents, currency, merchant_code_42, terminal_id, merchant_id,
            card_id, account_id, content_fingerprint, fingerprint_version,
            response_code, created_at
        ) VALUES (10, 'TERM0001', '0200', '000009', '0101120000', '000000',
            1000, 'COP', 'MERCHANT0001', NULL, NULL, NULL, NULL, ?1, 1, '14', 1000)",
        rusqlite::params![vec![10u8; 32]],
    )
    .unwrap();

    let cols: Vec<String> = {
        let mut stmt = conn
            .prepare("PRAGMA table_info(purchase_authorizations)")
            .unwrap();
        let rows = stmt.query_map([], |row| row.get::<_, String>(1)).unwrap();
        rows.map(|r| r.unwrap()).collect()
    };
    assert!(
        !cols
            .iter()
            .any(|c| c.contains("pan") || c.contains("track"))
    );
}

#[test]
fn reservation_constraints_and_composite_fk() {
    let db = temp_db();
    let conn = db.connection();
    insert_v2_prereqs(&conn);
    insert_authorization(
        &conn,
        TestAuthRow {
            id: 1,
            stan: "000001",
            response_code: "00",
            terminal_id: Some(1),
            merchant_id: Some(1),
            card_id: Some(1),
            account_id: Some(1),
            amount_cents: 1000,
        },
    );
    conn.execute(
        "INSERT INTO accounts (id, account_type, currency, status, balance_cents, available_cents, credit_limit_cents)
         VALUES (2, 'SAVINGS', 'COP', 'ACTIVE', 100000, 100000, NULL)",
        [],
    )
    .unwrap();

    conn.execute(
        "INSERT INTO reservations (id, authorization_id, account_id, amount_cents, status, created_at, expires_at, resolved_at)
         VALUES (1, 1, 1, 1000, 'RESERVED', 1000, 1900, NULL)",
        [],
    )
    .unwrap();

    let wrong_account = conn.execute(
        "INSERT INTO reservations (id, authorization_id, account_id, amount_cents, status, created_at, expires_at, resolved_at)
         VALUES (2, 1, 2, 1000, 'RESERVED', 1000, 1900, NULL)",
        [],
    );
    assert!(wrong_account.is_err());

    conn.execute("DELETE FROM reservations WHERE id = 1", [])
        .unwrap();
    let wrong_amount = conn.execute(
        "INSERT INTO reservations (id, authorization_id, account_id, amount_cents, status, created_at, expires_at, resolved_at)
         VALUES (3, 1, 1, 999, 'RESERVED', 1000, 1900, NULL)",
        [],
    );
    assert!(wrong_amount.is_err());

    let same_ts = conn.execute(
        "INSERT INTO reservations (id, authorization_id, account_id, amount_cents, status, created_at, expires_at, resolved_at)
         VALUES (4, 1, 1, 1000, 'RESERVED', 1000, 1000, NULL)",
        [],
    );
    assert!(same_ts.is_err());

    let captured = conn.execute(
        "INSERT INTO reservations (id, authorization_id, account_id, amount_cents, status, created_at, expires_at, resolved_at)
         VALUES (5, 1, 1, 1000, 'CAPTURED', 1000, 1900, 1200)",
        [],
    );
    assert!(captured.is_err());

    let reserved_with_resolved = conn.execute(
        "INSERT INTO reservations (id, authorization_id, account_id, amount_cents, status, created_at, expires_at, resolved_at)
         VALUES (6, 1, 1, 1000, 'RESERVED', 1000, 1900, 1200)",
        [],
    );
    assert!(reserved_with_resolved.is_err());

    let released_without_resolved = conn.execute(
        "INSERT INTO reservations (id, authorization_id, account_id, amount_cents, status, created_at, expires_at, resolved_at)
         VALUES (7, 1, 1, 1000, 'RELEASED', 1000, 1900, NULL)",
        [],
    );
    assert!(released_without_resolved.is_err());
}
