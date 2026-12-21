//! Pruebas de la capa de base de datos: migraciones, restricciones y repositorios.

use crate::domain::{
    AccountStatus, AccountType, BinPrefix, CardExpiry, CardStatus, Currency, DomainError,
    LedgerError, NewAccount, NewBin, NewCard, NewIssuer, NewMerchant, NewTerminal, Pan,
    PurchaseLedger, TerminalId41, UnixSeconds,
};
use crate::infrastructure::database::{
    Database, DatabaseError, DeclineReason, PurchaseOutcome, PurchaseRequest, RESERVATION_TTL_SECS,
    authorize_purchase,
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
    assert_eq!(count, 3);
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
    assert_eq!(versions, vec![1, 2, 3]);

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
    assert_eq!(versions, 3);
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

// ---- Etapa 3: operación transaccional de compra ----

fn seed_purchase_catalog(db: &Database) {
    seed::seed_synthetic(db).unwrap();
}

fn base_purchase_request() -> PurchaseRequest {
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

fn count_rows(db: &Database, table: &str) -> i64 {
    let conn = db.connection();
    conn.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
        .unwrap()
}

fn account_available(db: &Database, id: i64) -> i64 {
    let conn = db.connection();
    conn.query_row(
        "SELECT available_cents FROM accounts WHERE id = ?1",
        params![id],
        |r| r.get(0),
    )
    .unwrap()
}

#[test]
fn purchase_approves_and_reserves_atomically() {
    let db = temp_db();
    seed_purchase_catalog(&db);
    let req = base_purchase_request();

    let out = authorize_purchase(&db, &req, 1_000).unwrap();
    match out {
        PurchaseOutcome::Approved {
            authorization_id,
            response_code,
            idempotent_replay,
        } => {
            assert!(authorization_id > 0);
            assert_eq!(response_code, "00");
            assert!(!idempotent_replay);
        }
        other => panic!("esperaba aprobación, got {other:?}"),
    }

    assert_eq!(account_available(&db, 1), 990_000); // 1_000_000 - 10_000
    assert_eq!(count_rows(&db, "purchase_authorizations"), 1);
    assert_eq!(count_rows(&db, "reservations"), 1);

    let conn = db.connection();
    let (resp, bal, avail, status, expires_at): (String, i64, i64, String, i64) = conn
        .query_row(
            "SELECT a.response_code, ac.balance_cents, ac.available_cents, r.status, r.expires_at
             FROM purchase_authorizations a
             JOIN reservations r ON r.authorization_id = a.id
             JOIN accounts ac ON ac.id = a.account_id
             WHERE a.id = 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .unwrap();
    assert_eq!(resp, "00");
    assert_eq!(bal, 1_000_000, "balance_cents no debe cambiar");
    assert_eq!(avail, 990_000);
    assert_eq!(status, "RESERVED");
    assert_eq!(expires_at, 1_000 + RESERVATION_TTL_SECS);
}

#[test]
fn purchase_declines_insufficient_funds_and_persists_no_reservation() {
    let db = temp_db();
    seed_purchase_catalog(&db);
    let mut req = base_purchase_request();
    req.amount_cents = 2_000_000; // mayor que disponible (1_000_000)

    let out = authorize_purchase(&db, &req, 100).unwrap();
    match out {
        PurchaseOutcome::Declined {
            authorization_id,
            response_code,
            reason,
            idempotent_replay,
        } => {
            assert!(authorization_id.is_some());
            assert_eq!(response_code, "51");
            assert_eq!(reason, DeclineReason::InsufficientFunds);
            assert!(!idempotent_replay);
        }
        other => panic!("esperaba declinación, got {other:?}"),
    }
    assert_eq!(account_available(&db, 1), 1_000_000);
    assert_eq!(count_rows(&db, "reservations"), 0);
    assert_eq!(count_rows(&db, "purchase_authorizations"), 1);
}

#[test]
fn purchase_declines_when_pan_not_found() {
    let db = temp_db();
    seed_purchase_catalog(&db);
    let mut req = base_purchase_request();
    req.pan = "9999999999999999".to_string();

    let out = authorize_purchase(&db, &req, 100).unwrap();
    match out {
        PurchaseOutcome::Declined {
            response_code,
            reason,
            ..
        } => {
            assert_eq!(response_code, "14");
            assert_eq!(reason, DeclineReason::PanNotFound);
        }
        other => panic!("esperaba declinación, got {other:?}"),
    }
    assert_eq!(count_rows(&db, "reservations"), 0);
}

#[test]
fn purchase_declines_terminal_or_merchant_mismatch() {
    let db = temp_db();
    seed_purchase_catalog(&db);

    let mut bad_terminal = base_purchase_request();
    bad_terminal.terminal_id_41 = "TERM9999".to_string();
    let out = authorize_purchase(&db, &bad_terminal, 100).unwrap();
    assert!(
        matches!(out, PurchaseOutcome::Declined { response_code, reason: DeclineReason::TerminalNotFound, .. } if response_code == "58")
    );

    let mut bad_merchant = base_purchase_request();
    bad_merchant.stan = "000002".to_string();
    bad_merchant.merchant_code_42 = "MERCHANT9999".to_string();
    let out = authorize_purchase(&db, &bad_merchant, 100).unwrap();
    assert!(
        matches!(out, PurchaseOutcome::Declined { response_code, reason: DeclineReason::MerchantMismatch, .. } if response_code == "58")
    );
}

#[test]
fn purchase_declines_account_type_mismatch_and_blocked_account() {
    let db = temp_db();
    seed_purchase_catalog(&db);

    // cuenta 1 es SAVINGS; pedir CHECKING debe fallar con 57.
    let mut req = base_purchase_request();
    req.processing_code = "002000".to_string();
    let out = authorize_purchase(&db, &req, 100).unwrap();
    assert!(
        matches!(out, PurchaseOutcome::Declined { response_code, reason: DeclineReason::AccountTypeMismatch, .. } if response_code == "57")
    );
    assert_eq!(account_available(&db, 1), 1_000_000);

    // cuenta bloqueada
    let mut blocked = base_purchase_request();
    blocked.stan = "000003".to_string();
    {
        let conn = db.connection();
        conn.execute("UPDATE accounts SET status = 'BLOCKED' WHERE id = 1", [])
            .unwrap();
    }
    let out = authorize_purchase(&db, &blocked, 100).unwrap();
    assert!(
        matches!(out, PurchaseOutcome::Declined { response_code, reason: DeclineReason::CardOrAccountBlocked, .. } if response_code == "57")
    );
}

#[test]
fn purchase_declines_expired_card() {
    let db = temp_db();
    seed_purchase_catalog(&db);
    {
        let conn = db.connection();
        conn.execute(
            "UPDATE cards SET expiry_year = 2000, expiry_month = 1 WHERE id = 1",
            [],
        )
        .unwrap();
    }
    let out = authorize_purchase(&db, &base_purchase_request(), 1_700_000_000).unwrap();
    assert!(
        matches!(out, PurchaseOutcome::Declined { response_code, reason: DeclineReason::CardExpired, .. } if response_code == "54")
    );
}

#[test]
fn purchase_declines_card_with_expired_status_as_54() {
    let db = temp_db();
    seed_purchase_catalog(&db);
    {
        let conn = db.connection();
        conn.execute("UPDATE cards SET status = 'EXPIRED' WHERE id = 1", [])
            .unwrap();
    }
    let out = authorize_purchase(&db, &base_purchase_request(), 100).unwrap();
    match out {
        PurchaseOutcome::Declined {
            authorization_id,
            response_code,
            reason,
            idempotent_replay,
        } => {
            assert!(authorization_id.is_some());
            assert_eq!(response_code, "54");
            assert_eq!(reason, DeclineReason::CardExpired);
            assert!(!idempotent_replay);
        }
        other => panic!("esperaba declinación por tarjeta expirada, got {other:?}"),
    }
    assert_eq!(count_rows(&db, "reservations"), 0);
}

#[test]
fn purchase_declines_malformed_pan_without_durable_row() {
    let db = temp_db();
    seed_purchase_catalog(&db);
    let mut req = base_purchase_request();
    req.pan = "NOT_A_PAN".to_string();
    let out = authorize_purchase(&db, &req, 100).unwrap();
    match out {
        PurchaseOutcome::Declined {
            authorization_id,
            response_code,
            reason,
            ..
        } => {
            assert_eq!(authorization_id, None);
            assert_eq!(response_code, "30");
            assert_eq!(reason, DeclineReason::MalformedRequest);
        }
        other => panic!("esperaba declinación por PAN mal formado, got {other:?}"),
    }
    assert_eq!(count_rows(&db, "purchase_authorizations"), 0);
    assert_eq!(count_rows(&db, "reservations"), 0);
}

#[test]
fn purchase_idempotent_same_identity_same_fingerprint_returns_original() {
    let db = temp_db();
    seed_purchase_catalog(&db);
    let req = base_purchase_request();

    let first = authorize_purchase(&db, &req, 100).unwrap();
    let second = authorize_purchase(&db, &req, 200).unwrap();

    let (id1, id2) = match (first, second) {
        (
            PurchaseOutcome::Approved {
                authorization_id: a,
                idempotent_replay: r1,
                ..
            },
            PurchaseOutcome::Approved {
                authorization_id: b,
                idempotent_replay: r2,
                ..
            },
        ) => {
            assert!(!r1);
            assert!(r2);
            (a, b)
        }
        other => panic!("esperaba aprobaciones, got {other:?}"),
    };
    assert_eq!(id1, id2);
    assert_eq!(
        account_available(&db, 1),
        990_000,
        "no debe debitar dos veces"
    );
    assert_eq!(count_rows(&db, "purchase_authorizations"), 1);
    assert_eq!(count_rows(&db, "reservations"), 1);
}

#[test]
fn purchase_conflict_same_identity_different_fingerprint() {
    let db = temp_db();
    seed_purchase_catalog(&db);
    let req = base_purchase_request();
    let _ = authorize_purchase(&db, &req, 100).unwrap();

    let mut different = req.clone();
    different.content_fingerprint = [9u8; 32];
    let out = authorize_purchase(&db, &different, 100).unwrap();
    match out {
        PurchaseOutcome::Conflict {
            existing_authorization_id,
        } => {
            assert_eq!(existing_authorization_id, 1);
        }
        other => panic!("esperaba conflicto, got {other:?}"),
    }
    assert_eq!(account_available(&db, 1), 990_000);
    assert_eq!(count_rows(&db, "purchase_authorizations"), 1);
    assert_eq!(count_rows(&db, "reservations"), 1);
}

#[test]
fn purchase_expired_reservation_releases_once_and_retry_returns_original() {
    let db = temp_db();
    seed_purchase_catalog(&db);
    let req = base_purchase_request();
    let first = authorize_purchase(&db, &req, 1_000).unwrap();
    assert!(matches!(
        first,
        PurchaseOutcome::Approved {
            idempotent_replay: false,
            ..
        }
    ));
    assert_eq!(account_available(&db, 1), 990_000);

    // Avanza el tiempo más allá de la expiración y hace otra compra distinta (misma cuenta)
    // para forzar la liberación perezosa.
    let mut other = base_purchase_request();
    other.stan = "000002".to_string();
    other.transmission_dt = "0101120100".to_string();
    let other_out = authorize_purchase(&db, &other, 1_000 + RESERVATION_TTL_SECS + 1).unwrap();
    assert!(matches!(other_out, PurchaseOutcome::Approved { .. }));

    // La reserva original expiró y liberó 10_000; la nueva compra descontó 10_000.
    // Neto: 1_000_000 - 10_000 (1ra) + 10_000 (expira) - 10_000 (2da) = 990_000.
    assert_eq!(account_available(&db, 1), 990_000);

    // Reintento exacto de la primera identidad: devuelve resultado original, NO renueva reserva.
    let retry = authorize_purchase(&db, &req, 1_000 + RESERVATION_TTL_SECS + 10).unwrap();
    match retry {
        PurchaseOutcome::Approved {
            authorization_id,
            response_code,
            idempotent_replay,
        } => {
            assert_eq!(authorization_id, 1);
            assert_eq!(response_code, "00");
            assert!(idempotent_replay);
        }
        other => panic!("esperaba replay aprobado, got {other:?}"),
    }

    let (status, resolved_at, reservations_count) = {
        let conn = db.connection();
        let (status, resolved_at): (String, Option<i64>) = conn
            .query_row(
                "SELECT status, resolved_at FROM reservations WHERE authorization_id = 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        let reservations_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM reservations WHERE authorization_id = 1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        (status, resolved_at, reservations_count)
    };
    assert_eq!(status, "EXPIRED");
    assert_eq!(resolved_at, Some(1_000 + RESERVATION_TTL_SECS + 1));
    assert_eq!(
        reservations_count, 1,
        "no debe crear otra reserva para el retry"
    );
    assert_eq!(
        account_available(&db, 1),
        990_000,
        "no debe volver a descontar ni renovar"
    );
}

#[test]
fn purchase_rollback_on_sql_error_does_not_debit_or_persist() {
    let db = temp_db();
    seed_purchase_catalog(&db);
    // Forzar fallo SQL dentro de la transacción: trigger que aborta el INSERT de reserva.
    {
        let conn = db.connection();
        conn.execute_batch(
            "CREATE TRIGGER fail_reservation BEFORE INSERT ON reservations
             BEGIN SELECT RAISE(ABORT, 'boom'); END;",
        )
        .unwrap();
    }

    let req = base_purchase_request();
    let err = authorize_purchase(&db, &req, 100).unwrap_err();
    match err {
        DatabaseError::Sqlite(_) | DatabaseError::Constraint(_) => {}
        other => panic!("esperaba error SQL, got {other:?}"),
    }

    // rollback completo: sin débito, sin autorización, sin reserva.
    assert_eq!(account_available(&db, 1), 1_000_000);
    assert_eq!(count_rows(&db, "purchase_authorizations"), 0);
    assert_eq!(count_rows(&db, "reservations"), 0);
}

#[test]
fn purchase_non_positive_amount_is_rejected_without_durable_row() {
    let db = temp_db();
    seed_purchase_catalog(&db);
    let mut req = base_purchase_request();
    req.amount_cents = 0;
    let out = authorize_purchase(&db, &req, 100).unwrap();
    match out {
        PurchaseOutcome::Declined {
            authorization_id,
            response_code,
            reason,
            ..
        } => {
            assert_eq!(authorization_id, None);
            assert_eq!(response_code, "12");
            assert_eq!(reason, DeclineReason::NonPositiveAmount);
        }
        other => panic!("esperaba declinación, got {other:?}"),
    }
    assert_eq!(count_rows(&db, "purchase_authorizations"), 0);
}

#[test]
fn purchase_concurrency_only_one_approval_when_funds_are_limited() {
    let path = temp_db_path("concurrency");
    let db = Database::open(&path).unwrap();
    seed_purchase_catalog(&db);
    // dejar saldo justo para una compra
    {
        let conn = db.connection();
        conn.execute(
            "UPDATE accounts SET balance_cents = 10000, available_cents = 10000 WHERE id = 1",
            [],
        )
        .unwrap();
    }

    let path_a = path.clone();
    let path_b = path.clone();
    let h1 = std::thread::spawn(move || {
        let db = Database::open(&path_a).unwrap();
        let mut req = base_purchase_request();
        req.stan = "000010".to_string();
        req.content_fingerprint = [1u8; 32];
        authorize_purchase(&db, &req, 100)
    });
    let h2 = std::thread::spawn(move || {
        let db = Database::open(&path_b).unwrap();
        let mut req = base_purchase_request();
        req.stan = "000011".to_string();
        req.transmission_dt = "0101120001".to_string();
        req.content_fingerprint = [2u8; 32];
        authorize_purchase(&db, &req, 100)
    });

    let r1 = h1.join().unwrap().unwrap();
    let r2 = h2.join().unwrap().unwrap();

    let mut approved = 0;
    let mut declined = 0;
    for r in [r1, r2] {
        match r {
            PurchaseOutcome::Approved { .. } => approved += 1,
            PurchaseOutcome::Declined {
                response_code,
                reason,
                ..
            } => {
                assert_eq!(response_code, "51");
                assert_eq!(reason, DeclineReason::InsufficientFunds);
                declined += 1;
            }
            other => panic!("resultado inesperado: {other:?}"),
        }
    }
    assert_eq!(approved, 1);
    assert_eq!(declined, 1);

    let db = Database::open(&path).unwrap();
    assert_eq!(account_available(&db, 1), 0);
    assert_eq!(count_rows(&db, "reservations"), 1);
    let auths = count_rows(&db, "purchase_authorizations");
    assert_eq!(auths, 2); // una aprobada y una rechazada durable

    drop(db);
    for suffix in ["", "-wal", "-shm"] {
        let mut p = path.as_os_str().to_os_string();
        p.push(suffix);
        let _ = std::fs::remove_file(std::path::PathBuf::from(p));
    }
}

#[test]
fn replay_preserves_original_reason_for_shared_code_58() {
    let db = temp_db();
    seed_purchase_catalog(&db);

    let mut bad_terminal = base_purchase_request();
    bad_terminal.terminal_id_41 = "TERM9999".to_string();
    let first = authorize_purchase(&db, &bad_terminal, 100).unwrap();
    let replay = authorize_purchase(&db, &bad_terminal, 200).unwrap();
    assert!(matches!(
        first,
        PurchaseOutcome::Declined {
            authorization_id: Some(1),
            ref response_code,
            reason: DeclineReason::TerminalNotFound,
            idempotent_replay: false,
        } if response_code == "58"
    ));
    assert!(matches!(
        replay,
        PurchaseOutcome::Declined {
            authorization_id: Some(1),
            ref response_code,
            reason: DeclineReason::TerminalNotFound,
            idempotent_replay: true,
        } if response_code == "58"
    ));

    let mut bad_merchant = base_purchase_request();
    bad_merchant.stan = "000002".to_string();
    bad_merchant.merchant_code_42 = "MERCHANT9999".to_string();
    let first = authorize_purchase(&db, &bad_merchant, 100).unwrap();
    let replay = authorize_purchase(&db, &bad_merchant, 200).unwrap();
    assert!(matches!(
        first,
        PurchaseOutcome::Declined {
            authorization_id: Some(2),
            ref response_code,
            reason: DeclineReason::MerchantMismatch,
            idempotent_replay: false,
        } if response_code == "58"
    ));
    assert!(matches!(
        replay,
        PurchaseOutcome::Declined {
            authorization_id: Some(2),
            ref response_code,
            reason: DeclineReason::MerchantMismatch,
            idempotent_replay: true,
        } if response_code == "58"
    ));
    assert_eq!(count_rows(&db, "purchase_authorizations"), 2);
}

#[test]
fn replay_preserves_original_reason_for_shared_code_57() {
    let db = temp_db();
    seed_purchase_catalog(&db);

    let mut mismatch = base_purchase_request();
    mismatch.processing_code = "002000".to_string();
    let first = authorize_purchase(&db, &mismatch, 100).unwrap();
    let replay = authorize_purchase(&db, &mismatch, 200).unwrap();
    assert!(matches!(
        first,
        PurchaseOutcome::Declined {
            authorization_id: Some(1),
            ref response_code,
            reason: DeclineReason::AccountTypeMismatch,
            idempotent_replay: false,
        } if response_code == "57"
    ));
    assert!(matches!(
        replay,
        PurchaseOutcome::Declined {
            authorization_id: Some(1),
            ref response_code,
            reason: DeclineReason::AccountTypeMismatch,
            idempotent_replay: true,
        } if response_code == "57"
    ));

    let mut blocked = base_purchase_request();
    blocked.stan = "000003".to_string();
    {
        let conn = db.connection();
        conn.execute("UPDATE accounts SET status = 'BLOCKED' WHERE id = 1", [])
            .unwrap();
    }
    let first = authorize_purchase(&db, &blocked, 100).unwrap();
    let replay = authorize_purchase(&db, &blocked, 200).unwrap();
    assert!(matches!(
        first,
        PurchaseOutcome::Declined {
            authorization_id: Some(2),
            ref response_code,
            reason: DeclineReason::CardOrAccountBlocked,
            idempotent_replay: false,
        } if response_code == "57"
    ));
    assert!(matches!(
        replay,
        PurchaseOutcome::Declined {
            authorization_id: Some(2),
            ref response_code,
            reason: DeclineReason::CardOrAccountBlocked,
            idempotent_replay: true,
        } if response_code == "57"
    ));
    assert_eq!(count_rows(&db, "purchase_authorizations"), 2);
}

fn prepare_pre_v3_authorization(path: &std::path::Path, decline_reason_id: Option<&str>) {
    let mut conn = rusqlite::Connection::open(path).unwrap();
    conn.pragma_update(None, "foreign_keys", true).unwrap();
    apply_v1_only(&mut conn);
    conn.execute_batch(include_str!("migrations/0002_authorizations.sql"))
        .unwrap();
    let v2_checksum = format!(
        "{:08x}",
        super::migrations::sql_checksum(include_str!("migrations/0002_authorizations.sql"))
    );
    conn.execute(
        "INSERT INTO schema_migrations (version, name, sql_checksum) VALUES (2, 'autorizaciones de compra y reservas', ?1)",
        params![v2_checksum],
    )
    .unwrap();

    if decline_reason_id.is_some() {
        // Base marcada como v3 pero con la columna creada sin el CHECK de la
        // migración real: simula un valor no nulo que `from_durable_id` no conoce.
        conn.execute_batch(
            "ALTER TABLE purchase_authorizations ADD COLUMN decline_reason_id TEXT;",
        )
        .unwrap();
        let v3_checksum = format!(
            "{:08x}",
            super::migrations::sql_checksum(include_str!(
                "migrations/0003_purchase_decline_reasons.sql"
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

fn cleanup_temp_db(path: &std::path::Path) {
    for suffix in ["", "-wal", "-shm"] {
        let mut candidate = path.as_os_str().to_os_string();
        candidate.push(suffix);
        let _ = std::fs::remove_file(std::path::PathBuf::from(candidate));
    }
}

#[test]
fn replay_uses_legacy_p39_fallback_when_decline_reason_id_is_null() {
    let path = temp_db_path("legacy-null-reason");
    prepare_pre_v3_authorization(&path, None);

    let db = Database::open(&path).unwrap(); // aplica v3 sin inventar razón para la fila legacy
    seed::seed_synthetic(&db).unwrap();
    let replay = authorize_purchase(&db, &base_purchase_request(), 200).unwrap();

    assert!(matches!(
        replay,
        PurchaseOutcome::Declined {
            authorization_id: Some(1),
            ref response_code,
            reason: DeclineReason::MerchantMismatch,
            idempotent_replay: true,
        } if response_code == "58"
    ));

    drop(db);
    cleanup_temp_db(&path);
}

#[test]
fn replay_rejects_unknown_decline_reason_id_without_p39_fallback() {
    let path = temp_db_path("unknown-decline-reason");
    prepare_pre_v3_authorization(&path, Some("razon_desconocida"));

    let db = Database::open(&path).unwrap();
    seed::seed_synthetic(&db).unwrap();
    let error = authorize_purchase(&db, &base_purchase_request(), 200).unwrap_err();

    assert!(matches!(
        error,
        DatabaseError::Constraint(ref detail)
            if detail.contains("identificador de razón durable desconocido")
                && detail.contains("razon_desconocida")
    ));

    drop(db);
    cleanup_temp_db(&path);
}

#[test]
fn purchase_uses_rtrim_identity_and_is_idempotent_for_padded_terminal() {
    let db = temp_db();
    seed_purchase_catalog(&db);
    let mut req = base_purchase_request();
    req.terminal_id_41 = "TERM0001        ".to_string(); // padded as on wire (16 chars)
    let first = authorize_purchase(&db, &req, 100).unwrap();
    let second = authorize_purchase(&db, &req, 200).unwrap();
    assert!(matches!(
        first,
        PurchaseOutcome::Approved {
            idempotent_replay: false,
            ..
        }
    ));
    assert!(matches!(
        second,
        PurchaseOutcome::Approved {
            idempotent_replay: true,
            ..
        }
    ));
    assert_eq!(count_rows(&db, "purchase_authorizations"), 1);
}

// ---- Adaptador `PurchaseLedger` sobre la API transaccional ----

fn seeded_purchase_pair() -> (Database, Database) {
    let api = temp_db();
    let ledger = temp_db();
    seed_purchase_catalog(&api);
    seed_purchase_catalog(&ledger);
    (api, ledger)
}

fn assert_same_purchase_result(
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

#[test]
fn sqlite_purchase_ledger_matches_public_api_for_approvals() {
    let (api, ledger) = seeded_purchase_pair();
    let req = base_purchase_request();

    let first = assert_same_purchase_result(&api, &ledger, &req, 1_000);
    assert_eq!(
        first,
        PurchaseOutcome::Approved {
            authorization_id: 1,
            response_code: "00".to_string(),
            idempotent_replay: false,
        }
    );

    let replay = assert_same_purchase_result(&api, &ledger, &req, 1_100);
    assert!(
        matches!(
            replay,
            PurchaseOutcome::Approved {
                idempotent_replay: true,
                ..
            }
        ),
        "el replay idempotente debe coincidir en ambas APIs"
    );

    let mut different = req.clone();
    different.content_fingerprint = [9u8; 32];
    let conflict = assert_same_purchase_result(&api, &ledger, &different, 1_100);
    assert_eq!(
        conflict,
        PurchaseOutcome::Conflict {
            existing_authorization_id: 1
        }
    );
}

#[test]
fn sqlite_purchase_ledger_matches_public_api_for_declines() {
    let (api, ledger) = seeded_purchase_pair();
    let mut insufficient = base_purchase_request();
    insufficient.amount_cents = 2_000_000;
    let declined = assert_same_purchase_result(&api, &ledger, &insufficient, 100);
    assert_eq!(
        declined,
        PurchaseOutcome::Declined {
            authorization_id: Some(1),
            response_code: "51".to_string(),
            reason: DeclineReason::InsufficientFunds,
            idempotent_replay: false,
        }
    );

    let (api, ledger) = seeded_purchase_pair();
    let mut malformed = base_purchase_request();
    malformed.pan = "NOT_A_PAN".to_string();
    let declined = assert_same_purchase_result(&api, &ledger, &malformed, 100);
    assert!(
        matches!(
            declined,
            PurchaseOutcome::Declined {
                authorization_id: None,
                reason: DeclineReason::MalformedRequest,
                ..
            }
        ),
        "el rechazo no persistible debe coincidir en ambas APIs"
    );
}

#[test]
fn sqlite_purchase_ledger_reports_storage_errors_without_sqlite_types() {
    let db = temp_db();
    seed_purchase_catalog(&db);
    {
        let conn = db.connection();
        conn.execute_batch(
            "CREATE TRIGGER fail_reservation BEFORE INSERT ON reservations
             BEGIN SELECT RAISE(ABORT, 'boom'); END;",
        )
        .unwrap();
    }

    let err = db
        .authorize_purchase(&base_purchase_request(), UnixSeconds(100))
        .unwrap_err();
    assert!(matches!(
        err,
        LedgerError::Unavailable { .. } | LedgerError::Constraint(_)
    ));
    assert_eq!(count_rows(&db, "purchase_authorizations"), 0);
}

#[test]
fn sqlite_purchase_ledger_keeps_safe_detail_on_non_constraint_error() {
    let db = temp_db();
    seed_purchase_catalog(&db);
    // Falta de esquema: error SQLite que no es una violación de restricción.
    {
        let conn = db.connection();
        conn.execute_batch("DROP TABLE reservations;").unwrap();
    }

    let req = base_purchase_request();
    let err = db.authorize_purchase(&req, UnixSeconds(100)).unwrap_err();
    match err {
        LedgerError::Unavailable { detail } => {
            assert!(detail.contains("reservations"), "detalle: {detail}");
            assert!(
                !detail.contains(&req.pan),
                "el detalle no debe incluir el PAN"
            );
            assert!(
                !detail.contains("0101120000"),
                "el detalle no debe incluir campos de la solicitud"
            );
        }
        other => panic!("esperaba Unavailable con detalle, got {other:?}"),
    }
    assert_eq!(count_rows(&db, "purchase_authorizations"), 0);
}
