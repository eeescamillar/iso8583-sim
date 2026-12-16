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

    // Reaplicar no debe fallar ni duplicar filas.
    super::migrations::apply(&mut connection).unwrap();
    let count: i64 = connection
        .query_row("SELECT COUNT(*) FROM schema_migrations", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(count, 1);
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
