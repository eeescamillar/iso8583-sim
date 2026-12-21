//! Pruebas de autorización de compra, replay idempotente duradero y el
//! adaptador `PurchaseLedger`.

use super::{
    TestAuthRow, account_available, assert_same_purchase_result, base_purchase_request,
    cleanup_temp_db, count_rows, insert_authorization, insert_v2_prereqs,
    prepare_pre_v3_authorization, seed_purchase_catalog, seeded_purchase_pair, temp_db,
    temp_db_path,
};
use crate::domain::{DeclineReason, LedgerError, PurchaseLedger, PurchaseOutcome, UnixSeconds};
use crate::infrastructure::database::{
    Database, DatabaseError, RESERVATION_TTL_SECS, authorize_purchase, seed,
};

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
