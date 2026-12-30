//! Operación transaccional de autorización de compra (modo DB).
//!
//! Esta capa no depende de `switch`: recibe datos ya extraídos/normalizados y
//! la huella SHA-256 como bytes. No persiste PAN ni Track 2.

use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};

// El contrato vive en `domain`; se re-exporta para conservar las rutas públicas.
pub use crate::domain::purchase::{DeclineReason, PurchaseOutcome, PurchaseRequest};

use super::{Database, DatabaseError};

/// Duración de la reserva aprobada (segundos). Política del simulador.
pub const RESERVATION_TTL_SECS: i64 = 900;

struct ExistingAuth {
    id: i64,
    fingerprint: Vec<u8>,
    fingerprint_version: i64,
    response_code: String,
    decline_reason_id: Option<String>,
}

struct ResolvedTerminal {
    terminal_id: i64,
    merchant_id: i64,
    merchant_code_42: Option<String>,
}

struct ResolvedCard {
    card_id: i64,
    account_id: i64,
    status: String,
    expiry_year: i64,
    expiry_month: i64,
}

struct ResolvedAccount {
    account_type: String,
    currency: String,
    status: String,
}

/// Autoriza una compra de forma transaccional (IMMEDIATE).
///
/// `now` es el timestamp Unix UTC inyectado (segundos).
pub fn authorize_purchase(
    db: &Database,
    req: &PurchaseRequest,
    now: i64,
) -> Result<PurchaseOutcome, DatabaseError> {
    let mut conn = db.connection();
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(DatabaseError::from_sqlite)?;

    let outcome = authorize_purchase_tx(&tx, req, now)?;

    // Solo confirmamos si no hubo error SQL (los errores SQL ya propagaron antes).
    tx.commit().map_err(DatabaseError::from_sqlite)?;
    Ok(outcome)
}

/// Autoriza un lote de compras en una única transacción con un `COMMIT` final.
///
/// Cada compra se ejecuta bajo un `SAVEPOINT`: si una falla, se revierte solo
/// ella y las demás siguen. Si SQLite aborta toda la transacción
/// (`is_autocommit()`), el lote completo falla.
#[expect(dead_code)]
pub(crate) fn authorize_purchase_batch(
    db: &Database,
    batch: &[(PurchaseRequest, i64)],
) -> Result<Vec<Result<PurchaseOutcome, DatabaseError>>, DatabaseError> {
    let mut conn = db.connection();
    let mut tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(DatabaseError::from_sqlite)?;
    let mut results = Vec::with_capacity(batch.len());

    for (request, now) in batch {
        let savepoint = tx.savepoint().map_err(DatabaseError::from_sqlite)?;
        let result = authorize_purchase_tx(&savepoint, request, *now);
        match &result {
            Ok(_) => savepoint.commit().map_err(DatabaseError::from_sqlite)?,
            Err(_) => savepoint.finish().map_err(DatabaseError::from_sqlite)?,
        }
        if tx.is_autocommit() {
            return Err(DatabaseError::Constraint("SQLite abortó el lote".into()));
        }
        results.push(result);
    }

    tx.commit().map_err(DatabaseError::from_sqlite)?;
    Ok(results)
}

fn authorize_purchase_tx(
    tx: &Connection,
    req: &PurchaseRequest,
    now: i64,
) -> Result<PurchaseOutcome, DatabaseError> {
    let normalized_terminal = crate::domain::purchase::normalize_terminal_id(&req.terminal_id_41);

    // 1) Idempotencia por identidad durable (solo si la identidad es canónica).
    if let (Some(term), true, true) = (
        normalized_terminal.as_deref(),
        crate::domain::purchase::is_digits_len(&req.stan, 6),
        crate::domain::purchase::is_digits_len(&req.transmission_dt, 10),
    ) {
        if req.mti == "0200" {
            if let Some(existing) =
                find_existing(tx, term, &req.mti, &req.stan, &req.transmission_dt)?
            {
                if existing.fingerprint_version == req.fingerprint_version
                    && existing.fingerprint.as_slice() == req.content_fingerprint.as_slice()
                {
                    let idempotent_replay = true;
                    if existing.response_code == "00" {
                        return Ok(PurchaseOutcome::Approved {
                            authorization_id: existing.id,
                            response_code: existing.response_code,
                            idempotent_replay,
                        });
                    }
                    let reason = match existing.decline_reason_id.as_deref() {
                        Some(id) => DeclineReason::from_durable_id(id).ok_or_else(|| {
                            DatabaseError::Constraint(format!(
                                "identificador de razón durable desconocido: {id}"
                            ))
                        })?,
                        None => DeclineReason::from_response_code(&existing.response_code),
                    };
                    return Ok(PurchaseOutcome::Declined {
                        authorization_id: Some(existing.id),
                        response_code: existing.response_code.clone(),
                        reason,
                        idempotent_replay,
                    });
                }
                return Ok(PurchaseOutcome::Conflict {
                    existing_authorization_id: existing.id,
                });
            }
        }
    }

    // 2) Validaciones estructurales (no persistibles si violan esquema).
    let validated = match crate::domain::purchase::validate_purchase_request_after_idempotency(req)
    {
        Ok(v) => v,
        Err(reason) => return Ok(PurchaseOutcome::declined(None, reason, false)),
    };
    let terminal_id_41 = validated.terminal_id_41;
    let merchant_code_42 = validated.merchant_code_42;

    // 3) Resolver terminal/comercio.
    let terminal = find_terminal(tx, &terminal_id_41)?;
    let Some(terminal) = terminal else {
        let params = InsertParams {
            tx,
            terminal_id_41: &terminal_id_41,
            req,
            merchant_code_42: &merchant_code_42,
            terminal_id: None,
            merchant_id: None,
            card_id: None,
            account_id: None,
            response_code: DeclineReason::TerminalNotFound.response_code(),
            decline_reason_id: DeclineReason::TerminalNotFound.durable_id(),
            now,
        };
        let id = insert_authorization_row(params)?;
        return Ok(PurchaseOutcome::declined(
            Some(id),
            DeclineReason::TerminalNotFound,
            false,
        ));
    };

    let merchant_ok = crate::domain::purchase::merchant_code_matches(
        terminal.merchant_code_42.as_deref(),
        &merchant_code_42,
    );
    if !merchant_ok {
        let params = InsertParams {
            tx,
            terminal_id_41: &terminal_id_41,
            req,
            merchant_code_42: &merchant_code_42,
            terminal_id: Some(terminal.terminal_id),
            merchant_id: Some(terminal.merchant_id),
            card_id: None,
            account_id: None,
            response_code: DeclineReason::MerchantMismatch.response_code(),
            decline_reason_id: DeclineReason::MerchantMismatch.durable_id(),
            now,
        };
        let id = insert_authorization_row(params)?;
        return Ok(PurchaseOutcome::declined(
            Some(id),
            DeclineReason::MerchantMismatch,
            false,
        ));
    }

    // 4) Resolver tarjeta por PAN.
    let pan = crate::domain::Pan::new(&req.pan).ok();
    let Some(pan) = pan else {
        return Ok(PurchaseOutcome::declined(
            None,
            DeclineReason::MalformedRequest,
            false,
        ));
    };
    let card = find_card_by_pan(tx, pan.as_str())?;
    let Some(card) = card else {
        let params = InsertParams {
            tx,
            terminal_id_41: &terminal_id_41,
            req,
            merchant_code_42: &merchant_code_42,
            terminal_id: Some(terminal.terminal_id),
            merchant_id: Some(terminal.merchant_id),
            card_id: None,
            account_id: None,
            response_code: DeclineReason::PanNotFound.response_code(),
            decline_reason_id: DeclineReason::PanNotFound.durable_id(),
            now,
        };
        let id = insert_authorization_row(params)?;
        return Ok(PurchaseOutcome::declined(
            Some(id),
            DeclineReason::PanNotFound,
            false,
        ));
    };

    // 5) Resolver cuenta.
    let account = find_account(tx, card.account_id)?;
    let Some(account) = account else {
        // referencia rota: tratar como error de integridad
        return Err(DatabaseError::NotFound {
            entity: "account",
            key: card.account_id.to_string(),
        });
    };

    // 6) Reglas de negocio (persistibles).
    let eligibility = crate::domain::purchase::evaluate_card_account_eligibility(
        &crate::domain::purchase::CardEligibility {
            status: card.status.clone(),
            expiry_year: card.expiry_year,
            expiry_month: card.expiry_month,
        },
        &crate::domain::purchase::AccountEligibility {
            account_type: account.account_type.clone(),
            currency: account.currency.clone(),
            status: account.status.clone(),
        },
        &req.processing_code,
        now,
    );
    if let Err(reason) = eligibility {
        let auth_id = if reason.is_durable() {
            let params = InsertParams {
                tx,
                terminal_id_41: &terminal_id_41,
                req,
                merchant_code_42: &merchant_code_42,
                terminal_id: Some(terminal.terminal_id),
                merchant_id: Some(terminal.merchant_id),
                card_id: Some(card.card_id),
                account_id: Some(card.account_id),
                response_code: reason.response_code(),
                decline_reason_id: reason.durable_id(),
                now,
            };
            Some(insert_authorization_row(params)?)
        } else {
            // Catálogo solo admite COP. Si aparece otra moneda, se rechaza como no soportado.
            // No se persiste: el caso no debería ocurrir con el catálogo actual y evita
            // asumir un mapeo durable adicional.
            None
        };
        return Ok(PurchaseOutcome::declined(auth_id, reason, false));
    }

    // 7) Vencer reservas expiradas de la cuenta (libera disponible una vez).
    expire_reservations(tx, card.account_id, now)?;

    // 8) Debitar disponible de forma condicional y registrar aprobación + reserva.
    let mut debit_stmt = tx
        .prepare_cached(
            "UPDATE accounts
             SET available_cents = available_cents - ?1
             WHERE id = ?2 AND status = 'ACTIVE' AND currency = 'COP' AND available_cents >= ?1",
        )
        .map_err(DatabaseError::from_sqlite)?;
    let updated = debit_stmt
        .execute(params![req.amount_cents, card.account_id])
        .map_err(DatabaseError::from_sqlite)?;

    if updated == 0 {
        // No se debita. Puede ser fondos insuficientes u otro cambio de estado; re-leer por claridad.
        let current =
            find_account(tx, card.account_id)?.ok_or_else(|| DatabaseError::NotFound {
                entity: "account",
                key: card.account_id.to_string(),
            })?;
        let reason =
            crate::domain::purchase::classify_debit_failure(&current.status, &current.currency);
        let params = InsertParams {
            tx,
            terminal_id_41: &terminal_id_41,
            req,
            merchant_code_42: &merchant_code_42,
            terminal_id: Some(terminal.terminal_id),
            merchant_id: Some(terminal.merchant_id),
            card_id: Some(card.card_id),
            account_id: Some(card.account_id),
            response_code: reason.response_code(),
            decline_reason_id: reason.durable_id(),
            now,
        };
        let id = insert_authorization_row(params)?;
        return Ok(PurchaseOutcome::declined(Some(id), reason, false));
    }

    let params = InsertParams {
        tx,
        terminal_id_41: &terminal_id_41,
        req,
        merchant_code_42: &merchant_code_42,
        terminal_id: Some(terminal.terminal_id),
        merchant_id: Some(terminal.merchant_id),
        card_id: Some(card.card_id),
        account_id: Some(card.account_id),
        response_code: "00",
        decline_reason_id: None,
        now,
    };
    let auth_id = insert_authorization_row(params)?;

    let expires_at = now
        .checked_add(RESERVATION_TTL_SECS)
        .ok_or_else(|| DatabaseError::Constraint("reservation expires_at overflow".to_string()))?;
    let mut reserve_stmt = tx
        .prepare_cached(
            "INSERT INTO reservations (authorization_id, account_id, amount_cents, status, created_at, expires_at, resolved_at)
             VALUES (?1, ?2, ?3, 'RESERVED', ?4, ?5, NULL)",
        )
        .map_err(DatabaseError::from_sqlite)?;
    reserve_stmt
        .execute(params![
            auth_id,
            card.account_id,
            req.amount_cents,
            now,
            expires_at
        ])
        .map_err(DatabaseError::from_sqlite)?;

    Ok(PurchaseOutcome::Approved {
        authorization_id: auth_id,
        response_code: "00".to_string(),
        idempotent_replay: false,
    })
}

fn find_existing(
    tx: &Connection,
    terminal_id_41: &str,
    mti: &str,
    stan: &str,
    transmission_dt: &str,
) -> Result<Option<ExistingAuth>, DatabaseError> {
    let mut stmt = tx
        .prepare_cached(
            "SELECT id, content_fingerprint, fingerprint_version, response_code, decline_reason_id
             FROM purchase_authorizations
             WHERE terminal_id_41 = ?1 AND mti = ?2 AND stan = ?3 AND transmission_dt = ?4",
        )
        .map_err(DatabaseError::from_sqlite)?;
    let row = stmt
        .query_row(params![terminal_id_41, mti, stan, transmission_dt], |row| {
            Ok(ExistingAuth {
                id: row.get(0)?,
                fingerprint: row.get(1)?,
                fingerprint_version: row.get(2)?,
                response_code: row.get(3)?,
                decline_reason_id: row.get(4)?,
            })
        })
        .optional()
        .map_err(DatabaseError::from_sqlite)?;
    Ok(row)
}

fn find_terminal(
    tx: &Connection,
    terminal_id_41: &str,
) -> Result<Option<ResolvedTerminal>, DatabaseError> {
    let mut stmt = tx
        .prepare_cached(
            "SELECT t.id, t.merchant_id, m.merchant_code_42
             FROM terminals t
             JOIN merchants m ON m.id = t.merchant_id
             WHERE t.terminal_id_41 = ?1",
        )
        .map_err(DatabaseError::from_sqlite)?;
    let row = stmt
        .query_row(params![terminal_id_41], |row| {
            Ok(ResolvedTerminal {
                terminal_id: row.get(0)?,
                merchant_id: row.get(1)?,
                merchant_code_42: row.get(2)?,
            })
        })
        .optional()
        .map_err(DatabaseError::from_sqlite)?;
    Ok(row)
}

fn find_card_by_pan(tx: &Connection, pan: &str) -> Result<Option<ResolvedCard>, DatabaseError> {
    let mut stmt = tx
        .prepare_cached(
            "SELECT id, account_id, status, expiry_year, expiry_month
             FROM cards WHERE pan = ?1",
        )
        .map_err(DatabaseError::from_sqlite)?;
    let row = stmt
        .query_row(params![pan], |row| {
            Ok(ResolvedCard {
                card_id: row.get(0)?,
                account_id: row.get(1)?,
                status: row.get(2)?,
                expiry_year: row.get(3)?,
                expiry_month: row.get(4)?,
            })
        })
        .optional()
        .map_err(DatabaseError::from_sqlite)?;
    Ok(row)
}

fn find_account(
    tx: &Connection,
    account_id: i64,
) -> Result<Option<ResolvedAccount>, DatabaseError> {
    let mut stmt = tx
        .prepare_cached(
            "SELECT account_type, currency, status
             FROM accounts WHERE id = ?1",
        )
        .map_err(DatabaseError::from_sqlite)?;
    let row = stmt
        .query_row(params![account_id], |row| {
            Ok(ResolvedAccount {
                account_type: row.get(0)?,
                currency: row.get(1)?,
                status: row.get(2)?,
            })
        })
        .optional()
        .map_err(DatabaseError::from_sqlite)?;
    Ok(row)
}

fn expire_reservations(tx: &Connection, account_id: i64, now: i64) -> Result<(), DatabaseError> {
    // Seleccionar reservas vencidas RESERVADAS para esta cuenta y liberarlas.
    // Hacemos en dos pasos dentro de la misma tx IMMEDIATE.
    let mut select_stmt = tx
        .prepare_cached(
            "SELECT id, amount_cents FROM reservations
             WHERE account_id = ?1 AND status = 'RESERVED' AND expires_at <= ?2",
        )
        .map_err(DatabaseError::from_sqlite)?;
    let rows = select_stmt
        .query_map(params![account_id, now], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?))
        })
        .map_err(DatabaseError::from_sqlite)?;
    let mut to_expire: Vec<(i64, i64)> = Vec::new();
    for row in rows {
        to_expire.push(row.map_err(DatabaseError::from_sqlite)?);
    }
    drop(select_stmt);

    let mut update_stmt = tx
        .prepare_cached(
            "UPDATE reservations
             SET status = 'EXPIRED', resolved_at = ?1
             WHERE id = ?2 AND status = 'RESERVED'",
        )
        .map_err(DatabaseError::from_sqlite)?;
    let mut release_stmt = tx
        .prepare_cached("UPDATE accounts SET available_cents = available_cents + ?1 WHERE id = ?2")
        .map_err(DatabaseError::from_sqlite)?;

    for (reservation_id, amount_cents) in to_expire {
        let changed = update_stmt
            .execute(params![now, reservation_id])
            .map_err(DatabaseError::from_sqlite)?;
        if changed == 1 {
            // devolver disponible exactamente una vez (solo si realmente pasó a EXPIRED)
            release_stmt
                .execute(params![amount_cents, account_id])
                .map_err(DatabaseError::from_sqlite)?;
        }
    }
    Ok(())
}

/// Parámetros agrupados para inserción de decisiones y autorizaciones.
/// Evita repetir la misma firma en múltiples puntos del flujo transaccional.
#[derive(Clone, Debug)]
struct InsertParams<'a> {
    tx: &'a Connection,
    terminal_id_41: &'a str,
    req: &'a PurchaseRequest,
    merchant_code_42: &'a str,
    terminal_id: Option<i64>,
    merchant_id: Option<i64>,
    card_id: Option<i64>,
    account_id: Option<i64>,
    response_code: &'a str,
    decline_reason_id: Option<&'a str>,
    now: i64,
}

fn insert_authorization_row(params: InsertParams) -> Result<i64, DatabaseError> {
    let mut stmt = params
        .tx
        .prepare_cached(
            "INSERT INTO purchase_authorizations (
        terminal_id_41, mti, stan, transmission_dt, processing_code,
        amount_cents, currency, merchant_code_42, terminal_id, merchant_id,
        card_id, account_id, content_fingerprint, fingerprint_version,
        response_code, decline_reason_id, created_at
    ) VALUES (?1, '0200', ?2, ?3, ?4, ?5, 'COP', ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
        )
        .map_err(DatabaseError::from_sqlite)?;
    stmt.execute(params![
        params.terminal_id_41,
        params.req.stan,
        params.req.transmission_dt,
        params.req.processing_code,
        params.req.amount_cents,
        params.merchant_code_42,
        params.terminal_id,
        params.merchant_id,
        params.card_id,
        params.account_id,
        params.req.content_fingerprint.as_slice(),
        params.req.fingerprint_version,
        params.response_code,
        params.decline_reason_id,
        params.now,
    ])
    .map_err(DatabaseError::from_sqlite)?;
    Ok(params.tx.last_insert_rowid())
}
