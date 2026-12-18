//! Operación transaccional de autorización de compra (modo DB).
//!
//! Esta capa no depende de `switch`: recibe datos ya extraídos/normalizados y
//! la huella SHA-256 como bytes. No persiste PAN ni Track 2.

use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};

use crate::domain::TerminalId41;

use super::{Database, DatabaseError};

/// Duración de la reserva aprobada (segundos). Política del simulador.
pub const RESERVATION_TTL_SECS: i64 = 900;

/// Solicitud de autorización de compra (datos ya extraídos).
#[derive(Clone)]
pub struct PurchaseRequest {
    /// P-41 tal como llega (se normaliza con semántica rtrim, igual que TerminalId41).
    pub terminal_id_41: String,
    /// MTI (debe ser `0200`).
    pub mti: String,
    /// STAN (6 dígitos).
    pub stan: String,
    /// P-7 transmisión (10 dígitos, opaco).
    pub transmission_dt: String,
    /// P-3 (000000/001000/002000/003000).
    pub processing_code: String,
    /// Monto en centavos (debe ser > 0 en modo DB).
    pub amount_cents: i64,
    /// Moneda P-49 ("170" esperado para COP).
    pub currency_49: String,
    /// P-42 recibido (se normaliza quitando solo padding final/espacios derechos).
    pub merchant_code_42: String,
    /// PAN extraído del Track 2 (no se persiste).
    pub pan: String,
    /// Huella SHA-256 v1 del contenido canónico.
    pub content_fingerprint: [u8; 32],
    /// Versión de la huella.
    pub fingerprint_version: i64,
}

impl std::fmt::Debug for PurchaseRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PurchaseRequest")
            .field("terminal_id_41", &self.terminal_id_41)
            .field("mti", &self.mti)
            .field("stan", &self.stan)
            .field("transmission_dt", &self.transmission_dt)
            .field("processing_code", &self.processing_code)
            .field("amount_cents", &self.amount_cents)
            .field("currency_49", &self.currency_49)
            .field("merchant_code_42", &self.merchant_code_42)
            .field("pan", &"[REDACTED]")
            .field("content_fingerprint", &"[REDACTED]")
            .field("fingerprint_version", &self.fingerprint_version)
            .finish()
    }
}

/// Razón tipada de rechazo/resultado no aprobado.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeclineReason {
    /// P-3 desconocido o moneda P-49 no soportada (código durable 12).
    UnsupportedTransaction,
    /// Monto no positivo en modo DB (mapeo 12 acordado; no persistible por esquema).
    NonPositiveAmount,
    /// P-41/P-42/PAN/STAN/P-7/MTI con formato inválido para la operación DB (30/12 según caso).
    MalformedRequest,
    /// Terminal P-41 no registrado.
    TerminalNotFound,
    /// Comercio no coincide con P-42 o no tiene código configurado.
    MerchantMismatch,
    /// PAN no registrado.
    PanNotFound,
    /// Tarjeta vencida (según política de vigencia disponible en DB: status/expiry no usable).
    CardExpired,
    /// Tarjeta o cuenta bloqueada/cerrada/no activa.
    CardOrAccountBlocked,
    /// P-3 explícito exige tipo de cuenta distinto al de la cuenta asociada.
    AccountTypeMismatch,
    /// Fondos/disponible insuficiente.
    InsufficientFunds,
}

impl DeclineReason {
    /// Código P-39 durable acordado, si existe mapeo fijo.
    pub fn durable_response_code(&self) -> Option<&'static str> {
        match self {
            Self::UnsupportedTransaction | Self::NonPositiveAmount => Some("12"),
            Self::MalformedRequest => Some("30"),
            Self::TerminalNotFound | Self::MerchantMismatch => Some("58"),
            Self::PanNotFound => Some("14"),
            Self::CardExpired => Some("54"),
            Self::CardOrAccountBlocked | Self::AccountTypeMismatch => Some("57"),
            Self::InsufficientFunds => Some("51"),
        }
    }

    /// Si la decisión puede persistirse en `purchase_authorizations` con el esquema v2.
    /// Rechazos por formato/monto que violarían CHECKs del esquema no se persisten.
    pub fn is_durable(&self) -> bool {
        !matches!(
            self,
            Self::NonPositiveAmount | Self::MalformedRequest | Self::UnsupportedTransaction
        )
    }
}

/// Resultado de la operación.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PurchaseOutcome {
    /// Aprobada (nueva o repetición idempotente de la misma identidad+huella).
    Approved {
        authorization_id: i64,
        response_code: String,
        idempotent_replay: bool,
    },
    /// Rechazada con decisión durable persistida (nueva o repetición idempotente).
    Declined {
        authorization_id: Option<i64>,
        response_code: String,
        reason: DeclineReason,
        idempotent_replay: bool,
    },
    /// Misma identidad pero huella distinta: conflicto, no se reserva ni se persiste.
    Conflict { existing_authorization_id: i64 },
}

struct ExistingAuth {
    id: i64,
    fingerprint: Vec<u8>,
    fingerprint_version: i64,
    response_code: String,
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

fn authorize_purchase_tx(
    tx: &rusqlite::Transaction<'_>,
    req: &PurchaseRequest,
    now: i64,
) -> Result<PurchaseOutcome, DatabaseError> {
    let normalized_terminal = normalize_terminal_id(&req.terminal_id_41);
    let normalized_merchant = normalize_merchant_code(&req.merchant_code_42);

    // 1) Idempotencia por identidad durable (solo si la identidad es canónica).
    if let (Some(term), true, true) = (
        normalized_terminal.as_deref(),
        is_digits_len(&req.stan, 6),
        is_digits_len(&req.transmission_dt, 10),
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
                    return Ok(PurchaseOutcome::Declined {
                        authorization_id: Some(existing.id),
                        response_code: existing.response_code.clone(),
                        reason: reason_from_response_code(&existing.response_code),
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
    if req.mti != "0200" || !is_digits_len(&req.stan, 6) || !is_digits_len(&req.transmission_dt, 10)
    {
        return Ok(PurchaseOutcome::Declined {
            authorization_id: None,
            response_code: "30".to_string(),
            reason: DeclineReason::MalformedRequest,
            idempotent_replay: false,
        });
    }
    let (Some(terminal_id_41), Some(merchant_code_42)) = (normalized_terminal, normalized_merchant)
    else {
        return Ok(PurchaseOutcome::Declined {
            authorization_id: None,
            response_code: "30".to_string(),
            reason: DeclineReason::MalformedRequest,
            idempotent_replay: false,
        });
    };

    if req.amount_cents <= 0 {
        return Ok(PurchaseOutcome::Declined {
            authorization_id: None,
            response_code: "12".to_string(),
            reason: DeclineReason::NonPositiveAmount,
            idempotent_replay: false,
        });
    }

    if !is_supported_processing_code(&req.processing_code) || req.currency_49 != "170" {
        return Ok(PurchaseOutcome::Declined {
            authorization_id: None,
            response_code: "12".to_string(),
            reason: DeclineReason::UnsupportedTransaction,
            idempotent_replay: false,
        });
    }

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
            response_code: "58",
            now,
        };
        let id = insert_authorization_row(params)?;
        return Ok(PurchaseOutcome::Declined {
            authorization_id: Some(id),
            response_code: "58".to_string(),
            reason: DeclineReason::TerminalNotFound,
            idempotent_replay: false,
        });
    };

    let merchant_ok = terminal
        .merchant_code_42
        .as_deref()
        .map(|c| c == merchant_code_42)
        .unwrap_or(false);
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
            response_code: "58",
            now,
        };
        let id = insert_authorization_row(params)?;
        return Ok(PurchaseOutcome::Declined {
            authorization_id: Some(id),
            response_code: "58".to_string(),
            reason: DeclineReason::MerchantMismatch,
            idempotent_replay: false,
        });
    }

    // 4) Resolver tarjeta por PAN.
    let pan = crate::domain::Pan::new(&req.pan).ok();
    let Some(pan) = pan else {
        return Ok(PurchaseOutcome::Declined {
            authorization_id: None,
            response_code: "30".to_string(),
            reason: DeclineReason::MalformedRequest,
            idempotent_replay: false,
        });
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
            response_code: "14",
            now,
        };
        let id = insert_authorization_row(params)?;
        return Ok(PurchaseOutcome::Declined {
            authorization_id: Some(id),
            response_code: "14".to_string(),
            reason: DeclineReason::PanNotFound,
            idempotent_replay: false,
        });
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
    if card.status == "EXPIRED" || is_card_expired(card.expiry_year, card.expiry_month, now) {
        let params = InsertParams {
            tx,
            terminal_id_41: &terminal_id_41,
            req,
            merchant_code_42: &merchant_code_42,
            terminal_id: Some(terminal.terminal_id),
            merchant_id: Some(terminal.merchant_id),
            card_id: Some(card.card_id),
            account_id: Some(card.account_id),
            response_code: "54",
            now,
        };
        let id = insert_authorization_row(params)?;
        return Ok(PurchaseOutcome::Declined {
            authorization_id: Some(id),
            response_code: "54".to_string(),
            reason: DeclineReason::CardExpired,
            idempotent_replay: false,
        });
    }

    if card.status != "ACTIVE" || account.status != "ACTIVE" {
        let params = InsertParams {
            tx,
            terminal_id_41: &terminal_id_41,
            req,
            merchant_code_42: &merchant_code_42,
            terminal_id: Some(terminal.terminal_id),
            merchant_id: Some(terminal.merchant_id),
            card_id: Some(card.card_id),
            account_id: Some(card.account_id),
            response_code: "57",
            now,
        };
        let id = insert_authorization_row(params)?;
        return Ok(PurchaseOutcome::Declined {
            authorization_id: Some(id),
            response_code: "57".to_string(),
            reason: DeclineReason::CardOrAccountBlocked,
            idempotent_replay: false,
        });
    }

    if account.currency != "COP" {
        // Catálogo solo admite COP. Si aparece otra moneda, se rechaza como no soportado.
        // No se persiste: el caso no debería ocurrir con el catálogo actual y evita
        // asumir un mapeo durable adicional.
        return Ok(PurchaseOutcome::Declined {
            authorization_id: None,
            response_code: "12".to_string(),
            reason: DeclineReason::UnsupportedTransaction,
            idempotent_replay: false,
        });
    }

    if let Some(required) = required_account_type(&req.processing_code) {
        if account.account_type != required {
            let params = InsertParams {
                tx,
                terminal_id_41: &terminal_id_41,
                req,
                merchant_code_42: &merchant_code_42,
                terminal_id: Some(terminal.terminal_id),
                merchant_id: Some(terminal.merchant_id),
                card_id: Some(card.card_id),
                account_id: Some(card.account_id),
                response_code: "57",
                now,
            };
            let id = insert_authorization_row(params)?;
            return Ok(PurchaseOutcome::Declined {
                authorization_id: Some(id),
                response_code: "57".to_string(),
                reason: DeclineReason::AccountTypeMismatch,
                idempotent_replay: false,
            });
        }
    }

    // 7) Vencer reservas expiradas de la cuenta (libera disponible una vez).
    expire_reservations(tx, card.account_id, now)?;

    // 8) Debitar disponible de forma condicional y registrar aprobación + reserva.
    let updated = tx
        .execute(
            "UPDATE accounts
             SET available_cents = available_cents - ?1
             WHERE id = ?2 AND status = 'ACTIVE' AND currency = 'COP' AND available_cents >= ?1",
            params![req.amount_cents, card.account_id],
        )
        .map_err(DatabaseError::from_sqlite)?;

    if updated == 0 {
        // No se debita. Puede ser fondos insuficientes u otro cambio de estado; re-leer por claridad.
        let current =
            find_account(tx, card.account_id)?.ok_or_else(|| DatabaseError::NotFound {
                entity: "account",
                key: card.account_id.to_string(),
            })?;
        let (code, reason) = if current.status != "ACTIVE" || current.currency != "COP" {
            ("57", DeclineReason::CardOrAccountBlocked)
        } else {
            ("51", DeclineReason::InsufficientFunds)
        };
        let params = InsertParams {
            tx,
            terminal_id_41: &terminal_id_41,
            req,
            merchant_code_42: &merchant_code_42,
            terminal_id: Some(terminal.terminal_id),
            merchant_id: Some(terminal.merchant_id),
            card_id: Some(card.card_id),
            account_id: Some(card.account_id),
            response_code: code,
            now,
        };
        let id = insert_authorization_row(params)?;
        return Ok(PurchaseOutcome::Declined {
            authorization_id: Some(id),
            response_code: code.to_string(),
            reason,
            idempotent_replay: false,
        });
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
        now,
    };
    let auth_id = insert_authorization_row(params)?;

    let expires_at = now
        .checked_add(RESERVATION_TTL_SECS)
        .ok_or_else(|| DatabaseError::Constraint("reservation expires_at overflow".to_string()))?;
    tx.execute(
        "INSERT INTO reservations (authorization_id, account_id, amount_cents, status, created_at, expires_at, resolved_at)
         VALUES (?1, ?2, ?3, 'RESERVED', ?4, ?5, NULL)",
        params![auth_id, card.account_id, req.amount_cents, now, expires_at],
    )
    .map_err(DatabaseError::from_sqlite)?;

    Ok(PurchaseOutcome::Approved {
        authorization_id: auth_id,
        response_code: "00".to_string(),
        idempotent_replay: false,
    })
}

fn normalize_terminal_id(raw: &str) -> Option<String> {
    TerminalId41::new(raw).ok().map(|v| v.as_str().to_string())
}

fn normalize_merchant_code(raw: &str) -> Option<String> {
    let trimmed = raw.trim_end_matches(' ');
    if trimmed.is_empty() || trimmed.len() > 15 {
        return None;
    }
    if !trimmed.bytes().all(|b| (b' '..=b'~').contains(&b)) {
        return None;
    }
    Some(trimmed.to_string())
}

fn is_digits_len(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| b.is_ascii_digit())
}

fn is_supported_processing_code(code: &str) -> bool {
    matches!(code, "000000" | "001000" | "002000" | "003000")
}

fn required_account_type(processing_code: &str) -> Option<&'static str> {
    match processing_code {
        "001000" => Some("SAVINGS"),
        "002000" => Some("CHECKING"),
        "003000" => Some("CREDIT"),
        "000000" => None,
        _ => None,
    }
}

fn reason_from_response_code(code: &str) -> DeclineReason {
    match code {
        "12" => DeclineReason::UnsupportedTransaction,
        "30" => DeclineReason::MalformedRequest,
        "14" => DeclineReason::PanNotFound,
        "51" => DeclineReason::InsufficientFunds,
        "54" => DeclineReason::CardExpired,
        "57" => DeclineReason::CardOrAccountBlocked,
        "58" => DeclineReason::MerchantMismatch,
        _ => DeclineReason::UnsupportedTransaction,
    }
}

fn is_card_expired(expiry_year: i64, expiry_month: i64, now: i64) -> bool {
    // Política conservadora basada en calendario UTC: expira al inicio del mes siguiente.
    // (evita dependencia de zona horaria; suficiente para datos sintéticos)
    let year = expiry_year;
    let month = expiry_month;
    if !(2000..=2099).contains(&year) || !(1..=12).contains(&month) {
        return true;
    }
    let (next_year, next_month) = if month == 12 {
        (year + 1, 1)
    } else {
        (year, month + 1)
    };
    let expiry_boundary = days_from_civil(next_year, next_month, 1) * 86_400;
    now >= expiry_boundary
}

fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    // algoritmo civil_from_days inverso (Howard Hinnant), dominio público.
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = month + if month > 2 { -3 } else { 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn find_existing(
    tx: &Connection,
    terminal_id_41: &str,
    mti: &str,
    stan: &str,
    transmission_dt: &str,
) -> Result<Option<ExistingAuth>, DatabaseError> {
    let row = tx
        .query_row(
            "SELECT id, content_fingerprint, fingerprint_version, response_code
             FROM purchase_authorizations
             WHERE terminal_id_41 = ?1 AND mti = ?2 AND stan = ?3 AND transmission_dt = ?4",
            params![terminal_id_41, mti, stan, transmission_dt],
            |row| {
                Ok(ExistingAuth {
                    id: row.get(0)?,
                    fingerprint: row.get(1)?,
                    fingerprint_version: row.get(2)?,
                    response_code: row.get(3)?,
                })
            },
        )
        .optional()
        .map_err(DatabaseError::from_sqlite)?;
    Ok(row)
}

fn find_terminal(
    tx: &Connection,
    terminal_id_41: &str,
) -> Result<Option<ResolvedTerminal>, DatabaseError> {
    let row = tx
        .query_row(
            "SELECT t.id, t.merchant_id, m.merchant_code_42
             FROM terminals t
             JOIN merchants m ON m.id = t.merchant_id
             WHERE t.terminal_id_41 = ?1",
            params![terminal_id_41],
            |row| {
                Ok(ResolvedTerminal {
                    terminal_id: row.get(0)?,
                    merchant_id: row.get(1)?,
                    merchant_code_42: row.get(2)?,
                })
            },
        )
        .optional()
        .map_err(DatabaseError::from_sqlite)?;
    Ok(row)
}

fn find_card_by_pan(tx: &Connection, pan: &str) -> Result<Option<ResolvedCard>, DatabaseError> {
    let row = tx
        .query_row(
            "SELECT id, account_id, status, expiry_year, expiry_month
             FROM cards WHERE pan = ?1",
            params![pan],
            |row| {
                Ok(ResolvedCard {
                    card_id: row.get(0)?,
                    account_id: row.get(1)?,
                    status: row.get(2)?,
                    expiry_year: row.get(3)?,
                    expiry_month: row.get(4)?,
                })
            },
        )
        .optional()
        .map_err(DatabaseError::from_sqlite)?;
    Ok(row)
}

fn find_account(
    tx: &Connection,
    account_id: i64,
) -> Result<Option<ResolvedAccount>, DatabaseError> {
    let row = tx
        .query_row(
            "SELECT account_type, currency, status
             FROM accounts WHERE id = ?1",
            params![account_id],
            |row| {
                Ok(ResolvedAccount {
                    account_type: row.get(0)?,
                    currency: row.get(1)?,
                    status: row.get(2)?,
                })
            },
        )
        .optional()
        .map_err(DatabaseError::from_sqlite)?;
    Ok(row)
}

fn expire_reservations(tx: &Connection, account_id: i64, now: i64) -> Result<(), DatabaseError> {
    // Seleccionar reservas vencidas RESERVADAS para esta cuenta y liberarlas.
    // Hacemos en dos pasos dentro de la misma tx IMMEDIATE.
    let mut stmt = tx
        .prepare(
            "SELECT id, amount_cents FROM reservations
             WHERE account_id = ?1 AND status = 'RESERVED' AND expires_at <= ?2",
        )
        .map_err(DatabaseError::from_sqlite)?;
    let rows = stmt
        .query_map(params![account_id, now], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?))
        })
        .map_err(DatabaseError::from_sqlite)?;
    let mut to_expire: Vec<(i64, i64)> = Vec::new();
    for row in rows {
        to_expire.push(row.map_err(DatabaseError::from_sqlite)?);
    }
    drop(stmt);

    for (reservation_id, amount_cents) in to_expire {
        let changed = tx
            .execute(
                "UPDATE reservations
                 SET status = 'EXPIRED', resolved_at = ?1
                 WHERE id = ?2 AND status = 'RESERVED'",
                params![now, reservation_id],
            )
            .map_err(DatabaseError::from_sqlite)?;
        if changed == 1 {
            // devolver disponible exactamente una vez (solo si realmente pasó a EXPIRED)
            tx.execute(
                "UPDATE accounts SET available_cents = available_cents + ?1 WHERE id = ?2",
                params![amount_cents, account_id],
            )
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
    now: i64,
}

fn insert_authorization_row(params: InsertParams) -> Result<i64, DatabaseError> {
    params
        .tx
        .execute(
            "INSERT INTO purchase_authorizations (
            terminal_id_41, mti, stan, transmission_dt, processing_code,
            amount_cents, currency, merchant_code_42, terminal_id, merchant_id,
            card_id, account_id, content_fingerprint, fingerprint_version,
            response_code, created_at
        ) VALUES (?1, '0200', ?2, ?3, ?4, ?5, 'COP', ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
            params![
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
                params.now,
            ],
        )
        .map_err(DatabaseError::from_sqlite)?;
    Ok(params.tx.last_insert_rowid())
}
