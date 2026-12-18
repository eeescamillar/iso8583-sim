//! Flujo de autorización de compras: replay y ledger.
use std::time::{SystemTime, UNIX_EPOCH};

use super::AuthorizationError;
use super::Now;
use super::administrative::{rejection_code, response_with_code, sign_business_response};
use crate::domain::{PurchaseLedger, PurchaseOutcome, PurchaseRequest, UnixSeconds};
use crate::switch::KeyStore;
use crate::switch::MacKeyManagementPolicy;
use crate::switch::fingerprint::{PURCHASE_FINGERPRINT_VERSION, purchase_fingerprint_v1};
use crate::switch::mac_keys;
use crate::switch::replay::{ReplayDecision, ReplayGuard};
use crate::switch::validation;
use crate::{Message, ResponseCode};

#[derive(Debug)]
pub(crate) enum DbDecisionError {
    Ledger,
    InvalidClock,
    InvalidRequest,
    UnmappedOutcome(String),
}
pub(crate) fn unix_now_seconds() -> Result<i64, DbDecisionError> {
    let duration = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_| {
        tracing::warn!("reloj del sistema inválido al autorizar compra");
        DbDecisionError::InvalidClock
    })?;
    i64::try_from(duration.as_secs()).map_err(|_| {
        tracing::warn!("timestamp unix fuera de rango al autorizar compra");
        DbDecisionError::InvalidClock
    })
}
fn decide_purchase_with_ledger(
    request: &Message,
    ledger: &dyn PurchaseLedger,
    now: Now,
) -> Result<ResponseCode, DbDecisionError> {
    // Resuelve el reloj antes de construir la solicitud: un error de reloj
    // mantiene precedencia y produce la respuesta 96 sin tocar el ledger.
    let unix_seconds = now.unix_seconds()?;
    let purchase = build_purchase_request(request).ok_or(DbDecisionError::InvalidRequest)?;
    let outcome = ledger
        .authorize_purchase(&purchase, UnixSeconds(unix_seconds))
        .map_err(|error| {
            tracing::warn!(error = %error, "error del registro de compras al autorizar");
            DbDecisionError::Ledger
        })?;
    map_purchase_outcome(outcome)
}
fn build_purchase_request(request: &Message) -> Option<PurchaseRequest> {
    let pan = extract_pan_from_track2(request.field(35).unwrap_or(""))?;
    let amount_cents = parse_amount_cents(request.field(4).unwrap_or(""))?;
    let fingerprint = purchase_fingerprint_v1(request);
    Some(PurchaseRequest {
        terminal_id_41: request.field(41).unwrap_or("").to_string(),
        mti: request.mti().as_str().to_string(),
        stan: request.field(11).unwrap_or("").to_string(),
        transmission_dt: request.field(7).unwrap_or("").to_string(),
        processing_code: request.field(3).unwrap_or("").to_string(),
        amount_cents,
        currency_49: request.field(49).unwrap_or("").to_string(),
        merchant_code_42: request.field(42).unwrap_or("").to_string(),
        pan,
        content_fingerprint: fingerprint,
        fingerprint_version: PURCHASE_FINGERPRINT_VERSION,
    })
}
fn parse_amount_cents(value: &str) -> Option<i64> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    value.parse::<i64>().ok()
}
fn extract_pan_from_track2(track2: &str) -> Option<String> {
    let end = track2.find(['=', 'D', 'd'])?;
    let pan = &track2[..end];
    if pan.is_empty() || !pan.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(pan.to_string())
}
fn map_purchase_outcome(outcome: PurchaseOutcome) -> Result<ResponseCode, DbDecisionError> {
    match outcome {
        PurchaseOutcome::Approved { response_code, .. }
        | PurchaseOutcome::Declined { response_code, .. } => {
            if response_code == "96" {
                return Err(DbDecisionError::UnmappedOutcome(response_code));
            }
            ResponseCode::from_code(&response_code)
                .ok_or(DbDecisionError::UnmappedOutcome(response_code))
        }
        PurchaseOutcome::Conflict { .. } => Ok(ResponseCode::FormatError),
    }
}
pub(crate) fn authorize_purchase_with_replay(
    request: &Message,
    key_store: &KeyStore,
    replay: &mut ReplayGuard,
    now: Now,
    ledger: Option<&dyn PurchaseLedger>,
) -> Result<Message, AuthorizationError> {
    // La compra exige MAC; authenticate también exige P-41, P-11 y P-7.
    if let Err(rejection) =
        validation::authenticate(request, key_store, MacKeyManagementPolicy::Optional)
    {
        // Un fallo de autenticación no reclama ni registra nada, y su respuesta
        // sale sin MAC.
        return Ok(response_with_code(request, rejection_code(&rejection))?);
    }

    let keys = mac_keys::keys_for_request(key_store, request);

    // El reclamo ocurre después de verificar el MAC y antes de la decisión de
    // negocio. Si falta la identidad, authenticate ya lo habría rechazado: sin
    // clave no se puede deduplicar ni continuar, así que se falla cerrado.
    let Some(decision) = replay.claim(request, now.instant) else {
        return Err(AuthorizationError::ReplayState);
    };

    match decision {
        ReplayDecision::New => {
            let code = if let Some(ledger) = ledger {
                match decide_purchase_with_ledger(request, ledger, now) {
                    Ok(code) => code,
                    Err(DbDecisionError::InvalidRequest) => {
                        // No se puede construir la solicitud del registro (ej. P-35 sin PAN).
                        ResponseCode::FormatError
                    }
                    Err(DbDecisionError::Ledger) => {
                        // Fallo del registro: no cachear/completar el reclamo.
                        replay.release(request);
                        let response =
                            response_with_code(request, ResponseCode::SystemMalfunction)?;
                        return Ok(sign_business_response(&response, keys.response)?);
                    }
                    Err(DbDecisionError::InvalidClock) => {
                        replay.release(request);
                        let response =
                            response_with_code(request, ResponseCode::SystemMalfunction)?;
                        return Ok(sign_business_response(&response, keys.response)?);
                    }
                    Err(DbDecisionError::UnmappedOutcome(code)) => {
                        // No asumir mapeo: fallar cerrado, no cachear/completar el reclamo.
                        tracing::warn!(response_code = %code, "resultado de compra DB con código no mapeado");
                        replay.release(request);
                        let response =
                            response_with_code(request, ResponseCode::SystemMalfunction)?;
                        return Ok(sign_business_response(&response, keys.response)?);
                    }
                }
            } else {
                match validation::decide_purchase(request) {
                    Ok(()) => ResponseCode::Approved,
                    Err(rejection) => rejection_code(&rejection),
                }
            };

            // Se conserva la respuesta de negocio sin MAC para poder re-firmarla
            // si la generación inbound rota más adelante.
            let response = match response_with_code(request, code) {
                Ok(response) => response,
                Err(error) => {
                    replay.release(request);
                    return Err(error.into());
                }
            };
            let signed = match sign_business_response(&response, keys.response) {
                Ok(signed) => signed,
                Err(error) => {
                    // La firma falla antes de completar: se libera el reclamo.
                    replay.release(request);
                    return Err(error.into());
                }
            };

            if !replay.complete(request, response) {
                replay.release(request);
                return Err(AuthorizationError::ReplayState);
            }
            Ok(signed)
        }
        ReplayDecision::Duplicate(cached) => {
            // La respuesta cacheada no lleva MAC: se firma con la inbound
            // vigente, no con la del momento original.
            Ok(sign_business_response(&cached, keys.response)?)
        }
        ReplayDecision::Conflict | ReplayDecision::Pending | ReplayDecision::Full => {
            // La petición sí autenticó; el rechazo se firma con la inbound
            // vigente.
            let response = response_with_code(request, ResponseCode::FormatError)?;
            Ok(sign_business_response(&response, keys.response)?)
        }
    }
}
