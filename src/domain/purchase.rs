//! Contrato de autorización de compras del dominio.
//!
//! Describe la solicitud ya extraída y normalizada, la decisión devuelta y la
//! razón tipada de rechazo. Este módulo no conoce SQLite ni el wire ISO 8583:
//! la huella se recibe como bytes y el tiempo se inyecta en el adaptador.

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
    /// Mapeo exhaustivo de razones a códigos P-39.
    pub(crate) fn response_code(&self) -> &'static str {
        match self {
            Self::UnsupportedTransaction | Self::NonPositiveAmount => "12",
            Self::MalformedRequest => "30",
            Self::TerminalNotFound | Self::MerchantMismatch => "58",
            Self::PanNotFound => "14",
            Self::CardExpired => "54",
            Self::CardOrAccountBlocked | Self::AccountTypeMismatch => "57",
            Self::InsufficientFunds => "51",
        }
    }

    /// Código P-39 durable acordado, si existe mapeo fijo.
    pub fn durable_response_code(&self) -> Option<&'static str> {
        Some(self.response_code())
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

impl PurchaseOutcome {
    pub(crate) fn declined(
        authorization_id: Option<i64>,
        reason: DeclineReason,
        idempotent_replay: bool,
    ) -> Self {
        let response_code = reason.response_code().to_string();
        Self::Declined {
            authorization_id,
            response_code,
            reason,
            idempotent_replay,
        }
    }
}

/// Instante Unix UTC en segundos, inyectado por quien llama al registro.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UnixSeconds(pub i64);

impl From<i64> for UnixSeconds {
    fn from(seconds: i64) -> Self {
        Self(seconds)
    }
}

/// Fallo del registro de compras, sin exponer tipos de almacenamiento.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LedgerError {
    /// El registro no está disponible.
    #[error("el registro de compras no está disponible: {detail}")]
    Unavailable {
        /// Detalle seguro del fallo de almacenamiento; nunca datos de la solicitud.
        /// Solo para registros internos: no debe exponerse en respuestas ISO.
        detail: String,
    },
    /// Un dato no cumple las reglas del dominio.
    #[error("dato de dominio inválido: {0}")]
    InvalidData(String),
    /// Una restricción del registro rechazó la operación.
    #[error("restricción del registro de compras: {0}")]
    Constraint(String),
    /// Se pidió una entidad que no existe.
    #[error("no existe {entity} con clave {key}")]
    NotFound {
        /// Nombre de la entidad.
        entity: &'static str,
        /// Clave buscada.
        key: String,
    },
}

/// Registro de autorizaciones de compras, independiente del almacenamiento.
pub trait PurchaseLedger: Send + Sync {
    /// Autoriza una compra con el tiempo inyectado y devuelve su decisión.
    fn authorize_purchase(
        &self,
        request: &PurchaseRequest,
        now: UnixSeconds,
    ) -> Result<PurchaseOutcome, LedgerError>;
}

/// Identificadores normalizados de una solicitud estructuralmente válida.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ValidatedPurchaseIdentity {
    pub terminal_id_41: String,
    pub merchant_code_42: String,
}

/// Valida la solicitud después de la idempotencia y antes de consultar
/// terminal/comercio.
///
/// Conserva el orden y los rechazos del flujo existente: MTI/STAN/P-7, luego
/// normalización P-41/P-42, luego monto positivo, luego P-3/moneda.
pub(crate) fn validate_purchase_request_after_idempotency(
    req: &PurchaseRequest,
) -> Result<ValidatedPurchaseIdentity, DeclineReason> {
    if req.mti != "0200" || !is_digits_len(&req.stan, 6) || !is_digits_len(&req.transmission_dt, 10)
    {
        return Err(DeclineReason::MalformedRequest);
    }
    let (Some(terminal_id_41), Some(merchant_code_42)) = (
        normalize_terminal_id(&req.terminal_id_41),
        normalize_merchant_code(&req.merchant_code_42),
    ) else {
        return Err(DeclineReason::MalformedRequest);
    };

    if req.amount_cents <= 0 {
        return Err(DeclineReason::NonPositiveAmount);
    }

    if !is_supported_processing_code(&req.processing_code) || req.currency_49 != "170" {
        return Err(DeclineReason::UnsupportedTransaction);
    }

    Ok(ValidatedPurchaseIdentity {
        terminal_id_41,
        merchant_code_42,
    })
}

pub(crate) fn normalize_terminal_id(value: &str) -> Option<String> {
    crate::domain::TerminalId41::new(value)
        .ok()
        .map(|v| v.as_str().to_string())
}

pub(crate) fn normalize_merchant_code(value: &str) -> Option<String> {
    let trimmed = value.trim_end_matches(' ');
    if trimmed.is_empty() || trimmed.len() > 15 {
        return None;
    }
    if !trimmed.bytes().all(|b| (b' '..=b'~').contains(&b)) {
        return None;
    }
    Some(trimmed.to_string())
}

pub(crate) fn is_digits_len(value: &str, len: usize) -> bool {
    value.len() == len && value.bytes().all(|b| b.is_ascii_digit())
}

pub(crate) fn is_supported_processing_code(code: &str) -> bool {
    matches!(code, "000000" | "001000" | "002000" | "003000")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_request() -> PurchaseRequest {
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

    #[test]
    fn accepts_valid_request_and_normalizes_ids() {
        let mut req = base_request();
        req.terminal_id_41 = "TERM0001        ".to_string();
        req.merchant_code_42 = "MERCHANT0001   ".to_string();

        let validated = validate_purchase_request_after_idempotency(&req).unwrap();
        assert_eq!(validated.terminal_id_41, "TERM0001");
        assert_eq!(validated.merchant_code_42, "MERCHANT0001");
    }

    #[test]
    fn rejects_malformed_request_in_existing_order() {
        let mut bad_mti = base_request();
        bad_mti.mti = "0100".to_string();
        assert_eq!(
            validate_purchase_request_after_idempotency(&bad_mti).unwrap_err(),
            DeclineReason::MalformedRequest
        );

        let mut bad_stan = base_request();
        bad_stan.stan = "12A".to_string();
        assert_eq!(
            validate_purchase_request_after_idempotency(&bad_stan).unwrap_err(),
            DeclineReason::MalformedRequest
        );

        let mut bad_transmission = base_request();
        bad_transmission.transmission_dt = "0101".to_string();
        assert_eq!(
            validate_purchase_request_after_idempotency(&bad_transmission).unwrap_err(),
            DeclineReason::MalformedRequest
        );

        let mut bad_terminal = base_request();
        bad_terminal.terminal_id_41 = "   ".to_string();
        assert_eq!(
            validate_purchase_request_after_idempotency(&bad_terminal).unwrap_err(),
            DeclineReason::MalformedRequest
        );

        let mut bad_merchant = base_request();
        bad_merchant.merchant_code_42 = "".to_string();
        assert_eq!(
            validate_purchase_request_after_idempotency(&bad_merchant).unwrap_err(),
            DeclineReason::MalformedRequest
        );
    }

    #[test]
    fn rejects_non_positive_amount_before_transaction_semantics() {
        let mut req = base_request();
        req.amount_cents = 0;
        req.processing_code = "999999".to_string();
        req.currency_49 = "999".to_string();

        assert_eq!(
            validate_purchase_request_after_idempotency(&req).unwrap_err(),
            DeclineReason::NonPositiveAmount
        );
    }

    #[test]
    fn rejects_unsupported_processing_or_currency() {
        let mut bad_processing = base_request();
        bad_processing.processing_code = "999999".to_string();
        assert_eq!(
            validate_purchase_request_after_idempotency(&bad_processing).unwrap_err(),
            DeclineReason::UnsupportedTransaction
        );

        let mut bad_currency = base_request();
        bad_currency.currency_49 = "840".to_string();
        assert_eq!(
            validate_purchase_request_after_idempotency(&bad_currency).unwrap_err(),
            DeclineReason::UnsupportedTransaction
        );
    }

    #[test]
    fn keeps_terminal_and_merchant_normalization_rules() {
        assert_eq!(
            normalize_terminal_id("TERM0001        ").as_deref(),
            Some("TERM0001")
        );
        assert_eq!(normalize_terminal_id("   "), None);
        assert_eq!(
            normalize_merchant_code("MERCHANT0001   ").as_deref(),
            Some("MERCHANT0001")
        );
        assert_eq!(normalize_merchant_code("MERCHANT0001\0"), None);
        assert_eq!(normalize_merchant_code(""), None);
    }
}
