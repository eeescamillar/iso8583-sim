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

    /// Identificador estable y persistible de la razón tipada.
    ///
    /// No se deriva del P-39: varias razones comparten código y reconstruir la
    /// razón desde el código transformaría el replay idempotente.
    pub fn durable_id(&self) -> Option<&'static str> {
        match self {
            Self::TerminalNotFound => Some("terminal_not_found"),
            Self::MerchantMismatch => Some("merchant_mismatch"),
            Self::PanNotFound => Some("pan_not_found"),
            Self::CardExpired => Some("card_expired"),
            Self::CardOrAccountBlocked => Some("card_or_account_blocked"),
            Self::AccountTypeMismatch => Some("account_type_mismatch"),
            Self::InsufficientFunds => Some("insufficient_funds"),
            Self::UnsupportedTransaction | Self::NonPositiveAmount | Self::MalformedRequest => None,
        }
    }

    /// Reconstruye la razón desde su identificador durable.
    pub fn from_durable_id(id: &str) -> Option<Self> {
        match id {
            "terminal_not_found" => Some(Self::TerminalNotFound),
            "merchant_mismatch" => Some(Self::MerchantMismatch),
            "pan_not_found" => Some(Self::PanNotFound),
            "card_expired" => Some(Self::CardExpired),
            "card_or_account_blocked" => Some(Self::CardOrAccountBlocked),
            "account_type_mismatch" => Some(Self::AccountTypeMismatch),
            "insufficient_funds" => Some(Self::InsufficientFunds),
            _ => None,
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

    /// Reconstruye la razón desde su código P-39.
    ///
    /// Varios códigos comparten razón (por ejemplo `58` es `TerminalNotFound` o
    /// `MerchantMismatch`). Para replays duraderos se prefiere
    /// [`DeclineReason::from_durable_id`], ya que reconstruir la razón desde el
    /// código ambiguo perdería la distinción original.
    pub fn from_response_code(code: &str) -> Self {
        match code {
            "12" => Self::UnsupportedTransaction,
            "30" => Self::MalformedRequest,
            "14" => Self::PanNotFound,
            "51" => Self::InsufficientFunds,
            "54" => Self::CardExpired,
            "57" => Self::CardOrAccountBlocked,
            "58" => Self::MerchantMismatch,
            _ => Self::UnsupportedTransaction,
        }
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

#[cfg(feature = "database")]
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
#[cfg(any(test, feature = "database"))]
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
#[cfg(any(test, feature = "database"))]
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

#[cfg(any(test, feature = "database"))]
pub(crate) fn normalize_terminal_id(value: &str) -> Option<String> {
    crate::domain::TerminalId41::new(value)
        .ok()
        .map(|v| v.as_str().to_string())
}

#[cfg(any(test, feature = "database"))]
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

#[cfg(any(test, feature = "database"))]
pub(crate) fn is_digits_len(value: &str, len: usize) -> bool {
    value.len() == len && value.bytes().all(|b| b.is_ascii_digit())
}

#[cfg(any(test, feature = "database"))]
pub(crate) fn is_supported_processing_code(code: &str) -> bool {
    matches!(code, "000000" | "001000" | "002000" | "003000")
}

/// Datos de tarjeta ya cargados por infraestructura para evaluar elegibilidad.
#[cfg(any(test, feature = "database"))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CardEligibility {
    pub status: String,
    pub expiry_year: i64,
    pub expiry_month: i64,
}

/// Datos de cuenta ya cargados por infraestructura para evaluar elegibilidad.
#[cfg(any(test, feature = "database"))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AccountEligibility {
    pub account_type: String,
    pub currency: String,
    pub status: String,
}

/// Evalúa elegibilidad de tarjeta/cuenta con el orden actual del flujo:
/// expiración/estado de tarjeta, bloqueo de tarjeta/cuenta, moneda COP y tipo de cuenta por P-3.
#[cfg(any(test, feature = "database"))]
pub(crate) fn evaluate_card_account_eligibility(
    card: &CardEligibility,
    account: &AccountEligibility,
    processing_code: &str,
    now: i64,
) -> Result<(), DeclineReason> {
    if card.status == "EXPIRED" || is_card_expired(card.expiry_year, card.expiry_month, now) {
        return Err(DeclineReason::CardExpired);
    }

    if card.status != "ACTIVE" || account.status != "ACTIVE" {
        return Err(DeclineReason::CardOrAccountBlocked);
    }

    if account.currency != "COP" {
        return Err(DeclineReason::UnsupportedTransaction);
    }

    if let Some(required) = required_account_type(processing_code) {
        if account.account_type != required {
            return Err(DeclineReason::AccountTypeMismatch);
        }
    }

    Ok(())
}

#[cfg(any(test, feature = "database"))]
pub(crate) fn is_card_expired(expiry_year: i64, expiry_month: i64, now: i64) -> bool {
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

#[cfg(any(test, feature = "database"))]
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

#[cfg(any(test, feature = "database"))]
fn required_account_type(processing_code: &str) -> Option<&'static str> {
    match processing_code {
        "001000" => Some("SAVINGS"),
        "002000" => Some("CHECKING"),
        "003000" => Some("CREDIT"),
        "000000" => None,
        _ => None,
    }
}

/// ¿Coincide el código de comercio del terminal con el enviado en P-42?
///
/// Devuelve `false` cuando el terminal no tiene código configurado.
#[cfg(any(test, feature = "database"))]
pub(crate) fn merchant_code_matches(
    terminal_merchant_code: Option<&str>,
    request_merchant_code: &str,
) -> bool {
    terminal_merchant_code
        .map(|c| c == request_merchant_code)
        .unwrap_or(false)
}

/// Clasifica el rechazo cuando el débito condicional no se aplicó.
///
/// Si la cuenta no está `ACTIVE` o no es `COP`, es `CardOrAccountBlocked`;
/// en otro caso, `InsufficientFunds`.
#[cfg(any(test, feature = "database"))]
pub(crate) fn classify_debit_failure(status: &str, currency: &str) -> DeclineReason {
    if status != "ACTIVE" || currency != "COP" {
        DeclineReason::CardOrAccountBlocked
    } else {
        DeclineReason::InsufficientFunds
    }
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

    fn active_card() -> CardEligibility {
        CardEligibility {
            status: "ACTIVE".to_string(),
            expiry_year: 2099,
            expiry_month: 12,
        }
    }

    fn active_account() -> AccountEligibility {
        AccountEligibility {
            account_type: "SAVINGS".to_string(),
            currency: "COP".to_string(),
            status: "ACTIVE".to_string(),
        }
    }

    #[test]
    fn eligibility_accepts_active_card_and_matching_account() {
        let card = active_card();
        let account = active_account();
        assert_eq!(
            evaluate_card_account_eligibility(&card, &account, "001000", 1_700_000_000),
            Ok(())
        );
        // 000000 no exige tipo de cuenta.
        let checking = AccountEligibility {
            account_type: "CHECKING".to_string(),
            ..active_account()
        };
        assert_eq!(
            evaluate_card_account_eligibility(&card, &checking, "000000", 1_700_000_000),
            Ok(())
        );
    }

    #[test]
    fn eligibility_rejects_expired_card_before_other_rules() {
        let mut card = active_card();
        card.status = "EXPIRED".to_string();
        let mut account = active_account();
        account.status = "BLOCKED".to_string();
        assert_eq!(
            evaluate_card_account_eligibility(&card, &account, "001000", 1_700_000_000),
            Err(DeclineReason::CardExpired)
        );

        let calendar_expired = CardEligibility {
            status: "ACTIVE".to_string(),
            expiry_year: 2000,
            expiry_month: 1,
        };
        assert_eq!(
            evaluate_card_account_eligibility(
                &calendar_expired,
                &active_account(),
                "001000",
                1_700_000_000
            ),
            Err(DeclineReason::CardExpired)
        );
    }

    #[test]
    fn eligibility_rejects_blocked_card_or_account_before_currency_and_type() {
        let mut blocked_card = active_card();
        blocked_card.status = "BLOCKED".to_string();
        let mut bad_account = active_account();
        bad_account.currency = "USD".to_string();
        bad_account.account_type = "CHECKING".to_string();
        assert_eq!(
            evaluate_card_account_eligibility(&blocked_card, &bad_account, "002000", 1_700_000_000),
            Err(DeclineReason::CardOrAccountBlocked)
        );

        let mut blocked_account = active_account();
        blocked_account.status = "BLOCKED".to_string();
        assert_eq!(
            evaluate_card_account_eligibility(
                &active_card(),
                &blocked_account,
                "001000",
                1_700_000_000
            ),
            Err(DeclineReason::CardOrAccountBlocked)
        );
    }

    #[test]
    fn eligibility_rejects_currency_before_account_type() {
        let mut account = active_account();
        account.currency = "USD".to_string();
        account.account_type = "CHECKING".to_string();
        assert_eq!(
            evaluate_card_account_eligibility(&active_card(), &account, "002000", 1_700_000_000),
            Err(DeclineReason::UnsupportedTransaction)
        );
    }

    #[test]
    fn eligibility_rejects_account_type_mismatch() {
        let account = active_account(); // SAVINGS
        assert_eq!(
            evaluate_card_account_eligibility(&active_card(), &account, "002000", 1_700_000_000),
            Err(DeclineReason::AccountTypeMismatch)
        );
    }

    #[test]
    fn from_response_code_maps_shared_codes_57_and_58() {
        assert_eq!(
            DeclineReason::from_response_code("58"),
            DeclineReason::MerchantMismatch
        );
        assert_eq!(
            DeclineReason::from_response_code("57"),
            DeclineReason::CardOrAccountBlocked
        );
        assert_eq!(
            DeclineReason::from_response_code("12"),
            DeclineReason::UnsupportedTransaction
        );
        assert_eq!(
            DeclineReason::from_response_code("30"),
            DeclineReason::MalformedRequest
        );
        assert_eq!(
            DeclineReason::from_response_code("14"),
            DeclineReason::PanNotFound
        );
        assert_eq!(
            DeclineReason::from_response_code("51"),
            DeclineReason::InsufficientFunds
        );
        assert_eq!(
            DeclineReason::from_response_code("54"),
            DeclineReason::CardExpired
        );
        assert_eq!(
            DeclineReason::from_response_code("99"),
            DeclineReason::UnsupportedTransaction
        );
    }

    #[test]
    fn merchant_code_matches_terminal_code_and_none() {
        assert!(crate::domain::purchase::merchant_code_matches(
            Some("MERCHANT0001"),
            "MERCHANT0001"
        ));
        assert!(!crate::domain::purchase::merchant_code_matches(
            Some("MERCHANT0001"),
            "MERCHANT9999"
        ));
        assert!(!crate::domain::purchase::merchant_code_matches(
            None,
            "MERCHANT0001"
        ));
    }

    #[test]
    fn classify_debit_failure_distinguishes_blocked_and_insufficient() {
        assert_eq!(
            crate::domain::purchase::classify_debit_failure("BLOCKED", "COP"),
            DeclineReason::CardOrAccountBlocked
        );
        assert_eq!(
            crate::domain::purchase::classify_debit_failure("ACTIVE", "USD"),
            DeclineReason::CardOrAccountBlocked
        );
        assert_eq!(
            crate::domain::purchase::classify_debit_failure("ACTIVE", "COP"),
            DeclineReason::InsufficientFunds
        );
    }
}
