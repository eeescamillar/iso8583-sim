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
