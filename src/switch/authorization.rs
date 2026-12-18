//! Decisión de autorización: traduce el resultado de las reglas a un código.

use std::fmt;
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use crate::domain::{PurchaseLedger, PurchaseOutcome, PurchaseRequest, UnixSeconds};
use crate::security::{MacField, TestKey};
use crate::{Message, MessageError, ResponseCode};

use super::administrative::key_management::KeyStore;
use super::fingerprint::{PURCHASE_FINGERPRINT_VERSION, purchase_fingerprint_v1};
use super::mac_keys;
use super::replay::{ReplayDecision, ReplayGuard, ReplayLimits};
use super::validation::{self, MacKeyManagementPolicy, Rejection};

/// Fallo al autorizar con estado compartido.
///
/// Un rechazo de negocio o de replay no es un error: vuelve como respuesta con
/// su código 39. Este tipo sólo cubre fallos al construir o firmar la respuesta,
/// o una inconsistencia interna del registro anti-replay.
#[derive(Debug, thiserror::Error)]
pub enum AuthorizationError {
    /// La respuesta no se pudo construir o firmar.
    #[error(transparent)]
    Message(#[from] MessageError),
    /// El registro no pudo completar un reclamo que existía bajo el mismo
    /// bloqueo. No debería ocurrir; se falla cerrado.
    #[error("estado de replay inconsistente")]
    ReplayState,
}

impl From<AuthorizationError> for MessageError {
    fn from(error: AuthorizationError) -> Self {
        match error {
            AuthorizationError::Message(error) => error,
            AuthorizationError::ReplayState => Self::ReplayState,
        }
    }
}

/// Autorizador con estado propio: llaves, política MAC y registro anti-replay.
///
/// Conserva las transiciones `161`–`164` entre llamadas y es el único dueño
/// del registro anti-replay: no hace falta pasarlo a cada autorización. El
/// registro está **activo por defecto**, así que una compra repetida devuelve
/// la decisión original en vez de ejecutarse otra vez.
///
/// Con `ReplayLimits { enabled: false, .. }` la protección se desactiva
/// deliberadamente: las compras repetidas se vuelven a ejecutar. Es una opción
/// visible, no un efecto colateral de poner límites a cero (ésos fallan
/// cerrado).
///
/// ```
/// use iso8583_sim::switch::{Authorizer, MacKeyManagementPolicy};
///
/// let mut authorizer = Authorizer::new(MacKeyManagementPolicy::Required);
/// assert_eq!(authorizer.policy(), MacKeyManagementPolicy::Required);
/// ```
pub struct Authorizer {
    key_store: KeyStore,
    policy: MacKeyManagementPolicy,
    replay: ReplayGuard,
    ledger: Option<Arc<dyn PurchaseLedger>>,
}

impl fmt::Debug for Authorizer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Authorizer")
            .field("key_store", &self.key_store)
            .field("policy", &self.policy)
            .field("replay", &self.replay)
            .field(
                "ledger",
                &self.ledger.as_ref().map(|_| "dyn PurchaseLedger"),
            )
            .finish()
    }
}

impl Authorizer {
    /// Crea un autorizador con un almacén vacío y la política indicada.
    ///
    /// El anti-replay queda activo con los límites por defecto.
    pub fn new(policy: MacKeyManagementPolicy) -> Self {
        Self::with_key_store(KeyStore::new(), policy)
    }

    /// Instala el registro de compras inyectado.
    ///
    /// Sin ledger el autorizador conserva el comportamiento legacy.
    pub fn with_ledger(mut self, ledger: Arc<dyn PurchaseLedger>) -> Self {
        self.ledger = Some(ledger);
        self
    }

    #[cfg(test)]
    pub(crate) fn authorize_at_with_unix(
        &mut self,
        request: &Message,
        now: Instant,
        unix_now: i64,
    ) -> Result<Message, AuthorizationError> {
        self.authorize_at_inner(request, now, Some(unix_now))
    }

    /// Crea un autorizador con un almacén de llaves existente.
    ///
    /// El anti-replay queda activo con los límites por defecto.
    pub fn with_key_store(key_store: KeyStore, policy: MacKeyManagementPolicy) -> Self {
        Self::with_key_store_and_replay(key_store, policy, ReplayLimits::default())
    }

    /// Crea un autorizador con límites de replay explícitos.
    ///
    /// `ReplayLimits { enabled: false, .. }` desactiva la deduplicación: las
    /// compras repetidas se ejecutan de nuevo. Los ceros de capacidad, en
    /// cambio, hacen fallar cerrado sin desactivar el registro.
    pub fn with_replay(policy: MacKeyManagementPolicy, replay: ReplayLimits) -> Self {
        Self::with_key_store_and_replay(KeyStore::new(), policy, replay)
    }

    /// Como [`Authorizer::with_replay`], con un almacén de llaves existente.
    pub fn with_key_store_and_replay(
        key_store: KeyStore,
        policy: MacKeyManagementPolicy,
        replay: ReplayLimits,
    ) -> Self {
        Self {
            key_store,
            policy,
            replay: ReplayGuard::with_limits(replay),
            ledger: None,
        }
    }

    /// Política MAC aplicada a las secuencias administrativas `161`–`164`.
    pub fn policy(&self) -> MacKeyManagementPolicy {
        self.policy
    }

    /// Límites del registro anti-replay que posee este autorizador.
    pub fn replay_limits(&self) -> ReplayLimits {
        self.replay.limits()
    }

    /// Autoriza un mensaje y conserva llaves y decisiones de compra entre
    /// llamadas.
    ///
    /// Usa el reloj del sistema. Para fijar el instante, usa
    /// [`Authorizer::authorize_at`].
    ///
    /// # Errors
    ///
    /// Devuelve [`MessageError`] si no se puede construir o firmar la respuesta,
    /// o si el registro anti-replay queda inconsistente. Un rechazo de negocio
    /// se devuelve como respuesta con el código 39.
    pub fn authorize(&mut self, request: &Message) -> Result<Message, MessageError> {
        Ok(self.authorize_at(request, Instant::now())?)
    }

    /// Como [`Authorizer::authorize`], con el instante explícito para el
    /// vencimiento de las entradas de replay.
    ///
    /// # Errors
    ///
    /// Las mismas que [`Authorizer::authorize`].
    pub fn authorize_at(
        &mut self,
        request: &Message,
        now: Instant,
    ) -> Result<Message, AuthorizationError> {
        self.authorize_at_inner(request, now, None)
    }

    fn authorize_at_inner(
        &mut self,
        request: &Message,
        now: Instant,
        unix_now_override: Option<i64>,
    ) -> Result<Message, AuthorizationError> {
        let ledger = self.ledger.as_deref();
        authorize_with_replay_and_policy(
            request,
            &mut self.key_store,
            &mut self.replay,
            now,
            self.policy,
            ledger,
            unix_now_override,
        )
    }

    pub(crate) fn key_store(&self) -> &KeyStore {
        &self.key_store
    }

    pub(crate) fn restore_key_store(&mut self, key_store: KeyStore) {
        self.key_store = key_store;
    }

    #[cfg(test)]
    pub(crate) fn recorded_entries(&self) -> usize {
        self.replay.recorded_entries()
    }

    #[cfg(test)]
    pub(crate) fn key_store_mut_for_test(&mut self) -> &mut KeyStore {
        &mut self.key_store
    }
}

/// Campos administrativos que se devuelven en el `0810` para que el cliente
/// pueda correlacionar la respuesta. El 123 (CSM) no se copia: contiene el
/// material del cambio de llaves.
const ADMIN_ECHO_FIELDS: &[u8] = &[53, 120];

/// Decide la respuesta de un mensaje sin conservar estado administrativo.
///
/// Las reglas de negocio viven en el módulo de validación del switch; aquí
/// sólo se elige el código 39 que corresponde y se construye la respuesta.
///
/// Para el flujo de cambio de llaves (`161–164`) usa
/// [`authorize_with_state`]: esta función crea un [`KeyStore`] vacío y no puede
/// recordar la secuencia entre mensajes.
///
/// # Errors
///
/// Devuelve [`MessageError`] si no se puede construir la respuesta (por
/// ejemplo, si el mensaje ya era una respuesta o un campo de eco no encaja con
/// el perfil). Un rechazo de negocio no es un error: vuelve con su código 39.
pub fn authorize(request: &Message) -> Result<Message, MessageError> {
    Authorizer::new(MacKeyManagementPolicy::Optional).authorize(request)
}

/// Como [`authorize`], pero conserva el estado del cambio de llaves.
///
/// El servidor usa internamente un [`Authorizer`] compartido entre todos los
/// workers y conexiones. Para código nuevo que necesite conservar también la
/// política MAC, puede usarse [`Authorizer`] directamente.
///
/// # Errors
///
/// Las mismas que [`authorize`].
pub fn authorize_with_state(
    request: &Message,
    key_store: &mut KeyStore,
) -> Result<Message, MessageError> {
    authorize_with_state_and_policy(request, key_store, MacKeyManagementPolicy::Optional)
}

/// Como [`authorize_with_state`], pero permite fijar la política MAC de
/// `161`–`164`.
pub fn authorize_with_state_and_policy(
    request: &Message,
    key_store: &mut KeyStore,
    key_mac_policy: MacKeyManagementPolicy,
) -> Result<Message, MessageError> {
    authorize_store_with_policy(request, key_store, key_mac_policy)
}

fn authorize_store_with_policy(
    request: &Message,
    key_store: &mut KeyStore,
    key_mac_policy: MacKeyManagementPolicy,
) -> Result<Message, MessageError> {
    // Un reintento exacto de un `164` ya completado se valida contra una vista
    // con las generaciones anteriores. Esa vista no se confirma: el estado real
    // ya está `Completed` y no debe avanzar otra vez. Sólo se copia el almacén
    // completo cuando la petición va a mutarlo de verdad.
    let mut retry_view = key_store.pending_retry_view(request);
    let mut staged = if retry_view.is_none() {
        validation::may_update_key_state(request).then(|| key_store.clone())
    } else {
        None
    };

    // El par de llaves se elige antes de validar: un 164 que completa la
    // rotación se autentica y se responde con las llaves de la dirección
    // objetivo todavía en su generación vieja. La generación nueva queda activa
    // para el siguiente mensaje.
    //
    // La transición se aplica sobre una copia. Sólo se confirma si la respuesta
    // se construye y se firma correctamente; si algo falla, el `KeyStore` del
    // llamador no cambia.
    //
    // Autenticación y decisión están separadas: la primera verifica el MAC una
    // sola vez y devuelve el campo que permite decidir si hay que firmar la
    // respuesta. La segunda aplica las reglas de negocio sobre una petición ya
    // autenticada.
    let (mut keys, mut authenticated, mut code) = {
        let store = select_store(&mut retry_view, &mut staged, key_store);
        let keys = mac_keys::keys_for_request(store, request);
        let authenticated = validation::authenticate(request, store, key_mac_policy);
        let code = decision_code(request, store, &authenticated);
        (keys, authenticated, code)
    };

    // Si el reintento no verifica con la llave anterior, el terminal pudo
    // recibir el `164` y estar firmando ya con la nueva. En ese caso se valida
    // contra el estado real, que sigue `Completed` y no vuelve a rotar.
    if retry_view.is_some() && matches!(authenticated, Err(Rejection::InvalidMac)) {
        retry_view = None;
        staged = validation::may_update_key_state(request).then(|| key_store.clone());
        let store = select_store(&mut retry_view, &mut staged, key_store);
        keys = mac_keys::keys_for_request(store, request);
        authenticated = validation::authenticate(request, store, key_mac_policy);
        code = decision_code(request, store, &authenticated);
    }

    let mut response = response_with_code(request, code)?;

    if matches!(&authenticated, Ok(Some(_))) {
        let field = MacField::for_message(&response);
        mac_keys::hsm_for_key(keys.response).sign(&mut response, field)?;
    }

    if let Some(staged) = staged {
        *key_store = staged;
    }
    Ok(response)
}

/// Elige el almacén sobre el que se valida una petición.
///
/// `retry_view` tiene prioridad cuando existe; si no, se usa la copia `staged`
/// de las peticiones que pueden mutar el estado; en último término, el almacén
/// real.
fn select_store<'a>(
    retry_view: &'a mut Option<KeyStore>,
    staged: &'a mut Option<KeyStore>,
    key_store: &'a mut KeyStore,
) -> &'a mut KeyStore {
    if let Some(view) = retry_view {
        view
    } else if let Some(staged) = staged {
        staged
    } else {
        key_store
    }
}

/// Traduce el resultado de autenticar y decidir al código de respuesta.
fn decision_code(
    request: &Message,
    store: &mut KeyStore,
    authenticated: &Result<Option<MacField>, Rejection>,
) -> ResponseCode {
    match authenticated {
        Ok(_) => match validation::decide(request, store) {
            Ok(()) => ResponseCode::Approved,
            Err(rejection) => rejection_code(&rejection),
        },
        Err(rejection) => rejection_code(rejection),
    }
}

/// Como [`authorize_with_state`], pero deduplica compras `0200` con un
/// [`ReplayGuard`].
///
/// La ruta de compras verifica el MAC, reclama la identidad
/// `(P-41, MTI, P-11, P-7)` y sólo entonces decide el negocio. Un duplicado
/// exacto devuelve la decisión original re-firmada con la generación inbound
/// vigente; un conflicto de contenido, un reclamo pendiente o el límite del
/// registro responden `39 = 30`. Los mensajes administrativos siguen el camino
/// de [`authorize_with_state_and_policy`] y no se registran.
///
/// El llamador debe sujetar la misma exclusión mutua durante reclamo, decisión
/// y finalización; esta función no toma bloqueos propios.
///
/// # Errors
///
/// Devuelve [`AuthorizationError`] si no se puede construir o firmar la
/// respuesta, o si el registro queda en un estado inconsistente. Un rechazo de
/// negocio o de replay no es un error.
/// Como [`authorize_with_replay`], pero fija la política MAC de `161`–`164`.
///
/// Las compras `0200` siguen exigiendo MAC; la política sólo afecta a la
/// secuencia administrativa, igual que en
/// [`authorize_with_state_and_policy`].
///
/// # Errors
///
/// Las mismas que [`authorize_with_replay`].
pub(crate) fn authorize_with_replay_and_policy(
    request: &Message,
    key_store: &mut KeyStore,
    replay: &mut ReplayGuard,
    now: Instant,
    key_mac_policy: MacKeyManagementPolicy,
    ledger: Option<&dyn PurchaseLedger>,
    unix_now_override: Option<i64>,
) -> Result<Message, AuthorizationError> {
    authorize_store_with_replay_and_policy(
        request,
        key_store,
        replay,
        now,
        key_mac_policy,
        ledger,
        unix_now_override,
    )
}

fn authorize_store_with_replay_and_policy(
    request: &Message,
    key_store: &mut KeyStore,
    replay: &mut ReplayGuard,
    now: Instant,
    key_mac_policy: MacKeyManagementPolicy,
    ledger: Option<&dyn PurchaseLedger>,
    unix_now_override: Option<i64>,
) -> Result<Message, AuthorizationError> {
    authorize_with_replay_policy_and_ledger(
        request,
        key_store,
        replay,
        now,
        key_mac_policy,
        ledger,
        unix_now_override,
    )
}

fn authorize_with_replay_policy_and_ledger(
    request: &Message,
    key_store: &mut KeyStore,
    replay: &mut ReplayGuard,
    now: Instant,
    key_mac_policy: MacKeyManagementPolicy,
    ledger: Option<&dyn PurchaseLedger>,
    unix_now_override: Option<i64>,
) -> Result<Message, AuthorizationError> {
    if request.mti() == "0200" {
        return authorize_purchase_with_replay(
            request,
            key_store,
            replay,
            now,
            ledger,
            unix_now_override,
        );
    }

    Ok(authorize_with_state_and_policy(
        request,
        key_store,
        key_mac_policy,
    )?)
}

/// Como [`authorize_with_replay_and_policy`] con la política por defecto.
///
/// Es la entrada que usaban los tests antes de que el servidor pudiera fijar
/// la política; se conserva para no repetir el argumento en cada caso.
///
/// # Errors
///
/// Las mismas que [`authorize_with_replay_and_policy`].
#[cfg(test)]
#[allow(dead_code)]
pub(crate) fn authorize_with_replay(
    request: &Message,
    key_store: &mut KeyStore,
    replay: &mut ReplayGuard,
    now: Instant,
) -> Result<Message, AuthorizationError> {
    authorize_with_replay_and_policy(
        request,
        key_store,
        replay,
        now,
        MacKeyManagementPolicy::Optional,
        None,
        None,
    )
}

/// Ruta de una compra: autenticar, reclamar, decidir y completar.
fn authorize_purchase_with_replay(
    request: &Message,
    key_store: &KeyStore,
    replay: &mut ReplayGuard,
    now: Instant,
    ledger: Option<&dyn PurchaseLedger>,
    unix_now_override: Option<i64>,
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
    let Some(decision) = replay.claim(request, now) else {
        return Err(AuthorizationError::ReplayState);
    };

    match decision {
        ReplayDecision::New => {
            let code = if let Some(ledger) = ledger {
                match decide_purchase_with_ledger(request, ledger, unix_now_override) {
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

#[derive(Debug)]
enum DbDecisionError {
    Ledger,
    InvalidClock,
    InvalidRequest,
    UnmappedOutcome(String),
}

fn decide_purchase_with_ledger(
    request: &Message,
    ledger: &dyn PurchaseLedger,
    unix_now_override: Option<i64>,
) -> Result<ResponseCode, DbDecisionError> {
    let now = match unix_now_override {
        Some(value) => value,
        None => unix_now_seconds()?,
    };
    let purchase = build_purchase_request(request).ok_or(DbDecisionError::InvalidRequest)?;
    let outcome = ledger
        .authorize_purchase(&purchase, UnixSeconds(now))
        .map_err(|error| {
            tracing::warn!(error = %error, "error del registro de compras al autorizar");
            DbDecisionError::Ledger
        })?;
    map_purchase_outcome(outcome)
}

fn unix_now_seconds() -> Result<i64, DbDecisionError> {
    let duration = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_| {
        tracing::warn!("reloj del sistema inválido al autorizar compra");
        DbDecisionError::InvalidClock
    })?;
    i64::try_from(duration.as_secs()).map_err(|_| {
        tracing::warn!("timestamp unix fuera de rango al autorizar compra");
        DbDecisionError::InvalidClock
    })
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

/// Construye la respuesta con el código indicado y los campos de eco.
fn response_with_code(request: &Message, code: ResponseCode) -> Result<Message, MessageError> {
    let mut response = request.response()?;
    response.set_response_code(code)?;
    echo_administrative_fields(request, &mut response)?;
    Ok(response)
}

/// Firma una respuesta de negocio que todavía no lleva MAC.
fn sign_business_response(response: &Message, key: TestKey) -> Result<Message, MessageError> {
    let mut signed = response.clone();
    let field = MacField::for_message(&signed);
    mac_keys::hsm_for_key(key).sign(&mut signed, field)?;
    Ok(signed)
}

/// Copia los campos administrativos que sí pueden volver en el `0810`.
fn echo_administrative_fields(
    request: &Message,
    response: &mut Message,
) -> Result<(), MessageError> {
    if request.mti() != "0800" {
        return Ok(());
    }

    for field in ADMIN_ECHO_FIELDS {
        if let Some(value) = request.field(*field) {
            response.set_wire_field(*field, value)?;
        }
    }

    Ok(())
}

/// Código 39 que corresponde a cada motivo de rechazo.
fn rejection_code(rejection: &Rejection) -> ResponseCode {
    match rejection {
        Rejection::InvalidSemanticData(_) => ResponseCode::FormatError,
        Rejection::UnsupportedMti | Rejection::UnsupportedProcessingCode => {
            ResponseCode::InvalidTransaction
        }
        Rejection::MissingRequiredField
        | Rejection::InvalidTerminal
        | Rejection::UnreadableAmount => ResponseCode::FormatError,
        Rejection::AmountOverLimit => ResponseCode::InsufficientFunds,
        Rejection::MissingNetworkCode => ResponseCode::FormatError,
        Rejection::UnsupportedNetworkCode => ResponseCode::InvalidTransaction,
        // Todavía no se usan los estados 196–199: la documentación no confirma
        // que sean códigos de P-39. Hasta entonces, un problema de secuencia es
        // un error de formato.
        Rejection::MissingAdministrativeField(_)
        | Rejection::KeySequence
        | Rejection::PendingCompletionConflict
        | Rejection::KeyStoreFull
        | Rejection::MissingMac
        | Rejection::InvalidMac
        | Rejection::UnexpectedMac => ResponseCode::FormatError,
    }
}

/// Respuesta mínima cuando `authorize` no pudo construir la normal.
pub(crate) fn error_response(request: &Message) -> Result<Message, MessageError> {
    let mut response = request.response()?;
    response.set_response_code(ResponseCode::FormatError)?;
    Ok(response)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Instant;

    #[allow(unused_imports)]
    use super::{
        Authorizer, MacKeyManagementPolicy, Rejection, authorize, authorize_with_replay,
        authorize_with_state, authorize_with_state_and_policy, error_response, rejection_code,
    };
    use crate::domain::PurchaseLedger;
    use crate::switch::KeyStore;
    #[allow(unused_imports)]
    use crate::switch::replay::{ReplayDecision, ReplayGuard, ReplayLimits};
    #[allow(unused_imports)]
    use crate::{
        MacField, Message, ResponseCode, SemanticError, SimulatedHsm, TestKey, TestKeyStore,
    };

    fn signed(mut request: Message) -> Message {
        let field = MacField::for_message(&request);
        SimulatedHsm::default()
            .authenticate(&mut request, field)
            .unwrap();
        request
    }

    #[allow(dead_code)]
    fn sign_with(key: TestKey, mut request: Message) -> Message {
        let field = MacField::for_message(&request);
        SimulatedHsm::new(TestKeyStore::new(key))
            .authenticate(&mut request, field)
            .unwrap();
        request
    }

    fn verify_with(key: TestKey, response: &Message) -> bool {
        let field = MacField::for_message(response);
        SimulatedHsm::new(TestKeyStore::new(key))
            .verify_in(response, field)
            .unwrap()
    }

    #[allow(dead_code)]
    fn mac_key_message(slot: &str, code: &str, with_120: bool, with_123: bool) -> Message {
        let mut request = Message::new("0800").unwrap();
        request.set_field(41, "TERM0001").unwrap();
        request.set_field(70, code).unwrap();
        request
            .set_field(53, &format!("{slot}000000000000"))
            .unwrap();
        if with_120 {
            request.set_field(120, "CHECK1").unwrap();
        }
        if with_123 {
            request.set_field(123, "CSM(SIM/OK)").unwrap();
        }
        request
    }

    #[allow(dead_code)]
    fn rotate_slot(store: &mut KeyStore, slot: &str) {
        for (code, with_120, with_123) in [
            ("161", false, true),
            ("162", true, true),
            ("164", true, false),
        ] {
            let request = sign_with(
                TestKey::synthetic(),
                mac_key_message(slot, code, with_120, with_123),
            );
            let response = authorize_with_state(&request, store).unwrap();
            assert_eq!(response.field(39), Some("00"), "rotación de {slot}: {code}");
        }
    }

    fn purchase(amount: &str, code: &str) -> Message {
        let mut msg = Message::new("0200").unwrap();
        msg.set_field(3, code).unwrap();
        msg.set_field(4, amount).unwrap();
        msg.set_field(7, "0101120000").unwrap();
        msg.set_field(11, "000001").unwrap();
        msg.set_field(41, "TERM0001").unwrap();
        msg
    }

    fn key_message(code: &str, with_120: bool, with_123: bool) -> Message {
        let mut request = Message::new("0800").unwrap();
        request.set_field(41, "TERM0001").unwrap();
        request.set_field(70, code).unwrap();
        request.set_field(53, "0001000000000000").unwrap();
        if with_120 {
            request.set_field(120, "CHECK1").unwrap();
        }
        if with_123 {
            request.set_field(123, "CSM(SIM/OK)").unwrap();
        }
        request
    }

    #[test]
    fn approves_a_normal_purchase() {
        let response = authorize(&signed(purchase("000000010000", "000000"))).unwrap();

        assert_eq!(response.mti(), "0210");
        assert_eq!(response.field(39), Some("00"));
        assert_eq!(response.field(11), Some("000001"));
        assert_eq!(response.field(41), Some("TERM0001        "));
    }

    #[test]
    fn declines_over_the_limit() {
        let response = authorize(&signed(purchase("000000060000", "000000"))).unwrap();
        assert_eq!(response.field(39), Some("51"));
    }

    #[test]
    fn signs_the_response_when_the_request_has_a_valid_mac() {
        let request = signed(purchase("000000010000", "000000"));
        let response = authorize(&request).unwrap();

        assert_eq!(response.field(39), Some("00"));
        assert!(response.field(64).is_some());
        assert!(response.field(128).is_none());

        let field = MacField::for_message(&response);
        assert!(SimulatedHsm::default().verify_in(&response, field).unwrap());
    }

    #[test]
    fn signs_a_declined_response() {
        let request = signed(purchase("000000060000", "000000"));
        let response = authorize(&request).unwrap();

        assert_eq!(response.field(39), Some("51"));
        let field = MacField::for_message(&response);
        assert!(SimulatedHsm::default().verify_in(&response, field).unwrap());
    }

    #[test]
    fn does_not_sign_a_response_to_an_invalid_mac() {
        let mut request = signed(purchase("000000010000", "000000"));
        request.set_field(4, "000000020000").unwrap();

        let response = authorize(&request).unwrap();

        assert_eq!(response.field(39), Some("30"));
        assert!(response.field(64).is_none());
        assert!(response.field(128).is_none());
    }

    #[test]
    fn signs_a_key_response_in_the_secondary_field() {
        let request = signed(key_message("161", false, true));
        let response = authorize(&request).unwrap();

        assert_eq!(response.field(39), Some("00"));
        assert!(response.field(64).is_none());
        assert!(response.field(128).is_some());

        let field = MacField::for_message(&response);
        assert!(SimulatedHsm::default().verify_in(&response, field).unwrap());
    }

    #[test]
    fn policy_required_rejects_an_unsigned_key_message() {
        let mut store = KeyStore::new();
        let request = key_message("161", false, true);
        let response =
            authorize_with_state_and_policy(&request, &mut store, MacKeyManagementPolicy::Required)
                .unwrap();

        assert_eq!(response.field(39), Some("30"));
        assert!(response.field(64).is_none());
        assert!(response.field(128).is_none());
    }

    #[test]
    fn authorizer_applies_its_mac_policy() {
        let request = key_message("161", false, true);

        let mut required = Authorizer::new(MacKeyManagementPolicy::Required);
        assert_eq!(required.policy(), MacKeyManagementPolicy::Required);
        let rejected = required.authorize(&request).unwrap();
        assert_eq!(rejected.field(39), Some("30"));
        assert!(rejected.field(64).is_none() && rejected.field(128).is_none());

        let mut disabled = Authorizer::new(MacKeyManagementPolicy::Disabled);
        let accepted = disabled.authorize(&request).unwrap();
        assert_eq!(accepted.field(39), Some("00"));
        assert!(accepted.field(64).is_none() && accepted.field(128).is_none());
    }

    #[test]
    fn authorizer_retains_state_across_the_key_sequence() {
        let mut authorizer = Authorizer::new(MacKeyManagementPolicy::Required);

        for (code, with_120, with_123) in [
            ("161", false, true),
            ("162", true, true),
            ("163", true, true),
            ("164", true, false),
        ] {
            let request = signed(key_message(code, with_120, with_123));
            let response = authorizer.authorize(&request).unwrap();

            assert_eq!(response.field(39), Some("00"), "S-70 = {code}");
            assert!(verify_with(TestKey::synthetic(), &response));
        }
    }

    #[test]
    fn authorizer_owns_an_active_replay_guard_by_default() {
        let mut authorizer = Authorizer::new(MacKeyManagementPolicy::Optional);
        assert!(authorizer.replay_limits().is_enabled());

        let request = signed(purchase("000000010000", "000000"));
        let first = authorizer.authorize(&request).unwrap();
        assert_eq!(first.field(39), Some("00"));

        // Misma identidad, contenido distinto: con replay activo se rechaza.
        let changed = signed(purchase("000000020000", "000000"));
        let retry = authorizer.authorize(&changed).unwrap();
        assert_eq!(retry.field(39), Some("30"));
        assert_eq!(authorizer.recorded_entries(), 1);
    }

    #[test]
    fn authorizer_with_replay_disabled_reexecutes_repeated_purchases() {
        let mut authorizer = Authorizer::with_replay(
            MacKeyManagementPolicy::Optional,
            ReplayLimits {
                enabled: false,
                ..ReplayLimits::default()
            },
        );
        let request = signed(purchase("000000010000", "000000"));
        let first = authorizer.authorize(&request).unwrap();
        let second = authorizer.authorize(&request).unwrap();
        assert_eq!(first.field(39), Some("00"));
        assert_eq!(second.field(39), Some("00"));

        // Misma identidad, contenido distinto: con replay desactivado se vuelve a decidir
        // (no debe comportarse como respuesta cacheada ni como conflicto).
        let changed = signed(purchase("000000020000", "000000"));
        let third = authorizer.authorize(&changed).unwrap();
        assert_eq!(third.field(39), Some("00"));
        assert_eq!(authorizer.recorded_entries(), 0);
    }

    fn purchase_db(amount: &str, code: &str, stan: &str) -> Message {
        let mut msg = Message::new("0200").unwrap();
        msg.set_field(3, code).unwrap();
        msg.set_field(4, amount).unwrap();
        msg.set_field(7, "0101120000").unwrap();
        msg.set_field(11, stan).unwrap();
        msg.set_field(35, "0000010000000001=290110100000000")
            .unwrap();
        msg.set_field(41, "TERM0001").unwrap();
        msg.set_field(42, "MERCHANT0001").unwrap();
        msg.set_field(49, "170").unwrap();
        msg
    }

    fn seeded_db(
        name: &str,
    ) -> (
        std::path::PathBuf,
        Arc<crate::infrastructure::database::Database>,
    ) {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!("iso8583-{name}-{nanos}.db"));
        let _ = std::fs::remove_file(&path);
        let db = crate::infrastructure::database::Database::open(&path).unwrap();
        crate::infrastructure::database::seed::seed_synthetic(&db).unwrap();
        (path, Arc::new(db))
    }

    fn cleanup_db(path: &std::path::Path) {
        for suffix in ["", "-wal", "-shm"] {
            let mut p = path.as_os_str().to_os_string();
            p.push(suffix);
            let _ = std::fs::remove_file(std::path::PathBuf::from(p));
        }
    }

    #[test]
    fn legacy_mode_without_db_keeps_existing_behavior() {
        let mut authorizer = Authorizer::new(MacKeyManagementPolicy::Optional);
        let request = signed(purchase("000000010000", "000000"));
        let response = authorizer.authorize(&request).unwrap();
        assert_eq!(response.field(39), Some("00"));
        assert!(verify_with(TestKey::synthetic(), &response));
    }

    #[test]
    fn db_mode_uses_rotated_outbound_for_auth_and_inbound_for_signature() {
        let (path, db) = seeded_db("rotated");
        let mut authorizer = Authorizer::new(MacKeyManagementPolicy::Optional)
            .with_ledger(db.clone() as Arc<dyn PurchaseLedger>);
        rotate_slot(authorizer.key_store_mut_for_test(), "0101"); // outbound
        rotate_slot(authorizer.key_store_mut_for_test(), "0102"); // inbound

        let request = sign_with(
            TestKey::synthetic_rotated(),
            purchase_db("000000010000", "000000", "000001"),
        );
        let response = authorizer
            .authorize_at_with_unix(&request, Instant::now(), 1_000)
            .unwrap();
        assert_eq!(response.field(39), Some("00"));
        assert!(verify_with(TestKey::synthetic_rotated(), &response));
        assert!(!verify_with(TestKey::synthetic(), &response));

        // La llave inicial ya no debe autenticar compras; P-53 no selecciona llave en 0200.
        let mut old_key_req = purchase_db("000000010000", "000000", "000002");
        old_key_req.set_field(53, "0101000000000000").unwrap();
        let old_key_req = sign_with(TestKey::synthetic(), old_key_req);
        let rejected = authorizer
            .authorize_at_with_unix(&old_key_req, Instant::now(), 1_000)
            .unwrap();
        assert_eq!(rejected.field(39), Some("30"));
        assert!(
            rejected.field(64).is_none() && rejected.field(128).is_none(),
            "un MAC inválido no debe firmar la respuesta"
        );

        let conn = db.connection();
        let auths: i64 = conn
            .query_row("SELECT COUNT(*) FROM purchase_authorizations", [], |r| {
                r.get(0)
            })
            .unwrap();
        let resv: i64 = conn
            .query_row("SELECT COUNT(*) FROM reservations", [], |r| r.get(0))
            .unwrap();
        assert_eq!(auths, 1, "el rechazo por MAC no debe persistir");
        assert_eq!(resv, 1);
        drop(conn);
        drop(db);
        cleanup_db(&path);
    }

    #[test]
    fn db_mode_approves_and_persists_decision() {
        let (path, db) = seeded_db("approve");
        let mut authorizer = Authorizer::new(MacKeyManagementPolicy::Optional)
            .with_ledger(db.clone() as Arc<dyn PurchaseLedger>);
        let request = signed(purchase_db("000000010000", "000000", "000001"));
        let response = authorizer
            .authorize_at_with_unix(&request, Instant::now(), 1_000)
            .unwrap();
        assert_eq!(response.field(39), Some("00"));
        assert!(verify_with(TestKey::synthetic(), &response));

        let conn = db.connection();
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM purchase_authorizations", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(count, 1);
        let reservations: i64 = conn
            .query_row("SELECT COUNT(*) FROM reservations", [], |r| r.get(0))
            .unwrap();
        assert_eq!(reservations, 1);
        drop(conn);
        drop(db);
        cleanup_db(&path);
    }

    #[test]
    fn db_mode_mac_rejection_has_no_sql_effects() {
        let (path, db) = seeded_db("mac");
        let mut authorizer = Authorizer::new(MacKeyManagementPolicy::Optional)
            .with_ledger(db.clone() as Arc<dyn PurchaseLedger>);
        let mut request = signed(purchase_db("000000010000", "000000", "000001"));
        request.set_field(4, "000000020000").unwrap(); // rompe MAC
        let response = authorizer
            .authorize_at_with_unix(&request, Instant::now(), 1_000)
            .unwrap();
        assert_eq!(response.field(39), Some("30"));
        assert!(response.field(64).is_none());

        let conn = db.connection();
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM purchase_authorizations", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(count, 0);
        drop(conn);
        drop(db);
        cleanup_db(&path);
    }

    #[test]
    fn db_mode_enforces_processing_code_and_merchant() {
        let (path, db) = seeded_db("p3merchant");
        let mut authorizer = Authorizer::new(MacKeyManagementPolicy::Optional)
            .with_ledger(db.clone() as Arc<dyn PurchaseLedger>);

        let bad_p3 = signed(purchase_db("000000010000", "009999", "000001"));
        let resp = authorizer
            .authorize_at_with_unix(&bad_p3, Instant::now(), 1_000)
            .unwrap();
        assert_eq!(resp.field(39), Some("12"));

        let mut bad_merchant = purchase_db("000000010000", "000000", "000002");
        bad_merchant.set_field(42, "MERCHANT9999").unwrap();
        let resp = authorizer
            .authorize_at_with_unix(&signed(bad_merchant), Instant::now(), 1_000)
            .unwrap();
        assert_eq!(resp.field(39), Some("58"));
        drop(db);
        cleanup_db(&path);
    }

    #[test]
    fn db_mode_maps_conflict_to_30() {
        let (path, db) = seeded_db("conflict");
        let mut authorizer = Authorizer::new(MacKeyManagementPolicy::Optional)
            .with_ledger(db.clone() as Arc<dyn PurchaseLedger>);
        let req = signed(purchase_db("000000010000", "000000", "000001"));
        let first = authorizer
            .authorize_at_with_unix(&req, Instant::now(), 1_000)
            .unwrap();
        assert_eq!(first.field(39), Some("00"));

        // misma identidad pero contenido distinto => conflicto durable
        let mut changed = purchase_db("000000020000", "000000", "000001");
        changed
            .set_field(35, "0000010000000001=290110100000000")
            .unwrap();
        let second = authorizer
            .authorize_at_with_unix(&signed(changed), Instant::now(), 1_000)
            .unwrap();
        assert_eq!(second.field(39), Some("30"));
        drop(db);
        cleanup_db(&path);
    }

    #[test]
    fn db_mode_retry_after_db_error_does_not_double_debit() {
        let (path, db) = seeded_db("retry");
        let mut authorizer = Authorizer::new(MacKeyManagementPolicy::Optional)
            .with_ledger(db.clone() as Arc<dyn PurchaseLedger>);
        let req = signed(purchase_db("000000010000", "000000", "000001"));

        {
            let conn = db.connection();
            conn.execute_batch(
                "CREATE TRIGGER fail_res BEFORE INSERT ON reservations BEGIN SELECT RAISE(ABORT,'boom'); END;",
            )
            .unwrap();
        }
        let failed = authorizer
            .authorize_at_with_unix(&req, Instant::now(), 1_000)
            .unwrap();
        assert_eq!(failed.field(39), Some("96"));
        {
            let conn = db.connection();
            let auths: i64 = conn
                .query_row("SELECT COUNT(*) FROM purchase_authorizations", [], |r| {
                    r.get(0)
                })
                .unwrap();
            let resv: i64 = conn
                .query_row("SELECT COUNT(*) FROM reservations", [], |r| r.get(0))
                .unwrap();
            let avail: i64 = conn
                .query_row(
                    "SELECT available_cents FROM accounts WHERE id = 1",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(auths, 0);
            assert_eq!(resv, 0);
            assert_eq!(avail, 1_000_000);
            conn.execute_batch("DROP TRIGGER fail_res;").unwrap();
        }

        let retry = authorizer
            .authorize_at_with_unix(&req, Instant::now(), 1_000)
            .unwrap();
        assert_eq!(retry.field(39), Some("00"));

        let conn = db.connection();
        let auths: i64 = conn
            .query_row("SELECT COUNT(*) FROM purchase_authorizations", [], |r| {
                r.get(0)
            })
            .unwrap();
        let resv: i64 = conn
            .query_row("SELECT COUNT(*) FROM reservations", [], |r| r.get(0))
            .unwrap();
        let avail: i64 = conn
            .query_row(
                "SELECT available_cents FROM accounts WHERE id = 1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(auths, 1);
        assert_eq!(resv, 1);
        assert_eq!(avail, 990_000);
        drop(conn);
        drop(db);
        cleanup_db(&path);
    }

    #[test]
    fn db_mode_track2_without_separator_maps_to_30_without_row() {
        let (path, db) = seeded_db("nosep");
        let mut authorizer = Authorizer::new(MacKeyManagementPolicy::Optional)
            .with_ledger(db.clone() as Arc<dyn PurchaseLedger>);
        let mut req = purchase_db("000000010000", "000000", "000001");
        // Sin separador '='/'D' no se puede extraer PAN -> solicitud DB inválida => 30, sin fila durable.
        req.set_field(35, "0000010000000001290110100000000")
            .unwrap();
        let resp = authorizer
            .authorize_at_with_unix(&signed(req), Instant::now(), 1_000)
            .unwrap();
        assert_eq!(resp.field(39), Some("30"));
        let conn = db.connection();
        let auths: i64 = conn
            .query_row("SELECT COUNT(*) FROM purchase_authorizations", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(auths, 0);
        drop(conn);
        drop(db);
        cleanup_db(&path);
    }

    #[test]
    fn db_mode_unknown_pan_maps_to_14() {
        let (path, db) = seeded_db("unknownpan");
        let mut authorizer = Authorizer::new(MacKeyManagementPolicy::Optional)
            .with_ledger(db.clone() as Arc<dyn PurchaseLedger>);
        let mut req = purchase_db("000000010000", "000000", "000001");
        req.set_field(35, "9999999999999999=290110100000000")
            .unwrap();
        let resp = authorizer
            .authorize_at_with_unix(&signed(req), Instant::now(), 1_000)
            .unwrap();
        assert_eq!(resp.field(39), Some("14"));
        drop(db);
        cleanup_db(&path);
    }
}
