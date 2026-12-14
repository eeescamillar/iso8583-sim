//! Decisión de autorización: traduce el resultado de las reglas a un código.

use std::time::Instant;

use crate::security::{MacField, TestKey};
use crate::{Message, MessageError, ResponseCode};

use super::administrative::key_management::KeyStore;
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
#[derive(Debug)]
pub struct Authorizer {
    key_store: KeyStore,
    policy: MacKeyManagementPolicy,
    replay: ReplayGuard,
}

impl Authorizer {
    /// Crea un autorizador con un almacén vacío y la política indicada.
    ///
    /// El anti-replay queda activo con los límites por defecto.
    pub fn new(policy: MacKeyManagementPolicy) -> Self {
        Self::with_key_store(KeyStore::new(), policy)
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
        authorize_with_replay_and_policy(
            request,
            &mut self.key_store,
            &mut self.replay,
            now,
            self.policy,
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
) -> Result<Message, AuthorizationError> {
    authorize_store_with_replay_and_policy(request, key_store, replay, now, key_mac_policy)
}

fn authorize_store_with_replay_and_policy(
    request: &Message,
    key_store: &mut KeyStore,
    replay: &mut ReplayGuard,
    now: Instant,
    key_mac_policy: MacKeyManagementPolicy,
) -> Result<Message, AuthorizationError> {
    if request.mti() == "0200" {
        return authorize_purchase_with_replay(request, key_store, replay, now);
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
    )
}

/// Ruta de una compra: autenticar, reclamar, decidir y completar.
fn authorize_purchase_with_replay(
    request: &Message,
    key_store: &KeyStore,
    replay: &mut ReplayGuard,
    now: Instant,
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
            let code = match validation::decide_purchase(request) {
                Ok(()) => ResponseCode::Approved,
                Err(rejection) => rejection_code(&rejection),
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
    use std::time::{Duration, Instant};

    use super::{
        Authorizer, MacKeyManagementPolicy, Rejection, authorize, authorize_with_replay,
        authorize_with_state, authorize_with_state_and_policy, error_response, rejection_code,
    };
    use crate::switch::KeyStore;
    use crate::switch::replay::{ReplayDecision, ReplayGuard, ReplayLimits};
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
        assert!(authorizer.replay_limits().is_disabled());

        let request = signed(purchase("000000010000", "000000"));
        assert_eq!(
            authorizer.authorize(&request).unwrap().field(39),
            Some("00")
        );
        assert_eq!(
            authorizer.authorize(&request).unwrap().field(39),
            Some("00")
        );

        // Tampoco hay conflicto si cambia el contenido de la compra.
        let changed = signed(purchase("000000020000", "000000"));
        assert_eq!(
            authorizer.authorize(&changed).unwrap().field(39),
            Some("00")
        );
        assert_eq!(authorizer.recorded_entries(), 0);
    }

    #[test]
    fn policy_disabled_accepts_and_does_not_sign_an_unsigned_key_message() {
        let mut store = KeyStore::new();
        let request = key_message("161", false, true);
        let response =
            authorize_with_state_and_policy(&request, &mut store, MacKeyManagementPolicy::Disabled)
                .unwrap();

        assert_eq!(response.field(39), Some("00"));
        assert!(response.field(64).is_none());
        assert!(response.field(128).is_none());
    }

    #[test]
    fn policy_optional_keeps_the_current_signed_key_flow() {
        let mut store = KeyStore::new();
        let request = signed(key_message("161", false, true));
        let response =
            authorize_with_state_and_policy(&request, &mut store, MacKeyManagementPolicy::Optional)
                .unwrap();

        assert_eq!(response.field(39), Some("00"));
        let field = MacField::for_message(&response);
        assert!(SimulatedHsm::default().verify_in(&response, field).unwrap());
    }

    #[test]
    fn purchases_verify_with_outbound_and_responses_sign_with_inbound() {
        let mut store = KeyStore::new();
        rotate_slot(&mut store, "0101");

        // La compra se autentica con la dirección outbound ya rotada...
        let request = sign_with(
            TestKey::synthetic_rotated(),
            purchase("000000010000", "000000"),
        );
        let response = authorize_with_state(&request, &mut store).unwrap();
        assert_eq!(response.field(39), Some("00"));
        // ...y la respuesta se firma con inbound, que sigue en la generación 0.
        assert!(verify_with(TestKey::synthetic(), &response));

        // La llave vieja de outbound ya no autentica compras.
        let stale = sign_with(TestKey::synthetic(), purchase("000000010000", "000000"));
        let rejected = authorize_with_state(&stale, &mut store).unwrap();
        assert_eq!(rejected.field(39), Some("30"));
    }

    #[test]
    fn inbound_rotation_changes_only_response_signing() {
        let mut store = KeyStore::new();
        rotate_slot(&mut store, "0102");

        // La petición sigue usando outbound en generación 0...
        let request = sign_with(TestKey::synthetic(), purchase("000000010000", "000000"));
        let response = authorize_with_state(&request, &mut store).unwrap();
        assert_eq!(response.field(39), Some("00"));
        // ...pero la respuesta ya usa la generación inbound rotada.
        assert!(verify_with(TestKey::synthetic_rotated(), &response));
        assert!(!verify_with(TestKey::synthetic(), &response));
    }

    #[test]
    fn closing_the_outbound_rotation_signs_with_the_old_outbound_key() {
        let mut store = KeyStore::new();
        // Rotamos primero inbound para que su generación nueva (SIMKEY02) sea
        // distinta de la outbound que vamos a reemplazar. Así el test distingue
        // la llave vieja de outbound de la nueva.
        rotate_slot(&mut store, "0102");

        // Rotación outbound desde la generación 0, firmada con SIMKEY01.
        for (code, with_120, with_123) in [("161", false, true), ("162", true, true)] {
            let request = sign_with(
                TestKey::synthetic(),
                mac_key_message("0101", code, with_120, with_123),
            );
            let response = authorize_with_state(&request, &mut store).unwrap();
            assert_eq!(response.field(39), Some("00"), "{code}");
        }

        let request = sign_with(
            TestKey::synthetic(),
            mac_key_message("0101", "164", true, false),
        );
        let response = authorize_with_state(&request, &mut store).unwrap();
        assert_eq!(response.field(39), Some("00"));
        // El 164 se responde con outbound viejo (SIMKEY01), no con la inbound
        // ya rotada ni con la outbound recién activada.
        assert!(verify_with(TestKey::synthetic(), &response));
        assert!(!verify_with(TestKey::synthetic_rotated(), &response));

        // La generación nueva de outbound queda activa para la siguiente compra.
        let request = sign_with(
            TestKey::synthetic_rotated(),
            purchase("000000010000", "000000"),
        );
        let approved = authorize_with_state(&request, &mut store).unwrap();
        assert_eq!(approved.field(39), Some("00"));
        assert!(verify_with(TestKey::synthetic_rotated(), &approved));
    }

    #[test]
    fn does_not_sign_a_response_for_an_invalid_terminal() {
        let mut request = purchase("000000010000", "000000");
        request.set_field(41, "        ").unwrap();
        let request = signed(request);

        let response = authorize(&request).unwrap();
        assert_eq!(response.field(39), Some("30"));
        assert!(
            response.field(64).is_none() && response.field(128).is_none(),
            "una identidad inválida no debe autenticarse ni disparar firma"
        );
    }

    #[test]
    fn rejects_a_purchase_without_mac() {
        let response = authorize(&purchase("000000010000", "000000")).unwrap();
        assert_eq!(response.field(39), Some("30"));
    }

    #[test]
    fn rejects_a_tampered_purchase() {
        let mut request = signed(purchase("000000010000", "000000"));
        request.set_field(4, "000000020000").unwrap();

        let response = authorize(&request).unwrap();
        assert_eq!(response.field(39), Some("30"));
    }

    #[test]
    fn rejects_a_missing_required_field() {
        let mut request = Message::new("0200").unwrap();
        request.set_field(3, "000000").unwrap();
        request.set_field(4, "000000010000").unwrap();
        request.set_field(11, "000001").unwrap();
        let request = signed(request);

        let response = authorize(&request).unwrap();
        assert_eq!(response.field(39), Some("30"));
    }

    #[test]
    fn rejects_an_unsupported_processing_code() {
        let response = authorize(&signed(purchase("000000010000", "123456"))).unwrap();
        assert_eq!(response.field(39), Some("12"));
    }

    #[test]
    fn maps_each_rejection_to_a_response_code() {
        let semantic = Rejection::InvalidSemanticData(SemanticError::InvalidField {
            field: 48,
            reason: "motivo".into(),
        });

        assert_eq!(rejection_code(&semantic), ResponseCode::FormatError);
        assert_eq!(
            rejection_code(&Rejection::UnsupportedMti),
            ResponseCode::InvalidTransaction
        );
        assert_eq!(
            rejection_code(&Rejection::UnsupportedProcessingCode),
            ResponseCode::InvalidTransaction
        );
        assert_eq!(
            rejection_code(&Rejection::MissingRequiredField),
            ResponseCode::FormatError
        );
        assert_eq!(
            rejection_code(&Rejection::InvalidTerminal),
            ResponseCode::FormatError
        );
        assert_eq!(
            rejection_code(&Rejection::UnreadableAmount),
            ResponseCode::FormatError
        );
        assert_eq!(
            rejection_code(&Rejection::AmountOverLimit),
            ResponseCode::InsufficientFunds
        );
        assert_eq!(
            rejection_code(&Rejection::MissingNetworkCode),
            ResponseCode::FormatError
        );
        assert_eq!(
            rejection_code(&Rejection::UnsupportedNetworkCode),
            ResponseCode::InvalidTransaction
        );
        assert_eq!(
            rejection_code(&Rejection::MissingAdministrativeField(120)),
            ResponseCode::FormatError
        );
        assert_eq!(
            rejection_code(&Rejection::KeySequence),
            ResponseCode::FormatError
        );
        assert_eq!(
            rejection_code(&Rejection::MissingMac),
            ResponseCode::FormatError
        );
        assert_eq!(
            rejection_code(&Rejection::InvalidMac),
            ResponseCode::FormatError
        );
        assert_eq!(
            rejection_code(&Rejection::UnexpectedMac),
            ResponseCode::FormatError
        );
    }

    #[test]
    fn rejects_a_field_that_breaks_the_profile_rules() {
        let mut request = purchase("000000010000", "000000");
        request
            .set_field(48, "030MERCH001           GR1 R1  ")
            .unwrap();
        let request = signed(request);

        let response = authorize(&request).unwrap();
        assert_eq!(response.field(39), Some("30"));
    }

    #[test]
    fn echoes_network_management_on_0800() {
        let mut request = Message::new("0800").unwrap();
        request.set_field(70, "001").unwrap();

        let response = authorize(&request).unwrap();
        assert_eq!(response.mti(), "0810");
        assert_eq!(response.field(70), Some("001"));
        assert_eq!(response.field(39), Some("00"));
    }

    #[test]
    fn approves_logoff_and_echo_test() {
        for code in ["002", "301"] {
            let mut request = Message::new("0800").unwrap();
            request.set_field(70, code).unwrap();

            let response = authorize(&request).unwrap();
            assert_eq!(response.mti(), "0810");
            assert_eq!(response.field(70), Some(code));
            assert_eq!(response.field(39), Some("00"));
        }
    }

    #[test]
    fn rejects_network_management_without_code() {
        let request = Message::new("0800").unwrap();

        let response = authorize(&request).unwrap();
        assert_eq!(response.mti(), "0810");
        assert_eq!(response.field(39), Some("30"));
    }

    #[test]
    fn rejects_an_unknown_network_code() {
        let mut request = Message::new("0800").unwrap();
        request.set_field(70, "999").unwrap();

        let response = authorize(&request).unwrap();
        assert_eq!(response.mti(), "0810");
        assert_eq!(response.field(70), Some("999"));
        assert_eq!(response.field(39), Some("12"));
    }

    #[test]
    fn authorizes_the_key_rotation_sequence() {
        let mut store = KeyStore::new();

        for request in [
            key_message("161", false, true),
            key_message("162", true, true),
            key_message("163", true, true),
            key_message("164", true, false),
        ] {
            let response = authorize_with_state(&request, &mut store).unwrap();
            assert_eq!(response.mti(), "0810");
            assert_eq!(
                response.field(39),
                Some("00"),
                "S-70 = {}",
                request.field(70).unwrap()
            );
        }
    }

    #[test]
    fn rejects_an_out_of_sequence_key_message() {
        let mut store = KeyStore::new();
        let response = authorize_with_state(&key_message("162", true, true), &mut store).unwrap();

        assert_eq!(response.mti(), "0810");
        assert_eq!(response.field(39), Some("30"));
    }

    #[test]
    fn key_response_echoes_slot_and_check_data() {
        let mut store = KeyStore::new();
        authorize_with_state(&key_message("161", false, true), &mut store).unwrap();

        let response = authorize_with_state(&key_message("162", true, true), &mut store).unwrap();
        assert_eq!(response.field(53), Some("0001000000000000"));
        assert_eq!(response.field(120), Some("CHECK1"));
        assert_eq!(response.field(123), None);
    }

    #[test]
    fn rejects_an_unsupported_mti() {
        let mut request = Message::new("0100").unwrap();
        request.set_field(3, "000000").unwrap();
        request.set_field(4, "000000010000").unwrap();
        request.set_field(11, "000001").unwrap();
        request.set_field(41, "TERM0001").unwrap();

        let response = authorize(&request).unwrap();
        assert_eq!(response.mti(), "0110");
        assert_eq!(response.field(39), Some("12"));
    }

    #[test]
    fn error_response_echoes_and_reports_a_format_error() {
        let request = purchase("000000010000", "000000");
        let response = error_response(&request).unwrap();

        assert_eq!(response.mti(), "0210");
        assert_eq!(response.field(11), Some("000001"));
        assert_eq!(response.field(39), Some("30"));
    }

    #[test]
    fn replay_returns_the_original_decision_resigned() {
        let mut store = KeyStore::new();
        let mut replay = ReplayGuard::new();
        let now = Instant::now();
        let request = signed(purchase("000000010000", "000000"));

        let first = authorize_with_replay(&request, &mut store, &mut replay, now).unwrap();
        assert_eq!(first.field(39), Some("00"));
        assert!(verify_with(TestKey::synthetic(), &first));

        let second = authorize_with_replay(&request, &mut store, &mut replay, now).unwrap();
        assert_eq!(second.field(39), Some("00"));
        assert_eq!(second.field(11), Some("000001"));
        assert!(verify_with(TestKey::synthetic(), &second));
        assert_eq!(replay.recorded_entries(), 1);
    }

    #[test]
    fn replay_caches_declinations_too() {
        let mut store = KeyStore::new();
        let mut replay = ReplayGuard::new();
        let now = Instant::now();
        let request = signed(purchase("000000060000", "000000"));

        let first = authorize_with_replay(&request, &mut store, &mut replay, now).unwrap();
        assert_eq!(first.field(39), Some("51"));

        let second = authorize_with_replay(&request, &mut store, &mut replay, now).unwrap();
        assert_eq!(second.field(39), Some("51"));
        assert!(verify_with(TestKey::synthetic(), &second));
        assert_eq!(replay.recorded_entries(), 1);
    }

    #[test]
    fn replay_rejects_the_same_identity_with_different_content() {
        let mut store = KeyStore::new();
        let mut replay = ReplayGuard::new();
        let now = Instant::now();

        let first = signed(purchase("000000010000", "000000"));
        authorize_with_replay(&first, &mut store, &mut replay, now).unwrap();

        // Mismo P-41, P-11 y P-7 con otro monto: es otra operación, no un
        // reintento. Se responde 30 firmado y se conserva la entrada original.
        let changed = signed(purchase("000000020000", "000000"));
        let response = authorize_with_replay(&changed, &mut store, &mut replay, now).unwrap();
        assert_eq!(response.field(39), Some("30"));
        assert!(verify_with(TestKey::synthetic(), &response));
        assert_eq!(replay.recorded_entries(), 1);
    }

    #[test]
    fn an_invalid_mac_does_not_consume_a_replay_entry() {
        let mut store = KeyStore::new();
        let mut replay = ReplayGuard::new();
        let now = Instant::now();

        let mut tampered = signed(purchase("000000010000", "000000"));
        tampered.set_field(4, "000000020000").unwrap();
        let response = authorize_with_replay(&tampered, &mut store, &mut replay, now).unwrap();
        assert_eq!(response.field(39), Some("30"));
        assert!(response.field(64).is_none() && response.field(128).is_none());
        assert_eq!(replay.recorded_entries(), 0);

        // La identidad con el contenido legítimo sigue siendo una operación
        // nueva: el MAC inválido no la bloqueó.
        let valid = signed(purchase("000000010000", "000000"));
        let response = authorize_with_replay(&valid, &mut store, &mut replay, now).unwrap();
        assert_eq!(response.field(39), Some("00"));
        assert_eq!(replay.recorded_entries(), 1);
    }

    #[test]
    fn replay_resigns_a_duplicate_with_the_current_inbound_key() {
        let mut store = KeyStore::new();
        let mut replay = ReplayGuard::new();
        let now = Instant::now();
        let request = signed(purchase("000000010000", "000000"));

        let first = authorize_with_replay(&request, &mut store, &mut replay, now).unwrap();
        assert!(verify_with(TestKey::synthetic(), &first));

        // La inbound rota; la outbound y el contenido de la petición no.
        rotate_slot(&mut store, "0102");
        let duplicate = authorize_with_replay(&request, &mut store, &mut replay, now).unwrap();

        assert_eq!(duplicate.field(39), Some("00"));
        assert!(verify_with(TestKey::synthetic_rotated(), &duplicate));
        assert!(!verify_with(TestKey::synthetic(), &duplicate));
    }

    #[test]
    fn a_pending_claim_is_rejected_as_a_format_error() {
        let mut store = KeyStore::new();
        let mut replay = ReplayGuard::new();
        let now = Instant::now();
        let request = signed(purchase("000000010000", "000000"));

        // Simula un reclamo que nunca se completó, como tras un pánico.
        assert_eq!(replay.claim(&request, now), Some(ReplayDecision::New));

        let response = authorize_with_replay(&request, &mut store, &mut replay, now).unwrap();
        assert_eq!(response.field(39), Some("30"));
        assert!(verify_with(TestKey::synthetic(), &response));
    }

    #[test]
    fn a_full_replay_registry_rejects_new_operations() {
        let mut store = KeyStore::new();
        let mut replay = ReplayGuard::with_limits(ReplayLimits {
            ttl: Duration::from_secs(60),
            max_entries_per_terminal: 0,
            max_entries: 1,
            max_terminals: 1,
            ..ReplayLimits::default()
        });
        let now = Instant::now();

        let request = signed(purchase("000000010000", "000000"));
        let response = authorize_with_replay(&request, &mut store, &mut replay, now).unwrap();

        assert_eq!(response.field(39), Some("30"));
        assert!(verify_with(TestKey::synthetic(), &response));
        assert_eq!(replay.recorded_entries(), 0);
    }

    #[test]
    fn disabled_replay_reprocesses_repeated_purchases() {
        let mut store = KeyStore::new();
        let mut replay = ReplayGuard::with_limits(ReplayLimits {
            enabled: false,
            ..ReplayLimits::default()
        });
        let now = Instant::now();
        let request = signed(purchase("000000010000", "000000"));

        let first = authorize_with_replay(&request, &mut store, &mut replay, now).unwrap();
        assert_eq!(first.field(39), Some("00"));
        let retry = authorize_with_replay(&request, &mut store, &mut replay, now).unwrap();
        assert_eq!(retry.field(39), Some("00"));

        // Con el registro desactivado tampoco hay conflicto si cambia el
        // contenido: cada mensaje se decide por separado.
        let changed = signed(purchase("000000020000", "000000"));
        let changed = authorize_with_replay(&changed, &mut store, &mut replay, now).unwrap();
        assert_eq!(changed.field(39), Some("00"));
        assert_eq!(replay.recorded_entries(), 0);
    }

    #[test]
    fn administrative_messages_are_not_recorded() {
        let mut store = KeyStore::new();
        let mut replay = ReplayGuard::new();
        let now = Instant::now();

        let request = key_message("161", false, true);
        let response = authorize_with_replay(&request, &mut store, &mut replay, now).unwrap();
        assert_eq!(response.field(39), Some("00"));
        assert_eq!(replay.recorded_entries(), 0);
    }
}
