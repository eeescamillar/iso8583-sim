//! Decisión de autorización: traduce el resultado de las reglas a un código.

use std::fmt;
use std::sync::Arc;
use std::time::Instant;

use crate::domain::PurchaseLedger;
use crate::{Message, MessageError, ResponseCode};

use super::replay::{ReplayGuard, ReplayLimits};
use crate::switch::administrative::key_management::KeyStore;
use crate::switch::validation::MacKeyManagementPolicy;

use purchase::unix_now_seconds;

pub(crate) use purchase::{DbDecisionError, Job, Step};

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

/// Tiempo unificado para autorización de compras.
///
/// `instant` sirve para expiración y replay en memoria (reloj inyectado);
/// `unix_seconds` es el timestamp UTC inyectado al ledger. Cuando es `None` se
/// obtiene del reloj del sistema en el momento de consultar el ledger, lo que
/// conserva el tratamiento actual de error de reloj (`InvalidClock` se traduce
/// a respuesta `96`, no a `AuthorizationError`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Now {
    instant: Instant,
    unix_seconds: Option<i64>,
}

impl Now {
    /// Construye `Now` con un instante inyectado y hora Unix resuelta desde el
    /// reloj del sistema al consultar el ledger.
    fn for_instant(instant: Instant) -> Self {
        Self {
            instant,
            unix_seconds: None,
        }
    }

    /// Construye `Now` con ambos relojes inyectados (usado en pruebas).
    #[cfg(all(test, feature = "database"))]
    fn for_test(instant: Instant, unix_seconds: i64) -> Self {
        Self {
            instant,
            unix_seconds: Some(unix_seconds),
        }
    }

    /// Resuelve la hora Unix: usa el valor inyectado si lo hay, de lo contrario
    /// lo obtiene del reloj del sistema.
    fn unix_seconds(&self) -> Result<i64, DbDecisionError> {
        match self.unix_seconds {
            Some(value) => Ok(value),
            None => unix_now_seconds(),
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
        self.authorize_at_inner(request, Now::for_instant(now))
    }

    #[cfg(all(test, feature = "database"))]
    pub(crate) fn authorize_at_with_unix(
        &mut self,
        request: &Message,
        now: Instant,
        unix_now: i64,
    ) -> Result<Message, AuthorizationError> {
        self.authorize_at_inner(request, Now::for_test(now, unix_now))
    }

    fn authorize_at_inner(
        &mut self,
        request: &Message,
        now: Now,
    ) -> Result<Message, AuthorizationError> {
        let ledger = self.ledger.as_ref();
        authorize_with_replay_and_policy(
            request,
            &mut self.key_store,
            &mut self.replay,
            now,
            self.policy,
            ledger,
        )
    }

    pub(crate) fn key_store(&self) -> &KeyStore {
        &self.key_store
    }

    pub(crate) fn restore_key_store(&mut self, key_store: KeyStore) {
        self.key_store = key_store;
    }

    #[cfg(all(test, feature = "database"))]
    pub(crate) fn recorded_entries(&self) -> usize {
        self.replay.recorded_entries()
    }

    #[cfg(all(test, feature = "database"))]
    pub(crate) fn key_store_mut_for_test(&mut self) -> &mut KeyStore {
        &mut self.key_store
    }

    /// Fase 1 bajo lock: verifica MAC una vez y reclama en replay.
    ///
    /// Devuelve `Step::Done` cuando la respuesta ya está lista (duplicado,
    /// conflicto, lleno o legacy sin ledger), `Step::Wait` cuando la compra
    /// está en vuelo (duplicado en vuelo: el servidor espera con Condvar), o
    /// `Step::NeedsDb` cuando hay que ejecutar la transacción SQLite fuera del
    /// lock.
    #[expect(dead_code)]
    pub(crate) fn begin(
        &mut self,
        request: &Message,
        now: Instant,
    ) -> Result<Step, AuthorizationError> {
        if let Some(rejection) = purchase::reject_unauthenticated(request, &self.key_store)? {
            return Ok(Step::Done(rejection));
        }
        self.claim_step(request, now)
    }

    /// Fase 1 bajo lock (sin re-verificar MAC): re-ejecuta el reclamo para
    /// un duplicado que despertó tras `complete`/`release`.
    #[expect(dead_code)]
    pub(crate) fn claim_step(
        &mut self,
        request: &Message,
        now: Instant,
    ) -> Result<Step, AuthorizationError> {
        purchase::claim_step(
            request,
            &self.key_store,
            &mut self.replay,
            Now::for_instant(now),
            self.ledger.as_ref(),
        )
    }

    /// Fase 2 bajo lock: aplica la decisión de la DB, firma y completa o
    /// libera el claim.
    #[expect(dead_code)]
    pub(crate) fn finish(
        &mut self,
        job: &Job,
        decision: Result<ResponseCode, DbDecisionError>,
    ) -> Result<Message, AuthorizationError> {
        job.finish(&mut self.replay, decision)
    }
}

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
    administrative::authorize_store_with_policy(request, key_store, key_mac_policy)
}

/// Autoriza un mensaje con estado compartido, registro anti-replay y política MAC.
///
/// Para compras `0200` conserva el flujo MAC → replay → ledger: la verificación
/// criptográfica y la deduplicación ocurren antes de consultar el ledger. Los
/// mensajes administrativos no se registran en replay y se delegan a
/// [`authorize_with_state_and_policy`] con la `key_mac_policy` recibida.
///
/// El llamador debe sujetar la misma exclusión mutua durante reclamo, decisión
/// y finalización; esta función no toma bloqueos propios.
///
/// # Errors
///
/// Devuelve [`AuthorizationError`] si no se puede construir o firmar la
/// respuesta, o si el registro anti-replay queda en un estado inconsistente.
/// Un rechazo de negocio o de replay no es un error: vuelve como respuesta con
/// su código 39.
pub(crate) fn authorize_with_replay_and_policy(
    request: &Message,
    key_store: &mut KeyStore,
    replay: &mut ReplayGuard,
    now: Now,
    key_mac_policy: MacKeyManagementPolicy,
    ledger: Option<&Arc<dyn PurchaseLedger>>,
) -> Result<Message, AuthorizationError> {
    authorize_store_with_replay_and_policy(request, key_store, replay, now, key_mac_policy, ledger)
}

fn authorize_store_with_replay_and_policy(
    request: &Message,
    key_store: &mut KeyStore,
    replay: &mut ReplayGuard,
    now: Now,
    key_mac_policy: MacKeyManagementPolicy,
    ledger: Option<&Arc<dyn PurchaseLedger>>,
) -> Result<Message, AuthorizationError> {
    authorize_with_replay_policy_and_ledger(request, key_store, replay, now, key_mac_policy, ledger)
}

fn authorize_with_replay_policy_and_ledger(
    request: &Message,
    key_store: &mut KeyStore,
    replay: &mut ReplayGuard,
    now: Now,
    key_mac_policy: MacKeyManagementPolicy,
    ledger: Option<&Arc<dyn PurchaseLedger>>,
) -> Result<Message, AuthorizationError> {
    if request.mti() == "0200" {
        return purchase::authorize_purchase_with_replay(request, key_store, replay, now, ledger);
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
        Now::for_instant(now),
        MacKeyManagementPolicy::Optional,
        None,
    )
}

/// Respuesta mínima cuando `authorize` no pudo construir la normal.
pub(crate) fn error_response(request: &Message) -> Result<Message, MessageError> {
    let mut response = request.response()?;
    response.set_response_code(ResponseCode::FormatError)?;
    Ok(response)
}

mod administrative;
mod purchase;

#[cfg(all(test, feature = "database"))]
mod tests;
