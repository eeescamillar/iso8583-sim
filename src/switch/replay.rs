//! Registro de operaciones vistas para evitar reenvíos dentro del proceso.
//!
//! El registro es deliberadamente **no durable**: vive en memoria y no
//! sobrevive a un reinicio ni a una caída entre la decisión y el registro. Es
//! una herramienta didáctica para probar concurrencia; no es una protección de
//! producción.
//!
//! La identidad de una operación es `(P-41, MTI, P-11, P-7)`:
//!
//! - P-41 particiona por terminal, igual que [`KeyStore`](super::KeyStore).
//! - P-11 (STAN) y P-7 (fecha/hora de transmisión) acotan la operación en el
//!   tiempo. P-7 se trata como una cadena opaca: no se interpreta como fecha.
//! - P-37 no forma parte de la identidad, pero sí del contenido. Un reintento
//!   debe reenviar el mensaje original; cambiarlo se trata como otra operación.
//!
//! La huella del contenido conserva el MTI, la presencia de todos los campos y
//! su forma canónica, pero sustituye el valor de P-64/S-128 por `None`. Así un
//! reintento firmado con la misma clave coincide aunque el MAC se recalcule.
//!
//! La retención se mide con [`Instant`], no con el reloj civil: un salto de
//! `SystemTime` no debe expirar operaciones antes de tiempo. El límite es
//! doble: por terminal y global. Antes de rechazar una clave nueva se limpian
//! las entradas expiradas de todas las terminales y se eliminan las
//! particiones que quedan vacías; nunca se desaloja una entrada viva.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use crate::Message;

use super::administrative::key_management::TerminalId;
use super::fingerprint::Fingerprint;

/// Retención por defecto de una operación recordada.
pub(crate) const DEFAULT_TTL: Duration = Duration::from_secs(24 * 60 * 60);

/// Máximo de operaciones vivas que se recuerdan por terminal.
pub(crate) const DEFAULT_MAX_ENTRIES_PER_TERMINAL: usize = 10_000;

/// Máximo de operaciones vivas que se recuerdan en total.
pub(crate) const DEFAULT_MAX_ENTRIES: usize = 100_000;

/// Máximo de terminales con alguna operación recordada.
pub(crate) const DEFAULT_MAX_TERMINALS: usize = 10_000;

/// Límites del registro de replay, inyectables por terminal y globales.
///
/// `enabled` es el **único** interruptor. Con `enabled = false` no se registra
/// nada y cada reintento se decide de nuevo: es una decisión deliberada y
/// visible, porque permite volver a ejecutar compras repetidas.
///
/// Con `enabled = true`, los ceros de capacidad significan **capacidad cero**:
/// no caben operaciones nuevas y el reclamo devuelve `Full` (fallo cerrado).
/// No desactivan el registro. `ttl` debe ser mayor que cero para que la
/// retención tenga sentido;
/// [`ServerConfig::validate`](crate::switch::ServerConfig::validate) rechaza
/// `ttl = 0` y sugiere usar `enabled: false` si se quiere desactivar.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplayLimits {
    /// Protección anti-reenvío activa. `false` la desactiva por completo.
    pub enabled: bool,
    /// Tiempo de vida de una operación desde su primer reclamo.
    pub ttl: Duration,
    /// Máximo de operaciones vivas por terminal.
    pub max_entries_per_terminal: usize,
    /// Máximo de operaciones vivas en todas las terminales.
    pub max_entries: usize,
    /// Máximo de terminales con operaciones vivas.
    pub max_terminals: usize,
}

impl Default for ReplayLimits {
    fn default() -> Self {
        Self::default_limits()
    }
}

impl ReplayLimits {
    /// ¿Está activada la protección anti-reenvío?
    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// ¿Se desactivó deliberadamente la protección anti-reenvío?
    ///
    /// Sólo depende de [`ReplayLimits::enabled`]: los ceros de capacidad **no**
    /// desactivan el registro, lo saturan y lo hacen fallar cerrado.
    pub fn is_disabled(&self) -> bool {
        !self.enabled
    }

    /// ¿Algún límite de capacidad es cero?
    ///
    /// Con la protección activa significa que no caben operaciones nuevas; se
    /// falla cerrado en vez de desactivar silenciosamente la protección.
    pub fn has_zero_capacity(&self) -> bool {
        self.max_entries_per_terminal == 0 || self.max_entries == 0 || self.max_terminals == 0
    }

    /// Límites documentados como valores por defecto del switch.
    pub fn default_limits() -> Self {
        Self {
            enabled: true,
            ttl: DEFAULT_TTL,
            max_entries_per_terminal: DEFAULT_MAX_ENTRIES_PER_TERMINAL,
            max_entries: DEFAULT_MAX_ENTRIES,
            max_terminals: DEFAULT_MAX_TERMINALS,
        }
    }
}

/// Resultado de intentar reclamar una operación.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ReplayDecision {
    /// La operación no estaba registrada; el llamador debe decidir y completar.
    New,
    /// Ya se decidió con este mismo contenido. Devuelve la respuesta de negocio
    /// **sin MAC** para que se vuelva a firmar con la generación vigente.
    Duplicate(Message),
    /// La identidad ya existe con otro contenido. No es un reintento.
    Conflict,
    /// La identidad está reclamada pero aún no completada (por ejemplo, tras un
    /// pánico). Se falla cerrado hasta que expire.
    Pending,
    /// Se alcanzó un límite de capacidad. No se desaloja ninguna entrada viva.
    Full,
}

/// Estado de una operación reclamada.
#[derive(Debug)]
enum EntryState {
    /// Se verificó el MAC y se reclamó, pero todavía no hay respuesta.
    Claimed,
    /// La decisión ya se tomó y se conserva la respuesta sin MAC.
    Completed(Message),
}

/// Identidad de una operación dentro de una terminal.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct ReplayKey {
    terminal: TerminalId,
    mti: String,
    stan: String,
    transmission: String,
}

impl ReplayKey {
    /// Devuelve `None` si falta P-41, P-11 o P-7.
    fn from_message(message: &Message) -> Option<Self> {
        Some(Self {
            terminal: TerminalId::from_message(message)?,
            mti: message.mti().as_str().to_string(),
            stan: message.field(11)?.to_string(),
            transmission: message.field(7)?.to_string(),
        })
    }
}

/// Operación recordada por el registro.
#[derive(Debug)]
struct Entry {
    fingerprint: Fingerprint,
    claimed_at: Instant,
    state: EntryState,
}

impl Entry {
    fn is_expired(&self, ttl: Duration, now: Instant) -> bool {
        now.checked_duration_since(self.claimed_at)
            .is_some_and(|age| age >= ttl)
    }
}

/// Registro en memoria de operaciones reclamadas, particionado por terminal.
///
/// El llamador debe verificar el MAC antes de llamar a [`ReplayGuard::claim`] y
/// registrar la respuesta con [`ReplayGuard::complete`]. Si la decisión no
/// llega a producir una respuesta, [`ReplayGuard::release`] libera el reclamo.
#[derive(Debug)]
pub(crate) struct ReplayGuard {
    limits: ReplayLimits,
    total_entries: usize,
    terminals: BTreeMap<TerminalId, BTreeMap<ReplayKey, Entry>>,
}

impl ReplayGuard {
    #[allow(dead_code)]
    /// Crea un registro con la retención y los límites documentados.
    pub(crate) fn new() -> Self {
        Self::with_limits(ReplayLimits::default_limits())
    }

    #[allow(dead_code)]
    /// Crea un registro con una retención distinta.
    pub(crate) fn with_ttl(ttl: Duration) -> Self {
        let mut limits = ReplayLimits::default_limits();
        limits.ttl = ttl;
        Self::with_limits(limits)
    }

    /// Crea un registro con retención y límites explícitos.
    ///
    /// Los límites se aplican por terminal, al total de entradas y al número de
    /// terminales. Las entradas expiradas se limpian antes de decidir si hay
    /// hueco.
    pub(crate) fn with_limits(limits: ReplayLimits) -> Self {
        Self {
            limits,
            total_entries: 0,
            terminals: BTreeMap::new(),
        }
    }

    /// Límites con los que se creó el registro.
    pub(crate) fn limits(&self) -> ReplayLimits {
        self.limits
    }

    #[allow(dead_code)]
    /// Retención de una operación recordada.
    pub(crate) fn ttl(&self) -> Duration {
        self.limits.ttl
    }

    #[allow(dead_code)]
    /// Máximo de operaciones vivas por terminal.
    pub(crate) fn max_entries_per_terminal(&self) -> usize {
        self.limits.max_entries_per_terminal
    }

    #[allow(dead_code)]
    /// Máximo de operaciones vivas en todas las terminales.
    pub(crate) fn max_entries(&self) -> usize {
        self.limits.max_entries
    }

    #[allow(dead_code)]
    /// Máximo de terminales con operaciones vivas.
    pub(crate) fn max_terminals(&self) -> usize {
        self.limits.max_terminals
    }

    /// Intenta reclamar una operación.
    ///
    /// Devuelve `None` si la petición no trae P-41, P-11 o P-7; en ese caso no
    /// se consume ningún hueco. El MAC debe haberse verificado antes de esta
    /// llamada.
    ///
    /// Con [`ReplayLimits::enabled`] a `false` la operación se decide siempre
    /// como nueva y no se registra: los reintentos se vuelven a procesar.
    pub(crate) fn claim(&mut self, request: &Message, now: Instant) -> Option<ReplayDecision> {
        let key = ReplayKey::from_message(request)?;
        if self.limits.is_disabled() {
            return Some(ReplayDecision::New);
        }
        let fingerprint = Fingerprint::from_message(request);

        self.purge_terminal(&key.terminal, now);

        if let Some(entry) = self
            .terminals
            .get(&key.terminal)
            .and_then(|entries| entries.get(&key))
        {
            if entry.fingerprint != fingerprint {
                return Some(ReplayDecision::Conflict);
            }
            return Some(match &entry.state {
                EntryState::Claimed => ReplayDecision::Pending,
                EntryState::Completed(response) => ReplayDecision::Duplicate(response.clone()),
            });
        }

        // Una operación nueva puede necesitar hueco. Si estamos en el límite,
        // una limpieza global libera las expiradas de terminales inactivas.
        let terminal_is_known = self.terminals.contains_key(&key.terminal);
        let needs_global_purge = self.total_entries >= self.limits.max_entries
            || (!terminal_is_known && self.terminals.len() >= self.limits.max_terminals);
        if needs_global_purge {
            self.purge_expired(now);
        }

        let terminal_entries = self.terminals.get(&key.terminal).map_or(0, BTreeMap::len);
        if terminal_entries >= self.limits.max_entries_per_terminal
            || self.total_entries >= self.limits.max_entries
            || (self.terminals.len() >= self.limits.max_terminals
                && !self.terminals.contains_key(&key.terminal))
        {
            return Some(ReplayDecision::Full);
        }

        let entries = self.terminals.entry(key.terminal.clone()).or_default();
        entries.insert(
            key,
            Entry {
                fingerprint,
                claimed_at: now,
                state: EntryState::Claimed,
            },
        );
        self.total_entries += 1;
        Some(ReplayDecision::New)
    }

    /// Completa un reclamo con la respuesta de negocio, todavía sin MAC.
    ///
    /// Devuelve `false` si la operación no estaba reclamada o si el contenido
    /// de la petición no coincide con el reclamado. Con el registro desactivado
    /// no hay entrada que completar: devuelve `true` para no interrumpir la
    /// decisión.
    pub(crate) fn complete(&mut self, request: &Message, response: Message) -> bool {
        if self.limits.is_disabled() {
            return true;
        }
        let Some(key) = ReplayKey::from_message(request) else {
            return false;
        };
        let fingerprint = Fingerprint::from_message(request);
        let Some(entries) = self.terminals.get_mut(&key.terminal) else {
            return false;
        };
        let Some(entry) = entries.get_mut(&key) else {
            return false;
        };

        if entry.fingerprint != fingerprint || !matches!(entry.state, EntryState::Claimed) {
            return false;
        }

        entry.state = EntryState::Completed(response);
        true
    }

    /// Libera un reclamo que no llegó a producir una respuesta.
    ///
    /// No elimina una operación ya completada: una respuesta decidida no debe
    /// olvidarse por un error posterior.
    pub(crate) fn release(&mut self, request: &Message) {
        let Some(key) = ReplayKey::from_message(request) else {
            return;
        };
        let Some(entries) = self.terminals.get_mut(&key.terminal) else {
            return;
        };

        let pending = entries
            .get(&key)
            .is_some_and(|entry| matches!(entry.state, EntryState::Claimed));
        if pending {
            entries.remove(&key);
        }
        let empty = entries.is_empty();

        if pending {
            self.total_entries -= 1;
            if empty {
                self.terminals.remove(&key.terminal);
            }
        }
    }

    /// Limpia las entradas expiradas de una terminal y elimina su partición si
    /// queda vacía.
    fn purge_terminal(&mut self, terminal: &TerminalId, now: Instant) {
        let ttl = self.limits.ttl;
        let (removed, empty) = {
            let Some(entries) = self.terminals.get_mut(terminal) else {
                return;
            };
            let before = entries.len();
            entries.retain(|_, entry| !entry.is_expired(ttl, now));
            (before - entries.len(), entries.is_empty())
        };

        self.total_entries -= removed;
        if empty {
            self.terminals.remove(terminal);
        }
    }

    /// Limpia las entradas expiradas de todas las terminales y elimina las
    /// particiones que quedan vacías.
    fn purge_expired(&mut self, now: Instant) {
        let ttl = self.limits.ttl;
        let mut removed = 0;
        self.terminals.retain(|_, entries| {
            let before = entries.len();
            entries.retain(|_, entry| !entry.is_expired(ttl, now));
            removed += before - entries.len();
            !entries.is_empty()
        });
        self.total_entries -= removed;
    }

    #[cfg(test)]
    pub(crate) fn recorded_entries(&self) -> usize {
        self.terminals.values().map(BTreeMap::len).sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TERMINAL: &str = "TERM0001";
    const STAN: &str = "000001";
    const TRANSMISSION: &str = "0101120000";

    struct TestClock {
        base: Instant,
    }

    impl TestClock {
        fn new() -> Self {
            Self {
                base: Instant::now(),
            }
        }

        fn at(&self, seconds: u64) -> Instant {
            self.base + Duration::from_secs(seconds)
        }
    }

    fn purchase(terminal: &str, stan: &str, transmission: &str) -> Message {
        purchase_opt(Some(terminal), Some(stan), Some(transmission))
    }

    fn purchase_opt(
        terminal: Option<&str>,
        stan: Option<&str>,
        transmission: Option<&str>,
    ) -> Message {
        let mut message = Message::new("0200").unwrap();
        message.set_field(3, "000000").unwrap();
        message.set_field(4, "000000010000").unwrap();
        if let Some(transmission) = transmission {
            message.set_field(7, transmission).unwrap();
        }
        if let Some(stan) = stan {
            message.set_field(11, stan).unwrap();
        }
        if let Some(terminal) = terminal {
            message.set_field(41, terminal).unwrap();
        }
        message.set_field(42, "MERCHANT0001").unwrap();
        message
    }

    fn response(request: &Message, code: &str) -> Message {
        let mut response = request.response().unwrap();
        response.set_field(39, code).unwrap();
        response
    }

    #[test]
    fn identical_retry_returns_the_cached_business_response() {
        let clock = TestClock::new();
        let mut guard = ReplayGuard::new();
        let request = purchase(TERMINAL, STAN, TRANSMISSION);
        let approved = response(&request, "00");

        assert_eq!(
            guard.claim(&request, clock.at(0)),
            Some(ReplayDecision::New)
        );
        assert!(guard.complete(&request, approved.clone()));
        assert_eq!(
            guard.claim(&request, clock.at(1)),
            Some(ReplayDecision::Duplicate(approved))
        );
    }

    #[test]
    fn declined_response_is_also_cached() {
        let clock = TestClock::new();
        let mut guard = ReplayGuard::new();
        let request = purchase(TERMINAL, STAN, TRANSMISSION);
        let declined = response(&request, "51");

        assert_eq!(
            guard.claim(&request, clock.at(0)),
            Some(ReplayDecision::New)
        );
        assert!(guard.complete(&request, declined.clone()));
        assert_eq!(
            guard.claim(&request, clock.at(1)),
            Some(ReplayDecision::Duplicate(declined))
        );
    }

    #[test]
    fn same_identity_with_different_content_is_a_conflict() {
        let clock = TestClock::new();
        let mut guard = ReplayGuard::new();
        let request = purchase(TERMINAL, STAN, TRANSMISSION);
        let approved = response(&request, "00");

        assert_eq!(
            guard.claim(&request, clock.at(0)),
            Some(ReplayDecision::New)
        );
        assert!(guard.complete(&request, approved.clone()));

        let mut other_amount = request.clone();
        other_amount.set_field(4, "000000020000").unwrap();
        assert_eq!(
            guard.claim(&other_amount, clock.at(1)),
            Some(ReplayDecision::Conflict)
        );

        // La entrada original no se sobrescribe con el intento en conflicto.
        assert_eq!(
            guard.claim(&request, clock.at(2)),
            Some(ReplayDecision::Duplicate(approved))
        );
    }

    #[test]
    fn p37_is_content_but_not_part_of_the_identity() {
        let clock = TestClock::new();
        let mut guard = ReplayGuard::new();
        let mut request = purchase(TERMINAL, STAN, TRANSMISSION);
        request.set_field(37, "RRN000000001").unwrap();
        let approved = response(&request, "00");

        assert_eq!(
            guard.claim(&request, clock.at(0)),
            Some(ReplayDecision::New)
        );
        assert!(guard.complete(&request, approved));

        let mut other_rrn = request.clone();
        other_rrn.set_field(37, "RRN000000002").unwrap();
        assert_eq!(
            guard.claim(&other_rrn, clock.at(1)),
            Some(ReplayDecision::Conflict)
        );
    }

    #[test]
    fn fingerprint_ignores_mac_values_but_keeps_mac_presence() {
        let clock = TestClock::new();
        let mut guard = ReplayGuard::new();
        let mut request = purchase(TERMINAL, STAN, TRANSMISSION);
        request.set_field(64, "0123456789ABCDEF").unwrap();
        let approved = response(&request, "00");

        assert_eq!(
            guard.claim(&request, clock.at(0)),
            Some(ReplayDecision::New)
        );
        assert!(guard.complete(&request, approved.clone()));

        let mut resigned = request.clone();
        resigned.set_field(64, "FEDCBA9876543210").unwrap();
        assert_eq!(
            guard.claim(&resigned, clock.at(1)),
            Some(ReplayDecision::Duplicate(approved))
        );

        // Sin P-64 cambia la estructura, aunque el resto del contenido sea igual.
        let unsigned = purchase(TERMINAL, STAN, TRANSMISSION);
        assert_eq!(
            guard.claim(&unsigned, clock.at(2)),
            Some(ReplayDecision::Conflict)
        );
    }

    #[test]
    fn missing_identity_fields_do_not_consume_a_slot() {
        let clock = TestClock::new();
        let mut guard = ReplayGuard::new();
        let missing_terminal = purchase_opt(None, Some(STAN), Some(TRANSMISSION));
        let missing_stan = purchase_opt(Some(TERMINAL), None, Some(TRANSMISSION));
        let missing_transmission = purchase_opt(Some(TERMINAL), Some(STAN), None);

        assert_eq!(guard.claim(&missing_terminal, clock.at(0)), None);
        assert_eq!(guard.claim(&missing_stan, clock.at(0)), None);
        assert_eq!(guard.claim(&missing_transmission, clock.at(0)), None);
        assert!(guard.terminals.is_empty());
        assert_eq!(guard.total_entries, 0);

        let complete = purchase(TERMINAL, STAN, TRANSMISSION);
        assert_eq!(
            guard.claim(&complete, clock.at(0)),
            Some(ReplayDecision::New)
        );
    }

    #[test]
    fn entries_expire_after_the_ttl_from_the_first_claim() {
        let clock = TestClock::new();
        let mut guard = ReplayGuard::with_ttl(Duration::from_secs(60));
        let request = purchase(TERMINAL, STAN, TRANSMISSION);
        let approved = response(&request, "00");

        assert_eq!(
            guard.claim(&request, clock.at(0)),
            Some(ReplayDecision::New)
        );
        assert!(guard.complete(&request, approved.clone()));

        assert_eq!(
            guard.claim(&request, clock.at(59)),
            Some(ReplayDecision::Duplicate(approved))
        );
        assert_eq!(
            guard.claim(&request, clock.at(60)),
            Some(ReplayDecision::New)
        );
        assert_eq!(guard.terminals.len(), 1);
        assert_eq!(guard.total_entries, guard.recorded_entries());
    }

    #[test]
    fn pending_claim_fails_closed_until_it_expires() {
        let clock = TestClock::new();
        let mut guard = ReplayGuard::with_ttl(Duration::from_secs(60));
        let request = purchase(TERMINAL, STAN, TRANSMISSION);

        assert_eq!(
            guard.claim(&request, clock.at(0)),
            Some(ReplayDecision::New)
        );
        assert_eq!(
            guard.claim(&request, clock.at(1)),
            Some(ReplayDecision::Pending)
        );
        assert_eq!(
            guard.claim(&request, clock.at(60)),
            Some(ReplayDecision::New)
        );
    }

    #[test]
    fn release_only_removes_a_pending_claim() {
        let clock = TestClock::new();
        let mut guard = ReplayGuard::with_ttl(Duration::from_secs(60));
        let request = purchase(TERMINAL, STAN, TRANSMISSION);

        assert_eq!(
            guard.claim(&request, clock.at(0)),
            Some(ReplayDecision::New)
        );
        guard.release(&request);
        assert!(guard.terminals.is_empty());
        assert_eq!(guard.total_entries, 0);
        assert_eq!(
            guard.claim(&request, clock.at(1)),
            Some(ReplayDecision::New)
        );

        let approved = response(&request, "00");
        assert!(guard.complete(&request, approved.clone()));
        guard.release(&request);
        assert_eq!(guard.terminals.len(), 1);
        assert_eq!(guard.total_entries, 1);
        assert_eq!(
            guard.claim(&request, clock.at(2)),
            Some(ReplayDecision::Duplicate(approved))
        );
    }

    #[test]
    fn complete_rejects_content_that_does_not_match_the_claim() {
        let clock = TestClock::new();
        let mut guard = ReplayGuard::new();
        let request = purchase(TERMINAL, STAN, TRANSMISSION);

        assert_eq!(
            guard.claim(&request, clock.at(0)),
            Some(ReplayDecision::New)
        );

        let mut other = request.clone();
        other.set_field(4, "000000020000").unwrap();
        assert!(!guard.complete(&other, response(&request, "00")));
        assert_eq!(
            guard.claim(&request, clock.at(1)),
            Some(ReplayDecision::Pending)
        );
    }

    #[test]
    fn terminals_do_not_share_replay_entries() {
        let clock = TestClock::new();
        let mut guard = ReplayGuard::new();
        let first = purchase("TERM0001", STAN, TRANSMISSION);
        let second = purchase("TERM0002", STAN, TRANSMISSION);
        let first_response = response(&first, "00");
        let second_response = response(&second, "00");

        assert_eq!(guard.claim(&first, clock.at(0)), Some(ReplayDecision::New));
        assert!(guard.complete(&first, first_response.clone()));
        assert_eq!(guard.claim(&second, clock.at(0)), Some(ReplayDecision::New));
        assert!(guard.complete(&second, second_response.clone()));

        assert_eq!(
            guard.claim(&first, clock.at(1)),
            Some(ReplayDecision::Duplicate(first_response))
        );
        assert_eq!(
            guard.claim(&second, clock.at(1)),
            Some(ReplayDecision::Duplicate(second_response))
        );
    }

    #[test]
    fn disabled_replay_returns_new_for_every_retry_and_records_nothing() {
        let clock = TestClock::new();
        let mut guard = ReplayGuard::with_limits(ReplayLimits {
            enabled: false,
            ..ReplayLimits::default()
        });
        let request = purchase(TERMINAL, STAN, TRANSMISSION);
        let approved = response(&request, "00");

        assert_eq!(
            guard.claim(&request, clock.at(0)),
            Some(ReplayDecision::New)
        );
        assert!(guard.complete(&request, approved));
        assert_eq!(
            guard.claim(&request, clock.at(1)),
            Some(ReplayDecision::New),
            "con replay desactivado el reintento se vuelve a decidir"
        );
        assert_eq!(guard.recorded_entries(), 0);
    }

    #[test]
    fn zero_capacity_limits_fail_closed_without_disabling_replay() {
        let clock = TestClock::new();
        let zero_capacity = [
            (
                "max_entries_per_terminal",
                ReplayLimits {
                    max_entries_per_terminal: 0,
                    ..ReplayLimits::default()
                },
            ),
            (
                "max_entries",
                ReplayLimits {
                    max_entries: 0,
                    ..ReplayLimits::default()
                },
            ),
            (
                "max_terminals",
                ReplayLimits {
                    max_terminals: 0,
                    ..ReplayLimits::default()
                },
            ),
        ];

        for (field, limits) in zero_capacity {
            assert!(limits.is_enabled(), "{field} no desactiva replay");
            assert!(limits.has_zero_capacity(), "{field} satura el registro");
            let mut guard = ReplayGuard::with_limits(limits);
            let request = purchase(TERMINAL, STAN, TRANSMISSION);

            assert_eq!(
                guard.claim(&request, clock.at(0)),
                Some(ReplayDecision::Full),
                "{field} debe fallar cerrado"
            );
            assert_eq!(
                guard.recorded_entries(),
                0,
                "{field} no debe registrar nada"
            );
        }
    }

    #[test]
    fn explicit_disable_wins_over_zero_capacity() {
        let clock = TestClock::new();
        let mut guard = ReplayGuard::with_limits(ReplayLimits {
            enabled: false,
            ttl: Duration::from_secs(60),
            max_entries_per_terminal: 0,
            max_entries: 0,
            max_terminals: 0,
        });
        let request = purchase(TERMINAL, STAN, TRANSMISSION);

        assert_eq!(
            guard.claim(&request, clock.at(0)),
            Some(ReplayDecision::New)
        );
        assert!(guard.complete(&request, response(&request, "00")));
        assert_eq!(guard.recorded_entries(), 0);
    }

    #[test]
    fn per_terminal_capacity_rejects_new_keys_without_evicting_live_entries() {
        let clock = TestClock::new();
        let mut guard = ReplayGuard::with_limits(ReplayLimits {
            enabled: true,
            ttl: Duration::from_secs(60),
            max_entries_per_terminal: 2,
            max_entries: 100,
            max_terminals: 100,
        });
        let first = purchase(TERMINAL, "000001", TRANSMISSION);
        let second = purchase(TERMINAL, "000002", TRANSMISSION);
        let third = purchase(TERMINAL, "000003", TRANSMISSION);
        let first_response = response(&first, "00");

        assert_eq!(guard.claim(&first, clock.at(0)), Some(ReplayDecision::New));
        assert!(guard.complete(&first, first_response.clone()));
        assert_eq!(guard.claim(&second, clock.at(0)), Some(ReplayDecision::New));
        assert_eq!(guard.claim(&third, clock.at(0)), Some(ReplayDecision::Full));

        // Un duplicado no necesita hueco y las entradas vivas no se desalojan.
        assert_eq!(
            guard.claim(&first, clock.at(1)),
            Some(ReplayDecision::Duplicate(first_response))
        );
        assert_eq!(
            guard.claim(&second, clock.at(1)),
            Some(ReplayDecision::Pending)
        );
    }

    #[test]
    fn global_capacity_rejects_new_keys_until_expired_entries_are_purged() {
        let clock = TestClock::new();
        let mut guard = ReplayGuard::with_limits(ReplayLimits {
            enabled: true,
            ttl: Duration::from_secs(60),
            max_entries_per_terminal: 10,
            max_entries: 2,
            max_terminals: 100,
        });
        let first = purchase("TERM0001", "000001", TRANSMISSION);
        let second = purchase("TERM0002", "000002", TRANSMISSION);
        let third = purchase("TERM0003", "000003", TRANSMISSION);
        let first_response = response(&first, "00");

        assert_eq!(guard.claim(&first, clock.at(0)), Some(ReplayDecision::New));
        assert!(guard.complete(&first, first_response.clone()));
        assert_eq!(guard.claim(&second, clock.at(0)), Some(ReplayDecision::New));
        assert_eq!(guard.claim(&third, clock.at(0)), Some(ReplayDecision::Full));

        // Las entradas vivas siguen ahí mientras la capacidad esté llena.
        assert_eq!(
            guard.claim(&first, clock.at(1)),
            Some(ReplayDecision::Duplicate(first_response))
        );
        assert_eq!(
            guard.claim(&second, clock.at(1)),
            Some(ReplayDecision::Pending)
        );

        // Al expirar, la limpieza global libera las dos particiones vacías.
        assert_eq!(guard.claim(&third, clock.at(60)), Some(ReplayDecision::New));
        assert_eq!(guard.terminals.len(), 1);
        assert_eq!(guard.total_entries, 1);
        assert_eq!(guard.recorded_entries(), 1);
    }

    #[test]
    fn terminal_capacity_is_enforced_and_expired_partitions_are_removed() {
        let clock = TestClock::new();
        let mut guard = ReplayGuard::with_limits(ReplayLimits {
            enabled: true,
            ttl: Duration::from_secs(60),
            max_entries_per_terminal: 10,
            max_entries: 100,
            max_terminals: 2,
        });
        let first = purchase("TERM0001", STAN, TRANSMISSION);
        let second = purchase("TERM0002", STAN, TRANSMISSION);
        let third = purchase("TERM0003", STAN, TRANSMISSION);
        let first_response = response(&first, "00");

        assert_eq!(guard.claim(&first, clock.at(0)), Some(ReplayDecision::New));
        assert!(guard.complete(&first, first_response.clone()));
        assert_eq!(guard.claim(&second, clock.at(0)), Some(ReplayDecision::New));
        assert_eq!(guard.claim(&third, clock.at(0)), Some(ReplayDecision::Full));
        assert_eq!(guard.terminals.len(), 2);

        // Un duplicado de una terminal conocida no necesita una partición nueva.
        assert_eq!(
            guard.claim(&first, clock.at(1)),
            Some(ReplayDecision::Duplicate(first_response))
        );

        // Al expirar ambas particiones, se eliminan antes de aceptar la tercera.
        assert_eq!(guard.claim(&third, clock.at(60)), Some(ReplayDecision::New));
        assert_eq!(guard.terminals.len(), 1);
        assert_eq!(guard.total_entries, 1);
    }

    #[test]
    fn concurrent_claims_produce_one_new_and_one_duplicate() {
        use std::sync::{Arc, Barrier, Mutex};
        use std::thread;

        let clock = TestClock::new();
        let now = clock.at(0);
        let guard = Arc::new(Mutex::new(ReplayGuard::new()));
        let barrier = Arc::new(Barrier::new(2));
        let request = purchase(TERMINAL, STAN, TRANSMISSION);
        let approved = response(&request, "00");

        let handles: Vec<_> = (0..2)
            .map(|_| {
                let guard = Arc::clone(&guard);
                let barrier = Arc::clone(&barrier);
                let request = request.clone();
                let approved = approved.clone();

                thread::spawn(move || {
                    barrier.wait();
                    // El llamador mantiene el mutex durante reclamo y
                    // finalización: así el segundo hilo ve el resultado.
                    let mut guard = guard.lock().unwrap();
                    match guard.claim(&request, now).unwrap() {
                        ReplayDecision::New => {
                            assert!(guard.complete(&request, approved));
                            "new"
                        }
                        ReplayDecision::Duplicate(_) => "duplicate",
                        other => panic!("decisión inesperada: {other:?}"),
                    }
                })
            })
            .collect();

        let outcomes: Vec<_> = handles
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .collect();

        assert_eq!(
            outcomes.iter().filter(|outcome| **outcome == "new").count(),
            1
        );
        assert_eq!(
            outcomes
                .iter()
                .filter(|outcome| **outcome == "duplicate")
                .count(),
            1
        );
    }

    #[test]
    fn default_guard_uses_the_documented_ttl_and_limits() {
        let guard = ReplayGuard::new();

        assert_eq!(guard.ttl(), DEFAULT_TTL);
        assert_eq!(
            guard.max_entries_per_terminal(),
            DEFAULT_MAX_ENTRIES_PER_TERMINAL
        );
        assert_eq!(guard.max_entries(), DEFAULT_MAX_ENTRIES);
        assert_eq!(guard.max_terminals(), DEFAULT_MAX_TERMINALS);
        assert_eq!(DEFAULT_MAX_ENTRIES_PER_TERMINAL, 10_000);
        assert_eq!(DEFAULT_MAX_ENTRIES, 100_000);
        assert_eq!(DEFAULT_MAX_TERMINALS, 10_000);
    }
}
