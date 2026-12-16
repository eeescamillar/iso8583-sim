//! Almacén de estado administrativo: `KeyStore`, estado por terminal y
//! confirmaciones `164` pendientes.

use std::collections::{BTreeMap, BTreeSet};

use super::super::super::fingerprint::Fingerprint;
use super::rotation::{
    KeyRotationStatus, MAC_BOTH_SLOT, MAC_INBOUND_SLOT, MAC_OUTBOUND_SLOT, is_mac_slot,
    is_storable_slot,
};
use super::terminal::TerminalId;
use crate::Message;

/// Prefijo de P-53 de un `164`, si la petición es esa verificación.
fn key_verification_prefix(request: &Message) -> Option<&str> {
    if request.mti() != "0800" || request.field(70) != Some(super::rotation::KEY_VERIFICATION) {
        return None;
    }
    request.field(53)?.get(..4)
}

/// Estado administrativo de un terminal.
#[derive(Debug, Default, Clone)]
pub(crate) struct TerminalState {
    slots: BTreeMap<String, KeyRotationStatus>,
    /// Generación de llave MAC por ranura. Es sólo un contador: el material
    /// criptográfico y su selección viven en el switch y en el HSM. Las
    /// direcciones `0101` (outbound) y `0102` (inbound) evolucionan por
    /// separado.
    mac_generations: BTreeMap<String, u8>,
    /// Confirmaciones `164` que el switch ya aplicó pero que el terminal puede
    /// no haber recibido. La clave es el prefijo de P-53 usado en el mensaje.
    pub(crate) pending: BTreeMap<String, PendingCompletion>,
}

/// Confirmación `164` pendiente de acuse.
///
/// Conserva el contenido que la produjo y la generación previa de cada ranura
/// MAC. Con eso un reintento exacto se puede validar y responder con la llave
/// anterior sin avanzar la generación otra vez.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PendingCompletion {
    fingerprint: PendingFingerprint,
    old_generations: BTreeMap<String, u8>,
}

/// Identidad del mensaje que produjo una confirmación pendiente.
///
/// En memoria se conserva la huella exacta. Al cargar desde disco sólo queda el
/// hash estable y la comparación se hace por digest.
#[derive(Debug, Clone, PartialEq, Eq)]
enum PendingFingerprint {
    Exact(Fingerprint),
    Digest(u128),
}

impl PendingFingerprint {
    fn from_message(message: &Message) -> Self {
        Self::Exact(Fingerprint::from_message(message))
    }

    fn matches(&self, message: &Message) -> bool {
        match self {
            Self::Exact(fingerprint) => *fingerprint == Fingerprint::from_message(message),
            Self::Digest(digest) => *digest == Fingerprint::from_message(message).stable_hash(),
        }
    }

    fn digest(&self) -> u128 {
        match self {
            Self::Exact(fingerprint) => fingerprint.stable_hash(),
            Self::Digest(digest) => *digest,
        }
    }
}

/// Estado administrativo del switch para el cambio de llaves.
///
/// No expone las ranuras: el llamador sólo lo crea y lo pasa a
/// [`authorize_with_state`](crate::switch::authorize_with_state). El estado se
/// particiona por la identidad del terminal derivada de P-41.
#[derive(Debug, Default, Clone)]
pub struct KeyStore {
    pub(crate) terminals: BTreeMap<TerminalId, TerminalState>,
}

/// Máximo de terminales que puede recordar el almacén.
///
/// Es un tope fijo y documentado para contener el crecimiento del estado. No
/// es aún una opción de configuración del CLI.
pub(crate) const MAX_TERMINALS: usize = 1_024;

/// Fila serializable de una ranura, usada por el archivo de estado.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SlotSnapshot {
    pub(crate) terminal: String,
    pub(crate) slot: String,
    pub(crate) status: KeyRotationStatus,
    pub(crate) mac_generation: u8,
}

/// Fila serializable de una confirmación `164` pendiente.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PendingSnapshot {
    pub(crate) terminal: String,
    pub(crate) prefix: String,
    pub(crate) old_generations: BTreeMap<String, u8>,
    pub(crate) fingerprint: u128,
}

impl KeyStore {
    /// Crea un estado vacío: todas las terminales y ranuras están inactivas.
    pub fn new() -> Self {
        Self::default()
    }

    /// Filas serializables del estado administrativo.
    ///
    /// Se incluye la unión de ranuras con estado y ranuras con generación. Un
    /// terminal sin filas no aparece.
    pub(crate) fn snapshots(&self) -> Vec<SlotSnapshot> {
        let mut snapshots = Vec::new();
        for (terminal, state) in &self.terminals {
            let mut slots: BTreeSet<&String> = state.slots.keys().collect();
            slots.extend(state.mac_generations.keys());

            for slot in slots {
                snapshots.push(SlotSnapshot {
                    terminal: terminal.as_str().to_string(),
                    slot: slot.clone(),
                    status: state
                        .slots
                        .get(slot)
                        .copied()
                        .unwrap_or(KeyRotationStatus::Idle),
                    mac_generation: state.mac_generations.get(slot).copied().unwrap_or(0),
                });
            }
        }
        snapshots
    }

    /// Filas serializables de las confirmaciones pendientes.
    pub(crate) fn pending_snapshots(&self) -> Vec<PendingSnapshot> {
        let mut snapshots = Vec::new();
        for (terminal, state) in &self.terminals {
            for (prefix, pending) in &state.pending {
                snapshots.push(PendingSnapshot {
                    terminal: terminal.as_str().to_string(),
                    prefix: prefix.clone(),
                    old_generations: pending.old_generations.clone(),
                    fingerprint: pending.fingerprint.digest(),
                });
            }
        }
        snapshots
    }

    /// Reconstruye el estado desde filas serializadas, sin pendientes.
    ///
    /// Devuelve `None` si un terminal o una ranura no son válidos, hay una fila
    /// duplicada o una generación MAC no pertenece a una ranura direccional
    /// (`0101`/`0102`).
    #[cfg(test)]
    pub(crate) fn from_snapshots(
        snapshots: impl IntoIterator<Item = SlotSnapshot>,
    ) -> Option<Self> {
        Self::from_snapshots_with_pending(snapshots, [])
    }

    /// Reconstruye el estado y sus confirmaciones pendientes.
    ///
    /// Además de las reglas de `from_snapshots`, cada pendiente debe apuntar a
    /// un terminal existente, usar un prefijo MAC coherente con sus ranuras y
    /// dejar esas ranuras en `Completed` con la generación previa o la
    /// inmediatamente posterior.
    pub(crate) fn from_snapshots_with_pending(
        snapshots: impl IntoIterator<Item = SlotSnapshot>,
        pending: impl IntoIterator<Item = PendingSnapshot>,
    ) -> Option<Self> {
        let mut store = Self::new();
        let mut seen = BTreeSet::new();
        for snapshot in snapshots {
            let terminal = TerminalId::new(&snapshot.terminal)?;
            if !is_storable_slot(&snapshot.slot) {
                return None;
            }
            if !seen.insert((terminal.clone(), snapshot.slot.clone())) {
                return None;
            }
            if snapshot.mac_generation != 0
                && snapshot.slot != MAC_OUTBOUND_SLOT
                && snapshot.slot != MAC_INBOUND_SLOT
            {
                return None;
            }
            let state = store.terminal_mut(&terminal);

            if snapshot.status != KeyRotationStatus::Idle {
                state.slots.insert(snapshot.slot.clone(), snapshot.status);
            }
            if snapshot.mac_generation != 0 {
                state
                    .mac_generations
                    .insert(snapshot.slot, snapshot.mac_generation);
            }
        }
        if !store.within_terminal_limit() {
            return None;
        }

        for pending in pending {
            let terminal = TerminalId::new(&pending.terminal)?;
            let expected: &[&str] = match pending.prefix.as_str() {
                MAC_OUTBOUND_SLOT => &[MAC_OUTBOUND_SLOT],
                MAC_INBOUND_SLOT => &[MAC_INBOUND_SLOT],
                MAC_BOTH_SLOT => &[MAC_OUTBOUND_SLOT, MAC_INBOUND_SLOT],
                _ => return None,
            };
            if pending.old_generations.len() != expected.len()
                || expected
                    .iter()
                    .any(|slot| !pending.old_generations.contains_key(*slot))
            {
                return None;
            }

            let state = store.terminal(&terminal)?;
            for slot in expected {
                if state.slots.get(*slot) != Some(&KeyRotationStatus::Completed) {
                    return None;
                }
                let current = state.mac_generations.get(*slot).copied().unwrap_or(0);
                let previous = pending.old_generations[*slot];
                if current != previous && current != previous.saturating_add(1) {
                    return None;
                }
            }

            let inserted = store.terminal_mut(&terminal).pending.insert(
                pending.prefix,
                PendingCompletion {
                    fingerprint: PendingFingerprint::Digest(pending.fingerprint),
                    old_generations: pending.old_generations,
                },
            );
            if inserted.is_some() {
                return None;
            }
        }

        Some(store)
    }

    /// Comprueba que el almacén reconstruido no excede el cupo de terminales.
    fn within_terminal_limit(&self) -> bool {
        self.terminals.len() <= MAX_TERMINALS
    }

    pub(crate) fn terminal(&self, terminal: &TerminalId) -> Option<&TerminalState> {
        self.terminals.get(terminal)
    }

    pub(crate) fn terminal_mut(&mut self, terminal: &TerminalId) -> &mut TerminalState {
        self.terminals.entry(terminal.clone()).or_default()
    }

    pub(crate) fn status(&self, terminal: &TerminalId, slot: &str) -> KeyRotationStatus {
        self.terminal(terminal)
            .and_then(|state| state.slots.get(slot))
            .copied()
            .unwrap_or(KeyRotationStatus::Idle)
    }

    pub(crate) fn set_statuses(
        &mut self,
        terminal: &TerminalId,
        slots: &[&str],
        status: KeyRotationStatus,
    ) {
        let state = self.terminal_mut(terminal);
        for slot in slots {
            state.slots.insert((*slot).to_string(), status);
        }
    }

    /// Generación MAC de una ranura concreta (0 si nunca rotó).
    ///
    /// `0103` no tiene generación propia: es un alias compuesto que se expande a
    /// `0101` y `0102` antes de llegar aquí.
    pub(crate) fn mac_generation(&self, terminal: &TerminalId, slot: &str) -> u8 {
        self.terminal(terminal)
            .and_then(|state| state.mac_generations.get(slot))
            .copied()
            .unwrap_or(0)
    }

    /// Registra que una ranura MAC completó una rotación.
    ///
    /// Las ranuras PIN (`00xx`) no cambian la llave MAC. La generación es
    /// monótona; el switch decide a qué llave de prueba corresponde.
    pub(crate) fn complete_mac_rotation(&mut self, terminal: &TerminalId, slots: &[&str]) {
        let slots: Vec<_> = slots
            .iter()
            .copied()
            .filter(|slot| is_mac_slot(slot))
            .collect();
        if slots.is_empty() {
            return;
        }

        let state = self.terminal_mut(terminal);
        for slot in slots {
            let generation = state.mac_generations.entry(slot.to_string()).or_insert(0);
            *generation = generation.saturating_add(1);
        }
    }

    /// Generación actual de cada ranura, usando `0` si nunca rotó.
    pub(crate) fn generations(
        &self,
        terminal: &TerminalId,
        slots: &[&str],
    ) -> BTreeMap<String, u8> {
        let state = self.terminal(terminal);
        slots
            .iter()
            .map(|slot| {
                let generation = state
                    .and_then(|state| state.mac_generations.get(*slot))
                    .copied()
                    .unwrap_or(0);
                ((*slot).to_string(), generation)
            })
            .collect()
    }

    /// Registra la confirmación de un `164` que acaba de completar la rotación.
    ///
    /// `old_generations` se captura antes de avanzar el contador. Las ranuras
    /// PIN no se guardan: no cambian la llave MAC y su reintento ya es
    /// idempotente.
    pub(crate) fn record_pending_completion(
        &mut self,
        terminal: &TerminalId,
        prefix: &str,
        request: &Message,
        old_generations: BTreeMap<String, u8>,
    ) {
        let old_generations: BTreeMap<_, _> = old_generations
            .into_iter()
            .filter(|(slot, _)| is_mac_slot(slot))
            .collect();
        if old_generations.is_empty() {
            return;
        }

        self.terminal_mut(terminal).pending.insert(
            prefix.to_string(),
            PendingCompletion {
                fingerprint: PendingFingerprint::from_message(request),
                old_generations,
            },
        );
    }

    /// Vista del almacén con las generaciones rebobinadas para contestar un
    /// reintento exacto del `164`.
    ///
    /// Devuelve `None` si la petición no es un `164`, no hay una confirmación
    /// pendiente o el contenido no coincide. La vista se usa para validar y
    /// firmar sin mutar el estado real: el `164` ya está `Completed`, así que la
    /// transición no vuelve a avanzar la generación.
    pub(crate) fn pending_retry_view(&self, request: &Message) -> Option<KeyStore> {
        let terminal = TerminalId::from_message(request)?;
        let prefix = key_verification_prefix(request)?;
        let pending = self.terminal(&terminal)?.pending.get(prefix)?;
        if !pending.fingerprint.matches(request) {
            return None;
        }

        let mut view = self.clone();
        let state = view.terminal_mut(&terminal);
        for (slot, generation) in &pending.old_generations {
            if *generation == 0 {
                state.mac_generations.remove(slot);
            } else {
                state.mac_generations.insert(slot.clone(), *generation);
            }
        }
        Some(view)
    }

    /// ¿Hay un `164` pendiente para el mismo terminal y prefijo, pero con otro
    /// contenido?
    ///
    /// Ese mensaje no es un reintento: se rechaza sin destruir la confirmación
    /// pendiente. Para empezar otra rotación hace falta un `161` nuevo.
    pub(crate) fn pending_conflict(&self, request: &Message) -> bool {
        let Some(terminal) = TerminalId::from_message(request) else {
            return false;
        };
        let Some(prefix) = key_verification_prefix(request) else {
            return false;
        };
        self.terminal(&terminal)
            .and_then(|state| state.pending.get(prefix))
            .is_some_and(|pending| !pending.fingerprint.matches(request))
    }

    pub(crate) fn clear_pending_overlapping(&mut self, terminal: &TerminalId, slots: &[&str]) {
        let state = self.terminal_mut(terminal);
        state.pending.retain(|_, pending| {
            pending
                .old_generations
                .keys()
                .all(|slot| !slots.contains(&slot.as_str()))
        });
    }
}

#[cfg(test)]
mod tests {
    use super::super::rotation::{
        CHANGE_REQUEST, KEY_REPETITION, KEY_VERIFICATION, KeyCode, MAC_BOTH_SLOT, MAC_INBOUND_SLOT,
        MAC_OUTBOUND_SLOT, NEW_KEY, check, complete_mac_rotation, complete_mac_rotation_for,
        complete_mac_rotation_for_slot, mac_slot_message, mac_slot_message_for_slot, slot_message,
    };
    use super::*;

    const DEFAULT_TERMINAL: &str = "TERM0001";

    fn terminal(id: &str) -> TerminalId {
        TerminalId::new(id).unwrap()
    }

    #[test]
    fn completed_mac_rotation_advances_the_generation() {
        let mut store = KeyStore::new();
        let terminal = terminal(DEFAULT_TERMINAL);
        assert_eq!(store.mac_generation(&terminal, MAC_OUTBOUND_SLOT), 0);
        assert_eq!(store.mac_generation(&terminal, MAC_INBOUND_SLOT), 0);

        complete_mac_rotation(&mut store);

        assert_eq!(
            store.status(&terminal, MAC_OUTBOUND_SLOT),
            KeyRotationStatus::Completed
        );
        assert_eq!(
            store.status(&terminal, MAC_INBOUND_SLOT),
            KeyRotationStatus::Completed
        );
        assert_eq!(store.mac_generation(&terminal, MAC_OUTBOUND_SLOT), 1);
        assert_eq!(store.mac_generation(&terminal, MAC_INBOUND_SLOT), 1);
        let state = store.terminal(&terminal).unwrap();
        assert!(!state.mac_generations.contains_key(MAC_BOTH_SLOT));
        assert!(!state.slots.contains_key(MAC_BOTH_SLOT));
    }

    #[test]
    fn rotating_one_mac_direction_does_not_change_the_other() {
        let mut store = KeyStore::new();
        complete_mac_rotation_for_slot(&mut store, DEFAULT_TERMINAL, MAC_OUTBOUND_SLOT);

        let terminal = terminal(DEFAULT_TERMINAL);
        assert_eq!(store.mac_generation(&terminal, MAC_OUTBOUND_SLOT), 1);
        assert_eq!(store.mac_generation(&terminal, MAC_INBOUND_SLOT), 0);
        assert_eq!(
            store.status(&terminal, MAC_OUTBOUND_SLOT),
            KeyRotationStatus::Completed
        );
        assert_eq!(
            store.status(&terminal, MAC_INBOUND_SLOT),
            KeyRotationStatus::Idle
        );
    }

    #[test]
    fn pin_rotation_does_not_change_the_mac_generation() {
        let mut store = KeyStore::new();
        check(
            KeyCode::ChangeRequest,
            &slot_message(CHANGE_REQUEST, false, true),
            &mut store,
        )
        .unwrap();
        check(
            KeyCode::NewKey,
            &slot_message(NEW_KEY, true, true),
            &mut store,
        )
        .unwrap();
        check(
            KeyCode::KeyVerification,
            &slot_message(KEY_VERIFICATION, true, false),
            &mut store,
        )
        .unwrap();

        let terminal = terminal(DEFAULT_TERMINAL);
        assert_eq!(store.mac_generation(&terminal, "0001"), 0);
    }

    #[test]
    fn repeated_verification_does_not_advance_the_generation_again() {
        let mut store = KeyStore::new();
        complete_mac_rotation(&mut store);

        check(
            KeyCode::KeyVerification,
            &mac_slot_message(KEY_VERIFICATION, true, false),
            &mut store,
        )
        .unwrap();

        assert_eq!(
            store.mac_generation(&terminal(DEFAULT_TERMINAL), MAC_OUTBOUND_SLOT),
            1
        );
        assert_eq!(
            store.mac_generation(&terminal(DEFAULT_TERMINAL), MAC_INBOUND_SLOT),
            1
        );
    }

    #[test]
    fn completion_records_the_previous_generations() {
        let mut store = KeyStore::new();
        complete_mac_rotation(&mut store);

        let terminal = terminal(DEFAULT_TERMINAL);
        let pending = store
            .terminal(&terminal)
            .unwrap()
            .pending
            .get(MAC_BOTH_SLOT)
            .expect("el 164 completado debe dejar un pendiente");

        assert_eq!(pending.old_generations.get(MAC_OUTBOUND_SLOT), Some(&0));
        assert_eq!(pending.old_generations.get(MAC_INBOUND_SLOT), Some(&0));
    }

    #[test]
    fn pending_retry_view_rewinds_only_the_copy() {
        let mut store = KeyStore::new();
        complete_mac_rotation(&mut store);

        let request = mac_slot_message(KEY_VERIFICATION, true, false);
        let view = store.pending_retry_view(&request).unwrap();
        let terminal = terminal(DEFAULT_TERMINAL);

        for slot in [MAC_OUTBOUND_SLOT, MAC_INBOUND_SLOT] {
            assert_eq!(view.mac_generation(&terminal, slot), 0);
            assert_eq!(store.mac_generation(&terminal, slot), 1);
        }
    }

    #[test]
    fn pending_retry_view_rejects_different_content() {
        let mut store = KeyStore::new();
        complete_mac_rotation(&mut store);

        let mut other = mac_slot_message(KEY_VERIFICATION, true, false);
        other.set_field(120, "OTHER1").unwrap();

        assert!(store.pending_retry_view(&other).is_none());
        assert!(store.pending_conflict(&other));
    }

    #[test]
    fn pending_conflict_is_rejected_without_marking_the_slot_rejected() {
        let mut store = KeyStore::new();
        complete_mac_rotation(&mut store);

        let mut other = mac_slot_message(KEY_VERIFICATION, true, false);
        other.set_field(120, "OTHER1").unwrap();

        assert_eq!(
            check(KeyCode::KeyVerification, &other, &mut store,),
            Err(super::super::rotation::KeyManagementError::PendingConflict)
        );

        let terminal = terminal(DEFAULT_TERMINAL);
        for slot in [MAC_OUTBOUND_SLOT, MAC_INBOUND_SLOT] {
            assert_eq!(store.status(&terminal, slot), KeyRotationStatus::Completed);
        }
        assert!(
            store
                .terminal(&terminal)
                .unwrap()
                .pending
                .contains_key(MAC_BOTH_SLOT),
            "la confirmación anterior debe seguir disponible"
        );
    }

    #[test]
    fn new_change_request_clears_overlapping_pending() {
        let mut store = KeyStore::new();
        complete_mac_rotation(&mut store);

        check(
            KeyCode::ChangeRequest,
            &mac_slot_message(CHANGE_REQUEST, false, true),
            &mut store,
        )
        .unwrap();

        let terminal = terminal(DEFAULT_TERMINAL);
        assert!(store.terminal(&terminal).unwrap().pending.is_empty());
        for slot in [MAC_OUTBOUND_SLOT, MAC_INBOUND_SLOT] {
            assert_eq!(
                store.status(&terminal, slot),
                KeyRotationStatus::ChangeRequested
            );
        }
    }

    #[test]
    fn change_request_for_one_slot_keeps_pending_for_the_other() {
        let mut store = KeyStore::new();
        complete_mac_rotation_for_slot(&mut store, DEFAULT_TERMINAL, MAC_OUTBOUND_SLOT);

        check(
            KeyCode::ChangeRequest,
            &mac_slot_message_for_slot(
                DEFAULT_TERMINAL,
                MAC_INBOUND_SLOT,
                CHANGE_REQUEST,
                false,
                true,
            ),
            &mut store,
        )
        .unwrap();

        let terminal = terminal(DEFAULT_TERMINAL);
        assert!(
            store
                .terminal(&terminal)
                .unwrap()
                .pending
                .contains_key(MAC_OUTBOUND_SLOT),
            "la dirección no solapada conserva su confirmación"
        );
    }

    #[test]
    fn repetition_after_completion_keeps_the_slot_completed() {
        let mut store = KeyStore::new();
        complete_mac_rotation(&mut store);

        check(
            KeyCode::KeyRepetition,
            &mac_slot_message(KEY_REPETITION, true, true),
            &mut store,
        )
        .unwrap();

        let terminal = terminal(DEFAULT_TERMINAL);
        for slot in [MAC_OUTBOUND_SLOT, MAC_INBOUND_SLOT] {
            assert_eq!(store.status(&terminal, slot), KeyRotationStatus::Completed);
            assert_eq!(store.mac_generation(&terminal, slot), 1);
        }
    }

    #[test]
    fn from_snapshots_rejects_invalid_terminals_and_slots() {
        for (terminal, slot) in [
            ("T1", "0101"),
            ("TERM0001", "0103"),
            ("TERM0001", "9901"),
            ("TERM0001", "0104"),
        ] {
            let store = KeyStore::from_snapshots([SlotSnapshot {
                terminal: terminal.into(),
                slot: slot.into(),
                status: KeyRotationStatus::Completed,
                mac_generation: 0,
            }]);

            assert!(store.is_none(), "{terminal:?}/{slot:?} no debe cargarse");
        }
    }

    #[test]
    fn terminals_rotate_the_same_slot_independently() {
        let mut store = KeyStore::new();
        complete_mac_rotation_for(&mut store, "TERM0001");

        let first = terminal("TERM0001");
        let second = terminal("TERM0002");
        for slot in [MAC_OUTBOUND_SLOT, MAC_INBOUND_SLOT] {
            assert_eq!(store.mac_generation(&first, slot), 1);
            assert_eq!(store.mac_generation(&second, slot), 0);
        }

        complete_mac_rotation_for(&mut store, "TERM0002");

        // Rotar la terminal B no altera la generación ya instalada en A.
        for slot in [MAC_OUTBOUND_SLOT, MAC_INBOUND_SLOT] {
            assert_eq!(store.mac_generation(&first, slot), 1);
            assert_eq!(store.mac_generation(&second, slot), 1);
        }
    }

    #[test]
    fn a_terminal_without_state_does_not_inherit_another_terminals_generation() {
        let mut store = KeyStore::new();
        complete_mac_rotation_for(&mut store, "TERM0001");

        let untouched = terminal("TERM0002");
        assert_eq!(store.mac_generation(&untouched, MAC_OUTBOUND_SLOT), 0);
        assert_eq!(store.mac_generation(&untouched, MAC_INBOUND_SLOT), 0);
        assert_eq!(
            store.status(&untouched, MAC_OUTBOUND_SLOT),
            KeyRotationStatus::Idle
        );
    }

    #[test]
    fn generations_do_not_leak_between_terminals() {
        let mut store = KeyStore::new();
        complete_mac_rotation_for(&mut store, "TERM0001");
        complete_mac_rotation_for(&mut store, "TERM0001");
        complete_mac_rotation_for(&mut store, "TERM0002");

        for slot in [MAC_OUTBOUND_SLOT, MAC_INBOUND_SLOT] {
            assert_eq!(store.mac_generation(&terminal("TERM0001"), slot), 2);
            assert_eq!(store.mac_generation(&terminal("TERM0002"), slot), 1);
        }
    }

    fn fill_terminals(store: &mut KeyStore, count: usize) {
        for i in 0..count {
            let id = format!("TERM{:04}", i);
            let terminal = TerminalId::new(&id).unwrap();
            store.terminal_mut(&terminal);
        }
    }

    fn change_request_for(terminal_id: &str) -> crate::Message {
        mac_slot_message_for_slot(terminal_id, MAC_BOTH_SLOT, CHANGE_REQUEST, false, true)
    }

    #[test]
    fn store_rejects_new_terminal_beyond_the_limit() {
        let mut store = KeyStore::new();
        fill_terminals(&mut store, MAX_TERMINALS);
        assert_eq!(store.terminals.len(), MAX_TERMINALS);

        // Una partición nueva no cabe.
        assert_eq!(
            check(
                KeyCode::ChangeRequest,
                &change_request_for("TERM1024"),
                &mut store,
            ),
            Err(super::super::rotation::KeyManagementError::StoreFull)
        );
        assert_eq!(store.terminals.len(), MAX_TERMINALS);
    }

    #[test]
    fn existing_terminal_keeps_working_when_store_is_full() {
        let mut store = KeyStore::new();
        fill_terminals(&mut store, MAX_TERMINALS);

        // La terminal ya creada sigue aceptando la secuencia.
        assert!(
            check(
                KeyCode::ChangeRequest,
                &change_request_for("TERM0000"),
                &mut store,
            )
            .is_ok()
        );
        assert_eq!(
            store.status(&terminal("TERM0000"), MAC_OUTBOUND_SLOT),
            KeyRotationStatus::ChangeRequested
        );
        // Pero ninguna terminal nueva entra.
        assert_eq!(
            check(
                KeyCode::ChangeRequest,
                &change_request_for("TERM1024"),
                &mut store,
            ),
            Err(super::super::rotation::KeyManagementError::StoreFull)
        );
    }

    #[test]
    fn missing_p53_is_reported_before_store_full() {
        let mut store = KeyStore::new();
        fill_terminals(&mut store, MAX_TERMINALS);

        let mut request = crate::Message::new("0800").unwrap();
        request.set_field(41, "TERM1024").unwrap();
        request.set_field(70, CHANGE_REQUEST).unwrap();
        request.set_field(123, "CSM(SIM/OK)").unwrap();

        // La terminal es nueva y el almacén está lleno, pero falta P-53: el
        // contrato de campos debe fallar primero.
        assert_eq!(
            check(KeyCode::ChangeRequest, &request, &mut store),
            Err(super::super::rotation::KeyManagementError::MissingField(53))
        );
        assert_eq!(store.terminals.len(), MAX_TERMINALS);
    }

    #[test]
    fn from_snapshots_rejects_over_the_terminal_limit() {
        let snapshots: Vec<_> = (0..MAX_TERMINALS + 1)
            .map(|i| {
                let id = format!("TERM{:04}", i);
                SlotSnapshot {
                    terminal: id,
                    slot: MAC_OUTBOUND_SLOT.into(),
                    status: KeyRotationStatus::Idle,
                    mac_generation: 0,
                }
            })
            .collect();

        assert!(KeyStore::from_snapshots(snapshots).is_none());
    }
}
