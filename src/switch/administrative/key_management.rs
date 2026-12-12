//! Secuencia administrativa de cambio de llaves (S-70 161–164).
//!
//! El estado es simulado: no hay criptografía real. Cada ranura se identifica
//! con los primeros cuatro caracteres de P-53 (tipo de llave y dirección), y
//! el switch recuerda en qué fase está esa ranura entre mensajes.
//!
//! La secuencia que modelamos es:
//!
//! 1. `161` solicita el cambio.
//! 2. `162` entrega la llave nueva.
//! 3. `163` repite la llave si hace falta.
//! 4. `164` verifica y completa el cambio.
//!
//! El estado se particiona por terminal: la identidad sale de P-41 y cada
//! terminal conserva sus propias ranuras y generaciones. Una rotación del
//! terminal A no cambia el estado del terminal B, aunque usen la misma ranura.
//! Es una simplificación del flujo maestro-esclavo, suficiente para el
//! simulador; P-41 no es una identidad autenticada por sí misma.
//!
//! S-70 se interpreta una sola vez al entrar a la validación administrativa
//! ([`KeyCode`]); la transición siguiente despacha sobre la variante, sin
//! comparar cadenas.

use std::collections::{BTreeMap, BTreeSet};

use crate::Message;

use super::super::fingerprint::Fingerprint;

/// Código S-70 de la secuencia de cambio de llaves, ya interpretado.
///
/// La conversión desde el wire ocurre una sola vez en el límite de validación;
/// a partir de ahí el despacho es un `match` exhaustivo sobre estas variantes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeyCode {
    /// Solicitud de cambio de llave (`161`).
    ChangeRequest,
    /// Envío de la llave nueva (`162`).
    NewKey,
    /// Repetición de la llave (`163`).
    KeyRepetition,
    /// Verificación y cierre de la rotación (`164`).
    KeyVerification,
}

impl KeyCode {
    /// Todos los códigos de la secuencia, en orden de uso.
    #[cfg(test)]
    pub(crate) const ALL: &[Self] = &[
        Self::ChangeRequest,
        Self::NewKey,
        Self::KeyRepetition,
        Self::KeyVerification,
    ];

    /// Interpreta un S-70; `None` si no pertenece a la secuencia de llaves.
    pub(crate) fn from_code(code: &str) -> Option<Self> {
        Some(match code {
            CHANGE_REQUEST => Self::ChangeRequest,
            NEW_KEY => Self::NewKey,
            KEY_REPETITION => Self::KeyRepetition,
            KEY_VERIFICATION => Self::KeyVerification,
            _ => return None,
        })
    }

    /// Valor de S-70 en el wire.
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::ChangeRequest => "161",
            Self::NewKey => "162",
            Self::KeyRepetition => "163",
            Self::KeyVerification => "164",
        }
    }
}

/// Solicitud de cambio de llave.
pub(crate) const CHANGE_REQUEST: &str = KeyCode::ChangeRequest.as_str();
/// Envío de la llave nueva.
pub(crate) const NEW_KEY: &str = KeyCode::NewKey.as_str();
/// Repetición de la llave.
pub(crate) const KEY_REPETITION: &str = KeyCode::KeyRepetition.as_str();
/// Verificación de la llave.
pub(crate) const KEY_VERIFICATION: &str = KeyCode::KeyVerification.as_str();
pub(crate) const MAC_OUTBOUND_SLOT: &str = "0101";
pub(crate) const MAC_INBOUND_SLOT: &str = "0102";
const MAC_BOTH_SLOT: &str = "0103";

/// Fase simulada de una ranura de llave.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeyRotationStatus {
    /// Todavía no se pidió un cambio.
    Idle,
    /// Se recibió una solicitud `161`.
    ChangeRequested,
    /// Se recibió la llave nueva (`162` o `163`).
    NewKeyReceived,
    /// La verificación `164` terminó correctamente.
    Completed,
    /// La secuencia se rompió; hace falta una nueva solicitud `161`.
    Rejected,
}

impl KeyRotationStatus {
    /// Token estable para el archivo de estado.
    pub(crate) fn as_token(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::ChangeRequested => "change-requested",
            Self::NewKeyReceived => "new-key-received",
            Self::Completed => "completed",
            Self::Rejected => "rejected",
        }
    }

    /// Lee un token escrito por [`KeyRotationStatus::as_token`].
    pub(crate) fn from_token(token: &str) -> Option<Self> {
        Some(match token {
            "idle" => Self::Idle,
            "change-requested" => Self::ChangeRequested,
            "new-key-received" => Self::NewKeyReceived,
            "completed" => Self::Completed,
            "rejected" => Self::Rejected,
            _ => return None,
        })
    }
}

/// Identidad lógica de un terminal, derivada de P-41.
///
/// Es la clave de partición del estado administrativo. Se normaliza quitando
/// los espacios ASCII de relleno de la derecha del campo `ANS`, de modo que la
/// misma terminal no genere dos particiones por un padding distinto. No se
/// cambian mayúsculas ni minúsculas.
///
/// El contrato de P-41 es `ANS Fixed(16)` con mínimo 8: tras recortar el
/// relleno deben quedar entre 8 y 16 caracteres, todos ASCII imprimibles o
/// espacios. La misma regla se aplica a los mensajes y a las filas del archivo
/// de estado.
///
/// No es una identidad autenticada: sólo dice qué compartimento del simulador
/// se usa. La confianza sigue viniendo del MAC.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct TerminalId(String);

/// Longitud mínima de la identidad después de recortar el relleno de P-41.
const MIN_TERMINAL_LEN: usize = 8;
/// Longitud máxima de P-41.
const MAX_TERMINAL_LEN: usize = 16;

impl TerminalId {
    /// Construye una identidad a partir del valor de P-41.
    ///
    /// Devuelve `None` si, tras quitar el relleno, no quedan entre 8 y 16
    /// caracteres o si aparece un carácter fuera de `ANS`.
    pub(crate) fn new(value: &str) -> Option<Self> {
        let trimmed = value.trim_end_matches(' ');
        if !(MIN_TERMINAL_LEN..=MAX_TERMINAL_LEN).contains(&trimmed.len()) {
            return None;
        }
        if !trimmed
            .chars()
            .all(|character| character.is_ascii_graphic() || character == ' ')
        {
            return None;
        }
        Some(Self(trimmed.to_string()))
    }

    /// Identidad del terminal que envía `message`, si trae P-41 utilizable.
    pub(crate) fn from_message(message: &Message) -> Option<Self> {
        message.field(41).and_then(Self::new)
    }

    /// Valor normalizado, sin el relleno de P-41.
    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }

    /// Como [`TerminalId::from_message`], pero exige que P-41 esté presente.
    fn required_from_message(message: &Message) -> Result<Self, KeyManagementError> {
        Self::from_message(message).ok_or(KeyManagementError::MissingField(41))
    }
}

/// Estado administrativo de un terminal.
#[derive(Debug, Default, Clone)]
struct TerminalState {
    slots: BTreeMap<String, KeyRotationStatus>,
    /// Generación de llave MAC por ranura. Es sólo un contador: el material
    /// criptográfico y su selección viven en el switch y en el HSM. Las
    /// direcciones `0101` (outbound) y `0102` (inbound) evolucionan por
    /// separado.
    mac_generations: BTreeMap<String, u8>,
    /// Confirmaciones `164` que el switch ya aplicó pero que el terminal puede
    /// no haber recibido. La clave es el prefijo de P-53 usado en el mensaje.
    pending: BTreeMap<String, PendingCompletion>,
}

/// Confirmación `164` pendiente de acuse.
///
/// Conserva el contenido que la produjo y la generación previa de cada ranura
/// MAC. Con eso un reintento exacto se puede validar y responder con la llave
/// anterior sin avanzar la generación otra vez.
#[derive(Debug, Clone, PartialEq, Eq)]
struct PendingCompletion {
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
    terminals: BTreeMap<TerminalId, TerminalState>,
}

/// Máximo de terminales que puede recordar el almacén.
///
/// Es un tope fijo y documentado para contener el crecimiento del estado. No
/// es aún una opción de configuración del CLI.
const MAX_TERMINALS: usize = 1_024;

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

    fn terminal(&self, terminal: &TerminalId) -> Option<&TerminalState> {
        self.terminals.get(terminal)
    }

    fn terminal_mut(&mut self, terminal: &TerminalId) -> &mut TerminalState {
        self.terminals.entry(terminal.clone()).or_default()
    }

    fn status(&self, terminal: &TerminalId, slot: &str) -> KeyRotationStatus {
        self.terminal(terminal)
            .and_then(|state| state.slots.get(slot))
            .copied()
            .unwrap_or(KeyRotationStatus::Idle)
    }

    fn set_statuses(&mut self, terminal: &TerminalId, slots: &[&str], status: KeyRotationStatus) {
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
    fn complete_mac_rotation(&mut self, terminal: &TerminalId, slots: &[&str]) {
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
    fn generations(&self, terminal: &TerminalId, slots: &[&str]) -> BTreeMap<String, u8> {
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
    fn record_pending_completion(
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

    /// Elimina las confirmaciones pendientes que solapan las ranuras de un
    /// `161` nuevo.
    ///
    /// Una rotación nueva invalida los reintentos de la anterior: de otro modo
    /// un `164` viejo podría confundirse con la nueva secuencia.
    fn clear_pending_overlapping(&mut self, terminal: &TerminalId, slots: &[&str]) {
        let state = self.terminal_mut(terminal);
        state.pending.retain(|_, pending| {
            pending
                .old_generations
                .keys()
                .all(|slot| !slots.contains(&slot.as_str()))
        });
    }
}

/// Prefijo de P-53 de un `164`, si la petición es esa verificación.
fn key_verification_prefix(request: &Message) -> Option<&str> {
    if request.mti() != "0800" || request.field(70) != Some(KEY_VERIFICATION) {
        return None;
    }
    request.field(53)?.get(..4)
}

fn managed_slots(slot: &str) -> Vec<&str> {
    match slot {
        MAC_BOTH_SLOT => vec![MAC_OUTBOUND_SLOT, MAC_INBOUND_SLOT],
        _ => vec![slot],
    }
}

/// ¿La ranura P-53 es de tipo MAC (`01xx`)?
pub(crate) fn is_mac_slot(slot: &str) -> bool {
    slot.get(..2) == Some("01")
}

/// ¿La ranura se puede guardar como fila del estado?
///
/// `0103` es un alias compuesto: el estado siempre lo expande a `0101` y
/// `0102` antes de guardar, así que no es una ranura almacenable. Las demás
/// ranuras válidas del perfil (`00xx`/`01xx` con dirección `01`, `02` o `03`)
/// sí lo son.
pub(crate) fn is_storable_slot(slot: &str) -> bool {
    crate::semantic::is_valid_key_slot(slot) && slot != MAC_BOTH_SLOT
}

/// Motivo por el que un mensaje de cambio de llaves no es aceptable.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum KeyManagementError {
    /// Falta un campo condicional para ese código.
    MissingField(u8),
    /// La ranura no está en una fase que permita este mensaje.
    Sequence,
    /// El almacén alcanzó el máximo de terminales permitidas
    /// ([`MAX_TERMINALS`]).
    StoreFull,
    /// Hay una confirmación `164` pendiente para esa ranura, pero el mensaje
    /// tiene otro contenido. No es un reintento exacto.
    PendingConflict,
}

/// Valida y avanza la secuencia de cambio de llaves.
///
/// Los campos se comprueban antes de mirar el estado, para que un mensaje
/// incompleto no deje la ranura bloqueada. Un error de secuencia sí marca la
/// ranura como [`KeyRotationStatus::Rejected`], de modo que haga falta un nuevo
/// `161` para reintentar.
pub(crate) fn check(
    code: KeyCode,
    request: &Message,
    store: &mut KeyStore,
) -> Result<(), KeyManagementError> {
    // P-41 identifica la partición de estado. Sin terminal no hay secuencia
    // administrativa que valga.
    let terminal = TerminalId::required_from_message(request)?;
    let slot = request
        .field(53)
        .ok_or(KeyManagementError::MissingField(53))?;
    // P-53 es `N Fixed(16)` y la validación semántica ya comprobó sus cuatro
    // primeros caracteres. Usamos `get` para que una entrada anómala que llegue
    // aquí directamente devuelva un error en vez de provocar un pánico.
    let prefix = slot.get(..4).ok_or(KeyManagementError::MissingField(53))?;
    let slots = managed_slots(prefix);

    // No se crea una partición nueva si el almacén ya está lleno. Las
    // terminales existentes siguen operando con normalidad. Esta comprobación
    // va después de los campos obligatorios para no ocultar un P-53 ausente.
    if !store.terminals.contains_key(&terminal) && store.terminals.len() >= MAX_TERMINALS {
        return Err(KeyManagementError::StoreFull);
    }

    // Un `164` con el mismo terminal y ranura que una confirmación pendiente,
    // pero distinto contenido, no es un reintento. Se rechaza sin marcar la
    // ranura como `Rejected`: la confirmación anterior sigue siendo recuperable.
    if code == KeyCode::KeyVerification && store.pending_conflict(request) {
        return Err(KeyManagementError::PendingConflict);
    }

    let result = transition(code, request, store, &terminal, prefix, &slots);
    if matches!(result, Err(KeyManagementError::Sequence)) {
        store.set_statuses(&terminal, &slots, KeyRotationStatus::Rejected);
    }
    result
}

fn transition(
    code: KeyCode,
    request: &Message,
    store: &mut KeyStore,
    terminal: &TerminalId,
    prefix: &str,
    slots: &[&str],
) -> Result<(), KeyManagementError> {
    match code {
        KeyCode::ChangeRequest => {
            require(request, 123)?;
            // Una solicitud nueva invalida los reintentos de una confirmación
            // anterior que solape las mismas ranuras.
            store.clear_pending_overlapping(terminal, slots);
            store.set_statuses(terminal, slots, KeyRotationStatus::ChangeRequested);
        }
        KeyCode::NewKey => {
            require(request, 120)?;
            require(request, 123)?;
            ensure_statuses(
                store,
                terminal,
                slots,
                &[KeyRotationStatus::ChangeRequested],
            )?;
            store.set_statuses(terminal, slots, KeyRotationStatus::NewKeyReceived);
        }
        KeyCode::KeyRepetition => {
            require(request, 120)?;
            require(request, 123)?;
            let status = ensure_statuses(
                store,
                terminal,
                slots,
                &[
                    KeyRotationStatus::NewKeyReceived,
                    KeyRotationStatus::Completed,
                ],
            )?;
            // Repetir una llave ya confirmada no reabre la rotación: si la
            // ranura estaba Completed, se queda Completed.
            if status != KeyRotationStatus::Completed {
                store.set_statuses(terminal, slots, KeyRotationStatus::NewKeyReceived);
            }
        }
        KeyCode::KeyVerification => {
            require(request, 120)?;
            let status = ensure_statuses(
                store,
                terminal,
                slots,
                &[
                    KeyRotationStatus::NewKeyReceived,
                    KeyRotationStatus::Completed,
                ],
            )?;
            let was_completed = status == KeyRotationStatus::Completed;
            // La generación previa se captura antes de completar. Sólo hace
            // falta para una transición real, no para un `164` ya completado.
            let old_generations = if was_completed {
                BTreeMap::new()
            } else {
                store.generations(terminal, slots)
            };
            store.set_statuses(terminal, slots, KeyRotationStatus::Completed);
            // Sólo la transición NewKeyReceived -> Completed instala la llave.
            // Un 164 repetido sobre una ranura ya completada no vuelve a rotar.
            if !was_completed {
                store.complete_mac_rotation(terminal, slots);
                store.record_pending_completion(terminal, prefix, request, old_generations);
            }
        }
    }

    Ok(())
}

fn require(request: &Message, field: u8) -> Result<(), KeyManagementError> {
    if request.field(field).is_some() {
        Ok(())
    } else {
        Err(KeyManagementError::MissingField(field))
    }
}

fn ensure_statuses(
    store: &KeyStore,
    terminal: &TerminalId,
    slots: &[&str],
    allowed: &[KeyRotationStatus],
) -> Result<KeyRotationStatus, KeyManagementError> {
    let Some(first) = slots.first().map(|slot| store.status(terminal, slot)) else {
        return Err(KeyManagementError::Sequence);
    };

    if allowed.contains(&first)
        && slots
            .iter()
            .all(|slot| store.status(terminal, slot) == first)
    {
        Ok(first)
    } else {
        Err(KeyManagementError::Sequence)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{FieldSpec, Kind, Length, Profile};

    const DEFAULT_TERMINAL: &str = "TERM0001";

    fn terminal(id: &str) -> TerminalId {
        TerminalId::new(id).unwrap()
    }

    fn terminal_message(
        terminal_id: &str,
        code: &str,
        p53: &str,
        with_120: bool,
        with_123: bool,
    ) -> Message {
        let mut request = Message::new("0800").unwrap();
        request.set_field(41, terminal_id).unwrap();
        request.set_field(70, code).unwrap();
        request.set_field(53, p53).unwrap();
        if with_120 {
            request.set_field(120, "CHECK1").unwrap();
        }
        if with_123 {
            request.set_field(123, "CSM(SIM/OK)").unwrap();
        }
        request
    }

    fn message(code: &str, p53: &str, with_120: bool, with_123: bool) -> Message {
        terminal_message(DEFAULT_TERMINAL, code, p53, with_120, with_123)
    }

    fn message_without_terminal(code: &str, with_120: bool, with_123: bool) -> Message {
        let mut request = Message::new("0800").unwrap();
        request.set_field(70, code).unwrap();
        request.set_field(53, "0103000000000000").unwrap();
        if with_120 {
            request.set_field(120, "CHECK1").unwrap();
        }
        if with_123 {
            request.set_field(123, "CSM(SIM/OK)").unwrap();
        }
        request
    }

    fn slot_message(code: &str, with_120: bool, with_123: bool) -> Message {
        message(code, "0001000000000000", with_120, with_123)
    }

    fn mac_slot_message(code: &str, with_120: bool, with_123: bool) -> Message {
        message(code, "0103000000000000", with_120, with_123)
    }

    fn mac_slot_message_for_slot(
        terminal_id: &str,
        slot: &str,
        code: &str,
        with_120: bool,
        with_123: bool,
    ) -> Message {
        let p53 = format!("{slot}000000000000");
        terminal_message(terminal_id, code, &p53, with_120, with_123)
    }

    fn mac_slot_message_for(
        terminal_id: &str,
        code: &str,
        with_120: bool,
        with_123: bool,
    ) -> Message {
        mac_slot_message_for_slot(terminal_id, MAC_BOTH_SLOT, code, with_120, with_123)
    }

    fn complete_mac_rotation_for_slot(store: &mut KeyStore, terminal_id: &str, slot: &str) {
        check(
            KeyCode::ChangeRequest,
            &mac_slot_message_for_slot(terminal_id, slot, CHANGE_REQUEST, false, true),
            store,
        )
        .unwrap();
        check(
            KeyCode::NewKey,
            &mac_slot_message_for_slot(terminal_id, slot, NEW_KEY, true, true),
            store,
        )
        .unwrap();
        check(
            KeyCode::KeyVerification,
            &mac_slot_message_for_slot(terminal_id, slot, KEY_VERIFICATION, true, false),
            store,
        )
        .unwrap();
    }

    fn complete_mac_rotation_for(store: &mut KeyStore, terminal_id: &str) {
        complete_mac_rotation_for_slot(store, terminal_id, MAC_BOTH_SLOT);
    }

    fn complete_mac_rotation(store: &mut KeyStore) {
        complete_mac_rotation_for(store, DEFAULT_TERMINAL);
    }

    fn status(store: &KeyStore) -> KeyRotationStatus {
        store.status(&terminal(DEFAULT_TERMINAL), "0001")
    }

    #[test]
    fn change_request_needs_p53_and_s123() {
        let mut store = KeyStore::new();
        let request = slot_message(CHANGE_REQUEST, false, true);

        assert_eq!(check(KeyCode::ChangeRequest, &request, &mut store), Ok(()));
        assert_eq!(status(&store), KeyRotationStatus::ChangeRequested);
    }

    #[test]
    fn change_request_without_p53_fails() {
        let mut store = KeyStore::new();
        let mut request = Message::new("0800").unwrap();
        request.set_field(41, DEFAULT_TERMINAL).unwrap();
        request.set_field(70, CHANGE_REQUEST).unwrap();
        request.set_field(123, "CSM(SIM/OK)").unwrap();

        assert_eq!(
            check(KeyCode::ChangeRequest, &request, &mut store),
            Err(KeyManagementError::MissingField(53))
        );
    }

    #[test]
    fn p53_shorter_than_four_bytes_is_rejected_without_panicking() {
        // Perfil alternativo sólo para construir un P-53 no canónico; el
        // perfil del simulador lo rellenaría a 16 dígitos.
        let profile = Profile::simulator()
            .with_field(53, FieldSpec::new(Kind::ANS, Length::LllVar(16)))
            .unwrap();
        let mut request = Message::new("0800").unwrap();
        request.set_field(41, DEFAULT_TERMINAL).unwrap();
        request.set_field(70, CHANGE_REQUEST).unwrap();
        request.set_field_with(&profile, 53, "01").unwrap();
        request.set_field(123, "CSM(SIM/OK)").unwrap();

        assert_eq!(
            check(KeyCode::ChangeRequest, &request, &mut KeyStore::new()),
            Err(KeyManagementError::MissingField(53))
        );
    }

    #[test]
    fn change_request_without_s123_fails() {
        let mut store = KeyStore::new();
        let request = slot_message(CHANGE_REQUEST, false, false);

        assert_eq!(
            check(KeyCode::ChangeRequest, &request, &mut store),
            Err(KeyManagementError::MissingField(123))
        );
        assert_eq!(status(&store), KeyRotationStatus::Idle);
    }

    #[test]
    fn new_key_requires_a_previous_change_request() {
        let mut store = KeyStore::new();
        let request = slot_message(NEW_KEY, true, true);

        assert_eq!(
            check(KeyCode::NewKey, &request, &mut store),
            Err(KeyManagementError::Sequence)
        );
        assert_eq!(status(&store), KeyRotationStatus::Rejected);
    }

    #[test]
    fn new_key_advances_the_sequence() {
        let mut store = KeyStore::new();

        assert_eq!(
            check(
                KeyCode::ChangeRequest,
                &slot_message(CHANGE_REQUEST, false, true),
                &mut store
            ),
            Ok(())
        );
        assert_eq!(
            check(
                KeyCode::NewKey,
                &slot_message(NEW_KEY, true, true),
                &mut store
            ),
            Ok(())
        );
        assert_eq!(status(&store), KeyRotationStatus::NewKeyReceived);
    }

    #[test]
    fn repetition_and_verification_complete_the_sequence() {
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
            KeyCode::KeyRepetition,
            &slot_message(KEY_REPETITION, true, true),
            &mut store,
        )
        .unwrap();
        check(
            KeyCode::KeyVerification,
            &slot_message(KEY_VERIFICATION, true, false),
            &mut store,
        )
        .unwrap();

        assert_eq!(status(&store), KeyRotationStatus::Completed);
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
    fn divergent_composite_verification_rejects_both_slots_without_advancing() {
        let mut store = KeyStore::new();
        check(
            KeyCode::ChangeRequest,
            &mac_slot_message_for_slot(
                DEFAULT_TERMINAL,
                MAC_OUTBOUND_SLOT,
                CHANGE_REQUEST,
                false,
                true,
            ),
            &mut store,
        )
        .unwrap();
        check(
            KeyCode::NewKey,
            &mac_slot_message_for_slot(DEFAULT_TERMINAL, MAC_OUTBOUND_SLOT, NEW_KEY, true, true),
            &mut store,
        )
        .unwrap();

        assert_eq!(
            check(
                KeyCode::KeyVerification,
                &mac_slot_message_for(DEFAULT_TERMINAL, KEY_VERIFICATION, true, false),
                &mut store,
            ),
            Err(KeyManagementError::Sequence)
        );

        let terminal = terminal(DEFAULT_TERMINAL);
        for slot in [MAC_OUTBOUND_SLOT, MAC_INBOUND_SLOT] {
            assert_eq!(store.status(&terminal, slot), KeyRotationStatus::Rejected);
            assert_eq!(store.mac_generation(&terminal, slot), 0);
        }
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
            check(KeyCode::KeyVerification, &other, &mut store),
            Err(KeyManagementError::PendingConflict)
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
    fn pin_completion_does_not_record_pending() {
        let mut store = KeyStore::new();
        for (code, with_120, with_123) in [
            (CHANGE_REQUEST, false, true),
            (NEW_KEY, true, true),
            (KEY_VERIFICATION, true, false),
        ] {
            check(
                KeyCode::from_code(code).unwrap(),
                &slot_message(code, with_120, with_123),
                &mut store,
            )
            .unwrap();
        }

        let terminal = terminal(DEFAULT_TERMINAL);
        assert!(store.terminal(&terminal).unwrap().pending.is_empty());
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
    fn verification_before_a_key_is_received_fails() {
        let mut store = KeyStore::new();
        let request = slot_message(KEY_VERIFICATION, true, false);

        assert_eq!(
            check(KeyCode::KeyVerification, &request, &mut store),
            Err(KeyManagementError::Sequence)
        );
    }

    #[test]
    fn verification_needs_s120_but_not_s123() {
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

        assert_eq!(
            check(
                KeyCode::KeyVerification,
                &slot_message(KEY_VERIFICATION, false, false),
                &mut store
            ),
            Err(KeyManagementError::MissingField(120))
        );
        assert_eq!(
            check(
                KeyCode::KeyVerification,
                &slot_message(KEY_VERIFICATION, true, false),
                &mut store
            ),
            Ok(())
        );
    }

    #[test]
    fn slots_are_independent() {
        let mut store = KeyStore::new();
        check(
            KeyCode::ChangeRequest,
            &slot_message(CHANGE_REQUEST, false, true),
            &mut store,
        )
        .unwrap();

        let other = message(NEW_KEY, "0101000000000000", true, true);
        assert_eq!(
            check(KeyCode::NewKey, &other, &mut store),
            Err(KeyManagementError::Sequence)
        );
        assert_eq!(status(&store), KeyRotationStatus::ChangeRequested);
    }

    #[test]
    fn rejected_slot_can_start_again() {
        let mut store = KeyStore::new();

        check(
            KeyCode::NewKey,
            &slot_message(NEW_KEY, true, true),
            &mut store,
        )
        .unwrap_err();
        assert_eq!(status(&store), KeyRotationStatus::Rejected);
        assert_eq!(
            check(
                KeyCode::ChangeRequest,
                &slot_message(CHANGE_REQUEST, false, true),
                &mut store
            ),
            Ok(())
        );
        assert_eq!(status(&store), KeyRotationStatus::ChangeRequested);
    }

    #[test]
    fn key_messages_without_p41_are_rejected() {
        let mut store = KeyStore::new();

        for &code in KeyCode::ALL {
            let request = message_without_terminal(code.as_str(), true, true);
            assert_eq!(
                check(code, &request, &mut store),
                Err(KeyManagementError::MissingField(41)),
                "{} sin P-41 debe rechazarse",
                code.as_str()
            );
        }

        // Un mensaje sin terminal no debe crear ninguna partición.
        assert!(store.terminals.is_empty());
    }

    #[test]
    fn a_blank_p41_is_not_a_valid_terminal() {
        let mut store = KeyStore::new();
        let mut request = message(CHANGE_REQUEST, "0103000000000000", false, true);
        // P-41 es `ANS Fixed(16)` con mínimo 8: ocho espacios pasan la
        // validación de campo, pero no identifican ningún terminal.
        request.set_field(41, "        ").unwrap();

        assert_eq!(
            check(KeyCode::ChangeRequest, &request, &mut store),
            Err(KeyManagementError::MissingField(41))
        );
        assert!(store.terminals.is_empty());
    }

    #[test]
    fn terminal_id_enforces_the_p41_contract() {
        for value in [
            "TERM0001",
            "TERM 001",
            "TERM0001        ",
            "1234567890123456",
        ] {
            assert!(
                TerminalId::new(value).is_some(),
                "{value:?} debe ser una identidad válida"
            );
        }

        for value in [
            "",
            "        ",
            "TERM001",
            "TERM0001234567890",
            "TERM\t001",
            "ÑERM0001",
        ] {
            assert!(
                TerminalId::new(value).is_none(),
                "{value:?} debe rechazarse"
            );
        }
    }

    #[test]
    fn terminal_id_trims_only_trailing_spaces_and_keeps_case() {
        assert_eq!(TerminalId::new("term0001   ").unwrap().as_str(), "term0001");
        assert_eq!(TerminalId::new("TERM  01").unwrap().as_str(), "TERM  01");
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
        assert_eq!(
            store.status(&untouched, MAC_INBOUND_SLOT),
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

    #[test]
    fn an_open_sequence_in_one_terminal_does_not_unblock_another() {
        let mut store = KeyStore::new();
        check(
            KeyCode::ChangeRequest,
            &mac_slot_message_for("TERM0001", CHANGE_REQUEST, false, true),
            &mut store,
        )
        .unwrap();

        assert_eq!(
            check(
                KeyCode::NewKey,
                &mac_slot_message_for("TERM0002", NEW_KEY, true, true),
                &mut store
            ),
            Err(KeyManagementError::Sequence)
        );
        // La fase abierta de la terminal A permanece intacta.
        for slot in [MAC_OUTBOUND_SLOT, MAC_INBOUND_SLOT] {
            assert_eq!(
                store.status(&terminal("TERM0001"), slot),
                KeyRotationStatus::ChangeRequested
            );
            assert_eq!(
                store.status(&terminal("TERM0002"), slot),
                KeyRotationStatus::Rejected
            );
        }
    }

    #[test]
    fn repetition_stays_idempotent_within_its_terminal() {
        let mut store = KeyStore::new();
        complete_mac_rotation_for(&mut store, "TERM0001");

        check(
            KeyCode::KeyRepetition,
            &mac_slot_message_for("TERM0001", KEY_REPETITION, true, true),
            &mut store,
        )
        .unwrap();

        assert_eq!(
            store.mac_generation(&terminal("TERM0001"), MAC_OUTBOUND_SLOT),
            1
        );
        assert_eq!(
            store.mac_generation(&terminal("TERM0001"), MAC_INBOUND_SLOT),
            1
        );
        // La repetición de A no toca el estado de B.
        assert_eq!(
            store.mac_generation(&terminal("TERM0002"), MAC_OUTBOUND_SLOT),
            0
        );
        assert_eq!(
            store.mac_generation(&terminal("TERM0002"), MAC_INBOUND_SLOT),
            0
        );
        assert_eq!(
            store.status(&terminal("TERM0002"), MAC_OUTBOUND_SLOT),
            KeyRotationStatus::Idle
        );
        assert_eq!(
            store.status(&terminal("TERM0002"), MAC_INBOUND_SLOT),
            KeyRotationStatus::Idle
        );
    }

    #[test]
    fn every_key_code_round_trips_through_its_wire_value() {
        for &code in KeyCode::ALL {
            assert_eq!(KeyCode::from_code(code.as_str()), Some(code));
        }
        assert_eq!(KeyCode::from_code("001"), None);
        assert_eq!(KeyCode::from_code("999"), None);
    }

    #[test]
    fn key_code_wire_values_match_the_protocol() {
        assert_eq!(KeyCode::ChangeRequest.as_str(), "161");
        assert_eq!(KeyCode::NewKey.as_str(), "162");
        assert_eq!(KeyCode::KeyRepetition.as_str(), "163");
        assert_eq!(KeyCode::KeyVerification.as_str(), "164");
    }

    fn fill_terminals(store: &mut KeyStore, count: usize) {
        for i in 0..count {
            let id = format!("TERM{:04}", i);
            let terminal = TerminalId::new(&id).unwrap();
            store.terminal_mut(&terminal);
        }
    }

    fn change_request_for(terminal_id: &str) -> Message {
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
                &mut store
            ),
            Err(KeyManagementError::StoreFull)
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
                &mut store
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
                &mut store
            ),
            Err(KeyManagementError::StoreFull)
        );
    }

    #[test]
    fn missing_p53_is_reported_before_store_full() {
        let mut store = KeyStore::new();
        fill_terminals(&mut store, MAX_TERMINALS);

        let mut request = Message::new("0800").unwrap();
        request.set_field(41, "TERM1024").unwrap();
        request.set_field(70, CHANGE_REQUEST).unwrap();
        request.set_field(123, "CSM(SIM/OK)").unwrap();

        // La terminal es nueva y el almacén está lleno, pero falta P-53: el
        // contrato de campos debe fallar primero.
        assert_eq!(
            check(KeyCode::ChangeRequest, &request, &mut store),
            Err(KeyManagementError::MissingField(53))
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
