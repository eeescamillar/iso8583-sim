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

    /// Reconstruye el estado desde filas serializadas.
    ///
    /// Devuelve `None` si un terminal o una ranura no son válidos, hay una fila
    /// duplicada o una generación MAC no pertenece a una ranura direccional
    /// (`0101`/`0102`).
    pub(crate) fn from_snapshots(
        snapshots: impl IntoIterator<Item = SlotSnapshot>,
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

    let result = transition(code, request, store, &terminal, &slots);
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
    slots: &[&str],
) -> Result<(), KeyManagementError> {
    match code {
        KeyCode::ChangeRequest => {
            require(request, 123)?;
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
            store.set_statuses(terminal, slots, KeyRotationStatus::Completed);
            // Sólo la transición NewKeyReceived -> Completed instala la llave.
            // Un 164 repetido sobre una ranura ya completada no vuelve a rotar.
            if !was_completed {
                store.complete_mac_rotation(terminal, slots);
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
