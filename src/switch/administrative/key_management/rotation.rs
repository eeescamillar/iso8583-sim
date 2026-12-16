//! Códigos, estados y transiciones de la secuencia de cambio de llaves (S-70 161–164).

use crate::Message;

use super::store::{KeyStore, MAX_TERMINALS};
use super::terminal::TerminalId;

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
/// Ranura MAC outbound (`0101`).
pub(crate) const MAC_OUTBOUND_SLOT: &str = "0101";
/// Ranura MAC inbound (`0102`).
pub(crate) const MAC_INBOUND_SLOT: &str = "0102";
/// Alias compuesto de ambas direcciones (`0103`).
pub(crate) const MAC_BOTH_SLOT: &str = "0103";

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
                std::collections::BTreeMap::new()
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

/// Expande el alias compuesto `0103` a las dos direcciones MAC; cualquier otra
/// ranura se devuelve como un solo elemento.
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

#[cfg(test)]
const DEFAULT_TERMINAL: &str = "TERM0001";

#[cfg(test)]
pub(crate) fn terminal(id: &str) -> TerminalId {
    TerminalId::new(id).unwrap()
}

#[cfg(test)]
pub(crate) fn terminal_message(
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

#[cfg(test)]
pub(crate) fn message(code: &str, p53: &str, with_120: bool, with_123: bool) -> Message {
    terminal_message(DEFAULT_TERMINAL, code, p53, with_120, with_123)
}

#[cfg(test)]
pub(crate) fn message_without_terminal(code: &str, with_120: bool, with_123: bool) -> Message {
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

#[cfg(test)]
pub(crate) fn slot_message(code: &str, with_120: bool, with_123: bool) -> Message {
    message(code, "0001000000000000", with_120, with_123)
}

#[cfg(test)]
pub(crate) fn mac_slot_message(code: &str, with_120: bool, with_123: bool) -> Message {
    message(code, "0103000000000000", with_120, with_123)
}

#[cfg(test)]
pub(crate) fn mac_slot_message_for_slot(
    terminal_id: &str,
    slot: &str,
    code: &str,
    with_120: bool,
    with_123: bool,
) -> Message {
    let p53 = format!("{slot}000000000000");
    terminal_message(terminal_id, code, &p53, with_120, with_123)
}

#[cfg(test)]
pub(crate) fn mac_slot_message_for(
    terminal_id: &str,
    code: &str,
    with_120: bool,
    with_123: bool,
) -> Message {
    mac_slot_message_for_slot(terminal_id, MAC_BOTH_SLOT, code, with_120, with_123)
}

#[cfg(test)]
pub(crate) fn complete_mac_rotation_for_slot(store: &mut KeyStore, terminal_id: &str, slot: &str) {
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

#[cfg(test)]
pub(crate) fn complete_mac_rotation_for(store: &mut KeyStore, terminal_id: &str) {
    complete_mac_rotation_for_slot(store, terminal_id, MAC_BOTH_SLOT);
}

#[cfg(test)]
pub(crate) fn complete_mac_rotation(store: &mut KeyStore) {
    complete_mac_rotation_for(store, DEFAULT_TERMINAL);
}

#[cfg(test)]
pub(crate) fn status(store: &KeyStore) -> KeyRotationStatus {
    store.status(&terminal(DEFAULT_TERMINAL), "0001")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{FieldSpec, Kind, Length, Profile};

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
}
