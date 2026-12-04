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
//! El estado vive en el switch, no en la conexión: cualquier cliente que use
//! la misma ranura ve la misma secuencia. Es una simplificación del flujo
//! maestro-esclavo, suficiente para el simulador.

use std::collections::BTreeMap;

use crate::Message;

/// Solicitud de cambio de llave.
pub(crate) const CHANGE_REQUEST: &str = "161";
/// Envío de la llave nueva.
pub(crate) const NEW_KEY: &str = "162";
/// Repetición de la llave.
pub(crate) const KEY_REPETITION: &str = "163";
/// Verificación de la llave.
pub(crate) const KEY_VERIFICATION: &str = "164";

const KNOWN: &[&str] = &[CHANGE_REQUEST, NEW_KEY, KEY_REPETITION, KEY_VERIFICATION];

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

/// Estado administrativo del switch para el cambio de llaves.
///
/// No expone las ranuras: el llamador sólo lo crea y lo pasa a
/// [`authorize_with_state`](crate::switch::authorize_with_state).
#[derive(Debug, Default)]
pub struct KeyStore {
    slots: BTreeMap<String, KeyRotationStatus>,
    /// Generación de llave MAC por ranura. Es sólo un contador: el material
    /// criptográfico y su selección viven en el switch y en el HSM.
    mac_generations: BTreeMap<String, u8>,
    /// Última ranura MAC cuya rotación terminó. Sirve de llave activa para los
    /// mensajes que no traen P-53.
    active_mac_slot: Option<String>,
}

impl KeyStore {
    /// Crea un estado vacío: todas las ranuras están inactivas.
    pub fn new() -> Self {
        Self::default()
    }

    fn status(&self, slot: &str) -> KeyRotationStatus {
        self.slots
            .get(slot)
            .copied()
            .unwrap_or(KeyRotationStatus::Idle)
    }

    fn set_status(&mut self, slot: &str, status: KeyRotationStatus) {
        self.slots.insert(slot.to_string(), status);
    }

    /// Generación MAC activa de una ranura concreta (0 si nunca rotó).
    pub(crate) fn mac_generation(&self, slot: &str) -> u8 {
        self.mac_generations.get(slot).copied().unwrap_or(0)
    }

    /// Generación MAC de la última ranura que completó una rotación.
    pub(crate) fn active_mac_generation(&self) -> u8 {
        self.active_mac_slot
            .as_deref()
            .map(|slot| self.mac_generation(slot))
            .unwrap_or(0)
    }

    /// Registra que una ranura MAC completó una rotación.
    ///
    /// Las ranuras PIN (`00xx`) no cambian la llave MAC. La generación es
    /// monótona; el switch decide a qué llave de prueba corresponde.
    fn complete_mac_rotation(&mut self, slot: &str) {
        if !is_mac_slot(slot) {
            return;
        }

        let generation = self.mac_generations.entry(slot.to_string()).or_insert(0);
        *generation = generation.saturating_add(1);
        self.active_mac_slot = Some(slot.to_string());
    }
}

/// ¿La ranura P-53 es de tipo MAC (`01xx`)?
pub(crate) fn is_mac_slot(slot: &str) -> bool {
    slot.get(..2) == Some("01")
}

/// Motivo por el que un mensaje de cambio de llaves no es aceptable.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum KeyManagementError {
    /// Falta un campo condicional para ese código.
    MissingField(u8),
    /// La ranura no está en una fase que permita este mensaje.
    Sequence,
}

/// ¿El código S-70 pertenece al cambio de llaves?
pub(crate) fn is_key_code(code: &str) -> bool {
    KNOWN.contains(&code)
}

/// Valida y avanza la secuencia de cambio de llaves.
///
/// Los campos se comprueban antes de mirar el estado, para que un mensaje
/// incompleto no deje la ranura bloqueada. Un error de secuencia sí marca la
/// ranura como [`KeyRotationStatus::Rejected`], de modo que haga falta un nuevo
/// `161` para reintentar.
pub(crate) fn check(
    code: &str,
    request: &Message,
    store: &mut KeyStore,
) -> Result<(), KeyManagementError> {
    let slot = request
        .field(53)
        .ok_or(KeyManagementError::MissingField(53))?;
    // P-53 es `N Fixed(16)` y la validación semántica ya comprobó sus cuatro
    // primeros caracteres; cortar el prefijo no puede fallar.
    let slot = &slot[..4];

    let result = transition(code, request, store, slot);
    if matches!(result, Err(KeyManagementError::Sequence)) {
        store.set_status(slot, KeyRotationStatus::Rejected);
    }
    result
}

fn transition(
    code: &str,
    request: &Message,
    store: &mut KeyStore,
    slot: &str,
) -> Result<(), KeyManagementError> {
    match code {
        CHANGE_REQUEST => {
            require(request, 123)?;
            store.set_status(slot, KeyRotationStatus::ChangeRequested);
        }
        NEW_KEY => {
            require(request, 120)?;
            require(request, 123)?;
            ensure_status(store, slot, &[KeyRotationStatus::ChangeRequested])?;
            store.set_status(slot, KeyRotationStatus::NewKeyReceived);
        }
        KEY_REPETITION => {
            require(request, 120)?;
            require(request, 123)?;
            ensure_status(
                store,
                slot,
                &[
                    KeyRotationStatus::NewKeyReceived,
                    KeyRotationStatus::Completed,
                ],
            )?;
            // Repetir una llave ya confirmada no reabre la rotación: si la
            // ranura estaba Completed, se queda Completed.
            if store.status(slot) != KeyRotationStatus::Completed {
                store.set_status(slot, KeyRotationStatus::NewKeyReceived);
            }
        }
        KEY_VERIFICATION => {
            require(request, 120)?;
            ensure_status(
                store,
                slot,
                &[
                    KeyRotationStatus::NewKeyReceived,
                    KeyRotationStatus::Completed,
                ],
            )?;
            let was_completed = store.status(slot) == KeyRotationStatus::Completed;
            store.set_status(slot, KeyRotationStatus::Completed);
            // Sólo la transición NewKeyReceived -> Completed instala la llave.
            // Un 164 repetido sobre una ranura ya completada no vuelve a rotar.
            if !was_completed {
                store.complete_mac_rotation(slot);
            }
        }
        _ => unreachable!("is_key_code debe filtrar {code}"),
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

fn ensure_status(
    store: &KeyStore,
    slot: &str,
    allowed: &[KeyRotationStatus],
) -> Result<(), KeyManagementError> {
    if allowed.contains(&store.status(slot)) {
        Ok(())
    } else {
        Err(KeyManagementError::Sequence)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(code: &str, p53: &str, with_120: bool, with_123: bool) -> Message {
        let mut request = Message::new("0800").unwrap();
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

    fn slot_message(code: &str, with_120: bool, with_123: bool) -> Message {
        message(code, "0001000000000000", with_120, with_123)
    }

    fn mac_slot_message(code: &str, with_120: bool, with_123: bool) -> Message {
        message(code, "0103000000000000", with_120, with_123)
    }

    fn complete_mac_rotation(store: &mut KeyStore) {
        check(
            CHANGE_REQUEST,
            &mac_slot_message(CHANGE_REQUEST, false, true),
            store,
        )
        .unwrap();
        check(NEW_KEY, &mac_slot_message(NEW_KEY, true, true), store).unwrap();
        check(
            KEY_VERIFICATION,
            &mac_slot_message(KEY_VERIFICATION, true, false),
            store,
        )
        .unwrap();
    }

    fn status(store: &KeyStore) -> KeyRotationStatus {
        store.status("0001")
    }

    fn mac_status(store: &KeyStore) -> KeyRotationStatus {
        store.status("0103")
    }

    #[test]
    fn change_request_needs_p53_and_s123() {
        let mut store = KeyStore::new();
        let request = slot_message(CHANGE_REQUEST, false, true);

        assert_eq!(check(CHANGE_REQUEST, &request, &mut store), Ok(()));
        assert_eq!(status(&store), KeyRotationStatus::ChangeRequested);
    }

    #[test]
    fn change_request_without_p53_fails() {
        let mut store = KeyStore::new();
        let mut request = Message::new("0800").unwrap();
        request.set_field(70, CHANGE_REQUEST).unwrap();
        request.set_field(123, "CSM(SIM/OK)").unwrap();

        assert_eq!(
            check(CHANGE_REQUEST, &request, &mut store),
            Err(KeyManagementError::MissingField(53))
        );
    }

    #[test]
    fn change_request_without_s123_fails() {
        let mut store = KeyStore::new();
        let request = slot_message(CHANGE_REQUEST, false, false);

        assert_eq!(
            check(CHANGE_REQUEST, &request, &mut store),
            Err(KeyManagementError::MissingField(123))
        );
        assert_eq!(status(&store), KeyRotationStatus::Idle);
    }

    #[test]
    fn new_key_requires_a_previous_change_request() {
        let mut store = KeyStore::new();
        let request = slot_message(NEW_KEY, true, true);

        assert_eq!(
            check(NEW_KEY, &request, &mut store),
            Err(KeyManagementError::Sequence)
        );
        assert_eq!(status(&store), KeyRotationStatus::Rejected);
    }

    #[test]
    fn new_key_advances_the_sequence() {
        let mut store = KeyStore::new();

        assert_eq!(
            check(
                CHANGE_REQUEST,
                &slot_message(CHANGE_REQUEST, false, true),
                &mut store
            ),
            Ok(())
        );
        assert_eq!(
            check(NEW_KEY, &slot_message(NEW_KEY, true, true), &mut store),
            Ok(())
        );
        assert_eq!(status(&store), KeyRotationStatus::NewKeyReceived);
    }

    #[test]
    fn repetition_and_verification_complete_the_sequence() {
        let mut store = KeyStore::new();

        check(
            CHANGE_REQUEST,
            &slot_message(CHANGE_REQUEST, false, true),
            &mut store,
        )
        .unwrap();
        check(NEW_KEY, &slot_message(NEW_KEY, true, true), &mut store).unwrap();
        check(
            KEY_REPETITION,
            &slot_message(KEY_REPETITION, true, true),
            &mut store,
        )
        .unwrap();
        check(
            KEY_VERIFICATION,
            &slot_message(KEY_VERIFICATION, true, false),
            &mut store,
        )
        .unwrap();

        assert_eq!(status(&store), KeyRotationStatus::Completed);
    }

    #[test]
    fn completed_mac_rotation_advances_the_generation() {
        let mut store = KeyStore::new();
        assert_eq!(store.mac_generation("0103"), 0);
        assert_eq!(store.active_mac_generation(), 0);

        complete_mac_rotation(&mut store);

        assert_eq!(mac_status(&store), KeyRotationStatus::Completed);
        assert_eq!(store.mac_generation("0103"), 1);
        assert_eq!(store.active_mac_generation(), 1);
    }

    #[test]
    fn pin_rotation_does_not_change_the_mac_generation() {
        let mut store = KeyStore::new();
        check(
            CHANGE_REQUEST,
            &slot_message(CHANGE_REQUEST, false, true),
            &mut store,
        )
        .unwrap();
        check(NEW_KEY, &slot_message(NEW_KEY, true, true), &mut store).unwrap();
        check(
            KEY_VERIFICATION,
            &slot_message(KEY_VERIFICATION, true, false),
            &mut store,
        )
        .unwrap();

        assert_eq!(store.mac_generation("0001"), 0);
        assert_eq!(store.active_mac_generation(), 0);
    }

    #[test]
    fn repeated_verification_does_not_advance_the_generation_again() {
        let mut store = KeyStore::new();
        complete_mac_rotation(&mut store);

        check(
            KEY_VERIFICATION,
            &mac_slot_message(KEY_VERIFICATION, true, false),
            &mut store,
        )
        .unwrap();

        assert_eq!(store.mac_generation("0103"), 1);
    }

    #[test]
    fn repetition_after_completion_keeps_the_slot_completed() {
        let mut store = KeyStore::new();
        complete_mac_rotation(&mut store);

        check(
            KEY_REPETITION,
            &mac_slot_message(KEY_REPETITION, true, true),
            &mut store,
        )
        .unwrap();

        assert_eq!(mac_status(&store), KeyRotationStatus::Completed);
        assert_eq!(store.mac_generation("0103"), 1);
    }

    #[test]
    fn verification_before_a_key_is_received_fails() {
        let mut store = KeyStore::new();
        let request = slot_message(KEY_VERIFICATION, true, false);

        assert_eq!(
            check(KEY_VERIFICATION, &request, &mut store),
            Err(KeyManagementError::Sequence)
        );
    }

    #[test]
    fn verification_needs_s120_but_not_s123() {
        let mut store = KeyStore::new();
        check(
            CHANGE_REQUEST,
            &slot_message(CHANGE_REQUEST, false, true),
            &mut store,
        )
        .unwrap();
        check(NEW_KEY, &slot_message(NEW_KEY, true, true), &mut store).unwrap();

        assert_eq!(
            check(
                KEY_VERIFICATION,
                &slot_message(KEY_VERIFICATION, false, false),
                &mut store
            ),
            Err(KeyManagementError::MissingField(120))
        );
        assert_eq!(
            check(
                KEY_VERIFICATION,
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
            CHANGE_REQUEST,
            &slot_message(CHANGE_REQUEST, false, true),
            &mut store,
        )
        .unwrap();

        let other = message(NEW_KEY, "0101000000000000", true, true);
        assert_eq!(
            check(NEW_KEY, &other, &mut store),
            Err(KeyManagementError::Sequence)
        );
        assert_eq!(status(&store), KeyRotationStatus::ChangeRequested);
    }

    #[test]
    fn rejected_slot_can_start_again() {
        let mut store = KeyStore::new();

        check(NEW_KEY, &slot_message(NEW_KEY, true, true), &mut store).unwrap_err();
        assert_eq!(status(&store), KeyRotationStatus::Rejected);
        assert_eq!(
            check(
                CHANGE_REQUEST,
                &slot_message(CHANGE_REQUEST, false, true),
                &mut store
            ),
            Ok(())
        );
        assert_eq!(status(&store), KeyRotationStatus::ChangeRequested);
    }

    #[test]
    fn every_key_code_is_known() {
        for code in KNOWN {
            assert!(is_key_code(code));
        }
        assert!(!is_key_code("001"));
        assert!(!is_key_code("999"));
    }
}
