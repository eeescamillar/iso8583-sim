//! Selección de la llave MAC activa.
//!
//! `KeyStore` sólo guarda generaciones administrativas; este módulo traduce
//! esas generaciones a llaves de prueba. El HSM sigue sin conocer ISO 8583 y
//! `KeyStore` sigue sin conocer material criptográfico.

use crate::Message;
use crate::security::{SimulatedHsm, TestKey, TestKeyStore};

use super::KeyStore;
use super::administrative::key_management::{TerminalId, is_mac_slot};

/// Llave MAC que corresponde a una petición.
///
/// El estado se consulta en la partición del terminal que identifica P-41. Si
/// la petición trae P-53 de tipo MAC (`01xx`), manda la generación exacta de
/// esa ranura dentro de ese terminal. En cualquier otro caso se usa la última
/// ranura MAC que completó una rotación en el mismo terminal.
///
/// Una petición sin P-41 no tiene partición: se queda en la generación 0. Hoy
/// eso sólo afecta a mensajes que no llegan a verificar MAC, porque las compras
/// y la administración de llaves exigen P-41.
pub(crate) fn key_for_request(store: &KeyStore, request: &Message) -> TestKey {
    let generation = match TerminalId::from_message(request) {
        Some(terminal) => match key_slot(request) {
            Some(slot) if is_mac_slot(slot) => store.mac_generation(&terminal, slot),
            _ => store.active_mac_generation(&terminal),
        },
        None => 0,
    };

    key_for_generation(generation)
}

/// HSM configurado con la llave que corresponde a la petición.
pub(crate) fn hsm_for_request(store: &KeyStore, request: &Message) -> SimulatedHsm {
    hsm_for_key(key_for_request(store, request))
}

/// HSM configurado con una llave ya elegida.
pub(crate) fn hsm_for_key(key: TestKey) -> SimulatedHsm {
    SimulatedHsm::new(TestKeyStore::new(key))
}

/// Traduce una generación administrativa a una llave de prueba.
///
/// De momento sólo hay dos llaves: la inicial y la posterior a una rotación.
/// Las generaciones superiores se quedan en la segunda, porque el simulador no
/// modela una cadena de llaves.
pub(crate) fn key_for_generation(generation: u8) -> TestKey {
    if generation == 0 {
        TestKey::synthetic()
    } else {
        TestKey::synthetic_rotated()
    }
}

fn key_slot(request: &Message) -> Option<&str> {
    request.field(53).and_then(|value| value.get(..4))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::switch::administrative::key_management::{
        CHANGE_REQUEST, KEY_VERIFICATION, KeyStore, NEW_KEY, check,
    };

    fn message(code: &str, with_120: bool, with_123: bool) -> Message {
        message_for("TERM0001", code, with_120, with_123)
    }

    fn message_for(terminal: &str, code: &str, with_120: bool, with_123: bool) -> Message {
        message_for_slot(terminal, "0103", code, with_120, with_123)
    }

    fn message_for_slot(
        terminal: &str,
        slot: &str,
        code: &str,
        with_120: bool,
        with_123: bool,
    ) -> Message {
        let mut request = Message::new("0800").unwrap();
        request.set_field(41, terminal).unwrap();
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

    fn rotate_mac(store: &mut KeyStore) {
        check(CHANGE_REQUEST, &message(CHANGE_REQUEST, false, true), store).unwrap();
        check(NEW_KEY, &message(NEW_KEY, true, true), store).unwrap();
        check(
            KEY_VERIFICATION,
            &message(KEY_VERIFICATION, true, false),
            store,
        )
        .unwrap();
    }

    fn rotate_mac_for(store: &mut KeyStore, terminal: &str) {
        rotate_mac_for_slot(store, terminal, "0103");
    }

    fn rotate_mac_for_slot(store: &mut KeyStore, terminal: &str, slot: &str) {
        check(
            CHANGE_REQUEST,
            &message_for_slot(terminal, slot, CHANGE_REQUEST, false, true),
            store,
        )
        .unwrap();
        check(
            NEW_KEY,
            &message_for_slot(terminal, slot, NEW_KEY, true, true),
            store,
        )
        .unwrap();
        check(
            KEY_VERIFICATION,
            &message_for_slot(terminal, slot, KEY_VERIFICATION, true, false),
            store,
        )
        .unwrap();
    }

    #[test]
    fn generation_zero_uses_the_initial_key() {
        assert_eq!(key_for_generation(0), TestKey::synthetic());
        assert_eq!(key_for_generation(1), TestKey::synthetic_rotated());
        assert_eq!(
            key_for_generation(u8::MAX),
            TestKey::synthetic_rotated(),
            "el simulador sólo modela dos llaves"
        );
    }

    #[test]
    fn completed_mac_rotation_changes_the_key_for_that_slot() {
        let mut store = KeyStore::new();
        assert_eq!(
            key_for_request(&store, &message("161", false, true)),
            TestKey::synthetic()
        );

        rotate_mac(&mut store);

        assert_eq!(
            key_for_request(&store, &message("161", false, true)),
            TestKey::synthetic_rotated()
        );
    }

    #[test]
    fn rotating_both_directions_changes_both_keys() {
        let mut store = KeyStore::new();
        rotate_mac(&mut store);

        // `0103` es el alias compuesto: instala la llave nueva en las dos
        // direcciones, no en una tercera ranura.
        for slot in ["0101", "0102"] {
            let request = message_for_slot("TERM0001", slot, "161", false, true);
            assert_eq!(
                key_for_request(&store, &request),
                TestKey::synthetic_rotated(),
                "ranura {slot}"
            );
        }
    }

    #[test]
    fn rotating_one_direction_keeps_the_other_initial() {
        let mut store = KeyStore::new();
        rotate_mac_for_slot(&mut store, "TERM0001", "0101");

        assert_eq!(
            key_for_request(
                &store,
                &message_for_slot("TERM0001", "0101", "161", false, true)
            ),
            TestKey::synthetic_rotated()
        );
        assert_eq!(
            key_for_request(
                &store,
                &message_for_slot("TERM0001", "0102", "161", false, true)
            ),
            TestKey::synthetic()
        );
    }

    #[test]
    fn requests_without_p53_use_the_active_rotated_key() {
        let mut store = KeyStore::new();
        rotate_mac(&mut store);

        let mut purchase = Message::new("0200").unwrap();
        purchase.set_field(3, "000000").unwrap();
        purchase.set_field(4, "000000010000").unwrap();
        purchase.set_field(41, "TERM0001").unwrap();

        assert_eq!(
            key_for_request(&store, &purchase),
            TestKey::synthetic_rotated()
        );
    }

    #[test]
    fn rotating_one_terminal_does_not_change_another_terminals_key() {
        let mut store = KeyStore::new();
        rotate_mac_for(&mut store, "TERM0001");

        // La misma ranura 0103, pero consultada para la terminal B, sigue en la
        // llave inicial: la generación no se hereda entre particiones.
        assert_eq!(
            key_for_request(&store, &message_for("TERM0001", "161", false, true)),
            TestKey::synthetic_rotated()
        );
        assert_eq!(
            key_for_request(&store, &message_for("TERM0002", "161", false, true)),
            TestKey::synthetic()
        );
    }

    #[test]
    fn a_terminal_without_p41_stays_in_the_initial_generation() {
        let mut store = KeyStore::new();
        rotate_mac(&mut store);

        let mut purchase = Message::new("0200").unwrap();
        purchase.set_field(3, "000000").unwrap();
        purchase.set_field(4, "000000010000").unwrap();

        assert_eq!(key_for_request(&store, &purchase), TestKey::synthetic());
    }
}
