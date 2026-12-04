//! Selección de la llave MAC activa.
//!
//! `KeyStore` sólo guarda generaciones administrativas; este módulo traduce
//! esas generaciones a llaves de prueba. El HSM sigue sin conocer ISO 8583 y
//! `KeyStore` sigue sin conocer material criptográfico.

use crate::Message;
use crate::security::{SimulatedHsm, TestKey, TestKeyStore};

use super::KeyStore;
use super::administrative::key_management::is_mac_slot;

/// Llave MAC que corresponde a una petición.
///
/// Si la petición trae P-53 de tipo MAC (`01xx`), manda la generación exacta de
/// esa ranura. En cualquier otro caso se usa la última ranura MAC que completó
/// una rotación, que es la llave activa para el tráfico sin P-53.
pub(crate) fn key_for_request(store: &KeyStore, request: &Message) -> TestKey {
    let generation = match key_slot(request) {
        Some(slot) if is_mac_slot(slot) => store.mac_generation(slot),
        _ => store.active_mac_generation(),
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
    fn another_mac_slot_keeps_the_initial_key() {
        let mut store = KeyStore::new();
        rotate_mac(&mut store);

        let mut other = Message::new("0800").unwrap();
        other.set_field(70, "161").unwrap();
        other.set_field(53, "0101000000000000").unwrap();
        other.set_field(123, "CSM(SIM/OK)").unwrap();

        assert_eq!(key_for_request(&store, &other), TestKey::synthetic());
    }

    #[test]
    fn requests_without_p53_use_the_active_rotated_key() {
        let mut store = KeyStore::new();
        rotate_mac(&mut store);

        let mut purchase = Message::new("0200").unwrap();
        purchase.set_field(3, "000000").unwrap();
        purchase.set_field(4, "000000010000").unwrap();

        assert_eq!(
            key_for_request(&store, &purchase),
            TestKey::synthetic_rotated()
        );
    }
}
