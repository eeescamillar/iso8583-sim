//! Selección de las llaves MAC activas.
//!
//! `KeyStore` sólo guarda generaciones administrativas; este módulo traduce
//! esas generaciones a llaves de prueba. El HSM sigue sin conocer ISO 8583 y
//! `KeyStore` sigue sin conocer material criptográfico.
//!
//! La dirección se interpreta desde el terminal identificado por P-41:
//!
//! - `0101` (outbound): el POS firma peticiones y el switch las verifica.
//! - `0102` (inbound): el switch firma respuestas y el POS las verifica.
//! - `0103` es un alias administrativo compuesto de ambas; no elige llave.

use crate::Message;
use crate::security::{SimulatedHsm, TestKey, TestKeyStore};

use super::KeyStore;
use super::administrative::key_management::{
    KeyCode, MAC_INBOUND_SLOT, MAC_OUTBOUND_SLOT, TerminalId,
};

/// Par de llaves MAC que corresponden a una petición.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct MacKeys {
    /// Llave con la que el switch verifica la petición entrante.
    pub(crate) request: TestKey,
    /// Llave con la que el switch firma la respuesta.
    pub(crate) response: TestKey,
}

/// Elige el par de llaves MAC de una petición.
///
/// Las peticiones se verifican con la generación outbound del terminal y las
/// respuestas se firman con la generación inbound. P-53 no aporta generación:
/// sólo decide, en la administración de llaves, qué dirección se está rotando.
/// Una petición `0200` ignora P-53 para elegir llave.
///
/// Si P-41 no identifica un terminal, no hay partición y se devuelve la
/// generación 0. Los mensajes que dependen de la identidad (compras y
/// `161`–`164`) la validan antes de llegar aquí; el resto no verifica MAC, así
/// que ese valor no autentica nada.
pub(crate) fn keys_for_request(store: &KeyStore, request: &Message) -> MacKeys {
    let terminal = TerminalId::from_message(request);
    let generation = |slot: &str| match &terminal {
        Some(terminal) => store.mac_generation(terminal, slot),
        None => 0,
    };

    let outbound = generation(MAC_OUTBOUND_SLOT);
    let inbound = generation(MAC_INBOUND_SLOT);

    // El terminal firma sus peticiones con la dirección outbound. La excepción
    // es el paso administrativo que rota precisamente la dirección inbound: el
    // terminal demuestra que conoce la llave de esa dirección.
    let request_generation = if targets_inbound(request) {
        inbound
    } else {
        outbound
    };

    // El switch responde con la dirección inbound. El `164` que cierra la
    // rotación outbound usa esa misma llave vieja para que el POS compruebe que
    // el switch todavía tenía la llave que se está reemplazando.
    let response_generation = if closes_outbound_rotation(request) {
        outbound
    } else {
        inbound
    };

    MacKeys {
        request: key_for_generation(request_generation),
        response: key_for_generation(response_generation),
    }
}

/// HSM configurado con la llave que verifica la petición.
pub(crate) fn hsm_for_request(store: &KeyStore, request: &Message) -> SimulatedHsm {
    hsm_for_key(keys_for_request(store, request).request)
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

fn key_code(request: &Message) -> Option<KeyCode> {
    request.field(70).and_then(KeyCode::from_code)
}

fn is_key_administration(request: &Message) -> bool {
    request.mti() == "0800" && key_code(request).is_some()
}

fn targets_inbound(request: &Message) -> bool {
    is_key_administration(request) && key_slot(request) == Some(MAC_INBOUND_SLOT)
}

fn closes_outbound_rotation(request: &Message) -> bool {
    request.mti() == "0800"
        && key_code(request) == Some(KeyCode::KeyVerification)
        && key_slot(request) == Some(MAC_OUTBOUND_SLOT)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::switch::administrative::key_management::{
        CHANGE_REQUEST, KEY_VERIFICATION, KeyCode, KeyStore, NEW_KEY, check,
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

    fn purchase(terminal: &str, p53: Option<&str>) -> Message {
        let mut request = Message::new("0200").unwrap();
        request.set_field(3, "000000").unwrap();
        request.set_field(4, "000000010000").unwrap();
        request.set_field(41, terminal).unwrap();
        if let Some(value) = p53 {
            request.set_field(53, value).unwrap();
        }
        request
    }

    fn rotate_mac(store: &mut KeyStore) {
        rotate_mac_for(store, "TERM0001");
    }

    fn rotate_mac_for(store: &mut KeyStore, terminal: &str) {
        rotate_mac_for_slot(store, terminal, "0103");
    }

    fn rotate_mac_for_slot(store: &mut KeyStore, terminal: &str, slot: &str) {
        check(
            KeyCode::ChangeRequest,
            &message_for_slot(terminal, slot, CHANGE_REQUEST, false, true),
            store,
        )
        .unwrap();
        check(
            KeyCode::NewKey,
            &message_for_slot(terminal, slot, NEW_KEY, true, true),
            store,
        )
        .unwrap();
        check(
            KeyCode::KeyVerification,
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
    fn completed_mac_rotation_advances_both_directions() {
        let mut store = KeyStore::new();
        assert_eq!(
            keys_for_request(&store, &message("161", false, true)).request,
            TestKey::synthetic()
        );

        rotate_mac(&mut store);

        // `0103` es el alias compuesto: instala la llave nueva en las dos
        // direcciones, no en una tercera ranura.
        for slot in [MAC_OUTBOUND_SLOT, MAC_INBOUND_SLOT] {
            let request = message_for_slot("TERM0001", slot, "161", false, true);
            assert_eq!(
                keys_for_request(&store, &request).request,
                TestKey::synthetic_rotated(),
                "ranura {slot}"
            );
        }
    }

    #[test]
    fn rotating_one_direction_keeps_the_other_initial() {
        let mut store = KeyStore::new();
        rotate_mac_for_slot(&mut store, "TERM0001", MAC_OUTBOUND_SLOT);

        assert_eq!(
            keys_for_request(
                &store,
                &message_for_slot("TERM0001", MAC_OUTBOUND_SLOT, "161", false, true)
            )
            .request,
            TestKey::synthetic_rotated()
        );
        assert_eq!(
            keys_for_request(
                &store,
                &message_for_slot("TERM0001", MAC_INBOUND_SLOT, "161", false, true)
            )
            .request,
            TestKey::synthetic()
        );
    }

    #[test]
    fn purchases_use_outbound_to_verify_and_inbound_to_sign() {
        let mut store = KeyStore::new();
        rotate_mac_for_slot(&mut store, "TERM0001", MAC_OUTBOUND_SLOT);

        let keys = keys_for_request(&store, &purchase("TERM0001", None));
        assert_eq!(keys.request, TestKey::synthetic_rotated());
        assert_eq!(
            keys.response,
            TestKey::synthetic(),
            "la dirección inbound todavía no rotó"
        );

        rotate_mac_for_slot(&mut store, "TERM0001", MAC_INBOUND_SLOT);

        let keys = keys_for_request(&store, &purchase("TERM0001", None));
        assert_eq!(keys.request, TestKey::synthetic_rotated());
        assert_eq!(keys.response, TestKey::synthetic_rotated());
    }

    #[test]
    fn p53_does_not_select_the_request_key_of_a_purchase() {
        let mut store = KeyStore::new();
        rotate_mac(&mut store);

        // Tras rotar 0103, una compra que declare P-53 = 0101 sigue usando la
        // generación outbound del terminal, no una llave elegida por el campo.
        let keys = keys_for_request(&store, &purchase("TERM0001", Some("0101000000000000")));
        assert_eq!(keys.request, TestKey::synthetic_rotated());
    }

    #[test]
    fn closing_the_outbound_rotation_signs_with_the_outbound_key() {
        let mut store = KeyStore::new();
        rotate_mac_for_slot(&mut store, "TERM0001", MAC_OUTBOUND_SLOT);

        let keys = keys_for_request(
            &store,
            &message_for_slot("TERM0001", MAC_OUTBOUND_SLOT, "164", true, false),
        );
        assert_eq!(keys.request, TestKey::synthetic_rotated());
        assert_eq!(keys.response, TestKey::synthetic_rotated());
    }

    #[test]
    fn inbound_administration_uses_the_inbound_key() {
        let mut store = KeyStore::new();
        rotate_mac_for_slot(&mut store, "TERM0001", MAC_INBOUND_SLOT);

        let keys = keys_for_request(
            &store,
            &message_for_slot("TERM0001", MAC_INBOUND_SLOT, "161", false, true),
        );
        assert_eq!(keys.request, TestKey::synthetic_rotated());
        assert_eq!(keys.response, TestKey::synthetic_rotated());

        // La dirección outbound no se vio afectada.
        assert_eq!(
            keys_for_request(&store, &purchase("TERM0001", None)).request,
            TestKey::synthetic()
        );
    }

    #[test]
    fn composite_administration_uses_outbound_to_verify_and_inbound_to_sign() {
        let mut store = KeyStore::new();
        rotate_mac_for_slot(&mut store, "TERM0001", MAC_OUTBOUND_SLOT);

        let keys = keys_for_request(
            &store,
            &message_for_slot("TERM0001", "0103", "161", false, true),
        );
        assert_eq!(keys.request, TestKey::synthetic_rotated());
        assert_eq!(keys.response, TestKey::synthetic());
    }

    #[test]
    fn rotating_one_terminal_does_not_change_another_terminals_key() {
        let mut store = KeyStore::new();
        rotate_mac_for(&mut store, "TERM0001");

        // La misma ranura 0103, pero consultada para la terminal B, sigue en la
        // llave inicial: la generación no se hereda entre particiones.
        assert_eq!(
            keys_for_request(&store, &message_for("TERM0001", "161", false, true)).request,
            TestKey::synthetic_rotated()
        );
        assert_eq!(
            keys_for_request(&store, &message_for("TERM0002", "161", false, true)).request,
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

        assert_eq!(
            keys_for_request(&store, &purchase).request,
            TestKey::synthetic()
        );
    }
}
