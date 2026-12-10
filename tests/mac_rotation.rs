//! La rotación administrativa cambia la llave MAC activa del switch.
//!
//! Es una prueba de consumidor: usa sólo la API pública (`KeyStore`,
//! `authorize_with_state`, `SimulatedHsm`) y no inspecciona el estado interno.

use iso8583_sim::switch::{KeyStore, authorize_with_state};
use iso8583_sim::{MacField, Message, SimulatedHsm, TestKey, TestKeyStore};

const MAC_SLOT: &str = "0103";

fn hsm(key: TestKey) -> SimulatedHsm {
    SimulatedHsm::new(TestKeyStore::new(key))
}

fn sign_with(key: TestKey, mut message: Message) -> Message {
    let field = MacField::for_message(&message);
    hsm(key).authenticate(&mut message, field).unwrap();
    message
}

fn key_message(code: &str, with_120: bool, with_123: bool) -> Message {
    terminal_key_message("TERM0001", code, with_120, with_123)
}

fn terminal_key_message(terminal: &str, code: &str, with_120: bool, with_123: bool) -> Message {
    terminal_key_message_for_slot(terminal, MAC_SLOT, code, with_120, with_123)
}

fn terminal_key_message_for_slot(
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

fn rotate_slot(store: &mut KeyStore, terminal: &str, slot: &str) {
    for (key_code, with_120, with_123) in [
        ("161", false, true),
        ("162", true, true),
        ("164", true, false),
    ] {
        let request = sign_with(
            TestKey::synthetic(),
            terminal_key_message_for_slot(terminal, slot, key_code, with_120, with_123),
        );
        assert_eq!(
            code(&authorize(store, request)),
            Some("00"),
            "rotación de {slot}: {key_code}"
        );
    }
}

fn purchase(stan: &str) -> Message {
    purchase_for("TERM0001", stan)
}

fn purchase_for(terminal: &str, stan: &str) -> Message {
    let mut request = Message::new("0200").unwrap();
    request.set_field(3, "000000").unwrap();
    request.set_field(4, "000000010000").unwrap();
    request.set_field(7, "0101120000").unwrap();
    request.set_field(11, stan).unwrap();
    request.set_field(41, terminal).unwrap();
    request
}

fn authorize(store: &mut KeyStore, request: Message) -> Message {
    authorize_with_state(&request, store).unwrap()
}

fn code(response: &Message) -> Option<&str> {
    response.field(39)
}

fn verify_with(key: TestKey, response: &Message) -> bool {
    hsm(key).verify(response).unwrap()
}

#[test]
fn initial_key_is_simkey01() {
    let mut store = KeyStore::new();

    let response = authorize(
        &mut store,
        sign_with(TestKey::synthetic(), purchase("000001")),
    );

    assert_eq!(code(&response), Some("00"));
    assert!(verify_with(TestKey::synthetic(), &response));
}

#[test]
fn incomplete_rotation_does_not_change_the_active_key() {
    let mut store = KeyStore::new();

    let request = sign_with(TestKey::synthetic(), key_message("161", false, true));
    assert_eq!(code(&authorize(&mut store, request)), Some("00"));

    let request = sign_with(TestKey::synthetic(), key_message("162", true, true));
    assert_eq!(code(&authorize(&mut store, request)), Some("00"));

    // La rotación está a medias: sigue mandando SIMKEY01.
    let old = authorize(
        &mut store,
        sign_with(TestKey::synthetic(), purchase("000002")),
    );
    assert_eq!(code(&old), Some("00"));

    let new = authorize(
        &mut store,
        sign_with(TestKey::synthetic_rotated(), purchase("000003")),
    );
    assert_eq!(code(&new), Some("30"));
}

#[test]
fn completed_rotation_switches_to_simkey02() {
    let mut store = KeyStore::new();

    let request = sign_with(TestKey::synthetic(), key_message("161", false, true));
    assert_eq!(code(&authorize(&mut store, request)), Some("00"));

    let request = sign_with(TestKey::synthetic(), key_message("162", true, true));
    assert_eq!(code(&authorize(&mut store, request)), Some("00"));

    let request = sign_with(TestKey::synthetic(), key_message("164", true, false));
    let confirmation = authorize(&mut store, request);
    assert_eq!(code(&confirmation), Some("00"));

    // El 164 se autentica y se confirma con la llave vieja.
    assert!(verify_with(TestKey::synthetic(), &confirmation));

    // A partir del siguiente mensaje manda SIMKEY02.
    let old = authorize(
        &mut store,
        sign_with(TestKey::synthetic(), purchase("000004")),
    );
    assert_eq!(code(&old), Some("30"));
    assert!(
        old.field(64).is_none() && old.field(128).is_none(),
        "una petición no autenticada no dispara una respuesta firmada"
    );

    let new = authorize(
        &mut store,
        sign_with(TestKey::synthetic_rotated(), purchase("000005")),
    );
    assert_eq!(code(&new), Some("00"));
    assert!(verify_with(TestKey::synthetic_rotated(), &new));
}

#[test]
fn terminals_rotate_their_keys_independently() {
    let mut store = KeyStore::new();

    // TERM0001 completa la rotación de 0103.
    for (key_code, with_120, with_123) in [
        ("161", false, true),
        ("162", true, true),
        ("164", true, false),
    ] {
        let request = sign_with(
            TestKey::synthetic(),
            terminal_key_message("TERM0001", key_code, with_120, with_123),
        );
        assert_eq!(code(&authorize(&mut store, request)), Some("00"));
    }

    // TERM0001 ya usa SIMKEY02.
    let first = authorize(
        &mut store,
        sign_with(
            TestKey::synthetic_rotated(),
            purchase_for("TERM0001", "000010"),
        ),
    );
    assert_eq!(code(&first), Some("00"));

    // TERM0002 conserva SIMKEY01: la rotación de A no se hereda.
    let inherited = authorize(
        &mut store,
        sign_with(
            TestKey::synthetic_rotated(),
            purchase_for("TERM0002", "000011"),
        ),
    );
    assert_eq!(code(&inherited), Some("30"));

    let untouched = authorize(
        &mut store,
        sign_with(TestKey::synthetic(), purchase_for("TERM0002", "000012")),
    );
    assert_eq!(code(&untouched), Some("00"));

    // Rotar ahora TERM0002 tampoco afecta a la generación ya instalada en A.
    for (code_, with_120, with_123) in [
        ("161", false, true),
        ("162", true, true),
        ("164", true, false),
    ] {
        let request = sign_with(
            TestKey::synthetic(),
            terminal_key_message("TERM0002", code_, with_120, with_123),
        );
        assert_eq!(code(&authorize(&mut store, request)), Some("00"));
    }

    let stale = authorize(
        &mut store,
        sign_with(TestKey::synthetic(), purchase_for("TERM0001", "000013")),
    );
    assert_eq!(code(&stale), Some("30"));

    let still_rotated = authorize(
        &mut store,
        sign_with(
            TestKey::synthetic_rotated(),
            purchase_for("TERM0001", "000014"),
        ),
    );
    assert_eq!(code(&still_rotated), Some("00"));
}

#[test]
fn repetition_after_completion_keeps_the_new_key() {
    let mut store = KeyStore::new();

    let request = sign_with(TestKey::synthetic(), key_message("161", false, true));
    authorize(&mut store, request);
    let request = sign_with(TestKey::synthetic(), key_message("162", true, true));
    authorize(&mut store, request);
    let request = sign_with(TestKey::synthetic(), key_message("164", true, false));
    authorize(&mut store, request);

    // Repetir la llave ya instalada no reabre la rotación ni vuelve a SIMKEY01.
    let request = sign_with(TestKey::synthetic_rotated(), key_message("163", true, true));
    let repetition = authorize(&mut store, request);
    assert_eq!(code(&repetition), Some("00"));
    assert!(verify_with(TestKey::synthetic_rotated(), &repetition));

    let request = sign_with(
        TestKey::synthetic_rotated(),
        key_message("164", true, false),
    );
    assert_eq!(code(&authorize(&mut store, request)), Some("00"));

    let old = authorize(
        &mut store,
        sign_with(TestKey::synthetic(), purchase("000006")),
    );
    assert_eq!(code(&old), Some("30"));

    let new = authorize(
        &mut store,
        sign_with(TestKey::synthetic_rotated(), purchase("000007")),
    );
    assert_eq!(code(&new), Some("00"));
}

#[test]
fn p53_cannot_downgrade_a_purchase_to_the_initial_key() {
    let mut store = KeyStore::new();
    rotate_slot(&mut store, "TERM0001", MAC_SLOT);

    // Sin P-53 la llave vieja ya no autentica.
    let stale = authorize(
        &mut store,
        sign_with(TestKey::synthetic(), purchase("000020")),
    );
    assert_eq!(code(&stale), Some("30"));

    // Declarar P-53 = 0101 tampoco devuelve la generación inicial: la llave
    // sale del estado del terminal, no del campo enviado.
    let mut downgraded = purchase("000021");
    downgraded.set_field(53, "0101000000000000").unwrap();
    let rejected = authorize(&mut store, sign_with(TestKey::synthetic(), downgraded));
    assert_eq!(code(&rejected), Some("30"));

    // La llave vigente sigue autenticando aunque el mensaje declare 0101.
    let mut current = purchase("000022");
    current.set_field(53, "0101000000000000").unwrap();
    let accepted = authorize(&mut store, sign_with(TestKey::synthetic_rotated(), current));
    assert_eq!(code(&accepted), Some("00"));
}

#[test]
fn a_blank_p41_cannot_fall_back_to_the_initial_generation() {
    let mut store = KeyStore::new();
    rotate_slot(&mut store, "TERM0001", "0101");

    // P-41 de relleno: el perfil lo acepta como campo, pero no identifica un
    // terminal. No puede caer a la generación 0 y autenticar con SIMKEY01.
    let mut request = purchase("000040");
    request.set_field(41, "        ").unwrap();
    let rejected = authorize(&mut store, sign_with(TestKey::synthetic(), request));
    assert_eq!(code(&rejected), Some("30"));
    assert!(
        rejected.field(64).is_none() && rejected.field(128).is_none(),
        "la petición no debe autenticarse con la generación 0 ni recibir respuesta firmada"
    );

    // Una identidad válida sigue usando la generación rotada.
    let current = authorize(
        &mut store,
        sign_with(TestKey::synthetic_rotated(), purchase("000041")),
    );
    assert_eq!(code(&current), Some("00"));
}

#[test]
fn outbound_and_inbound_rotate_independently() {
    let mut store = KeyStore::new();
    rotate_slot(&mut store, "TERM0001", "0101");

    // La compra se verifica con outbound rotada; la respuesta se firma con
    // inbound, que todavía está en la generación inicial.
    let response = authorize(
        &mut store,
        sign_with(TestKey::synthetic_rotated(), purchase("000030")),
    );
    assert_eq!(code(&response), Some("00"));
    assert!(verify_with(TestKey::synthetic(), &response));
    assert!(!verify_with(TestKey::synthetic_rotated(), &response));

    // La llave vieja de outbound ya no autentica compras.
    let stale = authorize(
        &mut store,
        sign_with(TestKey::synthetic(), purchase("000031")),
    );
    assert_eq!(code(&stale), Some("30"));

    // Rotar inbound cambia sólo la firma de las respuestas.
    rotate_slot(&mut store, "TERM0001", "0102");
    let response = authorize(
        &mut store,
        sign_with(TestKey::synthetic_rotated(), purchase("000032")),
    );
    assert_eq!(code(&response), Some("00"));
    assert!(verify_with(TestKey::synthetic_rotated(), &response));
}
