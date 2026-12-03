//! El HSM simulado se usa desde fuera del crate, igual que lo haría el switch.

use iso8583_sim::{MacField, Message, SimulatedHsm, TestKey, TestKeyStore};

fn purchase() -> Message {
    let mut message = Message::new("0200").unwrap();
    message.set_field(3, "000000").unwrap();
    message.set_field(4, "000000010000").unwrap();
    message.set_field(11, "000001").unwrap();
    message.set_field(41, "TERM0001").unwrap();
    message
}

#[test]
fn valid_mac_is_accepted_and_tampering_is_rejected() {
    let hsm = SimulatedHsm::default();
    let mut message = purchase();

    hsm.authenticate(&mut message, MacField::Primary).unwrap();
    assert!(hsm.verify(&message).unwrap());

    message.set_field(4, "000000020000").unwrap();
    assert!(!hsm.verify(&message).unwrap());
}

#[test]
fn a_different_key_rejects_the_same_message() {
    let sender = SimulatedHsm::default();
    let receiver = SimulatedHsm::new(TestKeyStore::new(TestKey::new(*b"OTHERKEY")));
    let mut message = purchase();

    sender
        .authenticate(&mut message, MacField::Primary)
        .unwrap();

    assert!(sender.verify(&message).unwrap());
    assert!(!receiver.verify(&message).unwrap());
}
