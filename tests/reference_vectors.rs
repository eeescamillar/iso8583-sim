//! Integration tests: the crate is used exactly like an external consumer would.
//! Only the public API is available here (`Message`, `EncodeError`, ...).

use iso8583_sim::{EncodeError, Message};

#[test]
fn encodes_reference_message_with_fields_3_4_11() {
    let mut msg = Message::new("0200").unwrap();
    msg.set_field(3, "000000").unwrap();
    msg.set_field(4, "000000010000").unwrap();
    msg.set_field(11, "000001").unwrap();

    let bytes = msg.encode().unwrap();

    assert_eq!(bytes.len(), 36);
    assert_eq!(&bytes[..4], b"0200");
    assert_eq!(&bytes[4..12], &[0x30, 0x20, 0, 0, 0, 0, 0, 0]);
    assert_eq!(&bytes[12..18], b"000000");
    assert_eq!(&bytes[18..30], b"000000010000");
    assert_eq!(&bytes[30..], b"000001");
}

#[test]
fn encodes_reference_message_with_pan_llvar() {
    let mut msg = Message::new("0200").unwrap();
    msg.set_field(2, "4111111111111111").unwrap();
    msg.set_field(3, "000000").unwrap();

    let bytes = msg.encode().unwrap();

    assert_eq!(bytes.len(), 36);
    assert_eq!(&bytes[..4], b"0200");
    assert_eq!(&bytes[4..12], &[0x60, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(&bytes[12..14], b"16");
    assert_eq!(&bytes[14..30], b"4111111111111111");
    assert_eq!(&bytes[30..], b"000000");
}

#[test]
fn encodes_reference_message_with_secondary_bitmap() {
    let mut msg = Message::new("0800").unwrap();
    msg.set_field(70, "001").unwrap();

    let bytes = msg.encode().unwrap();

    assert_eq!(bytes.len(), 23);
    assert_eq!(&bytes[..4], b"0800");
    assert_eq!(
        &bytes[4..20],
        &[0x80, 0, 0, 0, 0, 0, 0, 0, 0x04, 0, 0, 0, 0, 0, 0, 0]
    );
    assert_eq!(&bytes[20..], b"001");
}

#[test]
fn public_api_reports_validation_errors() {
    assert!(matches!(
        Message::new("020"),
        Err(EncodeError::InvalidMti(_))
    ));

    let mut msg = Message::new("0200").unwrap();
    assert!(matches!(
        msg.set_field(200, "x"),
        Err(EncodeError::UnknownField(200))
    ));
    assert!(matches!(
        msg.set_field(4, "0000000100001"),
        Err(EncodeError::InvalidLength { .. })
    ));
    assert!(matches!(
        msg.set_field(2, "4111ABCD1111"),
        Err(EncodeError::InvalidCharacter { .. })
    ));
}
