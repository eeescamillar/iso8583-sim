//! Integration tests: the crate is used exactly like an external consumer would.
//! Only the public API is available here (`Message`, `MessageError`, ...).

use iso8583_sim::{DecodeError, Message, MessageError};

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
fn encodes_reference_message_with_llvar_issuer() {
    let mut msg = Message::new("0200").unwrap();
    msg.set_field(32, "00000000123").unwrap();
    msg.set_field(3, "000000").unwrap();

    let bytes = msg.encode().unwrap();

    assert_eq!(bytes.len(), 31);
    assert_eq!(&bytes[..4], b"0200");
    assert_eq!(&bytes[4..12], &[0x20, 0, 0, 0x01, 0, 0, 0, 0]);
    assert_eq!(&bytes[12..18], b"000000");
    assert_eq!(&bytes[18..20], b"11");
    assert_eq!(&bytes[20..31], b"00000000123");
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
fn decodes_what_it_encodes() {
    let mut msg = Message::new("0200").unwrap();
    msg.set_field(3, "000000").unwrap();
    msg.set_field(4, "000000010000").unwrap();
    msg.set_field(11, "000001").unwrap();
    msg.set_field(32, "00000000123").unwrap();
    msg.set_field(37, "000000000123").unwrap();
    msg.set_field(41, "TERM0001").unwrap();
    msg.set_field(48, "ABC").unwrap();
    msg.set_field(60, "PRUEBA0000000001").unwrap();
    msg.set_field(126, "X").unwrap();
    msg.set_field(128, "A1B2C3D4E5F60718").unwrap();

    let bytes = msg.encode().unwrap();
    let decoded = Message::decode(&bytes).unwrap();

    assert_eq!(decoded, msg);
    assert_eq!(decoded.mti(), "0200");
    assert_eq!(decoded.field(41), Some("TERM0001        "));
}

#[test]
fn decode_stops_at_an_unknown_field() {
    // Bitmap primario + secundario con el bit 121 encendido.
    let mut frame = b"0200".to_vec();
    frame.extend([0x80, 0, 0, 0, 0, 0, 0, 0]);
    frame.extend([0, 0, 0, 0, 0, 0, 0, 0x80]); // 0x80 → campo 121

    assert!(matches!(
        Message::decode(&frame),
        Err(DecodeError::UnknownField(121))
    ));
}

#[test]
fn public_api_reports_validation_errors() {
    assert!(matches!(
        Message::new("020"),
        Err(MessageError::InvalidMti(_))
    ));

    let mut msg = Message::new("0200").unwrap();
    assert!(matches!(
        msg.set_field(200, "x"),
        Err(MessageError::UnknownField(200))
    ));
    assert!(matches!(
        msg.set_field(4, "0000000100001"),
        Err(MessageError::InvalidLength { .. })
    ));
    assert!(matches!(
        msg.set_field(32, "0000000012A"),
        Err(MessageError::InvalidCharacter { .. })
    ));
}
