//! Pruebas del camino de error a través de la API pública.

use iso8583_sim::{Message, MessageError};

#[test]
fn rejects_invalid_mti_variants() {
    for mti in ["", "020", "02000", "02A0", "020 ", "020\n"] {
        assert!(
            matches!(Message::new(mti), Err(MessageError::InvalidMti(_))),
            "MTI {mti:?} should be rejected"
        );
    }
}

#[test]
fn rejects_unknown_field_numbers() {
    let mut msg = Message::new("0200").unwrap();
    for field in [0u8, 1, 2, 5, 14, 99, 127, 129, 200, 255] {
        assert!(
            matches!(msg.set_field(field, "0"), Err(MessageError::UnknownField(f)) if f == field),
            "field {field} should be unknown"
        );
    }
}

#[test]
fn rejects_values_longer_than_the_spec() {
    let mut msg = Message::new("0200").unwrap();

    assert!(matches!(
        msg.set_field(4, "0000000100001"),
        Err(MessageError::InvalidLength {
            field: 4,
            actual: 13,
            ..
        })
    ));

    assert!(matches!(
        msg.set_field(41, &"1".repeat(17)), // terminal: máximo 16
        Err(MessageError::InvalidLength {
            field: 41,
            actual: 17,
            ..
        })
    ));

    let issuer = "1".repeat(12);
    assert!(matches!(
        msg.set_field(32, &issuer),
        Err(MessageError::InvalidLength {
            field: 32,
            actual: 12,
            ..
        })
    ));
}

#[test]
fn rejects_invalid_characters_per_field_kind() {
    let mut msg = Message::new("0200").unwrap();

    // N: solo dígitos
    assert!(matches!(
        msg.set_field(3, "00A000"),
        Err(MessageError::InvalidCharacter {
            field: 3,
            character: 'A',
            ..
        })
    ));

    // AN: letras y dígitos, pero no espacios
    assert!(matches!(
        msg.set_field(37, "ABC 12345678"),
        Err(MessageError::InvalidCharacter {
            field: 37,
            character: ' ',
            ..
        })
    ));

    // ANS: gráficos y espacio, pero no tabuladores
    assert!(matches!(
        msg.set_field(41, "TERM\t01"),
        Err(MessageError::InvalidCharacter {
            field: 41,
            character: '\t',
            ..
        })
    ));

    // Z: dígitos, '=' y 'D', pero no letras
    assert!(matches!(
        msg.set_field(35, "B123456"),
        Err(MessageError::InvalidCharacter {
            field: 35,
            character: 'B',
            ..
        })
    ));

    // Hex: dígitos hexadecimales, pero no letras fuera del rango
    assert!(matches!(
        msg.set_field(64, "0123456789ABCG"),
        Err(MessageError::InvalidCharacter {
            field: 64,
            character: 'G',
            ..
        })
    ));
}

#[test]
fn failed_set_field_does_not_change_the_message() {
    let mut msg = Message::new("0200").unwrap();
    msg.set_field(3, "000000").unwrap();

    assert!(msg.set_field(4, "12A").is_err()); // no debe quedar guardado

    let bytes = msg.encode().unwrap();
    assert_eq!(&bytes[..4], b"0200");
    assert_eq!(&bytes[4..12], &[0x20, 0, 0, 0, 0, 0, 0, 0]); // solo el campo 3
    assert_eq!(&bytes[12..], b"000000");
}

#[test]
fn accepts_maximum_lengths() {
    let mut msg = Message::new("0200").unwrap();
    let issuer = "1".repeat(11);
    assert!(msg.set_field(32, &issuer).is_ok());
    assert!(msg.set_field(4, "123456789012").is_ok());
    assert!(msg.set_field(41, "12345678").is_ok());
}

#[test]
fn error_messages_include_the_relevant_data() {
    assert_eq!(
        MessageError::UnknownField(200).to_string(),
        "campo desconocido 200"
    );

    let mut msg = Message::new("0200").unwrap();
    let error = msg.set_field(4, "0000000100001").unwrap_err();
    let text = error.to_string();
    assert!(text.contains("campo 4"));
    assert!(text.contains("máximo 12"));
    assert!(text.contains("13"));
}
