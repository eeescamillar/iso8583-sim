//! Propiedades: lo que debe cumplirse para *cualquier* entrada, no sólo para
//! los ejemplos escritos a mano.

use std::io;

use iso8583_sim::framing::{MAX_FRAME, read_frame, write_frame};
#[allow(deprecated)]
use iso8583_sim::{Message, mask_field};
use proptest::prelude::*;

/// Campos y valores sintéticos que siempre son válidos para el perfil.
const SAMPLES: &[(u8, &str)] = &[
    (3, "000000"),
    (4, "000000010000"),
    (7, "1201123456"),
    (11, "000001"),
    (32, "00000000123"),
    (35, "4111111111111111=25122001123456789000"),
    (37, "ABC123"),
    (41, "TERM0001"),
    (42, "COMERCIO PRUEBA"),
    (48, "ABC"),
    (52, "DEADBEEFDEADBEEF"),
    (53, "0001000000000000"),
    (58, "ABC"),
    (60, "PRUEBA0000000001"),
    (64, "70A30640CC76DD8B"),
    (70, "001"),
    (90, "010000000123"),
    (100, "00000000001"),
    (120, "ABCDEF"),
    (123, "CSM(SIM/OK)"),
    (124, "001001001"),
    (125, "SETTLEMENT"),
    (126, "X"),
    (128, "A1B2C3D4E5F60718"),
];

fn sampled_fields() -> impl Strategy<Value = Vec<(u8, &'static str)>> {
    prop::sample::subsequence(SAMPLES.to_vec(), 0..=SAMPLES.len())
}

proptest! {
    #[test]
    #[allow(deprecated)]
    fn encode_decode_round_trips_any_subset_of_valid_fields(
        fields in sampled_fields(),
        mti in prop::sample::select(vec!["0200", "0800", "0220"]),
    ) {
        let mut msg = Message::new(mti).unwrap();
        for (field, value) in &fields {
            msg.set_field(*field, value).unwrap();
        }

        let bytes = msg.encode().unwrap();
        let decoded = Message::decode(&bytes).unwrap();

        prop_assert_eq!(decoded, msg);
    }

    #[test]
    fn decode_never_panics_on_arbitrary_bytes(bytes in prop::collection::vec(any::<u8>(), 0..=256)) {
        // El resultado puede ser Ok o Err; lo que no puede pasar es un panic.
        let _ = Message::decode(&bytes);
    }

    #[test]
    fn framing_round_trips_any_frame(frame in prop::collection::vec(any::<u8>(), 0..=MAX_FRAME)) {
        let mut buffer = Vec::new();
        write_frame(&mut buffer, &frame).unwrap();

        let mut cursor = buffer.as_slice();
        let decoded = read_frame(&mut cursor).unwrap();

        prop_assert_eq!(decoded, Some(frame));
        prop_assert!(cursor.is_empty());
    }

    #[test]
    fn write_frame_rejects_oversized_frames(
        frame in prop::collection::vec(any::<u8>(), MAX_FRAME + 1..=MAX_FRAME + 64),
    ) {
        let mut buffer = Vec::new();
        prop_assert!(write_frame(&mut buffer, &frame).is_err());
        prop_assert!(buffer.is_empty());
    }

    #[test]
    fn read_frame_rejects_a_header_above_the_limit(
        length in (MAX_FRAME as u16 + 1)..=u16::MAX,
    ) {
        let header = length.to_be_bytes();
        let error = read_frame(&mut header.as_slice()).unwrap_err();

        prop_assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    #[allow(deprecated)]
    fn sensitive_fields_are_fully_masked(
        field in prop::sample::select(vec![35u8, 52, 64, 128]),
        value in "[0-9A-F=]{8,16}",
    ) {
        let masked = mask_field(field, &value);

        prop_assert_eq!(masked.chars().count(), value.chars().count());
        prop_assert!(masked.chars().all(|character| character == '*'));
    }
}
