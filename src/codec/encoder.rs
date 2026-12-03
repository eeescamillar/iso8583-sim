//! Codificación de campos y del mensaje al wire.

use crate::field::{FieldSpec, Kind, Length};

/// Value as it travels on the wire, without the LL/LLL prefix.
/// Idempotent: applying it twice produces the same string.
pub(crate) fn canonical(spec: FieldSpec, value: &str) -> String {
    match spec.length() {
        Length::Fixed(n) => {
            // Algunos campos ANS tienen un ancho mínimo que se rellena con
            // ceros a la izquierda antes del padding normal (p. ej. el 41).
            // La regla vive en la spec, no en esta función.
            let value = if spec.min_len() > value.len() {
                format!("{value:0>min$}", min = spec.min_len())
            } else {
                value.to_string()
            };

            match spec.kind() {
                Kind::N => format!("{value:0>n$}"),
                Kind::Hex => format!("{value:0<n$}"),
                _ => format!("{value:<n$}"),
            }
        }
        Length::LlVar(_) | Length::LllVar(_) => value.to_string(),
    }
}

/// Build the ASCII bytes of one canonical field. Fixed fields already carry
/// their padding; variable fields get an LL (2 digits) or LLL (3 digits) prefix.
pub(crate) fn encode_field(spec: FieldSpec, value: &str) -> Vec<u8> {
    let body = canonical(spec, value);
    let prefix = match spec.length() {
        Length::Fixed(_) => String::new(),
        Length::LlVar(_) => format!("{:02}", body.len()),
        Length::LllVar(_) => format!("{:03}", body.len()),
    };
    [prefix.as_bytes(), body.as_bytes()].concat()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{FieldSpec, Kind, Length, spec};

    #[test]
    fn pads_numeric_field_with_leading_zeros() {
        assert_eq!(
            encode_field(spec(4).unwrap(), "100"),
            b"000000000100".to_vec()
        );
    }

    #[test]
    fn pads_alphanumeric_field_with_trailing_spaces() {
        assert_eq!(
            encode_field(spec(37).unwrap(), "ABC123"),
            b"ABC123      ".to_vec()
        );
    }

    #[test]
    fn field_41_pads_with_zeros_then_spaces() {
        assert_eq!(
            encode_field(spec(41).unwrap(), "2519"),
            b"00002519        ".to_vec()
        );
        assert_eq!(
            encode_field(spec(41).unwrap(), "000D2519"),
            b"000D2519        ".to_vec()
        );
        assert_eq!(
            encode_field(spec(41).unwrap(), "006800020537"),
            b"006800020537    ".to_vec()
        );
    }

    #[test]
    fn field_128_pads_with_trailing_zeros() {
        assert_eq!(
            encode_field(spec(128).unwrap(), "A1B2"),
            b"A1B2000000000000".to_vec()
        );
    }

    #[test]
    fn private_fields_use_their_prefix_and_padding() {
        assert_eq!(encode_field(spec(48).unwrap(), "ABC"), b"003ABC".to_vec());
        assert_eq!(
            encode_field(spec(125).unwrap(), "SETTLEMENT"),
            b"010SETTLEMENT".to_vec()
        );
        assert_eq!(encode_field(spec(126).unwrap(), "X"), b"001X".to_vec());

        let pin = "DEADBEEFDEADBEEF";
        assert_eq!(encode_field(spec(52).unwrap(), pin), pin.as_bytes());
        assert_eq!(
            encode_field(spec(58).unwrap(), "ABC"),
            b"ABC        ".to_vec()
        );
    }

    #[test]
    fn llvar_prefix_is_two_ascii_digits() {
        let bytes = encode_field(spec(32).unwrap(), "00000000123");
        assert_eq!(&bytes[..2], &b"11"[..]);
        assert_eq!(&bytes[2..], &b"00000000123"[..]);
        assert_eq!(bytes.len(), 13);
    }

    #[test]
    fn lllvar_prefix_is_three_ascii_digits() {
        let custom = FieldSpec::new(Kind::AN, Length::LllVar(999));
        assert_eq!(encode_field(custom, "AB"), b"002AB".to_vec());
    }

    #[test]
    fn canonical_form_is_idempotent() {
        let numeric = canonical(spec(4).unwrap(), "100");
        assert_eq!(numeric, "000000000100");
        assert_eq!(canonical(spec(4).unwrap(), &numeric), numeric);

        let alpha = canonical(spec(37).unwrap(), "ABC123");
        assert_eq!(alpha, "ABC123      ");
        assert_eq!(canonical(spec(37).unwrap(), &alpha), alpha);

        let terminal = canonical(spec(41).unwrap(), "2519");
        assert_eq!(terminal, "00002519        ");
        assert_eq!(canonical(spec(41).unwrap(), &terminal), terminal);

        let mac = canonical(spec(128).unwrap(), "A1B2");
        assert_eq!(mac, "A1B2000000000000");
        assert_eq!(canonical(spec(128).unwrap(), &mac), mac);
    }
}
