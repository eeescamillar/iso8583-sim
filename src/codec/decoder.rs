//! Decodificación de campos desde el wire.

use crate::error::DecodeError;
use crate::field::{FieldSpec, Length};

/// Read an LL (2 digits) or LLL (3 digits) prefix and return its numeric value.
fn decode_prefix(field: u8, bytes: &[u8], pos: usize, digits: usize) -> Result<usize, DecodeError> {
    let slice = bytes.get(pos..pos + digits).ok_or(DecodeError::Truncated {
        field,
        needed: digits,
        remaining: bytes.len().saturating_sub(pos),
    })?;

    // `str::parse::<usize>()` acepta un `+` inicial; aquí solo queremos dígitos.
    if !slice.iter().all(u8::is_ascii_digit) {
        return Err(DecodeError::InvalidLengthPrefix {
            field,
            prefix: String::from_utf8_lossy(slice).into_owned(),
        });
    }

    Ok(slice
        .iter()
        .fold(0usize, |acc, &byte| acc * 10 + usize::from(byte - b'0')))
}

/// Read one field at `pos` (including its prefix) and return the value plus the
/// position right after it.
pub(crate) fn decode_field(
    field: u8,
    spec: FieldSpec,
    bytes: &[u8],
    pos: usize,
) -> Result<(String, usize), DecodeError> {
    let (length, body_start) = match spec.length() {
        Length::Fixed(n) => (n, pos),
        Length::LlVar(max) => {
            let length = decode_prefix(field, bytes, pos, 2)?;
            if length > max {
                return Err(DecodeError::LengthTooLarge { field, length, max });
            }
            (length, pos + 2)
        }
        Length::LllVar(max) => {
            let length = decode_prefix(field, bytes, pos, 3)?;
            if length > max {
                return Err(DecodeError::LengthTooLarge { field, length, max });
            }
            (length, pos + 3)
        }
    };

    let end = body_start + length;
    let slice = bytes.get(body_start..end).ok_or(DecodeError::Truncated {
        field,
        needed: length,
        remaining: bytes.len().saturating_sub(body_start),
    })?;

    let value = std::str::from_utf8(slice)
        .map_err(|_| DecodeError::InvalidEncoding { field })?
        .to_string();

    Ok((value, end))
}

#[cfg(test)]
mod tests {
    use crate::{Message, MessageError};

    /// CSM sintético de longitud exacta, sin significado criptográfico.
    fn synthetic_csm(len: usize) -> String {
        assert!(len >= 6);
        format!("CSM({})", "X".repeat(len - 5))
    }

    fn encoded_field_123(content: &str) -> Vec<u8> {
        let mut msg = Message::new("0800").unwrap();
        msg.set_field(123, content).unwrap();
        msg.encode().unwrap()
    }

    #[test]
    fn lll_prefix_is_not_part_of_field_123() {
        for len in [20, 150, 553] {
            let content = synthetic_csm(len);
            let bytes = encoded_field_123(&content);
            let prefix = format!("{len:03}");

            // MTI (4) + bitmap primario y secundario (16) + prefijo LLL (3).
            assert_eq!(&bytes[20..23], prefix.as_bytes());
            assert_eq!(&bytes[23..], content.as_bytes());

            let decoded = Message::decode(&bytes).unwrap();
            assert_eq!(decoded.field(123), Some(content.as_str()));
            assert!(!decoded.field(123).unwrap().starts_with(&prefix));
        }
    }

    #[test]
    fn field_123_rejects_content_above_553() {
        let content = synthetic_csm(554);
        let mut msg = Message::new("0800").unwrap();

        assert!(matches!(
            msg.set_field(123, &content),
            Err(MessageError::InvalidLength {
                field: 123,
                max: 553,
                ..
            })
        ));
    }

    #[test]
    fn decoder_does_not_strip_prefix_like_text_inside_field_123() {
        // El `020` forma parte del contenido sintético. El codec sólo debe
        // retirar el prefijo físico que él mismo escribió (`014`).
        let content = "020CSM(SIM/OK)";
        let bytes = encoded_field_123(content);
        let prefix = format!("{:03}", content.len());

        assert_eq!(&bytes[20..23], prefix.as_bytes());
        let decoded = Message::decode(&bytes).unwrap();
        assert_eq!(decoded.field(123), Some(content));
    }
}
