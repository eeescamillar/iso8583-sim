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
