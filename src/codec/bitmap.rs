//! Bitmap primario y secundario.

use crate::error::{DecodeError, MessageError};

/// Build the bitmap for a set of field numbers.
/// Returns 8 bytes if all fields fit in the primary bitmap, or 16 when a
/// secondary bitmap is needed (bit 1 of the primary is then turned on).
pub(crate) fn encode_bitmap(fields: impl IntoIterator<Item = u8>) -> Result<Vec<u8>, MessageError> {
    let mut bitmap = [0u8; 16];
    let mut has_secondary = false;

    for field in fields {
        if !(2..=128).contains(&field) {
            return Err(MessageError::InvalidBitmapField(field));
        }

        let bit_index = usize::from(field - 1);
        let byte_index = bit_index / 8;
        let bit_mask = 0x80 >> (bit_index % 8);
        bitmap[byte_index] |= bit_mask;
        has_secondary |= field > 64;
    }

    if has_secondary {
        bitmap[0] |= 0x80;
        Ok(bitmap.to_vec())
    } else {
        Ok(bitmap[..8].to_vec())
    }
}

/// Read the primary bitmap and, when bit 1 is on, the secondary bitmap.
/// Returns the present data fields (2..=128) and the bytes consumed (8 or 16).
pub(crate) fn decode_bitmap(bytes: &[u8]) -> Result<(Vec<u8>, usize), DecodeError> {
    if bytes.len() < 8 {
        return Err(DecodeError::TooShort {
            needed: 8,
            actual: bytes.len(),
        });
    }

    let has_secondary = bytes[0] & 0x80 != 0;
    let total = if has_secondary { 16 } else { 8 };
    if bytes.len() < total {
        return Err(DecodeError::TooShort {
            needed: total,
            actual: bytes.len(),
        });
    }

    let mut fields = Vec::new();
    for index in 0..total * 8 {
        let byte = bytes[index / 8];
        let mask = 0x80 >> (index % 8);
        if byte & mask == 0 {
            continue;
        }

        let field = (index + 1) as u8;
        if field != 1 {
            fields.push(field);
        }
    }

    Ok((fields, total))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bitmap_marks_fields_3_4_and_11() {
        assert_eq!(
            encode_bitmap([3, 4, 11]).unwrap(),
            vec![0x30, 0x20, 0, 0, 0, 0, 0, 0]
        );
    }

    #[test]
    fn bitmap_marks_fields_2_and_3() {
        assert_eq!(
            encode_bitmap([2, 3]).unwrap(),
            vec![0x60, 0, 0, 0, 0, 0, 0, 0]
        );
    }

    #[test]
    fn bitmap_with_field_70_uses_secondary() {
        assert_eq!(
            encode_bitmap([70]).unwrap(),
            vec![0x80, 0, 0, 0, 0, 0, 0, 0, 0x04, 0, 0, 0, 0, 0, 0, 0]
        );
    }

    #[test]
    fn bitmap_handles_primary_and_secondary_boundaries() {
        assert_eq!(
            encode_bitmap([64]).unwrap(),
            vec![0, 0, 0, 0, 0, 0, 0, 0x01]
        );
        assert_eq!(
            encode_bitmap([65]).unwrap(),
            vec![0x80, 0, 0, 0, 0, 0, 0, 0, 0x80, 0, 0, 0, 0, 0, 0, 0]
        );
        assert_eq!(
            encode_bitmap([128]).unwrap(),
            vec![0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01]
        );
    }

    #[test]
    fn bitmap_rejects_reserved_or_out_of_range_fields() {
        assert!(matches!(
            encode_bitmap([1]),
            Err(MessageError::InvalidBitmapField(1))
        ));
        assert!(matches!(
            encode_bitmap([129]),
            Err(MessageError::InvalidBitmapField(129))
        ));
    }

    #[test]
    fn decode_bitmap_reads_primary_fields() {
        let (fields, consumed) = decode_bitmap(&[0x30, 0x20, 0, 0, 0, 0, 0, 0]).unwrap();
        assert_eq!(fields, vec![3, 4, 11]);
        assert_eq!(consumed, 8);
    }

    #[test]
    fn decode_bitmap_reads_secondary_fields() {
        let (fields, consumed) =
            decode_bitmap(&[0x80, 0, 0, 0, 0, 0, 0, 0, 0x04, 0, 0, 0, 0, 0, 0, 0]).unwrap();
        assert_eq!(fields, vec![70]);
        assert_eq!(consumed, 16);
    }

    #[test]
    fn decode_bitmap_needs_the_secondary_bytes() {
        assert!(matches!(
            decode_bitmap(&[0x80, 0, 0, 0, 0, 0, 0, 0]),
            Err(DecodeError::TooShort { needed: 16, .. })
        ));
    }

    #[test]
    fn decode_bitmap_needs_eight_bytes() {
        assert!(matches!(
            decode_bitmap(&[0x30, 0x20]),
            Err(DecodeError::TooShort {
                needed: 8,
                actual: 2
            })
        ));
    }
}
