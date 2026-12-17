//! Huella canónica del contenido de un mensaje.
//!
//! Se usa para reconocer reintentos: el valor del MAC puede cambiar al
//! recalcularlo, pero su presencia forma parte de la estructura. Por eso los
//! campos P-64 y S-128 se representan como `None` en lugar de omitirse.

use crate::Message;

/// Huella del contenido autenticado de una petición.
///
/// Los valores de P-64 y S-128 se sustituyen por `None`, pero su presencia en
/// el vector conserva la estructura del mensaje.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Fingerprint {
    mti: String,
    fields: Vec<(u8, Option<String>)>,
}

impl Fingerprint {
    pub(crate) fn from_message(message: &Message) -> Self {
        let fields = message
            .fields()
            .map(|(number, value)| {
                let value = if is_mac_field(number) {
                    None
                } else {
                    Some(value.to_string())
                };
                (number, value)
            })
            .collect();

        Self {
            mti: message.mti().as_str().to_string(),
            fields,
        }
    }

    /// Hash estable del contenido de la huella.
    ///
    /// Se usa para persistir una confirmación pendiente sin guardar los valores
    /// del mensaje en claro. La codificación es canónica: longitud y bytes del
    /// MTI y, por cada campo, número, marca de presencia y, si existe, longitud y
    /// bytes del valor. La presencia del MAC se codifica como `None` igual que en
    /// la huella.
    ///
    /// Cubre todos los campos no MAC, incluidos P-120 y P-123: evita guardar sus
    /// valores, no que formen parte de la identidad del `164`. Es FNV-1a de 128
    /// bits, una huella compacta y no un identificador criptográfico; no resiste
    /// colisiones deliberadas ni autentica el archivo de estado. La autenticación
    /// real del reintento sigue siendo el MAC, que se verifica con la llave
    /// anterior antes de aprobarlo.
    pub(crate) fn stable_hash(&self) -> u128 {
        const OFFSET_BASIS: u128 = 0x6c62_272e_07bb_0142_62b8_2175_6295_c58d;
        const PRIME: u128 = 0x0000_0000_0100_0000_0000_0000_0000_013b;

        let mut hash = OFFSET_BASIS;
        let mut feed = |bytes: &[u8]| {
            for &byte in bytes {
                hash ^= u128::from(byte);
                hash = hash.wrapping_mul(PRIME);
            }
        };

        feed(&(self.mti.len() as u32).to_le_bytes());
        feed(self.mti.as_bytes());
        for (number, value) in &self.fields {
            feed(&[*number]);
            match value {
                None => feed(&[0]),
                Some(value) => {
                    feed(&[1]);
                    feed(&(value.len() as u32).to_le_bytes());
                    feed(value.as_bytes());
                }
            }
        }
        hash
    }
}

/// Versión del formato de huella financiera durable.
// Se usará cuando la autorización durable (etapa 3+) persista la huella.
#[allow(dead_code)]
pub(crate) const PURCHASE_FINGERPRINT_VERSION: i64 = 1;

/// Prefijo de dominio para la huella financiera v1.
#[allow(dead_code)] // usado por purchase_fingerprint_v1 (etapa 3+)
const PURCHASE_FINGERPRINT_V1_PREFIX: &[u8] = b"iso8583-sim:purchase-fingerprint:v1\0";

/// Huella SHA-256 canónica y versionada de una solicitud de compra.
///
/// Formato v1 (binario, estable):
/// - prefijo ASCII `iso8583-sim:purchase-fingerprint:v1\0`
/// - MTI como 4 bytes ASCII
/// - campos `2..=128` en orden ascendente; por cada uno:
///   - número de campo como `u16` big-endian
///   - marcador de presencia `u8` (`0` ausente, `1` presente)
///   - si está presente y no es P-64/P-128: longitud `u32` big-endian + bytes
///     canónicos del valor
///   - si es P-64/P-128: solo presencia (sin longitud ni valor)
///
/// Distingue campo ausente de campo presente vacío. No expone el valor de los
/// campos (incluido P-35) en logs; solo devuelve el digest.
#[allow(dead_code)] // consumido por la integración DB de autorizaciones (etapa 3+)
pub(crate) fn purchase_fingerprint_v1(message: &Message) -> [u8; 32] {
    use sha2::{Digest, Sha256};

    let mut hasher = Sha256::new();
    hasher.update(PURCHASE_FINGERPRINT_V1_PREFIX);
    hasher.update(message.mti().as_str().as_bytes());

    for number in 2u8..=128 {
        hasher.update(u16::from(number).to_be_bytes());
        match message.field(number) {
            None => {
                hasher.update([0u8]);
            }
            Some(_value) if is_mac_field(number) => {
                hasher.update([1u8]);
            }
            Some(value) => {
                hasher.update([1u8]);
                let bytes = value.as_bytes();
                let len = u32::try_from(bytes.len()).expect("la longitud del campo cabe en u32");
                hasher.update(len.to_be_bytes());
                hasher.update(bytes);
            }
        }
    }

    hasher.finalize().into()
}

const fn is_mac_field(number: u8) -> bool {
    matches!(number, 64 | 128)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn purchase() -> Message {
        let mut message = Message::new("0200").unwrap();
        message.set_field(3, "000000").unwrap();
        message.set_field(4, "000000010000").unwrap();
        message
    }

    #[test]
    fn ignores_the_mac_value_but_keeps_its_presence() {
        let mut first = Message::new("0200").unwrap();
        first.set_field(3, "000000").unwrap();
        first.set_field(64, "0123456789ABCDEF").unwrap();

        let mut second = first.clone();
        second.set_field(64, "FEDCBA9876543210").unwrap();
        assert_eq!(
            Fingerprint::from_message(&first),
            Fingerprint::from_message(&second)
        );

        let mut without_mac = Message::new("0200").unwrap();
        without_mac.set_field(3, "000000").unwrap();
        assert_ne!(
            Fingerprint::from_message(&first),
            Fingerprint::from_message(&without_mac)
        );
    }

    #[test]
    fn stable_hash_is_deterministic_and_ignores_the_mac_value() {
        let mut first = purchase();
        first.set_field(64, "0123456789ABCDEF").unwrap();
        let mut second = first.clone();
        second.set_field(64, "FEDCBA9876543210").unwrap();

        let first = Fingerprint::from_message(&first).stable_hash();
        let second = Fingerprint::from_message(&second).stable_hash();
        assert_eq!(first, second, "el valor del MAC no entra en el hash");
        assert_eq!(
            Fingerprint::from_message(&purchase()).stable_hash(),
            Fingerprint::from_message(&purchase()).stable_hash()
        );
    }

    #[test]
    fn stable_hash_changes_with_non_mac_content() {
        let base = Fingerprint::from_message(&purchase()).stable_hash();

        let mut other = purchase();
        other.set_field(4, "000000020000").unwrap();
        assert_ne!(
            base,
            Fingerprint::from_message(&other).stable_hash(),
            "el monto forma parte de la identidad"
        );

        let mut with_mac = purchase();
        with_mac.set_field(64, "0123456789ABCDEF").unwrap();
        assert_ne!(
            base,
            Fingerprint::from_message(&with_mac).stable_hash(),
            "la presencia del MAC forma parte de la identidad"
        );
    }

    #[test]
    fn stable_hash_covers_p120_and_p123() {
        let mut first = purchase();
        first.set_field(120, "CHECK1").unwrap();
        first.set_field(123, "CSM(SIM/OK)").unwrap();

        let mut second = first.clone();
        second.set_field(120, "CHECK2").unwrap();
        second.set_field(123, "CSM(OTR/OK)").unwrap();

        assert_ne!(
            Fingerprint::from_message(&first).stable_hash(),
            Fingerprint::from_message(&second).stable_hash(),
            "P-120 y P-123 participan en la huella aunque no se guarden en claro"
        );
    }

    fn purchase_with_pan() -> Message {
        let mut message = purchase();
        message
            .set_field(35, "4000000000000002=290610100000000")
            .unwrap();
        message
    }

    #[test]
    fn purchase_fingerprint_v1_is_deterministic() {
        let a = super::purchase_fingerprint_v1(&purchase_with_pan());
        let b = super::purchase_fingerprint_v1(&purchase_with_pan());
        assert_eq!(a, b);
        assert_eq!(a.len(), 32);
    }

    #[test]
    fn purchase_fingerprint_v1_matches_known_vector() {
        // Vector de referencia v1 (prefijo + MTI 0200 + campos 3,4,35 canónicos).
        // Fija el formato binario (orden, marcador de presencia, endianness de longitudes)
        // para evitar cambios accidentales que rompan reintentos durables.
        let expected = [
            0x07, 0x5f, 0xdb, 0x3f, 0x1b, 0x61, 0x45, 0xef, 0x29, 0xfe, 0xee, 0xa1, 0x51, 0x0f,
            0x75, 0x3b, 0x2a, 0x02, 0x6f, 0x98, 0x5c, 0xd1, 0x98, 0xf6, 0xaf, 0xf7, 0xe3, 0x69,
            0x5c, 0x75, 0x3b, 0xc2,
        ];
        assert_eq!(
            super::purchase_fingerprint_v1(&purchase_with_pan()),
            expected
        );
    }

    #[test]
    fn purchase_fingerprint_v1_changes_with_relevant_fields_including_pan() {
        let base = super::purchase_fingerprint_v1(&purchase_with_pan());

        let mut other_amount = purchase_with_pan();
        other_amount.set_field(4, "000000020000").unwrap();
        assert_ne!(base, super::purchase_fingerprint_v1(&other_amount));

        let mut other_pan = purchase();
        other_pan
            .set_field(35, "4111111111111111=290610100000000")
            .unwrap();
        assert_ne!(base, super::purchase_fingerprint_v1(&other_pan));
    }

    #[test]
    fn purchase_fingerprint_v1_excludes_mac_values_but_keeps_presence() {
        let mut with_mac_a = purchase_with_pan();
        with_mac_a.set_field(64, "0123456789ABCDEF").unwrap();
        let mut with_mac_b = purchase_with_pan();
        with_mac_b.set_field(64, "FEDCBA9876543210").unwrap();
        assert_eq!(
            super::purchase_fingerprint_v1(&with_mac_a),
            super::purchase_fingerprint_v1(&with_mac_b),
            "el valor del MAC no entra en la huella"
        );

        let without_mac = purchase_with_pan();
        assert_ne!(
            super::purchase_fingerprint_v1(&with_mac_a),
            super::purchase_fingerprint_v1(&without_mac),
            "la presencia del MAC sí entra en la huella"
        );

        let mut with_mac_128_a = purchase_with_pan();
        with_mac_128_a.set_field(128, "0011223344556677").unwrap();
        let mut with_mac_128_b = purchase_with_pan();
        with_mac_128_b.set_field(128, "8899AABBCCDDEEFF").unwrap();
        assert_eq!(
            super::purchase_fingerprint_v1(&with_mac_128_a),
            super::purchase_fingerprint_v1(&with_mac_128_b)
        );
        assert_ne!(
            super::purchase_fingerprint_v1(&with_mac_128_a),
            super::purchase_fingerprint_v1(&without_mac)
        );
    }

    #[test]
    fn purchase_fingerprint_v1_distinguishes_absent_from_empty_present() {
        let base = purchase();
        let mut with_empty = purchase();
        // Campo 48 (ANS LLLVAR) admite valor vacío.
        with_empty.set_field(48, "").unwrap();

        assert_ne!(
            super::purchase_fingerprint_v1(&base),
            super::purchase_fingerprint_v1(&with_empty),
            "ausente y presente-vacío no deben colisionar"
        );
    }

    #[test]
    fn purchase_fingerprint_v1_uses_canonical_order_and_field_encoding() {
        // Mismo contenido insertado en distinto orden de llamadas debe dar igual huella.
        let mut a = Message::new("0200").unwrap();
        a.set_field(11, "000001").unwrap();
        a.set_field(3, "000000").unwrap();
        a.set_field(4, "000000010000").unwrap();

        let mut b = Message::new("0200").unwrap();
        b.set_field(4, "000000010000").unwrap();
        b.set_field(3, "000000").unwrap();
        b.set_field(11, "000001").unwrap();

        assert_eq!(
            super::purchase_fingerprint_v1(&a),
            super::purchase_fingerprint_v1(&b)
        );
    }

    #[test]
    fn purchase_fingerprint_v1_differs_from_mti_change() {
        let mut m1 = purchase_with_pan();
        let mut m2 = Message::new("0100").unwrap();
        // copiar campos relevantes
        m2.set_field(3, m1.field(3).unwrap()).unwrap();
        m2.set_field(4, m1.field(4).unwrap()).unwrap();
        m2.set_field(35, m1.field(35).unwrap()).unwrap();
        assert_ne!(
            super::purchase_fingerprint_v1(&m1),
            super::purchase_fingerprint_v1(&m2)
        );
        let _ = &mut m1;
    }
}
