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
}
