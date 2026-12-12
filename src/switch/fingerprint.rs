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
}

const fn is_mac_field(number: u8) -> bool {
    matches!(number, 64 | 128)
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
