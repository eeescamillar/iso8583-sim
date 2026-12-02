//! Construcción de respuestas a partir de una petición.

use crate::EncodeError;

use super::Message;

/// Campos que el switch devuelve tal cual en la respuesta. Incluyo el 70
/// porque en un 0800 es justo lo que hay que hacer eco.
const ECHO_FIELDS: &[u8] = &[3, 4, 7, 11, 12, 13, 37, 41, 42, 70];

impl Message {
    /// Construye la respuesta cambiando sólo el dígito de función del MTI:
    /// `0 → 1` (request → response) y `2 → 3` (advice → advice response).
    /// Copia los campos de eco; quien decide el campo 39 es el switch.
    ///
    /// ```
    /// use iso8583_sim::Message;
    ///
    /// let mut request = Message::new("0200").unwrap();
    /// request.set_field(11, "000001").unwrap();
    ///
    /// let response = request.response().unwrap();
    /// assert_eq!(response.mti(), "0210");
    /// assert_eq!(response.field(11), Some("000001"));
    /// ```
    pub fn response(&self) -> Result<Message, EncodeError> {
        // El MTI siempre tiene 4 bytes ASCII validados por `Message::new`,
        // así que `as_bytes()[2]` y los slices son seguros.
        let mti = self.mti();
        let function = mti.as_bytes()[2];
        let response_function = match function {
            b'0' => b'1',
            b'2' => b'3',
            b'1' => return Err(EncodeError::AlreadyAResponse(mti.to_string())),
            _ => return Err(EncodeError::InvalidMti(mti.to_string())),
        };

        let response_mti = format!(
            "{}{}{}",
            &mti[..2],
            char::from(response_function),
            &mti[3..]
        );
        let mut response = Message::new(&response_mti)?;

        for field in ECHO_FIELDS {
            if let Some(value) = self.field(*field) {
                response.set_field(*field, value)?;
            }
        }

        Ok(response)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn response_copies_the_echo_fields() {
        let mut request = Message::new("0200").unwrap();
        request.set_field(3, "000000").unwrap();
        request.set_field(4, "000000010000").unwrap();
        request.set_field(11, "000001").unwrap();
        request.set_field(41, "TERM0001").unwrap();
        request.set_field(43, "NO DEBE HACER ECO").unwrap();

        let response = request.response().unwrap();
        assert_eq!(response.mti(), "0210");
        assert_eq!(response.field(4), Some("000000010000"));
        assert_eq!(response.field(11), Some("000001"));
        assert_eq!(response.field(41), Some("TERM0001        "));
        assert_eq!(response.field(43), None);
    }

    #[test]
    fn response_maps_network_and_advice_mtis() {
        assert_eq!(
            Message::new("0800").unwrap().response().unwrap().mti(),
            "0810"
        );
        assert_eq!(
            Message::new("0220").unwrap().response().unwrap().mti(),
            "0230"
        );
    }

    #[test]
    fn response_refuses_an_already_response_mti() {
        let already = Message::new("0210").unwrap();
        assert!(matches!(
            already.response(),
            Err(EncodeError::AlreadyAResponse(_))
        ));
    }
}
