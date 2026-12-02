//! Construcción de respuestas a partir de una petición.

use crate::MessageError;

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
    ///
    /// # Errors
    ///
    /// [`MessageError::AlreadyAResponse`] si el mensaje ya es una respuesta, o
    /// [`MessageError::InvalidMti`] si el dígito de función no es `0` ni `2`.
    pub fn response(&self) -> Result<Message, MessageError> {
        let response_mti = self.mti().response_mti()?;
        let mut response = Message::new(response_mti.as_str())?;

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
            Err(MessageError::AlreadyAResponse(_))
        ));
    }
}
