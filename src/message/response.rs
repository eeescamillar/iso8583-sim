//! Construcción de respuestas a partir de una petición.

use crate::{MessageError, Profile};

use super::Message;

/// Campos que el switch devuelve tal cual en la respuesta. Incluyo el 70
/// porque en un 0800 es justo lo que hay que hacer eco.
const ECHO_FIELDS: &[u8] = &[3, 4, 7, 11, 12, 13, 37, 41, 42, 70];

impl Message {
    /// Construye la respuesta cambiando sólo el dígito de función del MTI:
    /// `0 → 1` (request → response) y `2 → 3` (advice → advice response).
    /// Copia los campos de eco validándolos con el perfil por defecto; quien
    /// decide el campo 39 es el switch.
    ///
    /// Para un perfil propio usa [`Message::response_with`]. `Profile` describe
    /// la estructura de campos; las reglas semánticas viven en
    /// [`crate::semantic`].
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
                response.set_wire_field(*field, value)?;
            }
        }

        Ok(response)
    }

    /// Como [`Message::response`], pero normaliza los campos de eco con
    /// `profile` en vez de con el perfil por defecto.
    ///
    /// Es importante cuando la petición se construyó con
    /// [`Message::set_field_with`]: si el perfil cambia, por ejemplo, el campo
    /// `41`, `response()` volvería a aplicar las reglas del simulador y podría
    /// dar un valor distinto —o un error— aunque la petición fuera válida.
    ///
    /// ```
    /// use iso8583_sim::{FieldSpec, Kind, Length, Message, Profile};
    ///
    /// let profile = Profile::new()
    ///     .with_field(41, FieldSpec::new(Kind::AN, Length::Fixed(8)))
    ///     .unwrap();
    ///
    /// let mut request = Message::new("0200").unwrap();
    /// request.set_field_with(&profile, 41, "T1").unwrap();
    ///
    /// let response = request.response_with(&profile).unwrap();
    /// assert_eq!(response.field(41), Some("T1      "));
    /// ```
    ///
    /// # Errors
    ///
    /// Los mismos que [`Message::response`] para el MTI, más los de insertar un
    /// valor ya canónico con el perfil recibido: `UnknownField` si `profile` no
    /// conoce alguno de los campos de eco, o un error de longitud/carácter si
    /// el valor canónico de la petición no encaja con esa especificación.
    pub fn response_with(&self, profile: &Profile) -> Result<Message, MessageError> {
        let response_mti = self.mti().response_mti()?;
        let mut response = Message::new(response_mti.as_str())?;

        for field in ECHO_FIELDS {
            if let Some(value) = self.field(*field) {
                response.set_wire_field_with(profile, *field, value)?;
            }
        }

        Ok(response)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{FieldSpec, Kind, Length};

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

    #[test]
    fn response_copies_padded_an_echo_fields() {
        let mut request = Message::new("0200").unwrap();
        request.set_field(37, "ABC123").unwrap();

        let response = request.response().unwrap();
        assert_eq!(response.field(37), Some("ABC123      "));
    }

    #[test]
    fn response_with_keeps_the_custom_normalization() {
        let profile = Profile::new()
            .with_field(3, FieldSpec::new(Kind::N, Length::Fixed(6)))
            .unwrap()
            .with_field(41, FieldSpec::new(Kind::AN, Length::Fixed(8)))
            .unwrap();

        let mut request = Message::new("0200").unwrap();
        request.set_field_with(&profile, 3, "000000").unwrap();
        request.set_field_with(&profile, 41, "T1").unwrap();

        let response = request.response_with(&profile).unwrap();
        assert_eq!(response.mti(), "0210");
        assert_eq!(response.field(3), Some("000000"));
        assert_eq!(response.field(41), Some("T1      "));

        // Con el perfil del simulador el mismo valor se rellena hasta 16.
        assert_eq!(request.response().unwrap().field(41).unwrap().len(), 16);
    }

    #[test]
    fn response_with_accepts_values_the_default_profile_would_reject() {
        let profile = Profile::new()
            .with_field(41, FieldSpec::new(Kind::ANS, Length::LlVar(20)))
            .unwrap();

        let terminal = "T".repeat(20);
        let mut request = Message::new("0200").unwrap();
        request.set_field_with(&profile, 41, &terminal).unwrap();

        let response = request.response_with(&profile).unwrap();
        assert_eq!(response.field(41), Some(terminal.as_str()));

        assert!(matches!(
            request.response(),
            Err(MessageError::InvalidLength {
                field: 41,
                max: 16,
                actual: 20
            })
        ));
    }

    #[test]
    fn response_with_rejects_an_echo_field_missing_from_the_profile() {
        let profile = Profile::new()
            .with_field(3, FieldSpec::new(Kind::N, Length::Fixed(6)))
            .unwrap();

        let mut request = Message::new("0200").unwrap();
        request.set_field(3, "000000").unwrap();
        request.set_field(11, "000001").unwrap();

        assert!(matches!(
            request.response_with(&profile),
            Err(MessageError::UnknownField(11))
        ));
    }
}
