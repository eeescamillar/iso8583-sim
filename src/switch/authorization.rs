//! Decisión de autorización: traduce el resultado de las reglas a un código.

use crate::{Message, MessageError, ResponseCode};

use super::validation::{self, Rejection};

/// Decide la respuesta de un mensaje.
///
/// Las reglas de negocio viven en el módulo de validación del switch; aquí
/// sólo se elige el código 39 que corresponde y se construye la respuesta.
///
/// # Errors
///
/// Devuelve [`MessageError`] si no se puede construir la respuesta (por
/// ejemplo, si el mensaje ya era una respuesta o un campo de eco no encaja con
/// el perfil). Un rechazo de negocio no es un error: vuelve con su código 39.
pub fn authorize(request: &Message) -> Result<Message, MessageError> {
    let mut response = request.response()?;
    let code = match validation::check(request) {
        Ok(()) => ResponseCode::Approved,
        Err(rejection) => rejection_code(&rejection),
    };
    response.set_response_code(code)?;
    Ok(response)
}

/// Código 39 que corresponde a cada motivo de rechazo.
fn rejection_code(rejection: &Rejection) -> ResponseCode {
    match rejection {
        Rejection::InvalidSemanticData(_) => ResponseCode::FormatError,
        Rejection::UnsupportedMti | Rejection::UnsupportedProcessingCode => {
            ResponseCode::InvalidTransaction
        }
        Rejection::MissingRequiredField | Rejection::UnreadableAmount => ResponseCode::FormatError,
        Rejection::AmountOverLimit => ResponseCode::InsufficientFunds,
        Rejection::MissingNetworkCode => ResponseCode::FormatError,
        Rejection::UnsupportedNetworkCode => ResponseCode::InvalidTransaction,
    }
}

/// Respuesta mínima cuando `authorize` no pudo construir la normal.
pub(crate) fn error_response(request: &Message) -> Result<Message, MessageError> {
    let mut response = request.response()?;
    response.set_response_code(ResponseCode::FormatError)?;
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::{Rejection, authorize, error_response, rejection_code};
    use crate::{Message, ResponseCode, SemanticError};

    fn purchase(amount: &str, code: &str) -> Message {
        let mut msg = Message::new("0200").unwrap();
        msg.set_field(3, code).unwrap();
        msg.set_field(4, amount).unwrap();
        msg.set_field(11, "000001").unwrap();
        msg.set_field(41, "TERM0001").unwrap();
        msg
    }

    #[test]
    fn approves_a_normal_purchase() {
        let response = authorize(&purchase("000000010000", "000000")).unwrap();

        assert_eq!(response.mti(), "0210");
        assert_eq!(response.field(39), Some("00"));
        assert_eq!(response.field(11), Some("000001"));
        assert_eq!(response.field(41), Some("TERM0001        "));
    }

    #[test]
    fn declines_over_the_limit() {
        let response = authorize(&purchase("000000060000", "000000")).unwrap();
        assert_eq!(response.field(39), Some("51"));
    }

    #[test]
    fn rejects_a_missing_required_field() {
        let mut request = Message::new("0200").unwrap();
        request.set_field(3, "000000").unwrap();
        request.set_field(4, "000000010000").unwrap();
        request.set_field(11, "000001").unwrap();

        let response = authorize(&request).unwrap();
        assert_eq!(response.field(39), Some("30"));
    }

    #[test]
    fn rejects_an_unsupported_processing_code() {
        let response = authorize(&purchase("000000010000", "123456")).unwrap();
        assert_eq!(response.field(39), Some("12"));
    }

    #[test]
    fn maps_each_rejection_to_a_response_code() {
        let semantic = Rejection::InvalidSemanticData(SemanticError::InvalidField {
            field: 48,
            reason: "motivo".into(),
        });

        assert_eq!(rejection_code(&semantic), ResponseCode::FormatError);
        assert_eq!(
            rejection_code(&Rejection::UnsupportedMti),
            ResponseCode::InvalidTransaction
        );
        assert_eq!(
            rejection_code(&Rejection::UnsupportedProcessingCode),
            ResponseCode::InvalidTransaction
        );
        assert_eq!(
            rejection_code(&Rejection::MissingRequiredField),
            ResponseCode::FormatError
        );
        assert_eq!(
            rejection_code(&Rejection::UnreadableAmount),
            ResponseCode::FormatError
        );
        assert_eq!(
            rejection_code(&Rejection::AmountOverLimit),
            ResponseCode::InsufficientFunds
        );
        assert_eq!(
            rejection_code(&Rejection::MissingNetworkCode),
            ResponseCode::FormatError
        );
        assert_eq!(
            rejection_code(&Rejection::UnsupportedNetworkCode),
            ResponseCode::InvalidTransaction
        );
    }

    #[test]
    fn rejects_a_field_that_breaks_the_profile_rules() {
        let mut request = purchase("000000010000", "000000");
        request
            .set_field(48, "030MERCH001           GR1 R1  ")
            .unwrap();

        let response = authorize(&request).unwrap();
        assert_eq!(response.field(39), Some("30"));
    }

    #[test]
    fn echoes_network_management_on_0800() {
        let mut request = Message::new("0800").unwrap();
        request.set_field(70, "001").unwrap();

        let response = authorize(&request).unwrap();
        assert_eq!(response.mti(), "0810");
        assert_eq!(response.field(70), Some("001"));
        assert_eq!(response.field(39), Some("00"));
    }

    #[test]
    fn approves_logoff_and_echo_test() {
        for code in ["002", "301"] {
            let mut request = Message::new("0800").unwrap();
            request.set_field(70, code).unwrap();

            let response = authorize(&request).unwrap();
            assert_eq!(response.mti(), "0810");
            assert_eq!(response.field(70), Some(code));
            assert_eq!(response.field(39), Some("00"));
        }
    }

    #[test]
    fn rejects_network_management_without_code() {
        let request = Message::new("0800").unwrap();

        let response = authorize(&request).unwrap();
        assert_eq!(response.mti(), "0810");
        assert_eq!(response.field(39), Some("30"));
    }

    #[test]
    fn rejects_an_unknown_network_code() {
        let mut request = Message::new("0800").unwrap();
        request.set_field(70, "999").unwrap();

        let response = authorize(&request).unwrap();
        assert_eq!(response.mti(), "0810");
        assert_eq!(response.field(70), Some("999"));
        assert_eq!(response.field(39), Some("12"));
    }

    #[test]
    fn rejects_an_unsupported_mti() {
        let mut request = Message::new("0100").unwrap();
        request.set_field(3, "000000").unwrap();
        request.set_field(4, "000000010000").unwrap();
        request.set_field(11, "000001").unwrap();
        request.set_field(41, "TERM0001").unwrap();

        let response = authorize(&request).unwrap();
        assert_eq!(response.mti(), "0110");
        assert_eq!(response.field(39), Some("12"));
    }

    #[test]
    fn error_response_echoes_and_reports_a_format_error() {
        let request = purchase("000000010000", "000000");
        let response = error_response(&request).unwrap();

        assert_eq!(response.mti(), "0210");
        assert_eq!(response.field(11), Some("000001"));
        assert_eq!(response.field(39), Some("30"));
    }
}
