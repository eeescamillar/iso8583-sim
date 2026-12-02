//! Reglas de autorización puras, sin sockets.

use crate::{Message, MessageError, ResponseCode};

const APPROVAL_LIMIT: u64 = 50_000;
const REQUIRED_0200: &[u8] = &[3, 4, 11, 41];

/// Decide la respuesta de un mensaje.
///
/// # Errors
///
/// Devuelve [`MessageError`] si no se puede construir la respuesta (por
/// ejemplo, si el mensaje ya era una respuesta o un campo de eco no encaja con
/// el perfil). Un rechazo de negocio no es un error: vuelve con su código 39.
pub fn authorize(request: &Message) -> Result<Message, MessageError> {
    let mut response = request.response()?;

    // Un 0800 es gestión de red: no hay monto que autorizar.
    if request.mti() == "0800" {
        response.set_response_code(ResponseCode::Approved)?;
        return Ok(response);
    }

    // Sólo las compras 0200 entran a la lógica de autorización.
    if request.mti() != "0200" {
        response.set_response_code(ResponseCode::InvalidTransaction)?;
        return Ok(response);
    }

    // Sin estos campos no hay suficiente información para autorizar.
    if REQUIRED_0200
        .iter()
        .any(|field| request.field(*field).is_none())
    {
        response.set_response_code(ResponseCode::FormatError)?;
        return Ok(response);
    }

    // Sólo soportamos compra (`000000`).
    if request.field(3) != Some("000000") {
        response.set_response_code(ResponseCode::InvalidTransaction)?;
        return Ok(response);
    }

    // El campo 4 son centavos con ceros a la izquierda. Si no se puede leer,
    // fallamos cerrado: nunca tratamos un monto ilegible como cero.
    let amount = match request.field(4).and_then(parse_amount) {
        Some(amount) => amount,
        None => {
            response.set_response_code(ResponseCode::FormatError)?;
            return Ok(response);
        }
    };
    if amount > APPROVAL_LIMIT {
        response.set_response_code(ResponseCode::InsufficientFunds)?;
        return Ok(response);
    }

    response.set_response_code(ResponseCode::Approved)?;
    Ok(response)
}

fn parse_amount(value: &str) -> Option<u64> {
    value.parse().ok()
}

/// Respuesta mínima cuando `authorize` no pudo construir la normal.
pub(crate) fn error_response(request: &Message) -> Result<Message, MessageError> {
    let mut response = request.response()?;
    response.set_response_code(ResponseCode::FormatError)?;
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::{authorize, error_response, parse_amount};
    use crate::Message;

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
    fn echoes_network_management_on_0800() {
        let mut request = Message::new("0800").unwrap();
        request.set_field(70, "001").unwrap();

        let response = authorize(&request).unwrap();
        assert_eq!(response.mti(), "0810");
        assert_eq!(response.field(70), Some("001"));
        assert_eq!(response.field(39), Some("00"));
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
    fn amount_parser_fails_closed() {
        assert_eq!(parse_amount("000000010000"), Some(10_000));
        assert_eq!(parse_amount("12X"), None);
        assert_eq!(parse_amount(""), None);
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
