//! Reglas de autorización puras, sin sockets.

use crate::{EncodeError, Message};

const APPROVAL_LIMIT: u64 = 50_000;
const REQUIRED_0200: &[u8] = &[3, 4, 11, 41];

pub fn authorize(request: &Message) -> Result<Message, EncodeError> {
    let mut response = request.response()?;

    // Un 0800 es gestión de red: no hay monto que autorizar.
    if request.mti() == "0800" {
        response.set_field(39, "00")?;
        return Ok(response);
    }

    // Sin estos campos no hay suficiente información para autorizar.
    if REQUIRED_0200
        .iter()
        .any(|field| request.field(*field).is_none())
    {
        response.set_field(39, "30")?;
        return Ok(response);
    }

    // Sólo soportamos compra (`000000`).
    if request.field(3) != Some("000000") {
        response.set_field(39, "12")?;
        return Ok(response);
    }

    // El campo 4 son centavos con ceros a la izquierda. Ya sabemos que existe.
    let amount: u64 = request.field(4).unwrap_or("0").parse().unwrap_or(0);
    if amount > APPROVAL_LIMIT {
        response.set_field(39, "51")?;
        return Ok(response);
    }

    response.set_field(39, "00")?;
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::authorize;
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
}
