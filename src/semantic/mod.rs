//! Reglas semánticas del perfil de simulación, separadas de la sintaxis del wire.
//!
//! No son reglas universales de ISO 8583. Valores como `SW1 ` en el campo 125
//! son decisiones de este simulador; otro perfil podría definir otras reglas.

use crate::{Message, SemanticError};

/// Valida reglas de perfil. No reemplaza la validación sintáctica del wire.
///
/// # Errors
///
/// Devuelve [`SemanticError::InvalidField`] con el número de campo y el motivo
/// cuando alguna regla no se cumple.
pub fn validate(msg: &Message) -> Result<(), SemanticError> {
    if let Some(value) = msg.field(125) {
        validate_125(value)?;
    }
    if let Some(value) = msg.field(48) {
        validate_48(value)?;
    }
    if let Some(value) = msg.field(53) {
        validate_53(value)?;
    }
    if let Some(value) = msg.field(123) {
        validate_123(msg, value)?;
    }
    Ok(())
}

fn invalid(field: u8, reason: impl Into<String>) -> SemanticError {
    SemanticError::InvalidField {
        field,
        reason: reason.into(),
    }
}

const SETTLEMENT_ORIGINATOR: &str = "SW1 ";
const SETTLEMENT_DESTINATION: &str = "SW1 ";

fn validate_125(value: &str) -> Result<(), SemanticError> {
    if value.len() != 15 {
        return Err(invalid(125, "la longitud debe ser 15"));
    }
    if &value[0..3] != "012" {
        return Err(invalid(125, "la longitud interna debe ser 012"));
    }
    if &value[3..5] != "  " {
        return Err(invalid(125, "el servicio deben ser espacios"));
    }
    if &value[5..9] != SETTLEMENT_ORIGINATOR {
        return Err(invalid(125, "originador inesperado"));
    }
    if &value[9..13] != SETTLEMENT_DESTINATION {
        return Err(invalid(125, "destino inesperado"));
    }
    if &value[13..14] != "1" {
        return Err(invalid(125, "el flag de captura debe ser '1'"));
    }
    if &value[14..15] != " " {
        return Err(invalid(125, "el flag de liquidación debe ser un espacio"));
    }
    Ok(())
}

const RETAILER_INNER_LENGTH: &str = "027";

/// Un trozo ANS debe empezar por su dato (ajustado a la izquierda)
/// y tener al menos un carácter que no sea espacio.
fn left_justified_non_blank(part: &str) -> bool {
    !part.starts_with(' ') && !part.trim().is_empty()
}

fn validate_48(value: &str) -> Result<(), SemanticError> {
    if value.len() != 30 {
        return Err(invalid(48, "la longitud debe ser 30"));
    }
    if &value[0..3] != RETAILER_INNER_LENGTH {
        return Err(invalid(48, "la longitud interna debe ser 027"));
    }
    if !left_justified_non_blank(&value[3..22]) {
        return Err(invalid(
            48,
            "la identificación debe ir a la izquierda y no estar vacía",
        ));
    }
    if !left_justified_non_blank(&value[22..26]) {
        return Err(invalid(
            48,
            "el grupo debe ir a la izquierda y no estar vacío",
        ));
    }
    if !left_justified_non_blank(&value[26..30]) {
        return Err(invalid(
            48,
            "la región debe ir a la izquierda y no estar vacía",
        ));
    }
    Ok(())
}

const KEY_TYPES: &[&str] = &["00", "01"]; // PIN, MAC
const KEY_DIRECTIONS: &[&str] = &["01", "02", "03"]; // outbound, inbound, both

fn validate_53(value: &str) -> Result<(), SemanticError> {
    if value.len() != 16 {
        return Err(invalid(53, "la longitud debe ser 16"));
    }

    let key_type = &value[0..2];
    if !KEY_TYPES.contains(&key_type) {
        return Err(invalid(53, "el tipo de llave debe ser 00 (PIN) o 01 (MAC)"));
    }

    let direction = &value[2..4];
    if !KEY_DIRECTIONS.contains(&direction) {
        return Err(invalid(53, "la dirección de la llave debe ser 01, 02 o 03"));
    }
    Ok(())
}

const INVOICE_INNER_LENGTH: &str = "020";

/// El perfil usa un único formato de 23 posiciones para el 123:
/// 3 de longitud interna y 20 de contenido. En 0800/0810 el contenido
/// se interpreta como un CSM simulado; en el resto, como número de factura.
fn validate_123(msg: &Message, value: &str) -> Result<(), SemanticError> {
    if value.len() != 23 {
        return Err(invalid(123, "la longitud debe ser 23"));
    }
    if &value[0..3] != INVOICE_INNER_LENGTH {
        return Err(invalid(123, "la longitud interna debe ser 020"));
    }

    let payload = &value[3..23];
    if !left_justified_non_blank(payload) {
        return Err(invalid(
            123,
            "el payload debe ir a la izquierda y no estar vacío",
        ));
    }

    if msg.mti() == "0800" || msg.mti() == "0810" {
        let csm = payload.trim_end();
        if !csm.starts_with("CSM(") || !csm.ends_with(')') {
            return Err(invalid(123, "el CSM debe tener la forma CSM(...)"));
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::validate;
    use crate::{Message, SemanticError};

    fn msg_with_125(value: &str) -> Message {
        let mut msg = Message::new("0210").unwrap();
        msg.set_field(125, value).unwrap();
        msg
    }

    #[test]
    fn accepts_valid_settlement_data() {
        let msg = msg_with_125("012  SW1 SW1 1 ");
        assert_eq!(validate(&msg), Ok(()));
    }

    #[test]
    fn rejects_wrong_inner_length() {
        let msg = msg_with_125("015  SW1 SW1 1 ");
        assert!(matches!(
            validate(&msg),
            Err(SemanticError::InvalidField { field: 125, .. })
        ));
    }

    #[test]
    fn rejects_wrong_capture_flag() {
        let msg = msg_with_125("012  SW1 SW1 0 ");
        assert!(validate(&msg).is_err());
    }

    #[test]
    fn rejects_wrong_originator() {
        let msg = msg_with_125("012  XXX SW1 1 ");
        assert!(validate(&msg).is_err());
    }

    fn msg_with_48(value: &str) -> Message {
        let mut msg = Message::new("0200").unwrap();
        msg.set_field(48, value).unwrap();
        msg
    }

    #[test]
    fn accepts_valid_retailer_data() {
        let msg = msg_with_48("027MERCH001           GR1 R1  ");
        assert_eq!(validate(&msg), Ok(()));
    }

    #[test]
    fn rejects_wrong_retailer_inner_length() {
        let msg = msg_with_48("030MERCH001           GR1 R1  ");
        assert!(validate(&msg).is_err());
    }

    #[test]
    fn rejects_right_justified_merchant() {
        let msg = msg_with_48("027   MERCH001        GR1 R1  ");
        assert!(validate(&msg).is_err());
    }

    #[test]
    fn rejects_blank_group() {
        let msg = msg_with_48("027MERCH001               R1  ");
        assert!(validate(&msg).is_err());
    }

    fn msg_with_53(value: &str) -> Message {
        let mut msg = Message::new("0800").unwrap();
        msg.set_field(53, value).unwrap();
        msg
    }

    #[test]
    fn accepts_pin_outbound_key_control() {
        let msg = msg_with_53("0001000000000000");
        assert_eq!(validate(&msg), Ok(()));
    }

    #[test]
    fn accepts_mac_both_directions() {
        let msg = msg_with_53("0103000000000000");
        assert_eq!(validate(&msg), Ok(()));
    }

    #[test]
    fn rejects_unknown_key_type() {
        let msg = msg_with_53("0201000000000000");
        assert!(validate(&msg).is_err());
    }

    #[test]
    fn rejects_unknown_key_direction() {
        let msg = msg_with_53("0004000000000000");
        assert!(validate(&msg).is_err());
    }

    #[test]
    fn field_64_pads_a_short_mac_with_zeros() {
        let mut msg = Message::new("0200").unwrap();
        msg.set_field(64, "78AFAF68").unwrap();
        assert_eq!(msg.field(64), Some("78AFAF6800000000"));
    }

    fn msg_with_123(mti: &str, value: &str) -> Message {
        let mut msg = Message::new(mti).unwrap();
        msg.set_field(123, value).unwrap();
        msg
    }

    #[test]
    fn accepts_valid_invoice_data() {
        let msg = msg_with_123("0200", "02000000033140000003314");
        assert_eq!(validate(&msg), Ok(()));
    }

    #[test]
    fn accepts_valid_csm_data() {
        let msg = msg_with_123("0800", "020CSM(SIM/OK)         ");
        assert_eq!(validate(&msg), Ok(()));
    }

    #[test]
    fn rejects_invoice_with_wrong_inner_length() {
        let msg = msg_with_123("0200", "02100000033140000003314");
        assert!(validate(&msg).is_err());
    }

    #[test]
    fn rejects_csm_without_csm_prefix() {
        let msg = msg_with_123("0800", "020NOTACSMMESSAGE      ");
        assert!(validate(&msg).is_err());
    }

    #[test]
    fn rejects_123_with_wrong_total_length() {
        let msg = msg_with_123("0200", "020123");
        assert!(validate(&msg).is_err());
    }
}
