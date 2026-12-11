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
        validate_123(value)?;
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
    if value.get(0..3) != Some("012") {
        return Err(invalid(125, "la longitud interna debe ser 012"));
    }
    if value.get(3..5) != Some("  ") {
        return Err(invalid(125, "el servicio deben ser espacios"));
    }
    if value.get(5..9) != Some(SETTLEMENT_ORIGINATOR) {
        return Err(invalid(125, "originador inesperado"));
    }
    if value.get(9..13) != Some(SETTLEMENT_DESTINATION) {
        return Err(invalid(125, "destino inesperado"));
    }
    if value.get(13..14) != Some("1") {
        return Err(invalid(125, "el flag de captura debe ser '1'"));
    }
    if value.get(14..15) != Some(" ") {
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
    if value.get(0..3) != Some(RETAILER_INNER_LENGTH) {
        return Err(invalid(48, "la longitud interna debe ser 027"));
    }
    if !value.get(3..22).is_some_and(left_justified_non_blank) {
        return Err(invalid(
            48,
            "la identificación debe ir a la izquierda y no estar vacía",
        ));
    }
    if !value.get(22..26).is_some_and(left_justified_non_blank) {
        return Err(invalid(
            48,
            "el grupo debe ir a la izquierda y no estar vacío",
        ));
    }
    if !value.get(26..30).is_some_and(left_justified_non_blank) {
        return Err(invalid(
            48,
            "la región debe ir a la izquierda y no estar vacía",
        ));
    }
    Ok(())
}

const KEY_TYPES: &[&str] = &["00", "01"]; // PIN, MAC
const KEY_DIRECTIONS: &[&str] = &["01", "02", "03"]; // outbound, inbound, both

/// ¿La ranura de cuatro caracteres de P-53 tiene tipo y dirección válidos?
///
/// Es la misma regla que aplica [`validate_53`]. La comparten los mensajes y el
/// archivo de estado, para que una ranura no válida no entre por una vía
/// distinta a la del wire.
pub(crate) fn is_valid_key_slot(slot: &str) -> bool {
    slot.len() == 4
        && slot
            .get(0..2)
            .is_some_and(|key_type| KEY_TYPES.contains(&key_type))
        && slot
            .get(2..4)
            .is_some_and(|direction| KEY_DIRECTIONS.contains(&direction))
}

fn validate_53(value: &str) -> Result<(), SemanticError> {
    if value.len() != 16 {
        return Err(invalid(53, "la longitud debe ser 16"));
    }

    if !value
        .get(0..2)
        .is_some_and(|key_type| KEY_TYPES.contains(&key_type))
    {
        return Err(invalid(53, "el tipo de llave debe ser 00 (PIN) o 01 (MAC)"));
    }

    if !value
        .get(2..4)
        .is_some_and(|direction| KEY_DIRECTIONS.contains(&direction))
    {
        return Err(invalid(53, "la dirección de la llave debe ser 01, 02 o 03"));
    }
    Ok(())
}

/// En este perfil, el campo 123 es siempre un Cryptographic Service Message
/// (CSM) de BASE24 Network Management, para cualquier MTI. No usamos la
/// definición de Invoice Data de BASE24-POS: ese otro producto da al 123 un
/// significado distinto y queda fuera de este simulador.
///
/// Aquí sólo se comprueba la estructura externa `CSM(...)`. No se interpretan
/// los componentes `MCL/`, `KSM/`, `ORG/`, `KD/` o `CTP/`, ni se valida
/// criptografía: un valor como `CSM(SIM/OK)` es un fixture sintético, no una
/// prueba de que el CSM sea criptográficamente válido.
fn validate_123(value: &str) -> Result<(), SemanticError> {
    let payload = value
        .strip_prefix("CSM(")
        .and_then(|rest| rest.strip_suffix(')'))
        .ok_or_else(|| invalid(123, "el CSM debe tener la forma CSM(...)"))?;

    if payload.trim().is_empty() {
        return Err(invalid(123, "el CSM no puede tener el contenido vacío"));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{validate, validate_48, validate_53};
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

    #[test]
    fn field_48_length_boundary_rejects_short_and_long_values() {
        let valid = "027MERCH001           GR1 R1  ";
        assert_eq!(valid.len(), 30);
        assert_eq!(validate_48(valid), Ok(()));

        let too_long = format!("{valid}X");
        for value in [valid.get(..29).unwrap(), too_long.as_str()] {
            assert!(
                matches!(
                    validate_48(value),
                    Err(SemanticError::InvalidField { field: 48, .. })
                ),
                "longitud {}",
                value.len()
            );
        }
    }

    #[test]
    fn field_48_too_short_values_do_not_panic() {
        for len in [0, 1, 3, 29] {
            let value = "0".repeat(len);
            assert!(
                matches!(
                    validate_48(&value),
                    Err(SemanticError::InvalidField { field: 48, .. })
                ),
                "longitud {len}"
            );
        }
    }

    #[test]
    fn field_48_multibyte_input_returns_an_error_instead_of_panicking() {
        // 30 bytes, pero el índice 3 cae dentro de `é`: el corte comprobado
        // debe devolver el error de longitud interna, no entrar en pánico.
        let value = format!("00é{}", "0".repeat(26));
        assert_eq!(value.len(), 30);
        assert!(matches!(
            validate_48(&value),
            Err(SemanticError::InvalidField { field: 48, .. })
        ));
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
    fn field_53_length_boundary_rejects_short_and_long_values() {
        let valid = "0001000000000000";
        assert_eq!(valid.len(), 16);
        assert_eq!(validate_53(valid), Ok(()));

        let too_long = format!("{valid}0");
        for value in ["", "0", "00", "000100000000000", too_long.as_str()] {
            assert!(
                matches!(
                    validate_53(value),
                    Err(SemanticError::InvalidField { field: 53, .. })
                ),
                "longitud {}",
                value.len()
            );
        }
    }

    #[test]
    fn field_53_multibyte_input_returns_an_error_instead_of_panicking() {
        // 16 bytes, pero el índice 2 cae dentro de `é`: el acceso comprobado
        // debe devolver el error de tipo de llave, no entrar en pánico.
        let value = format!("0é{}", "0".repeat(13));
        assert_eq!(value.len(), 16);
        assert!(matches!(
            validate_53(&value),
            Err(SemanticError::InvalidField { field: 53, .. })
        ));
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

    /// CSM sintético de longitud exacta, sin significado criptográfico.
    fn synthetic_csm(len: usize) -> String {
        assert!(len >= 6);
        format!("CSM({})", "X".repeat(len - 5))
    }

    #[test]
    fn accepts_a_csm_for_any_mti() {
        for mti in ["0200", "0800"] {
            let msg = msg_with_123(mti, "CSM(SIM/OK)");
            assert_eq!(validate(&msg), Ok(()), "MTI {mti}");
        }
    }

    #[test]
    fn accepts_csm_up_to_the_profile_maximum() {
        for len in [20, 150, 553] {
            let csm = synthetic_csm(len);
            let msg = msg_with_123("0800", &csm);
            assert_eq!(validate(&msg), Ok(()), "longitud {len}");
        }
    }

    #[test]
    fn rejects_content_that_is_not_a_csm() {
        for value in [
            "020CSM(SIM/OK)",
            "NOTACSMMESSAGE",
            "CSM(SIM/OK",
            "CSM()",
            "CSM(   )",
        ] {
            let msg = msg_with_123("0800", value);
            assert!(validate(&msg).is_err(), "{value}");
        }
    }
}
