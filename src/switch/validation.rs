//! Reglas de validación de una petición, sin construir respuestas.
//!
//! Aquí sólo se decide *si* una petición es aceptable y, si no lo es, *por
//! qué*. Traducir ese motivo a un [`ResponseCode`] es trabajo de
//! [`authorize`](super::authorize).

use crate::{Message, SemanticError, semantic};

use super::administrative::network_management::{self, NetworkManagementError};

/// Límite de aprobación en centavos (50.000 = 500,00).
pub(crate) const APPROVAL_LIMIT: u64 = 50_000;

/// Campos que una compra `0200` necesita para poder autorizarse.
pub(crate) const REQUIRED_0200: &[u8] = &[3, 4, 11, 41];

/// Motivo por el que una petición no se aprueba.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Rejection {
    /// Un campo no cumple las reglas semánticas del perfil (48, 53, 123, 125).
    InvalidSemanticData(SemanticError),
    /// El MTI no es una compra `0200` ni una gestión de red `0800`.
    UnsupportedMti,
    /// Falta alguno de los campos de [`REQUIRED_0200`].
    MissingRequiredField,
    /// El código de proceso (campo 3) no es compra `000000`.
    UnsupportedProcessingCode,
    /// El monto (campo 4) no se puede leer como número.
    UnreadableAmount,
    /// El monto supera [`APPROVAL_LIMIT`].
    AmountOverLimit,
    /// Un `0800` no trae el campo 70 con el código de gestión de red.
    MissingNetworkCode,
    /// El campo 70 no es un código administrativo soportado.
    UnsupportedNetworkCode,
}

/// Comprueba las reglas de negocio de una petición.
///
/// Primero aplica [`semantic::validate`], porque un campo con el formato
/// correcto en el wire puede seguir siendo inválido para el perfil. Después,
/// un `0800` se valida como gestión de red según el campo 70; el resto sólo
/// puede ser una compra `0200`.
///
/// # Errors
///
/// Devuelve el primer [`Rejection`] que encuentre, en el mismo orden en que la
/// petición se valida: semántica, MTI/código de red, campos obligatorios,
/// código de proceso y monto.
pub(crate) fn check(request: &Message) -> Result<(), Rejection> {
    // Las reglas del perfil se aplican a cualquier MTI, incluido el 0800.
    semantic::validate(request).map_err(Rejection::InvalidSemanticData)?;

    // Un 0800 es gestión de red: no hay monto que autorizar.
    if request.mti() == "0800" {
        return check_network_management(request);
    }

    // Sólo las compras 0200 entran a la lógica de autorización.
    if request.mti() != "0200" {
        return Err(Rejection::UnsupportedMti);
    }

    // Sin estos campos no hay suficiente información para autorizar.
    if REQUIRED_0200
        .iter()
        .any(|field| request.field(*field).is_none())
    {
        return Err(Rejection::MissingRequiredField);
    }

    // Sólo soportamos compra (`000000`).
    if request.field(3) != Some("000000") {
        return Err(Rejection::UnsupportedProcessingCode);
    }

    // El campo 4 son centavos con ceros a la izquierda. Si no se puede leer,
    // fallamos cerrado: nunca tratamos un monto ilegible como cero.
    let amount = request
        .field(4)
        .and_then(parse_amount)
        .ok_or(Rejection::UnreadableAmount)?;
    if amount > APPROVAL_LIMIT {
        return Err(Rejection::AmountOverLimit);
    }

    Ok(())
}

/// Traduce los errores de S-70 a los motivos del switch.
fn check_network_management(request: &Message) -> Result<(), Rejection> {
    network_management::check(request).map_err(|error| match error {
        NetworkManagementError::MissingCode => Rejection::MissingNetworkCode,
        NetworkManagementError::UnsupportedCode => Rejection::UnsupportedNetworkCode,
    })
}

fn parse_amount(value: &str) -> Option<u64> {
    value.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::{Rejection, check, parse_amount};
    use crate::{FieldSpec, Kind, Length, Message, Profile};

    fn purchase(amount: &str, code: &str) -> Message {
        let mut msg = Message::new("0200").unwrap();
        msg.set_field(3, code).unwrap();
        msg.set_field(4, amount).unwrap();
        msg.set_field(11, "000001").unwrap();
        msg.set_field(41, "TERM0001").unwrap();
        msg
    }

    #[test]
    fn accepts_a_normal_purchase() {
        assert_eq!(check(&purchase("000000010000", "000000")), Ok(()));
    }

    #[test]
    fn accepts_network_management_without_purchase_fields() {
        let mut request = Message::new("0800").unwrap();
        request.set_field(70, "001").unwrap();

        assert_eq!(check(&request), Ok(()));
    }

    #[test]
    fn accepts_logoff_and_echo_test() {
        for code in ["002", "301"] {
            let mut request = Message::new("0800").unwrap();
            request.set_field(70, code).unwrap();

            assert_eq!(check(&request), Ok(()), "S-70 = {code}");
        }
    }

    #[test]
    fn rejects_network_management_without_code() {
        let request = Message::new("0800").unwrap();

        assert_eq!(check(&request), Err(Rejection::MissingNetworkCode));
    }

    #[test]
    fn rejects_an_unknown_network_code() {
        let mut request = Message::new("0800").unwrap();
        request.set_field(70, "999").unwrap();

        assert_eq!(check(&request), Err(Rejection::UnsupportedNetworkCode));
    }

    #[test]
    fn rejects_a_missing_required_field() {
        let mut request = Message::new("0200").unwrap();
        request.set_field(3, "000000").unwrap();
        request.set_field(4, "000000010000").unwrap();
        request.set_field(11, "000001").unwrap();

        assert_eq!(check(&request), Err(Rejection::MissingRequiredField));
    }

    #[test]
    fn rejects_an_unsupported_mti() {
        let mut request = Message::new("0100").unwrap();
        request.set_field(3, "000000").unwrap();
        request.set_field(4, "000000010000").unwrap();
        request.set_field(11, "000001").unwrap();
        request.set_field(41, "TERM0001").unwrap();

        assert_eq!(check(&request), Err(Rejection::UnsupportedMti));
    }

    #[test]
    fn rejects_an_unsupported_processing_code() {
        assert_eq!(
            check(&purchase("000000010000", "123456")),
            Err(Rejection::UnsupportedProcessingCode)
        );
    }

    #[test]
    fn rejects_an_unreadable_amount() {
        // Con el perfil por defecto el campo 4 es N y rechazaría "12X" al
        // construirlo. Un perfil que lo declare AN permite ejercitar la rama
        // defensiva: el switch nunca debe leer un monto inválido como cero.
        let profile = Profile::simulator()
            .with_field(4, FieldSpec::new(Kind::AN, Length::Fixed(12)))
            .unwrap();

        let mut request = Message::new("0200").unwrap();
        request.set_field_with(&profile, 3, "000000").unwrap();
        request.set_field_with(&profile, 4, "12X").unwrap();
        request.set_field_with(&profile, 11, "000001").unwrap();
        request.set_field_with(&profile, 41, "TERM0001").unwrap();

        assert_eq!(check(&request), Err(Rejection::UnreadableAmount));
    }

    #[test]
    fn rejects_an_amount_over_the_limit() {
        assert_eq!(
            check(&purchase("000000060000", "000000")),
            Err(Rejection::AmountOverLimit)
        );
    }

    #[test]
    fn accepts_a_purchase_with_valid_profile_data() {
        let mut request = purchase("000000010000", "000000");
        request
            .set_field(48, "027MERCH001           GR1 R1  ")
            .unwrap();

        assert_eq!(check(&request), Ok(()));
    }

    #[test]
    fn rejects_a_field_that_breaks_the_profile_rules() {
        let mut request = purchase("000000010000", "000000");
        request
            .set_field(48, "030MERCH001           GR1 R1  ")
            .unwrap();

        assert!(matches!(
            check(&request),
            Err(Rejection::InvalidSemanticData(_))
        ));
    }

    #[test]
    fn semantic_rules_also_apply_to_0800() {
        // El 0800 no pasa por la autorización de compras, pero sus campos
        // privados siguen teniendo reglas de perfil.
        let mut request = Message::new("0800").unwrap();
        request.set_field(70, "001").unwrap();
        request.set_field(123, "020NOTACSMMESSAGE      ").unwrap();

        assert!(matches!(
            check(&request),
            Err(Rejection::InvalidSemanticData(_))
        ));
    }

    #[test]
    fn amount_parser_fails_closed() {
        assert_eq!(parse_amount("000000010000"), Some(10_000));
        assert_eq!(parse_amount("12X"), None);
        assert_eq!(parse_amount(""), None);
    }
}
