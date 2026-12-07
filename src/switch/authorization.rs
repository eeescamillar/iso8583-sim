//! Decisión de autorización: traduce el resultado de las reglas a un código.

use crate::security::{MacField, TestKey};
use crate::{Message, MessageError, ResponseCode};

use super::administrative::key_management::KeyStore;
use super::mac_keys;
use super::validation::{self, MacKeyManagementPolicy, MacRule, Rejection};

/// Campos administrativos que se devuelven en el `0810` para que el cliente
/// pueda correlacionar la respuesta. El 123 (CSM) no se copia: contiene el
/// material del cambio de llaves.
const ADMIN_ECHO_FIELDS: &[u8] = &[53, 120];

/// Decide la respuesta de un mensaje sin conservar estado administrativo.
///
/// Las reglas de negocio viven en el módulo de validación del switch; aquí
/// sólo se elige el código 39 que corresponde y se construye la respuesta.
///
/// Para el flujo de cambio de llaves (`161–164`) usa
/// [`authorize_with_state`]: esta función crea un [`KeyStore`] vacío y no puede
/// recordar la secuencia entre mensajes.
///
/// # Errors
///
/// Devuelve [`MessageError`] si no se puede construir la respuesta (por
/// ejemplo, si el mensaje ya era una respuesta o un campo de eco no encaja con
/// el perfil). Un rechazo de negocio no es un error: vuelve con su código 39.
pub fn authorize(request: &Message) -> Result<Message, MessageError> {
    let mut key_store = KeyStore::new();
    authorize_with_state(request, &mut key_store)
}

/// Como [`authorize`], pero conserva el estado del cambio de llaves.
///
/// El servidor comparte un [`KeyStore`] entre todos los workers y conexiones,
/// así que una secuencia `161 → 162 → 164` funciona aunque cada mensaje lo
/// atienda un hilo distinto.
///
/// # Errors
///
/// Las mismas que [`authorize`].
pub fn authorize_with_state(
    request: &Message,
    key_store: &mut KeyStore,
) -> Result<Message, MessageError> {
    authorize_with_state_and_policy(request, key_store, MacKeyManagementPolicy::Optional)
}

/// Como [`authorize_with_state`], pero permite fijar la política MAC de
/// `161`–`164`.
pub fn authorize_with_state_and_policy(
    request: &Message,
    key_store: &mut KeyStore,
    key_mac_policy: MacKeyManagementPolicy,
) -> Result<Message, MessageError> {
    // La llave se elige antes de validar: un 164 que completa la rotación se
    // autentica (y su respuesta se firma) con la llave vieja. La generación
    // nueva queda activa para el siguiente mensaje.
    let request_key = mac_keys::key_for_request(key_store, request);
    let sign_response = authenticated_mac(request, key_mac_policy, request_key);
    let mut response = request.response()?;
    let code = match validation::check_with_state_and_policy(request, key_store, key_mac_policy) {
        Ok(()) => ResponseCode::Approved,
        Err(rejection) => rejection_code(&rejection),
    };
    response.set_response_code(code)?;
    echo_administrative_fields(request, &mut response)?;

    if sign_response.is_some() {
        let field = MacField::for_message(&response);
        mac_keys::hsm_for_key(request_key).sign(&mut response, field)?;
    }

    Ok(response)
}

/// Campo del MAC de la petición, pero sólo si está presente y es válido.
///
/// La respuesta se firma únicamente si la petición venía autenticada. No se
/// firma una respuesta a un MAC ausente, inválido o prohibido.
fn authenticated_mac(
    request: &Message,
    key_mac_policy: MacKeyManagementPolicy,
    key: TestKey,
) -> Option<MacField> {
    let rule = validation::mac_rule_with_policy(request, key_mac_policy);
    if rule == MacRule::Forbidden {
        return None;
    }

    let has_mac = request.field(64).is_some() || request.field(128).is_some();
    if !has_mac {
        return None;
    }

    // En Disabled, un MAC presente en 161-164 se ignora a efectos de negocio y
    // por eso tampoco dispara la firma de la respuesta.
    if rule == MacRule::Ignored {
        return None;
    }

    let field = MacField::for_message(request);
    let valid = mac_keys::hsm_for_key(key).verify_in(request, field).ok()?;

    valid.then_some(field)
}

/// Copia los campos administrativos que sí pueden volver en el `0810`.
fn echo_administrative_fields(
    request: &Message,
    response: &mut Message,
) -> Result<(), MessageError> {
    if request.mti() != "0800" {
        return Ok(());
    }

    for field in ADMIN_ECHO_FIELDS {
        if let Some(value) = request.field(*field) {
            response.set_wire_field(*field, value)?;
        }
    }

    Ok(())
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
        // Todavía no se usan los estados 196–199: la documentación no confirma
        // que sean códigos de P-39. Hasta entonces, un problema de secuencia es
        // un error de formato.
        Rejection::MissingAdministrativeField(_)
        | Rejection::KeySequence
        | Rejection::MissingMac
        | Rejection::InvalidMac
        | Rejection::UnexpectedMac => ResponseCode::FormatError,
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
    use super::{
        MacKeyManagementPolicy, Rejection, authorize, authorize_with_state,
        authorize_with_state_and_policy, error_response, rejection_code,
    };
    use crate::switch::KeyStore;
    use crate::{MacField, Message, ResponseCode, SemanticError, SimulatedHsm};

    fn signed(mut request: Message) -> Message {
        let field = MacField::for_message(&request);
        SimulatedHsm::default()
            .authenticate(&mut request, field)
            .unwrap();
        request
    }

    fn purchase(amount: &str, code: &str) -> Message {
        let mut msg = Message::new("0200").unwrap();
        msg.set_field(3, code).unwrap();
        msg.set_field(4, amount).unwrap();
        msg.set_field(11, "000001").unwrap();
        msg.set_field(41, "TERM0001").unwrap();
        msg
    }

    fn key_message(code: &str, with_120: bool, with_123: bool) -> Message {
        let mut request = Message::new("0800").unwrap();
        request.set_field(41, "TERM0001").unwrap();
        request.set_field(70, code).unwrap();
        request.set_field(53, "0001000000000000").unwrap();
        if with_120 {
            request.set_field(120, "CHECK1").unwrap();
        }
        if with_123 {
            request.set_field(123, "CSM(SIM/OK)").unwrap();
        }
        request
    }

    #[test]
    fn approves_a_normal_purchase() {
        let response = authorize(&signed(purchase("000000010000", "000000"))).unwrap();

        assert_eq!(response.mti(), "0210");
        assert_eq!(response.field(39), Some("00"));
        assert_eq!(response.field(11), Some("000001"));
        assert_eq!(response.field(41), Some("TERM0001        "));
    }

    #[test]
    fn declines_over_the_limit() {
        let response = authorize(&signed(purchase("000000060000", "000000"))).unwrap();
        assert_eq!(response.field(39), Some("51"));
    }

    #[test]
    fn signs_the_response_when_the_request_has_a_valid_mac() {
        let request = signed(purchase("000000010000", "000000"));
        let response = authorize(&request).unwrap();

        assert_eq!(response.field(39), Some("00"));
        assert!(response.field(64).is_some());
        assert!(response.field(128).is_none());

        let field = MacField::for_message(&response);
        assert!(SimulatedHsm::default().verify_in(&response, field).unwrap());
    }

    #[test]
    fn signs_a_declined_response() {
        let request = signed(purchase("000000060000", "000000"));
        let response = authorize(&request).unwrap();

        assert_eq!(response.field(39), Some("51"));
        let field = MacField::for_message(&response);
        assert!(SimulatedHsm::default().verify_in(&response, field).unwrap());
    }

    #[test]
    fn does_not_sign_a_response_to_an_invalid_mac() {
        let mut request = signed(purchase("000000010000", "000000"));
        request.set_field(4, "000000020000").unwrap();

        let response = authorize(&request).unwrap();

        assert_eq!(response.field(39), Some("30"));
        assert!(response.field(64).is_none());
        assert!(response.field(128).is_none());
    }

    #[test]
    fn signs_a_key_response_in_the_secondary_field() {
        let request = signed(key_message("161", false, true));
        let response = authorize(&request).unwrap();

        assert_eq!(response.field(39), Some("00"));
        assert!(response.field(64).is_none());
        assert!(response.field(128).is_some());

        let field = MacField::for_message(&response);
        assert!(SimulatedHsm::default().verify_in(&response, field).unwrap());
    }

    #[test]
    fn policy_required_rejects_an_unsigned_key_message() {
        let mut store = KeyStore::new();
        let request = key_message("161", false, true);
        let response =
            authorize_with_state_and_policy(&request, &mut store, MacKeyManagementPolicy::Required)
                .unwrap();

        assert_eq!(response.field(39), Some("30"));
        assert!(response.field(64).is_none());
        assert!(response.field(128).is_none());
    }

    #[test]
    fn policy_disabled_accepts_and_does_not_sign_an_unsigned_key_message() {
        let mut store = KeyStore::new();
        let request = key_message("161", false, true);
        let response =
            authorize_with_state_and_policy(&request, &mut store, MacKeyManagementPolicy::Disabled)
                .unwrap();

        assert_eq!(response.field(39), Some("00"));
        assert!(response.field(64).is_none());
        assert!(response.field(128).is_none());
    }

    #[test]
    fn policy_optional_keeps_the_current_signed_key_flow() {
        let mut store = KeyStore::new();
        let request = signed(key_message("161", false, true));
        let response =
            authorize_with_state_and_policy(&request, &mut store, MacKeyManagementPolicy::Optional)
                .unwrap();

        assert_eq!(response.field(39), Some("00"));
        let field = MacField::for_message(&response);
        assert!(SimulatedHsm::default().verify_in(&response, field).unwrap());
    }

    #[test]
    fn rejects_a_purchase_without_mac() {
        let response = authorize(&purchase("000000010000", "000000")).unwrap();
        assert_eq!(response.field(39), Some("30"));
    }

    #[test]
    fn rejects_a_tampered_purchase() {
        let mut request = signed(purchase("000000010000", "000000"));
        request.set_field(4, "000000020000").unwrap();

        let response = authorize(&request).unwrap();
        assert_eq!(response.field(39), Some("30"));
    }

    #[test]
    fn rejects_a_missing_required_field() {
        let mut request = Message::new("0200").unwrap();
        request.set_field(3, "000000").unwrap();
        request.set_field(4, "000000010000").unwrap();
        request.set_field(11, "000001").unwrap();
        let request = signed(request);

        let response = authorize(&request).unwrap();
        assert_eq!(response.field(39), Some("30"));
    }

    #[test]
    fn rejects_an_unsupported_processing_code() {
        let response = authorize(&signed(purchase("000000010000", "123456"))).unwrap();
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
        assert_eq!(
            rejection_code(&Rejection::MissingAdministrativeField(120)),
            ResponseCode::FormatError
        );
        assert_eq!(
            rejection_code(&Rejection::KeySequence),
            ResponseCode::FormatError
        );
        assert_eq!(
            rejection_code(&Rejection::MissingMac),
            ResponseCode::FormatError
        );
        assert_eq!(
            rejection_code(&Rejection::InvalidMac),
            ResponseCode::FormatError
        );
        assert_eq!(
            rejection_code(&Rejection::UnexpectedMac),
            ResponseCode::FormatError
        );
    }

    #[test]
    fn rejects_a_field_that_breaks_the_profile_rules() {
        let mut request = purchase("000000010000", "000000");
        request
            .set_field(48, "030MERCH001           GR1 R1  ")
            .unwrap();
        let request = signed(request);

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
    fn authorizes_the_key_rotation_sequence() {
        let mut store = KeyStore::new();

        for request in [
            key_message("161", false, true),
            key_message("162", true, true),
            key_message("163", true, true),
            key_message("164", true, false),
        ] {
            let response = authorize_with_state(&request, &mut store).unwrap();
            assert_eq!(response.mti(), "0810");
            assert_eq!(
                response.field(39),
                Some("00"),
                "S-70 = {}",
                request.field(70).unwrap()
            );
        }
    }

    #[test]
    fn rejects_an_out_of_sequence_key_message() {
        let mut store = KeyStore::new();
        let response = authorize_with_state(&key_message("162", true, true), &mut store).unwrap();

        assert_eq!(response.mti(), "0810");
        assert_eq!(response.field(39), Some("30"));
    }

    #[test]
    fn key_response_echoes_slot_and_check_data() {
        let mut store = KeyStore::new();
        authorize_with_state(&key_message("161", false, true), &mut store).unwrap();

        let response = authorize_with_state(&key_message("162", true, true), &mut store).unwrap();
        assert_eq!(response.field(53), Some("0001000000000000"));
        assert_eq!(response.field(120), Some("CHECK1"));
        assert_eq!(response.field(123), None);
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
