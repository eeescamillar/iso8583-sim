//! Flujo administrativo y de llaves (cambio de llaves `161`–`164`).
use crate::security::{MacField, TestKey};
use crate::switch::administrative::key_management::KeyStore;
use crate::switch::mac_keys;
use crate::switch::validation::{self, MacKeyManagementPolicy, Rejection};
use crate::{Message, MessageError, ResponseCode};

const ADMIN_ECHO_FIELDS: &[u8] = &[53, 120];
pub(crate) fn authorize_store_with_policy(
    request: &Message,
    key_store: &mut KeyStore,
    key_mac_policy: MacKeyManagementPolicy,
) -> Result<Message, MessageError> {
    // Un reintento exacto de un `164` ya completado se valida contra una vista
    // con las generaciones anteriores. Esa vista no se confirma: el estado real
    // ya está `Completed` y no debe avanzar otra vez. Sólo se copia el almacén
    // completo cuando la petición va a mutarlo de verdad.
    let mut retry_view = key_store.pending_retry_view(request);
    let mut staged = if retry_view.is_none() {
        validation::may_update_key_state(request).then(|| key_store.clone())
    } else {
        None
    };

    // El par de llaves se elige antes de validar: un 164 que completa la
    // rotación se autentica y se responde con las llaves de la dirección
    // objetivo todavía en su generación vieja. La generación nueva queda activa
    // para el siguiente mensaje.
    //
    // La transición se aplica sobre una copia. Sólo se confirma si la respuesta
    // se construye y se firma correctamente; si algo falla, el `KeyStore` del
    // llamador no cambia.
    //
    // Autenticación y decisión están separadas: la primera verifica el MAC una
    // sola vez y devuelve el campo que permite decidir si hay que firmar la
    // respuesta. La segunda aplica las reglas de negocio sobre una petición ya
    // autenticada.
    let (mut keys, mut authenticated, mut code) = {
        let store = select_store(&mut retry_view, &mut staged, key_store);
        let keys = mac_keys::keys_for_request(store, request);
        let authenticated = validation::authenticate(request, store, key_mac_policy);
        let code = decision_code(request, store, &authenticated);
        (keys, authenticated, code)
    };

    // Si el reintento no verifica con la llave anterior, el terminal pudo
    // recibir el `164` y estar firmando ya con la nueva. En ese caso se valida
    // contra el estado real, que sigue `Completed` y no vuelve a rotar.
    if retry_view.is_some() && matches!(authenticated, Err(Rejection::InvalidMac)) {
        retry_view = None;
        staged = validation::may_update_key_state(request).then(|| key_store.clone());
        let store = select_store(&mut retry_view, &mut staged, key_store);
        keys = mac_keys::keys_for_request(store, request);
        authenticated = validation::authenticate(request, store, key_mac_policy);
        code = decision_code(request, store, &authenticated);
    }

    let mut response = response_with_code(request, code)?;

    if matches!(&authenticated, Ok(Some(_))) {
        let field = MacField::for_message(&response);
        mac_keys::hsm_for_key(keys.response).sign(&mut response, field)?;
    }

    if let Some(staged) = staged {
        *key_store = staged;
    }
    Ok(response)
}
fn select_store<'a>(
    retry_view: &'a mut Option<KeyStore>,
    staged: &'a mut Option<KeyStore>,
    key_store: &'a mut KeyStore,
) -> &'a mut KeyStore {
    if let Some(view) = retry_view {
        view
    } else if let Some(staged) = staged {
        staged
    } else {
        key_store
    }
}
fn decision_code(
    request: &Message,
    store: &mut KeyStore,
    authenticated: &Result<Option<MacField>, Rejection>,
) -> ResponseCode {
    match authenticated {
        Ok(_) => match validation::decide(request, store) {
            Ok(()) => ResponseCode::Approved,
            Err(rejection) => rejection_code(&rejection),
        },
        Err(rejection) => rejection_code(rejection),
    }
}
pub(crate) fn response_with_code(
    request: &Message,
    code: ResponseCode,
) -> Result<Message, MessageError> {
    let mut response = request.response()?;
    response.set_response_code(code)?;
    echo_administrative_fields(request, &mut response)?;
    Ok(response)
}
pub(crate) fn sign_business_response(
    response: &Message,
    key: TestKey,
) -> Result<Message, MessageError> {
    let mut signed = response.clone();
    let field = MacField::for_message(&signed);
    mac_keys::hsm_for_key(key).sign(&mut signed, field)?;
    Ok(signed)
}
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
pub(crate) fn rejection_code(rejection: &Rejection) -> ResponseCode {
    match rejection {
        Rejection::InvalidSemanticData(_) => ResponseCode::FormatError,
        Rejection::UnsupportedMti | Rejection::UnsupportedProcessingCode => {
            ResponseCode::InvalidTransaction
        }
        Rejection::MissingRequiredField
        | Rejection::InvalidTerminal
        | Rejection::UnreadableAmount => ResponseCode::FormatError,
        Rejection::AmountOverLimit => ResponseCode::InsufficientFunds,
        Rejection::MissingNetworkCode => ResponseCode::FormatError,
        Rejection::UnsupportedNetworkCode => ResponseCode::InvalidTransaction,
        // Todavía no se usan los estados 196–199: la documentación no confirma
        // que sean códigos de P-39. Hasta entonces, un problema de secuencia es
        // un error de formato.
        Rejection::MissingAdministrativeField(_)
        | Rejection::KeySequence
        | Rejection::PendingCompletionConflict
        | Rejection::KeyStoreFull
        | Rejection::MissingMac
        | Rejection::InvalidMac
        | Rejection::UnexpectedMac => ResponseCode::FormatError,
    }
}
