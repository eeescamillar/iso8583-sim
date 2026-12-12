//! Reglas de validación de una petición, sin construir respuestas.
//!
//! Aquí sólo se decide *si* una petición es aceptable y, si no lo es, *por
//! qué*. Traducir ese motivo a un [`ResponseCode`] es trabajo de
//! [`authorize`](super::authorize).

use crate::security::{HsmError, MacField};
use crate::{Message, SemanticError, semantic};

use super::administrative::key_management::{KeyCode, KeyManagementError, KeyStore, TerminalId};
use super::administrative::{self, AdministrativeCode, AdministrativeError};
use super::mac_keys;

/// Límite de aprobación en centavos (50.000 = 500,00).
pub(crate) const APPROVAL_LIMIT: u64 = 50_000;

/// Campos que una compra `0200` necesita para poder autorizarse.
pub(crate) const REQUIRED_0200: &[u8] = &[3, 4, 7, 11, 41];

/// Motivo por el que una petición no se aprueba.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Rejection {
    /// Un campo no cumple las reglas semánticas del perfil (48, 53, 123, 125).
    InvalidSemanticData(SemanticError),
    /// El MTI no es una compra `0200` ni una gestión de red `0800`.
    UnsupportedMti,
    /// Falta alguno de los campos de [`REQUIRED_0200`].
    MissingRequiredField,
    /// P-41 no identifica un terminal (por ejemplo, es sólo relleno).
    ///
    /// La identidad elige la partición de llaves, así que no puede caer de
    /// forma silenciosa a la generación inicial.
    InvalidTerminal,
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
    /// Falta un campo condicional del cambio de llaves (`53`, `120` o `123`).
    MissingAdministrativeField(u8),
    /// La secuencia de cambio de llaves no permite este mensaje.
    KeySequence,
    /// Hay un `164` pendiente de acuse y este mensaje no es un reintento exacto.
    PendingCompletionConflict,
    /// El almacén de estado alcanzó el máximo de terminales permitidas.
    KeyStoreFull,
    /// La compra no lleva el MAC que exige el perfil.
    MissingMac,
    /// El MAC no cubre el mensaje o no tiene el formato esperado.
    InvalidMac,
    /// El mensaje administrativo no debe llevar MAC.
    UnexpectedMac,
}

/// Qué hace el perfil con el MAC de un mensaje.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MacRule {
    /// El mensaje debe llevar un MAC válido.
    Required,
    /// Si lleva MAC se verifica; si no, se acepta.
    Optional,
    /// No se exige MAC y, si viene, se ignora.
    Ignored,
    /// El mensaje no debe llevar MAC.
    Forbidden,
}

/// Política de MAC para la secuencia administrativa de cambio de llaves
/// (`161`–`164`).
///
/// La documentación trata este MAC como condicional cuando se usan llaves MAC
/// dinámicas. Esta política hace explícita la decisión del simulador en lugar
/// de mezclarla con las reglas del protocolo.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MacKeyManagementPolicy {
    /// No se aplica autenticación MAC a `161`–`164`: no se exige y, si viene un
    /// campo MAC, no se verifica. Tampoco se comprueba la ambigüedad de
    /// P-64/S-128: esa validación estructural vive en `verify_in`, que esta
    /// política no invoca.
    Disabled,
    /// Si `161`–`164` trae MAC se verifica; si no, se acepta.
    ///
    /// Es el comportamiento actual del simulador.
    #[default]
    Optional,
    /// `161`–`164` debe traer un MAC válido.
    Required,
}

impl MacKeyManagementPolicy {
    const fn as_rule(self) -> MacRule {
        match self {
            Self::Disabled => MacRule::Ignored,
            Self::Optional => MacRule::Optional,
            Self::Required => MacRule::Required,
        }
    }
}

/// ¿El mensaje puede modificar el estado administrativo de llaves?
///
/// Sólo la secuencia `161`–`164` muta el `KeyStore`; compras y gestión de red
/// no lo tocan.
pub(crate) fn may_update_key_state(request: &Message) -> bool {
    request.mti() == "0800" && request.field(70).and_then(KeyCode::from_code).is_some()
}

/// ¿El mensaje necesita una identidad de terminal válida para elegir llaves?
pub(crate) fn requires_terminal_identity(request: &Message) -> bool {
    request.mti() == "0200" || may_update_key_state(request)
}

/// ¿P-41 identifica un terminal real (no ausente ni sólo relleno)?
pub(crate) fn terminal_identity_is_valid(request: &Message) -> bool {
    TerminalId::from_message(request).is_some()
}

/// Comprueba las reglas de negocio de una petición.
///
/// Usa la política por defecto para `161`–`164`:
/// [`MacKeyManagementPolicy::Optional`].
#[cfg(test)]
pub(crate) fn check_with_state(
    request: &Message,
    key_store: &mut KeyStore,
) -> Result<(), Rejection> {
    check_with_state_and_policy(request, key_store, MacKeyManagementPolicy::Optional)
}

/// Autentica una petición y decide las reglas que deben aplicarse antes de la
/// decisión de negocio.
///
/// Es la primera mitad de [`check_with_state_and_policy`]. Devuelve el campo
/// MAC de la petición cuando se verificó un MAC válido y la respuesta debe
/// firmarse. Devuelve `None` cuando el perfil no exige autenticación o el MAC
/// es opcional y está ausente. Así la verificación ocurre una sola vez y la
/// autorización conserva la información necesaria para firmar la respuesta.
///
/// Este orden importa: la semántica, los campos obligatorios, la identidad de
/// P-41 y el MAC se comprueban **antes** de cualquier regla de negocio. La
/// autorización puede reclamar una operación entre esta función y
/// [`decide`](Self::decide).
///
/// # Errors
///
/// Devuelve el primer [`Rejection`] de la fase de autenticación: semántica,
/// MTI, campos obligatorios, identidad o MAC.
pub(crate) fn authenticate(
    request: &Message,
    key_store: &KeyStore,
    key_mac_policy: MacKeyManagementPolicy,
) -> Result<Option<MacField>, Rejection> {
    // Las reglas del perfil se aplican a cualquier MTI, incluido el 0800.
    semantic::validate(request).map_err(Rejection::InvalidSemanticData)?;

    // Un 0800 es administrativo: no hay monto que autorizar.
    if request.mti() == "0800" {
        // La administración de llaves necesita una identidad válida para
        // consultar su partición. Se rechaza antes de verificar el MAC para no
        // caer a la generación inicial cuando P-41 es sólo relleno.
        if requires_terminal_identity(request) && !terminal_identity_is_valid(request) {
            return Err(Rejection::MissingAdministrativeField(41));
        }
        return check_mac(request, key_mac_policy, key_store);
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

    // P-41 es la clave de partición de las llaves: debe identificar un terminal
    // antes de verificar el MAC. Un campo presente pero vacío no vale.
    if requires_terminal_identity(request) && !terminal_identity_is_valid(request) {
        return Err(Rejection::InvalidTerminal);
    }

    // El MAC se comprueba antes que las reglas de negocio: una petición sin
    // autenticar no debe llegar a la decisión de autorización.
    check_mac(request, key_mac_policy, key_store)
}

/// Aplica las reglas de negocio de una petición ya autenticada.
///
/// Es la segunda mitad de [`check_with_state_and_policy`]. Presupone que
/// [`authenticate`](Self::authenticate) ya validó la semántica, los campos
/// obligatorios, la identidad y el MAC; no vuelve a hacerlo. Para un `0800`
/// ejecuta la comprobación administrativa (que puede mutar `key_store`); para
/// una compra `0200` comprueba el código de proceso y el monto.
///
/// # Errors
///
/// Devuelve el [`Rejection`] de negocio correspondiente.
pub(crate) fn decide(request: &Message, key_store: &mut KeyStore) -> Result<(), Rejection> {
    if request.mti() == "0800" {
        return administrative::check(request, key_store).map_err(admin_rejection);
    }

    // Defensa por si alguien llama a `decide` sin pasar por `authenticate`.
    if request.mti() != "0200" {
        return Err(Rejection::UnsupportedMti);
    }

    decide_purchase(request)
}

/// Reglas de negocio de una compra `0200` ya autenticada.
///
/// No consulta ni muta el [`KeyStore`]: la compra no cambia el estado
/// administrativo y su llave ya se eligió al autenticar.
pub(crate) fn decide_purchase(request: &Message) -> Result<(), Rejection> {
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

/// Como [`check_with_state`], pero permite fijar la política MAC de los
/// mensajes de cambio de llaves (`161`–`164`).
///
/// Compone [`authenticate`](Self::authenticate) y [`decide`](Self::decide):
/// primero autentica (semántica, MTI, campos obligatorios, identidad y MAC) y
/// después aplica las reglas de negocio.
///
/// `key_store` conserva la fase del cambio de llaves entre mensajes. Para
/// mensajes sin secuencia se puede pasar un [`KeyStore::new`].
///
/// # Errors
///
/// Devuelve el primer [`Rejection`] que encuentre, en el mismo orden en que la
/// petición se valida: semántica, MTI/código administrativo, campos
/// obligatorios, MAC, código de proceso y monto.
#[cfg(test)]
pub(crate) fn check_with_state_and_policy(
    request: &Message,
    key_store: &mut KeyStore,
    key_mac_policy: MacKeyManagementPolicy,
) -> Result<(), Rejection> {
    authenticate(request, key_store, key_mac_policy)?;
    decide(request, key_store)
}

/// Regla de MAC del perfil simulado para esta petición.
///
/// Las compras siempre se autentican. En administración, LOGON/LOGOFF/ECHO TEST
/// no llevan MAC. El cambio de llaves (`161`–`164`) depende de
/// `key_mac_policy`, porque la condición exacta es de despliegue/llave y no una
/// regla fija que podamos inventar aquí.
pub(crate) fn mac_rule_with_policy(
    request: &Message,
    key_mac_policy: MacKeyManagementPolicy,
) -> MacRule {
    match request.mti().as_str() {
        "0200" => MacRule::Required,
        "0800" => match request.field(70).and_then(AdministrativeCode::from_code) {
            Some(AdministrativeCode::Network(_)) => MacRule::Forbidden,
            Some(AdministrativeCode::Key(_)) => key_mac_policy.as_rule(),
            // Sin código o con uno desconocido manda el error administrativo.
            None => MacRule::Optional,
        },
        _ => MacRule::Optional,
    }
}

/// Aplica [`mac_rule_with_policy`] al mensaje.
///
/// Devuelve el campo MAC verificado cuando la respuesta debe firmarse. Un MAC
/// opcional ausente, un MAC ignorado o un mensaje sin MAC válido no producen
/// firma.
fn check_mac(
    request: &Message,
    key_mac_policy: MacKeyManagementPolicy,
    key_store: &KeyStore,
) -> Result<Option<MacField>, Rejection> {
    let has_mac = request.field(64).is_some() || request.field(128).is_some();
    let rule = mac_rule_with_policy(request, key_mac_policy);

    match rule {
        MacRule::Required => verify_mac(request, key_store).map(Some),
        MacRule::Optional if has_mac => verify_mac(request, key_store).map(Some),
        MacRule::Optional | MacRule::Ignored => Ok(None),
        MacRule::Forbidden if has_mac => Err(Rejection::UnexpectedMac),
        MacRule::Forbidden => Ok(None),
    }
}

/// Recalcula el MAC en el campo que corresponde a la cobertura del mensaje.
fn verify_mac(request: &Message, key_store: &KeyStore) -> Result<MacField, Rejection> {
    let hsm = mac_keys::hsm_for_request(key_store, request);
    let field = MacField::for_message(request);

    match hsm.verify_in(request, field) {
        Ok(true) => Ok(field),
        Ok(false) | Err(HsmError::MalformedMac { .. }) | Err(HsmError::Message(_)) => {
            Err(Rejection::InvalidMac)
        }
        Err(HsmError::MissingMac) => Err(Rejection::MissingMac),
        // `verify_in` rechaza mensajes con los dos campos MAC a la vez; para
        // autorización eso es un MAC inválido, no una compra autenticada.
        Err(HsmError::AmbiguousMac) => Err(Rejection::InvalidMac),
    }
}

/// Traduce los errores administrativos a los motivos del switch.
fn admin_rejection(error: AdministrativeError) -> Rejection {
    match error {
        AdministrativeError::MissingCode => Rejection::MissingNetworkCode,
        AdministrativeError::UnsupportedCode => Rejection::UnsupportedNetworkCode,
        AdministrativeError::Key(KeyManagementError::MissingField(field)) => {
            Rejection::MissingAdministrativeField(field)
        }
        AdministrativeError::Key(KeyManagementError::Sequence) => Rejection::KeySequence,
        AdministrativeError::Key(KeyManagementError::PendingConflict) => {
            Rejection::PendingCompletionConflict
        }
        AdministrativeError::Key(KeyManagementError::StoreFull) => Rejection::KeyStoreFull,
    }
}

fn parse_amount(value: &str) -> Option<u64> {
    value.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::{
        MacKeyManagementPolicy, Rejection, admin_rejection, authenticate, check_with_state,
        check_with_state_and_policy, decide, parse_amount,
    };
    use crate::switch::KeyStore;
    use crate::switch::administrative::{AdministrativeError, key_management::KeyManagementError};
    use crate::{
        FieldSpec, Kind, Length, MacField, Message, Profile, SimulatedHsm, TestKey, TestKeyStore,
    };

    fn check(request: &Message) -> Result<(), Rejection> {
        check_with_state(request, &mut KeyStore::new())
    }

    fn signed(mut request: Message) -> Message {
        let field = MacField::for_message(&request);
        SimulatedHsm::default()
            .authenticate(&mut request, field)
            .unwrap();
        request
    }

    fn sign_with(key: TestKey, mut request: Message) -> Message {
        let field = MacField::for_message(&request);
        SimulatedHsm::new(TestKeyStore::new(key))
            .authenticate(&mut request, field)
            .unwrap();
        request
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

    fn purchase(amount: &str, code: &str) -> Message {
        let mut msg = Message::new("0200").unwrap();
        msg.set_field(3, code).unwrap();
        msg.set_field(4, amount).unwrap();
        msg.set_field(7, "0101120000").unwrap();
        msg.set_field(11, "000001").unwrap();
        msg.set_field(41, "TERM0001").unwrap();
        msg
    }

    #[test]
    fn accepts_a_normal_purchase() {
        assert_eq!(check(&signed(purchase("000000010000", "000000"))), Ok(()));
    }

    #[test]
    fn authenticate_reports_whether_the_response_must_be_signed() {
        let store = KeyStore::new();
        let signed_purchase = signed(purchase("000000010000", "000000"));
        assert_eq!(
            authenticate(&signed_purchase, &store, MacKeyManagementPolicy::Optional),
            Ok(Some(MacField::Primary))
        );

        let mut network = Message::new("0800").unwrap();
        network.set_field(70, "001").unwrap();
        assert_eq!(
            authenticate(&network, &store, MacKeyManagementPolicy::Optional),
            Ok(None)
        );

        let unsigned_key_request = key_message("161", false, true);
        assert_eq!(
            authenticate(
                &unsigned_key_request,
                &store,
                MacKeyManagementPolicy::Optional
            ),
            Ok(None)
        );

        let signed_key_request = signed(key_message("161", false, true));
        assert_eq!(
            authenticate(
                &signed_key_request,
                &store,
                MacKeyManagementPolicy::Optional
            ),
            Ok(Some(MacField::Secondary))
        );
    }

    #[test]
    fn disabled_policy_does_not_report_a_signable_mac() {
        let mut request = key_message("161", false, true);
        request.set_field(128, "0000000000000000").unwrap();

        assert_eq!(
            authenticate(&request, &KeyStore::new(), MacKeyManagementPolicy::Disabled),
            Ok(None)
        );
    }

    #[test]
    fn disabled_admin_policy_still_requires_a_purchase_mac() {
        let request = purchase("000000010000", "000000");

        assert_eq!(
            authenticate(&request, &KeyStore::new(), MacKeyManagementPolicy::Disabled),
            Err(Rejection::MissingMac)
        );
    }

    #[test]
    fn forbidden_mac_is_rejected_during_authentication() {
        let mut request = Message::new("0800").unwrap();
        request.set_field(70, "001").unwrap();
        let request = signed(request);

        assert_eq!(
            authenticate(&request, &KeyStore::new(), MacKeyManagementPolicy::Optional),
            Err(Rejection::UnexpectedMac)
        );
    }

    #[test]
    fn decide_applies_business_rules_without_rechecking_the_mac() {
        let request = signed(purchase("000000060000", "000000"));
        assert_eq!(
            authenticate(&request, &KeyStore::new(), MacKeyManagementPolicy::Optional),
            Ok(Some(MacField::Primary))
        );
        assert_eq!(
            decide(&request, &mut KeyStore::new()),
            Err(Rejection::AmountOverLimit)
        );
    }

    #[test]
    fn rejects_a_purchase_without_mac() {
        assert_eq!(
            check(&purchase("000000010000", "000000")),
            Err(Rejection::MissingMac)
        );
    }

    #[test]
    fn rejects_a_purchase_with_a_tampered_amount() {
        let mut request = signed(purchase("000000010000", "000000"));
        request.set_field(4, "000000020000").unwrap();

        assert_eq!(check(&request), Err(Rejection::InvalidMac));
    }

    #[test]
    fn rejects_a_purchase_with_the_mac_in_the_wrong_field() {
        let mut request = purchase("000000010000", "000000");
        SimulatedHsm::default()
            .authenticate(&mut request, MacField::Primary)
            .unwrap();
        // Forzamos un campo alto después de firmar: la cobertura pasa a S-128
        // y P-64 deja de ser el MAC esperado.
        request.set_field(70, "001").unwrap();

        assert_eq!(check(&request), Err(Rejection::MissingMac));
    }

    #[test]
    fn rejects_a_purchase_with_both_mac_fields() {
        // Monto fuera de límite: si la petición llegara a las reglas de
        // negocio, el rechazo sería AmountOverLimit. Debe ganar el MAC.
        let mut request = purchase("000000990000", "000000");
        request.set_field(64, "0000000000000000").unwrap();
        SimulatedHsm::default()
            .sign(&mut request, MacField::Secondary)
            .unwrap();

        assert_eq!(check(&request), Err(Rejection::InvalidMac));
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
    fn network_management_must_not_carry_mac() {
        let mut request = Message::new("0800").unwrap();
        request.set_field(70, "001").unwrap();
        let request = signed(request);

        assert_eq!(check(&request), Err(Rejection::UnexpectedMac));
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
    fn accepts_a_change_request_with_its_conditional_fields() {
        let request = key_message("161", false, true);
        assert_eq!(check(&request), Ok(()));
    }

    #[test]
    fn verifies_an_optional_mac_on_a_key_message() {
        let request = signed(key_message("161", false, true));
        assert_eq!(check(&request), Ok(()));

        let mut tampered = request;
        tampered.set_field(53, "0002000000000000").unwrap();
        assert_eq!(check(&tampered), Err(Rejection::InvalidMac));
    }

    #[test]
    fn key_mac_policy_required_rejects_missing_mac() {
        let mut store = KeyStore::new();
        let request = key_message("161", false, true);

        assert_eq!(
            check_with_state_and_policy(&request, &mut store, MacKeyManagementPolicy::Required),
            Err(Rejection::MissingMac)
        );
    }

    #[test]
    fn key_mac_policy_required_accepts_a_valid_mac() {
        let mut store = KeyStore::new();
        let request = signed(key_message("161", false, true));

        assert_eq!(
            check_with_state_and_policy(&request, &mut store, MacKeyManagementPolicy::Required),
            Ok(())
        );
    }

    #[test]
    fn key_mac_policy_disabled_ignores_a_present_mac() {
        let mut store = KeyStore::new();
        let mut request = key_message("161", false, true);
        // MAC presente pero basura: Disabled no lo verifica.
        request.set_field(128, "0000000000000000").unwrap();

        assert_eq!(
            check_with_state_and_policy(&request, &mut store, MacKeyManagementPolicy::Disabled),
            Ok(())
        );
    }

    #[test]
    fn key_mac_policy_does_not_change_network_management_rules() {
        let mut store = KeyStore::new();
        let mut request = Message::new("0800").unwrap();
        request.set_field(70, "001").unwrap();
        request = signed(request);

        assert_eq!(
            check_with_state_and_policy(&request, &mut store, MacKeyManagementPolicy::Required),
            Err(Rejection::UnexpectedMac)
        );
    }

    #[test]
    fn rejects_a_new_key_without_a_previous_request() {
        let request = key_message("162", true, true);
        assert_eq!(check(&request), Err(Rejection::KeySequence));
    }

    #[test]
    fn rejects_a_key_message_missing_a_conditional_field() {
        let request = key_message("162", false, true);
        assert_eq!(
            check(&request),
            Err(Rejection::MissingAdministrativeField(120))
        );
    }

    #[test]
    fn key_sequence_uses_the_provided_store() {
        let mut store = KeyStore::new();

        assert_eq!(
            check_with_state(&key_message("161", false, true), &mut store),
            Ok(())
        );
        assert_eq!(
            check_with_state(&key_message("162", true, true), &mut store),
            Ok(())
        );
        assert_eq!(
            check_with_state(&key_message("164", true, false), &mut store),
            Ok(())
        );
    }

    #[test]
    fn rejects_a_key_message_without_p41() {
        for code in ["161", "162", "163", "164"] {
            let mut request = Message::new("0800").unwrap();
            request.set_field(70, code).unwrap();
            request.set_field(53, "0001000000000000").unwrap();
            request.set_field(120, "CHECK1").unwrap();
            request.set_field(123, "CSM(SIM/OK)").unwrap();

            assert_eq!(
                check(&request),
                Err(Rejection::MissingAdministrativeField(41)),
                "S-70 = {code}"
            );
        }
    }

    #[test]
    fn key_generations_are_isolated_between_terminals() {
        let mut store = KeyStore::new();

        // Rotación completa de 0103 para TERM0001, firmando con la generación
        // vigente en cada paso.
        for (code, with_120, with_123) in [
            ("161", false, true),
            ("162", true, true),
            ("164", true, false),
        ] {
            let mut request = key_message(code, with_120, with_123);
            request.set_field(53, "0103000000000000").unwrap();
            let request = signed(request);
            assert_eq!(
                check_with_state(&request, &mut store),
                Ok(()),
                "S-70 = {code}"
            );
        }

        // TERM0001 ya usa la llave rotada.
        let mut first = purchase("000000010000", "000000");
        first.set_field(41, "TERM0001").unwrap();
        let first = sign_with(TestKey::synthetic_rotated(), first);
        assert_eq!(check_with_state(&first, &mut store), Ok(()));

        // La misma llave rotada no autentica una compra de TERM0002, que sigue
        // en la generación 0: la rotación no se hereda entre terminales.
        let mut second = purchase("000000010000", "000000");
        second.set_field(41, "TERM0002").unwrap();
        let second = sign_with(TestKey::synthetic_rotated(), second);
        assert_eq!(
            check_with_state(&second, &mut store),
            Err(Rejection::InvalidMac)
        );
    }

    #[test]
    fn rejects_a_purchase_with_a_blank_terminal_identity() {
        let mut request = purchase("000000010000", "000000");
        // Ocho espacios pasan la longitud mínima de P-41, pero no identifican
        // ningún terminal.
        request.set_field(41, "        ").unwrap();
        let request = signed(request);

        assert_eq!(check(&request), Err(Rejection::InvalidTerminal));
    }

    #[test]
    fn rejects_a_purchase_without_p41_before_checking_the_mac() {
        let mut request = Message::new("0200").unwrap();
        request.set_field(3, "000000").unwrap();
        request.set_field(4, "000000010000").unwrap();
        request.set_field(7, "0101120000").unwrap();
        request.set_field(11, "000001").unwrap();

        assert_eq!(check(&request), Err(Rejection::MissingRequiredField));
    }

    #[test]
    fn rejects_a_purchase_without_transmission_time_before_checking_the_mac() {
        let mut request = Message::new("0200").unwrap();
        request.set_field(3, "000000").unwrap();
        request.set_field(4, "000000010000").unwrap();
        request.set_field(11, "000001").unwrap();
        request.set_field(41, "TERM0001").unwrap();
        let request = signed(request);

        assert_eq!(check(&request), Err(Rejection::MissingRequiredField));
    }

    #[test]
    fn rejects_a_blank_p41_on_a_key_message_before_checking_the_mac() {
        let mut store = KeyStore::new();
        let mut request = key_message("161", false, true);
        request.set_field(41, "        ").unwrap();
        let request = signed(request);

        assert_eq!(
            check_with_state(&request, &mut store),
            Err(Rejection::MissingAdministrativeField(41))
        );
    }

    #[test]
    fn rejects_a_missing_required_field() {
        let mut request = Message::new("0200").unwrap();
        request.set_field(3, "000000").unwrap();
        request.set_field(4, "000000010000").unwrap();
        request.set_field(11, "000001").unwrap();
        let request = signed(request);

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
            check(&signed(purchase("000000010000", "123456"))),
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
        request.set_field_with(&profile, 7, "0101120000").unwrap();
        request.set_field_with(&profile, 11, "000001").unwrap();
        request.set_field_with(&profile, 41, "TERM0001").unwrap();
        let request = signed(request);

        assert_eq!(check(&request), Err(Rejection::UnreadableAmount));
    }

    #[test]
    fn rejects_an_amount_over_the_limit() {
        assert_eq!(
            check(&signed(purchase("000000060000", "000000"))),
            Err(Rejection::AmountOverLimit)
        );
    }

    #[test]
    fn accepts_a_purchase_with_valid_profile_data() {
        let mut request = purchase("000000010000", "000000");
        request
            .set_field(48, "027MERCH001           GR1 R1  ")
            .unwrap();
        let request = signed(request);

        assert_eq!(check(&request), Ok(()));
    }

    #[test]
    fn rejects_a_field_that_breaks_the_profile_rules() {
        let mut request = purchase("000000010000", "000000");
        request
            .set_field(48, "030MERCH001           GR1 R1  ")
            .unwrap();
        let request = signed(request);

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
        request.set_field(123, "NOTACSMMESSAGE").unwrap();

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

    #[test]
    fn store_full_maps_to_key_store_full_rejection() {
        assert_eq!(
            admin_rejection(AdministrativeError::Key(KeyManagementError::StoreFull)),
            Rejection::KeyStoreFull
        );
    }
}
