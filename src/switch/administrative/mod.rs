//! Reglas de los mensajes administrativos `0800`/`0810`.

pub(crate) mod key_management;
pub(crate) mod network_management;

use crate::Message;

/// Motivo por el que un `0800` no es aceptable.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum AdministrativeError {
    /// Falta el campo 70.
    MissingCode,
    /// El campo 70 no es un código administrativo soportado.
    UnsupportedCode,
    /// El código es de cambio de llaves y su secuencia no es válida.
    Key(key_management::KeyManagementError),
}

/// Valida el código de gestión de red o la secuencia de cambio de llaves.
pub(crate) fn check(
    request: &Message,
    key_store: &mut key_management::KeyStore,
) -> Result<(), AdministrativeError> {
    let code = request.field(70).ok_or(AdministrativeError::MissingCode)?;

    if network_management::is_known(code) {
        network_management::check(request).map_err(|error| match error {
            network_management::NetworkManagementError::MissingCode => {
                AdministrativeError::MissingCode
            }
            network_management::NetworkManagementError::UnsupportedCode => {
                AdministrativeError::UnsupportedCode
            }
        })
    } else if key_management::is_key_code(code) {
        key_management::check(code, request, key_store).map_err(AdministrativeError::Key)
    } else {
        Err(AdministrativeError::UnsupportedCode)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::switch::administrative::key_management::KeyStore;

    fn message(code: &str) -> Message {
        let mut request = Message::new("0800").unwrap();
        request.set_field(41, "TERM0001").unwrap();
        request.set_field(70, code).unwrap();
        request
    }

    #[test]
    fn dispatches_network_management() {
        let mut store = KeyStore::new();

        assert_eq!(check(&message("001"), &mut store), Ok(()));
        assert_eq!(check(&message("002"), &mut store), Ok(()));
        assert_eq!(check(&message("301"), &mut store), Ok(()));
    }

    #[test]
    fn rejects_missing_and_unknown_codes() {
        let mut store = KeyStore::new();

        assert_eq!(
            check(&Message::new("0800").unwrap(), &mut store),
            Err(AdministrativeError::MissingCode)
        );
        assert_eq!(
            check(&message("999"), &mut store),
            Err(AdministrativeError::UnsupportedCode)
        );
    }

    #[test]
    fn dispatches_key_management() {
        let mut store = KeyStore::new();
        let mut request = message("161");
        request.set_field(53, "0001000000000000").unwrap();
        request.set_field(123, "CSM(SIM/OK)").unwrap();

        assert_eq!(check(&request, &mut store), Ok(()));
    }

    #[test]
    fn reports_key_sequence_errors() {
        let mut store = KeyStore::new();
        let mut request = message("162");
        request.set_field(53, "0001000000000000").unwrap();
        request.set_field(120, "CHECK1").unwrap();
        request.set_field(123, "CSM(SIM/OK)").unwrap();

        assert_eq!(
            check(&request, &mut store),
            Err(AdministrativeError::Key(
                key_management::KeyManagementError::Sequence
            ))
        );
    }
}
