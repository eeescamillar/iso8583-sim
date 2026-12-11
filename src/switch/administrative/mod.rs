//! Reglas de los mensajes administrativos `0800`/`0810`.
//!
//! El campo 70 se convierte una sola vez a [`AdministrativeCode`] y el despacho
//! usa un `match` exhaustivo sobre gestión de red o cambio de llaves.

pub(crate) mod key_management;
pub(crate) mod network_management;

use crate::Message;

use key_management::KeyCode;
use network_management::NetworkCode;

/// Código administrativo ya interpretado: gestión de red o cambio de llaves.
///
/// La conversión desde S-70 ocurre una sola vez aquí, en el límite de
/// validación; después el despacho no vuelve a comparar cadenas.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AdministrativeCode {
    /// LOGON, LOGOFF o ECHO TEST.
    Network(NetworkCode),
    /// `161`–`164`.
    Key(KeyCode),
}

impl AdministrativeCode {
    /// Interpreta un S-70; `None` si no es un código administrativo conocido.
    pub(crate) fn from_code(code: &str) -> Option<Self> {
        NetworkCode::from_code(code)
            .map(Self::Network)
            .or_else(|| KeyCode::from_code(code).map(Self::Key))
    }
}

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

    match AdministrativeCode::from_code(code) {
        Some(AdministrativeCode::Network(
            NetworkCode::Logon | NetworkCode::Logoff | NetworkCode::EchoTest,
        )) => Ok(()),
        Some(AdministrativeCode::Key(code)) => {
            key_management::check(code, request, key_store).map_err(AdministrativeError::Key)
        }
        None => Err(AdministrativeError::UnsupportedCode),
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
    fn classifies_every_known_code_once() {
        for &code in NetworkCode::ALL {
            assert_eq!(
                AdministrativeCode::from_code(code.as_str()),
                Some(AdministrativeCode::Network(code))
            );
        }
        for &code in KeyCode::ALL {
            assert_eq!(
                AdministrativeCode::from_code(code.as_str()),
                Some(AdministrativeCode::Key(code))
            );
        }
        assert_eq!(AdministrativeCode::from_code("999"), None);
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
