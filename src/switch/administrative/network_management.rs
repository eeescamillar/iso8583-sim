//! Reglas de LOGON, LOGOFF y ECHO TEST.
//!
//! Estos mensajes se identifican por el campo 70 (S-70) y no llevan MAC en
//! este perfil. El switch no recuerda si un terminal ya hizo LOGON: son
//! operaciones sin estado, tal como permite la documentación.

use crate::Message;

/// Inicio de sesión.
pub(crate) const LOGON: &str = "001";
/// Cierre de sesión.
pub(crate) const LOGOFF: &str = "002";
/// Prueba de eco.
pub(crate) const ECHO_TEST: &str = "301";

const KNOWN: &[&str] = &[LOGON, LOGOFF, ECHO_TEST];

/// ¿El código S-70 pertenece a gestión de red?
pub(crate) fn is_known(code: &str) -> bool {
    KNOWN.contains(&code)
}

/// Motivo por el que un mensaje de gestión de red no es aceptable.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum NetworkManagementError {
    /// Falta el campo 70.
    MissingCode,
    /// El campo 70 no es ninguno de los códigos soportados.
    UnsupportedCode,
}

/// Valida el código de gestión de red de un `0800`.
///
/// Sólo comprueba S-70. Los campos condicionales P-53, S-120 y S-123 son
/// propios del intercambio de llaves y se validan en
/// [`key_management`](super::key_management).
pub(crate) fn check(request: &Message) -> Result<(), NetworkManagementError> {
    let code = request
        .field(70)
        .ok_or(NetworkManagementError::MissingCode)?;

    if is_known(code) {
        Ok(())
    } else {
        Err(NetworkManagementError::UnsupportedCode)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_every_documented_code() {
        for code in KNOWN {
            let mut request = Message::new("0800").unwrap();
            request.set_field(70, code).unwrap();

            assert_eq!(check(&request), Ok(()), "S-70 = {code}");
        }
    }

    #[test]
    fn rejects_a_missing_code() {
        let request = Message::new("0800").unwrap();
        assert_eq!(check(&request), Err(NetworkManagementError::MissingCode));
    }

    #[test]
    fn rejects_an_unknown_code() {
        let mut request = Message::new("0800").unwrap();
        request.set_field(70, "999").unwrap();

        assert_eq!(
            check(&request),
            Err(NetworkManagementError::UnsupportedCode)
        );
    }
}
