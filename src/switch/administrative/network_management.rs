//! Reglas de LOGON, LOGOFF y ECHO TEST.
//!
//! Estos mensajes se identifican por el campo 70 (S-70) y no llevan MAC en
//! este perfil. El switch no recuerda si un terminal ya hizo LOGON: son
//! operaciones sin estado, tal como permite la documentación.

/// Código S-70 de gestión de red, ya interpretado.
///
/// La conversión desde el wire ocurre una sola vez en el límite de validación;
/// a partir de ahí el despacho es un `match` exhaustivo sobre estas variantes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NetworkCode {
    /// Inicio de sesión (`001`).
    Logon,
    /// Cierre de sesión (`002`).
    Logoff,
    /// Prueba de eco (`301`).
    EchoTest,
}

impl NetworkCode {
    /// Todos los códigos de gestión de red soportados.
    #[cfg(test)]
    pub(crate) const ALL: &[Self] = &[Self::Logon, Self::Logoff, Self::EchoTest];

    /// Interpreta un S-70; `None` si no pertenece a gestión de red.
    pub(crate) fn from_code(code: &str) -> Option<Self> {
        Some(match code {
            "001" => Self::Logon,
            "002" => Self::Logoff,
            "301" => Self::EchoTest,
            _ => return None,
        })
    }

    /// Valor de S-70 en el wire.
    #[cfg(test)]
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Logon => "001",
            Self::Logoff => "002",
            Self::EchoTest => "301",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_every_documented_code() {
        for &code in NetworkCode::ALL {
            assert_eq!(NetworkCode::from_code(code.as_str()), Some(code));
        }
    }

    #[test]
    fn rejects_an_unknown_code() {
        assert_eq!(NetworkCode::from_code("999"), None);
        assert_eq!(NetworkCode::from_code("161"), None);
    }

    #[test]
    fn wire_values_match_the_protocol() {
        assert_eq!(NetworkCode::Logon.as_str(), "001");
        assert_eq!(NetworkCode::Logoff.as_str(), "002");
        assert_eq!(NetworkCode::EchoTest.as_str(), "301");
    }
}
