//! MTI: 4 dígitos ASCII que identifican el tipo de mensaje.

use std::fmt;
use std::ops::Deref;

use crate::error::MessageError;

/// Los cuatro dígitos del MTI, ya validados.
///
/// Guardar `[u8; 4]` en lugar de `String` hace imposible construir un MTI
/// inválido después de `Mti::new`, y evita los `as_bytes()[2]` con
/// comentarios de "esto es seguro".
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Mti([u8; 4]);

impl Mti {
    /// Valida que `raw` sea exactamente 4 dígitos ASCII.
    ///
    /// ```
    /// use iso8583_sim::Mti;
    ///
    /// let mti = Mti::new("0200").unwrap();
    /// assert_eq!(mti.as_str(), "0200");
    /// assert!(Mti::new("02A0").is_err());
    /// ```
    ///
    /// # Errors
    ///
    /// Devuelve [`MessageError::InvalidMti`] si `raw` no son 4 dígitos ASCII.
    pub fn new(raw: &str) -> Result<Self, MessageError> {
        let bytes = raw.as_bytes();
        if bytes.len() != 4 || !bytes.iter().all(u8::is_ascii_digit) {
            return Err(MessageError::InvalidMti(raw.to_string()));
        }
        Ok(Self([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    /// Vista como `&str`, útil para comparar o imprimir.
    pub fn as_str(&self) -> &str {
        // Los 4 bytes son ASCII por construcción.
        std::str::from_utf8(&self.0).expect("un MTI siempre es ASCII")
    }

    /// ¿Es una petición (dígito de función `0`) o un consejo (`2`)?
    pub fn is_request(&self) -> bool {
        matches!(self.0[2], b'0' | b'2')
    }

    /// Cambia el dígito de función: `0 → 1` y `2 → 3`.
    ///
    /// Devuelve error si el MTI ya es una respuesta, porque responder a una
    /// respuesta no tiene sentido en este perfil.
    ///
    /// # Errors
    ///
    /// [`MessageError::AlreadyAResponse`] si el dígito de función ya es `1` o
    /// `3`, y [`MessageError::InvalidMti`] si no es una petición ni un consejo.
    pub fn response_mti(&self) -> Result<Self, MessageError> {
        match self.0[2] {
            b'0' => Ok(Self([self.0[0], self.0[1], b'1', self.0[3]])),
            b'2' => Ok(Self([self.0[0], self.0[1], b'3', self.0[3]])),
            b'1' | b'3' => Err(MessageError::AlreadyAResponse(self.as_str().to_string())),
            _ => Err(MessageError::InvalidMti(self.as_str().to_string())),
        }
    }
}

impl Deref for Mti {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        self.as_str()
    }
}

impl fmt::Display for Mti {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl fmt::Debug for Mti {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Mti").field(&self.as_str()).finish()
    }
}

/// Permite `msg.mti() == "0200"` sin convertir a `&str` a mano.
impl PartialEq<str> for Mti {
    fn eq(&self, other: &str) -> bool {
        self.as_str() == other
    }
}

impl PartialEq<&str> for Mti {
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == *other
    }
}

#[cfg(test)]
mod tests {
    use super::Mti;
    use crate::MessageError;

    #[test]
    fn accepts_four_ascii_digits() {
        assert_eq!(Mti::new("0200").unwrap().as_str(), "0200");
        assert_eq!(Mti::new("0800").unwrap().as_str(), "0800");
    }

    #[test]
    fn rejects_anything_else() {
        for raw in ["", "020", "02000", "02A0", "020 ", "020\n", "ñ020"] {
            assert!(
                matches!(Mti::new(raw), Err(MessageError::InvalidMti(_))),
                "{raw:?} debería ser rechazado"
            );
        }
    }

    #[test]
    fn distinguishes_requests_from_responses() {
        assert!(Mti::new("0200").unwrap().is_request());
        assert!(Mti::new("0220").unwrap().is_request());
        assert!(!Mti::new("0210").unwrap().is_request());
        assert!(!Mti::new("0230").unwrap().is_request());
    }

    #[test]
    fn maps_request_digits_to_response_digits() {
        let response = Mti::new("0200").unwrap().response_mti().unwrap();
        assert_eq!(response.as_str(), "0210");

        let advice_response = Mti::new("0220").unwrap().response_mti().unwrap();
        assert_eq!(advice_response.as_str(), "0230");
    }

    #[test]
    fn refuses_to_answer_a_response() {
        assert!(matches!(
            Mti::new("0210").unwrap().response_mti(),
            Err(MessageError::AlreadyAResponse(_))
        ));
        assert!(matches!(
            Mti::new("0230").unwrap().response_mti(),
            Err(MessageError::AlreadyAResponse(_))
        ));
    }

    #[test]
    fn derefs_to_str() {
        let mti = Mti::new("0200").unwrap();
        assert_eq!(mti.len(), 4);
        assert_eq!(&mti[..2], "02");
        assert_eq!(mti, "0200");
    }
}
