//! Tipos del perfil: clase de dato, longitud, sensibilidad y especificación.

/// Cómo representa un campo `Debug`/`Display` de [`Message`](crate::Message).
///
/// Es sólo presentación: no afecta a
/// [`Message::field`](crate::Message::field) ni a la codificación. El valor por
/// defecto es [`Sensitivity::Masked`], de modo que un campo nuevo no se filtra
/// en logs salvo que su perfil lo marque explícitamente como
/// [`Sensitivity::Plain`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Sensitivity {
    /// El valor se muestra tal cual.
    Plain,
    /// Cada carácter se sustituye por `*`.
    #[default]
    Masked,
}

impl Sensitivity {
    /// Devuelve `value` listo para logs según esta sensibilidad.
    ///
    /// No cifra ni impide el acceso: es una ayuda de presentación.
    pub fn mask(self, value: &str) -> String {
        match self {
            Self::Plain => value.to_string(),
            Self::Masked => "*".repeat(value.chars().count()),
        }
    }
}

/// Tipo de dato de un campo: numérico, alfanumérico o alfanumérico+especiales.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    N,
    AN,
    ANS,
    /// Track 2: dígitos, `=` y `D`.
    Z,
    /// Hexadecimal ASCII (0-9, A-F).
    Hex,
}

/// Longitud de un campo: fija, variable con prefijo de 2 dígitos o de 3.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Length {
    Fixed(usize),
    LlVar(usize), // máximo permitido
    LllVar(usize),
}

/// Especificación de un campo.
///
/// Los campos son privados a propósito: una `FieldSpec` sólo entra en un
/// [`Profile`](super::Profile) pasando por
/// [`Profile::with_field`](super::Profile::with_field), que valida que la
/// longitud y el ancho mínimo sean compatibles con el wire.
///
/// La sensibilidad de presentación viaja con la especificación:
/// [`FieldSpec::new`] y [`FieldSpec::with_min_len`] crean campos
/// [`Sensitivity::Masked`]; usa [`FieldSpec::with_sensitivity`] para cambiar la
/// política de un campo concreto.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FieldSpec {
    kind: Kind,
    length: Length,
    min_len: usize,
    sensitivity: Sensitivity,
}

impl FieldSpec {
    /// Especificación sin ancho mínimo: el padding normal de su tipo.
    ///
    /// La sensibilidad por defecto es [`Sensitivity::Masked`].
    pub const fn new(kind: Kind, length: Length) -> Self {
        Self {
            kind,
            length,
            min_len: 0,
            sensitivity: Sensitivity::Masked,
        }
    }

    /// Especificación con un ancho mínimo que se rellena con ceros antes del
    /// padding normal (el campo 41 lo usa para llegar a 8).
    ///
    /// La sensibilidad por defecto es [`Sensitivity::Masked`].
    pub const fn with_min_len(kind: Kind, length: Length, min_len: usize) -> Self {
        Self {
            kind,
            length,
            min_len,
            sensitivity: Sensitivity::Masked,
        }
    }

    /// Cambia cómo se representa este campo en `Debug`/`Display`.
    pub const fn with_sensitivity(self, sensitivity: Sensitivity) -> Self {
        Self {
            kind: self.kind,
            length: self.length,
            min_len: self.min_len,
            sensitivity,
        }
    }

    /// Tipo de dato del campo.
    pub const fn kind(&self) -> Kind {
        self.kind
    }

    /// Longitud declarada del campo.
    pub const fn length(&self) -> Length {
        self.length
    }

    /// Ancho mínimo que se rellena con ceros antes del padding normal.
    /// `0` significa "sin mínimo".
    pub const fn min_len(&self) -> usize {
        self.min_len
    }

    /// Sensibilidad de presentación del campo.
    pub const fn sensitivity(&self) -> Sensitivity {
        self.sensitivity
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn field_specs_are_masked_by_default() {
        let spec = FieldSpec::new(Kind::N, Length::Fixed(6));

        assert_eq!(spec.sensitivity(), Sensitivity::Masked);
        assert_eq!(Sensitivity::default(), Sensitivity::Masked);
    }

    #[test]
    fn sensitivity_can_be_chosen_explicitly() {
        let spec = FieldSpec::new(Kind::N, Length::Fixed(6)).with_sensitivity(Sensitivity::Plain);

        assert_eq!(spec.sensitivity(), Sensitivity::Plain);
    }

    #[test]
    fn sensitivity_masks_by_character_count() {
        assert_eq!(Sensitivity::Plain.mask("AB"), "AB");
        assert_eq!(Sensitivity::Masked.mask("AñB"), "***");
    }
}
