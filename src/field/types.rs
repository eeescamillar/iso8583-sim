//! Tipos del perfil: clase de dato, longitud y especificación.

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
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FieldSpec {
    kind: Kind,
    length: Length,
    min_len: usize,
}

impl FieldSpec {
    /// Especificación sin ancho mínimo: el padding normal de su tipo.
    pub const fn new(kind: Kind, length: Length) -> Self {
        Self {
            kind,
            length,
            min_len: 0,
        }
    }

    /// Especificación con un ancho mínimo que se rellena con ceros antes del
    /// padding normal (el campo 41 lo usa para llegar a 8).
    pub const fn with_min_len(kind: Kind, length: Length, min_len: usize) -> Self {
        Self {
            kind,
            length,
            min_len,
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
}
