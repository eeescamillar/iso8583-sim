//! Tipos del perfil: clase de dato, longitud y especificación.

/// Tipo de dato de un campo: numérico, alfanumérico o alfanumérico+especiales.
#[derive(Clone, Copy, Debug, PartialEq)]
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
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Length {
    Fixed(usize),
    LlVar(usize), // máximo permitido
    LllVar(usize),
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct FieldSpec {
    pub kind: Kind,
    pub length: Length,
    /// Ancho mínimo que se rellena con ceros a la izquierda antes del padding
    /// normal. `0` significa "sin mínimo".
    pub min_len: usize,
}

impl FieldSpec {
    pub(crate) const fn new(kind: Kind, length: Length) -> Self {
        Self {
            kind,
            length,
            min_len: 0,
        }
    }

    pub(crate) const fn with_min_len(kind: Kind, length: Length, min_len: usize) -> Self {
        Self {
            kind,
            length,
            min_len,
        }
    }
}
