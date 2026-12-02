//! Errores públicos del crate.

use crate::Kind;

/// Errores de las reglas semánticas del perfil.
///
/// La sintaxis del wire se valida en el codec; estas reglas miran el
/// significado de los campos (48, 53, 123, 125…).
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum SemanticError {
    #[error("campo {field}: {reason}")]
    InvalidField { field: u8, reason: String },
}

/// Errores al construir o validar un mensaje.
///
/// Lo devuelven `Message::new`, `set_field`, `response` y `authorize`, no sólo
/// el encoder, por eso ya no se llama `EncodeError`.
#[derive(Debug, thiserror::Error)]
pub enum MessageError {
    #[error("campo desconocido {0}")]
    UnknownField(u8),

    #[error("MTI inválido {0:?}: se esperaban 4 dígitos ASCII")]
    InvalidMti(String),

    #[error("el MTI {0:?} ya es una respuesta")]
    AlreadyAResponse(String),

    #[error("campo {0}: el valor no puede estar vacío")]
    EmptyField(u8),

    #[error("campo {field}: máximo {max} caracteres, recibidos {actual}")]
    InvalidLength {
        field: u8,
        max: usize,
        actual: usize,
    },

    #[error("campo {field}: carácter inválido {character:?} para el tipo {kind:?}")]
    InvalidCharacter {
        field: u8,
        character: char,
        kind: Kind,
    },

    #[error("campo de bitmap inválido {0}: se esperaba un campo de datos entre 2 y 128")]
    InvalidBitmapField(u8),
}

/// Errores al decodificar una trama ISO 8583.
#[derive(Debug, thiserror::Error)]
pub enum DecodeError {
    #[error("mensaje demasiado corto: se necesitan al menos {needed} bytes, hay {actual}")]
    TooShort { needed: usize, actual: usize },

    #[error("MTI inválido {0:?}: se esperaban 4 dígitos ASCII")]
    InvalidMti(String),

    #[error("el bitmap marca el campo {0}, que no está en el perfil")]
    UnknownField(u8),

    #[error("campo {field}: prefijo de longitud inválido {prefix:?}")]
    InvalidLengthPrefix { field: u8, prefix: String },

    #[error("campo {field}: la longitud declarada {length} supera el máximo {max}")]
    LengthTooLarge {
        field: u8,
        length: usize,
        max: usize,
    },

    #[error("campo {field}: valor truncado (faltan {needed} bytes, quedan {remaining})")]
    Truncated {
        field: u8,
        needed: usize,
        remaining: usize,
    },

    #[error("campo {field}: el valor no es ASCII válido")]
    InvalidEncoding { field: u8 },

    #[error("campo {field}: {source}")]
    InvalidField {
        field: u8,
        #[source]
        source: MessageError,
    },

    #[error("quedan {0} bytes después del último campo")]
    TrailingBytes(usize),
}
