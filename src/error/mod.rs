//! Errores públicos del crate.

use crate::Kind;

/// Errores al añadir un campo a un [`Profile`](crate::Profile).
///
/// El perfil no acepta especificaciones que el codec no pueda representar:
/// una longitud variable fuera de su prefijo o un `min_len` mayor que el
/// máximo producirían tramas que el decoder leería mal.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ProfileError {
    #[error("campo {field}: fuera del rango 2..=128 del bitmap")]
    InvalidFieldNumber { field: u8 },

    #[error("campo {field}: `Fixed(0)` no es una longitud válida")]
    ZeroFixedLength { field: u8 },

    #[error("campo {field}: `LlVar({max})` fuera del rango 1..=99")]
    InvalidLlVarLength { field: u8, max: usize },

    #[error("campo {field}: `LllVar({max})` fuera del rango 1..=999")]
    InvalidLllVarLength { field: u8, max: usize },

    #[error(
        "campo {field}: min_len {min_len} supera la longitud máxima {max} de la especificación"
    )]
    MinLenTooLarge {
        field: u8,
        min_len: usize,
        max: usize,
    },
}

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

    /// Falló el registro anti-replay del [`Authorizer`](crate::switch::Authorizer).
    #[error("estado de replay inconsistente")]
    ReplayState,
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
