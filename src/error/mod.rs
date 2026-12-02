//! Errores públicos del crate.

use crate::Kind;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum SemanticError {
    #[error("field {field}: {reason}")]
    InvalidField { field: u8, reason: String },
}

#[derive(Debug, thiserror::Error)]
pub enum MessageError {
    #[error("unknown field {0}")]
    UnknownField(u8),

    #[error("invalid MTI {0:?}: expected 4 ASCII digits")]
    InvalidMti(String),

    #[error("MTI {0:?} is already a response")]
    AlreadyAResponse(String),

    #[error("field {0}: value must not be empty")]
    EmptyField(u8),

    #[error("field {field}: at most {max} characters allowed, got {actual}")]
    InvalidLength {
        field: u8,
        max: usize,
        actual: usize,
    },

    #[error("field {field}: invalid character {character:?} for kind {kind:?}")]
    InvalidCharacter {
        field: u8,
        character: char,
        kind: Kind,
    },

    #[error("invalid bitmap field {0}: expected a data field from 2 to 128")]
    InvalidBitmapField(u8),
}

/// Errores al decodificar una trama ISO 8583.
#[derive(Debug, thiserror::Error)]
pub enum DecodeError {
    #[error("message too short: need at least {needed} bytes, got {actual}")]
    TooShort { needed: usize, actual: usize },

    #[error("invalid MTI {0:?}: expected 4 ASCII digits")]
    InvalidMti(String),

    #[error("bitmap marks field {0}, which is not in the profile")]
    UnknownField(u8),

    #[error("field {field}: invalid length prefix {prefix:?}")]
    InvalidLengthPrefix { field: u8, prefix: String },

    #[error("field {field}: declared length {length} exceeds maximum {max}")]
    LengthTooLarge {
        field: u8,
        length: usize,
        max: usize,
    },

    #[error("field {field}: truncated value (need {needed} bytes, {remaining} left)")]
    Truncated {
        field: u8,
        needed: usize,
        remaining: usize,
    },

    #[error("field {field}: value is not valid ASCII")]
    InvalidEncoding { field: u8 },

    #[error("field {field}: {source}")]
    InvalidField {
        field: u8,
        #[source]
        source: MessageError,
    },

    #[error("{0} trailing bytes after the last field")]
    TrailingBytes(usize),
}
