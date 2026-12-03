//! Simulador didáctico de ISO 8583.
//!
//! El crate está separado por responsabilidades, de dentro hacia fuera:
//! perfil de campos, codec del wire, modelo de mensaje, transporte y switch.
//! Las rutas públicas (`Message`, `mask_field`, `framing`, `semantic`) se
//! mantienen estables mediante re-exports.

mod codec;
mod error;
mod field;
mod message;
pub mod security;
mod transport;

pub use error::{DecodeError, MessageError, ProfileError, SemanticError};
pub use field::{FieldSpec, Kind, Length, Profile, spec};
pub use message::{Message, Mti, ResponseCode};
pub use security::{HsmError, Mac, MacField, SimulatedHsm, TestKey, TestKeyStore, mask_field};
pub use transport::{DEFAULT_ADDR, framing};

pub mod semantic;
pub mod switch;
