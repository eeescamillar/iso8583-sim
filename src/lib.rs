//! Simulador didáctico de ISO 8583.
//!
//! El crate está separado por responsabilidades, de dentro hacia fuera:
//! perfil de campos, codec del wire, modelo de mensaje, transporte y switch.
//! Las rutas públicas (`Message`, `Sensitivity`, `framing`, `semantic`) se
//! mantienen estables mediante re-exports. `mask_field` se conserva por
//! compatibilidad, pero está obsoleta: el enmascarado de mensajes depende de
//! la sensibilidad de cada [`FieldSpec`].
//!
//! Los eventos operativos del servidor usan `tracing`; el suscriptor se instala
//! sólo en el binario `switch` (feature `logging`), no en la biblioteca.

mod codec;
pub mod domain;
mod error;
mod field;
pub mod infrastructure;
mod message;
pub mod security;
mod transport;

pub use error::{DecodeError, MessageError, ProfileError, SemanticError};
pub use field::{FieldSpec, Kind, Length, Profile, Sensitivity, spec};
pub use message::{Message, Mti, ResponseCode};
#[allow(deprecated)]
pub use security::{HsmError, Mac, MacField, SimulatedHsm, TestKey, TestKeyStore, mask_field};
pub use transport::{DEFAULT_ADDR, framing};

pub mod semantic;
pub mod switch;
