//! Perfil de campos del simulador.

mod spec;
mod types;
mod validation;

pub use spec::spec;
pub use types::{FieldSpec, Kind, Length};
pub(crate) use validation::{allows_empty, validate_field};
