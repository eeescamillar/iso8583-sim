//! Perfil de campos del simulador.

mod profile;
mod spec;
mod types;
mod validation;

pub use profile::Profile;
pub use spec::spec;
pub use types::{FieldSpec, Kind, Length, Sensitivity};
pub(crate) use validation::{allows_empty, first_invalid_character, max_length, validate_field};
