//! Repositorios pequeños por entidad.
//!
//! Cada módulo expone `create`, `get` y `list`; BIN, terminal y tarjeta añaden
//! una búsqueda por su clave natural. Todas las funciones reciben
//! [`Database`](crate::infrastructure::database::Database) y usan la misma
//! conexión serializada.

pub mod accounts;
pub mod bins;
pub mod cards;
pub mod issuers;
pub mod merchants;
pub mod terminals;
