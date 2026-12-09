//! Switch de autorización: reglas, decisión y servidor TCP.

mod administrative;
mod authorization;
mod mac_keys;
// El registro todavía no está conectado a la autorización. Se compila en las
// pruebas para fijar su contrato antes de integrarlo.
#[cfg(test)]
mod replay;
mod server;
mod validation;

pub use administrative::key_management::KeyStore;
pub(crate) use authorization::error_response;
pub use authorization::{authorize, authorize_with_state, authorize_with_state_and_policy};
pub use server::{DEFAULT_QUEUE_CAPACITY, DEFAULT_WORKERS, Server, serve, serve_with_workers};
pub use validation::MacKeyManagementPolicy;
