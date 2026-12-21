//! Switch de autorización: reglas, decisión y servidor TCP.

mod administrative;
mod authorization;
mod fingerprint;
mod mac_keys;
mod persistence;
pub(crate) mod replay;
mod server;
mod validation;

pub use administrative::key_management::KeyStore;
pub(crate) use authorization::error_response;
pub use authorization::{
    AuthorizationError, Authorizer, authorize, authorize_with_state,
    authorize_with_state_and_policy,
};
pub use replay::ReplayLimits;
pub use server::{
    DEFAULT_QUEUE_CAPACITY, DEFAULT_READ_TIMEOUT, DEFAULT_WORKERS, DEFAULT_WRITE_TIMEOUT, Server,
    ServerConfig, serve,
};
pub use validation::MacKeyManagementPolicy;
