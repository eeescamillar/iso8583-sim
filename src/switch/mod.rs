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
    Authorizer, authorize, authorize_with_state, authorize_with_state_and_policy,
};
pub(crate) use replay::ReplayGuard;
pub use replay::ReplayLimits;
pub use server::{
    DEFAULT_QUEUE_CAPACITY, DEFAULT_READ_TIMEOUT, DEFAULT_WORKERS, DEFAULT_WRITE_TIMEOUT, Server,
    ServerConfig, serve,
};
#[allow(deprecated)]
pub use server::{
    serve_with_config, serve_with_config_and_state_file, serve_with_default_config,
    serve_with_state_file, serve_with_workers,
};
pub use validation::MacKeyManagementPolicy;
