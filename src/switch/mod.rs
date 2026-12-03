//! Switch de autorización: reglas, decisión y servidor TCP.

mod administrative;
mod authorization;
mod server;
mod validation;

pub use authorization::authorize;
pub(crate) use authorization::error_response;
pub use server::{DEFAULT_QUEUE_CAPACITY, DEFAULT_WORKERS, Server, serve, serve_with_workers};
