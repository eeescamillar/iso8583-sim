//! Switch de autorización: lógica pura y servidor TCP.

mod authorization;
mod server;

pub use authorization::authorize;
pub(crate) use authorization::error_response;
pub use server::serve;
