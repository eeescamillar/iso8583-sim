//! Switch de autorización: lógica pura y servidor TCP.

mod authorization;
mod server;

pub use authorization::authorize;
pub use server::serve;
