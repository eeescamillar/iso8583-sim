//! Transporte TCP compartido por el switch y el POS.

pub mod framing;

/// Dirección por defecto de los binarios de ejemplo.
pub const DEFAULT_ADDR: &str = "127.0.0.1:8583";
