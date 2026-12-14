//! Secuencia administrativa de cambio de llaves (S-70 161–164).
//!
//! El estado es simulado: no hay criptografía real. Cada ranura se identifica
//! con los primeros cuatro caracteres de P-53 (tipo de llave y dirección), y
//! el switch recuerda en qué fase está esa ranura entre mensajes.
//!
//! La secuencia que modelamos es:
//!
//! 1. `161` solicita el cambio.
//! 2. `162` entrega la llave nueva.
//! 3. `163` repite la llave si hace falta.
//! 4. `164` verifica y completa el cambio.
//!
//! El estado se particiona por terminal: la identidad sale de P-41 y cada
//! terminal conserva sus propias ranuras y generaciones. Una rotación del
//! terminal A no cambia el estado del terminal B, aunque usen la misma ranura.
//! Es una simplificación del flujo maestro-esclavo, suficiente para el
//! simulador; P-41 no es una identidad autenticada por sí misma.
//!
//! S-70 se interpreta una sola vez al entrar a la validación administrativa
//! ([`KeyCode`]); la transición siguiente despacha sobre la variante, sin
//! comparar cadenas.

pub(crate) mod rotation;
pub(crate) mod store;
pub(crate) mod terminal;

#[allow(unused_imports)]
pub(crate) use rotation::{
    CHANGE_REQUEST, KEY_REPETITION, KEY_VERIFICATION, KeyCode, KeyManagementError,
    KeyRotationStatus, MAC_INBOUND_SLOT, MAC_OUTBOUND_SLOT, NEW_KEY, check, is_storable_slot,
};
pub use store::KeyStore;
pub(crate) use store::{PendingSnapshot, SlotSnapshot};
pub(crate) use terminal::TerminalId;
