//! Utilidades de seguridad: enmascarado, llaves de prueba, MAC y HSM simulado.

mod des;
mod key_management;
mod mac;
mod masking;
mod simulated_hsm;

pub use key_management::{TEST_KEY_LEN, TestKey, TestKeyStore};
pub use mac::{MAC_FIELD_LEN, MAC_LEN, Mac, compute_mac, constant_time_eq};
#[allow(deprecated)]
pub use masking::mask_field;
pub use simulated_hsm::{HsmError, MacField, SimulatedHsm};
