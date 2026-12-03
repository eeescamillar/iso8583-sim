//! MAC didáctico del perfil simulado.
//!
//! La estructura imita un CBC-MAC: se parte el mensaje en bloques de 8 bytes,
//! se encadenan con XOR y se cifra cada bloque, y del bloque final se toman los
//! primeros 4 bytes (32 bits). El resultado se representa como 16 caracteres
//! hexadecimales en P-64/S-128: 8 del MAC y 8 ceros de relleno.
//!
//! **No es DES ni ANSI X9.9.** El cifrado de bloque es un Feistel didáctico de
//! 16 rondas pensado para que el flujo sea reproducible y fácil de leer. No
//! tiene resistencia criptográfica y no debe usarse fuera del simulador.

use std::fmt;

/// Bytes que ocupa el MAC antes de representarlo en hexadecimal.
pub const MAC_LEN: usize = 4;

/// Longitud del campo P-64/S-128 en el wire: 16 caracteres hexadecimales.
pub const MAC_FIELD_LEN: usize = 16;

const BLOCK_LEN: usize = 8;
const ROUNDS: u32 = 16;

/// MAC de 32 bits.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Mac([u8; MAC_LEN]);

impl Mac {
    /// Crea un MAC a partir de sus 4 bytes.
    pub const fn from_bytes(bytes: [u8; MAC_LEN]) -> Self {
        Self(bytes)
    }

    /// Bytes del MAC.
    pub const fn as_bytes(&self) -> [u8; MAC_LEN] {
        self.0
    }

    /// Representación hexadecimal de 8 caracteres en mayúsculas.
    pub fn to_hex(self) -> String {
        format!("{:08X}", u32::from_be_bytes(self.0))
    }

    /// Valor que viaja en P-64/S-128: MAC a la izquierda y ceros de relleno.
    pub fn to_field_value(self) -> String {
        format!("{}00000000", self.to_hex())
    }

    /// Lee un P-64/S-128 ya canónico.
    ///
    /// Exige 16 caracteres, los 8 primeros hexadecimales y los 8 últimos a
    /// cero, que es el formato de este perfil.
    pub fn parse_field(value: &str) -> Option<Self> {
        let bytes = value.as_bytes();
        if bytes.len() != MAC_FIELD_LEN
            || bytes[..8].iter().any(|byte| !byte.is_ascii_hexdigit())
            || bytes[8..].iter().any(|byte| *byte != b'0')
        {
            return None;
        }

        let hex = value.get(..8)?;
        let bytes = u32::from_str_radix(hex, 16).ok()?.to_be_bytes();
        Some(Self(bytes))
    }
}

impl fmt::Debug for Mac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Mac({})", self.to_hex())
    }
}

impl fmt::Display for Mac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

/// Calcula el MAC de `data` con una llave de 8 bytes.
///
/// `data` es el mensaje desde el MTI, con el bitmap, pero sin los valores de
/// P-64/S-128. El llamador decide qué bytes excluye; [`SimulatedHsm`] lo hace
/// por ti.
///
/// [`SimulatedHsm`]: crate::security::SimulatedHsm
pub fn compute_mac(key: &[u8; 8], data: &[u8]) -> Mac {
    let mut chain = 0u64;
    let mut chunks = data.chunks_exact(BLOCK_LEN);

    for chunk in &mut chunks {
        let block = u64::from_be_bytes(
            chunk
                .try_into()
                .expect("chunks_exact garantiza bloques de 8 bytes"),
        );
        chain = encrypt_block(key, block ^ chain);
    }

    let remainder = chunks.remainder();
    if !remainder.is_empty() || data.is_empty() {
        let mut block = [0u8; BLOCK_LEN];
        block[..remainder.len()].copy_from_slice(remainder);
        chain = encrypt_block(key, u64::from_be_bytes(block) ^ chain);
    }

    let bytes = chain.to_be_bytes();
    Mac([bytes[0], bytes[1], bytes[2], bytes[3]])
}

/// Cifrado de bloque didáctico: Feistel de 16 rondas sobre dos mitades de 32 bits.
fn encrypt_block(key: &[u8; 8], block: u64) -> u64 {
    let key = u64::from_be_bytes(*key);
    let mut left = (block >> 32) as u32;
    let mut right = block as u32;

    for round in 0..ROUNDS {
        let subkey = round_key(key, round) as u32;
        let mixed = right.rotate_left(5) ^ subkey;
        let next = left ^ mixed;
        left = right;
        right = next;
    }

    (u64::from(left) << 32) | u64::from(right)
}

fn round_key(key: u64, round: u32) -> u64 {
    mix(key ^ u64::from(round).wrapping_mul(0x9E37_79B9_7F4A_7C15))
}

/// Mezcla de 64 bits inspirada en el finalizador de SplitMix64.
fn mix(mut value: u64) -> u64 {
    value ^= value >> 30;
    value = value.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    value ^= value >> 27;
    value = value.wrapping_mul(0x94D0_49BB_1331_11EB);
    value ^ (value >> 31)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mac_is_deterministic_and_key_dependent() {
        let mac = compute_mac(b"SIMKEY01", b"1234567890");

        assert_eq!(mac, compute_mac(b"SIMKEY01", b"1234567890"));
        assert_ne!(mac, compute_mac(b"SIMKEY02", b"1234567890"));
        assert_ne!(mac, compute_mac(b"SIMKEY01", b"1234567891"));
    }

    #[test]
    fn field_value_is_left_justified_and_zero_filled() {
        let mac = Mac::from_bytes([0x78, 0xAF, 0xAF, 0x68]);
        assert_eq!(mac.to_field_value(), "78AFAF6800000000");
        assert_eq!(Mac::parse_field("78AFAF6800000000"), Some(mac));
        assert_eq!(Mac::parse_field("78afaf6800000000"), Some(mac));
    }

    #[test]
    fn parse_rejects_wrong_length_trailing_data_or_non_hex() {
        assert_eq!(Mac::parse_field("78AFAF68"), None);
        assert_eq!(Mac::parse_field("78AFAF6800000001"), None);
        assert_eq!(Mac::parse_field("ZZZZZZZZ00000000"), None);
    }
}
