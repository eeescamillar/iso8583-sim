//! MAC CBC de DES conforme a ANSI X9.9.
//!
//! El mensaje se parte en bloques de 8 bytes, el último se rellena con ceros, y
//! cada bloque se encadena con XOR y se cifra con DES usando IV = 0. El MAC es
//! el último bloque cifrado, de 64 bits, y se representa como 16 caracteres
//! hexadecimales en P-64/S-128.
//!
//! La construcción sigue ANSI X9.9 / FIPS 113 en su opción binaria. La
//! cobertura del mensaje (qué bytes entran) y las llaves siguen siendo las del
//! simulador: esto **no** es una implementación bancaria completa ni una
//! biblioteca criptográfica de producción. DES ignora los bits de paridad de la
//! llave.

use std::fmt;

use super::des::{BLOCK_LEN, DesKey};

/// Bytes que ocupa el MAC antes de representarlo en hexadecimal.
pub const MAC_LEN: usize = 8;

/// Longitud del campo P-64/S-128 en el wire: 16 caracteres hexadecimales.
pub const MAC_FIELD_LEN: usize = 16;

/// MAC X9.9 de 64 bits.
///
/// La igualdad se resuelve con [`constant_time_eq`], no con la comparación
/// derivada, para que los usos de `==` no corten en el primer byte distinto.
/// No implementa `Hash`: el simulador no usa MAC como clave de colecciones.
#[derive(Clone, Copy)]
pub struct Mac([u8; MAC_LEN]);

impl PartialEq for Mac {
    fn eq(&self, other: &Self) -> bool {
        constant_time_eq(&self.0, &other.0)
    }
}

impl Eq for Mac {}

impl Mac {
    /// Crea un MAC a partir de sus 8 bytes.
    pub const fn from_bytes(bytes: [u8; MAC_LEN]) -> Self {
        Self(bytes)
    }

    /// Bytes del MAC.
    pub const fn as_bytes(&self) -> [u8; MAC_LEN] {
        self.0
    }

    /// Representación hexadecimal de 16 caracteres en mayúsculas.
    pub fn to_hex(self) -> String {
        format!("{:016X}", u64::from_be_bytes(self.0))
    }

    /// Valor que viaja en P-64/S-128: los 16 caracteres hexadecimales del MAC.
    pub fn to_field_value(self) -> String {
        self.to_hex()
    }

    /// Lee un P-64/S-128 ya canónico.
    ///
    /// Exige exactamente 16 caracteres hexadecimales; el MAC ocupa todo el
    /// campo y no lleva relleno.
    pub fn parse_field(value: &str) -> Option<Self> {
        if value.len() != MAC_FIELD_LEN || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return None;
        }

        let bytes = u64::from_str_radix(value, 16).ok()?.to_be_bytes();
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

/// Calcula el MAC X9.9 de `data` con una llave DES de 8 bytes.
///
/// `data` es el mensaje desde el MTI, con el bitmap, pero sin los valores de
/// P-64/S-128. El llamador decide qué bytes excluye; [`SimulatedHsm`] lo hace
/// por ti.
///
/// [`SimulatedHsm`]: crate::security::SimulatedHsm
pub fn compute_mac(key: &[u8; 8], data: &[u8]) -> Mac {
    compute_mac_with_iv(key, data, &[0u8; BLOCK_LEN])
}

/// Variante interna del CBC-MAC que permite un IV distinto de cero.
///
/// ANSI X9.9 usa IV = 0, así que esta función existe solo para probar el
/// mecanismo de encadenamiento contra referencias independientes. No forma
/// parte del contrato público ni debe usarse para autenticar mensajes.
fn compute_mac_with_iv(key: &[u8; 8], data: &[u8], iv: &[u8; BLOCK_LEN]) -> Mac {
    let des = DesKey::new(key);
    let mut chain = *iv;
    let mut chunks = data.chunks_exact(BLOCK_LEN);

    for chunk in &mut chunks {
        let mut block = [0u8; BLOCK_LEN];
        block.copy_from_slice(chunk);
        xor_into(&mut block, &chain);
        chain = des.encrypt(block);
    }

    // El último bloque parcial se rellena con ceros a la derecha. Un mensaje
    // vacío se trata como un bloque cero.
    let remainder = chunks.remainder();
    if !remainder.is_empty() || data.is_empty() {
        let mut block = [0u8; BLOCK_LEN];
        block[..remainder.len()].copy_from_slice(remainder);
        xor_into(&mut block, &chain);
        chain = des.encrypt(block);
    }

    Mac(chain)
}

/// Compara dos MAC sin cortar en el primer byte distinto.
///
/// Recorre siempre los [`MAC_LEN`] bytes y acumula las diferencias con OR, de
/// modo que el tiempo no depende de cuántos bytes coinciden. No pretende
/// eliminar otros canales laterales (caché, microcódigo, etc.); solo evita la
/// comparación temprana byte por byte.
#[must_use]
pub fn constant_time_eq(left: &[u8; MAC_LEN], right: &[u8; MAC_LEN]) -> bool {
    let mut difference = 0u8;

    for (left_byte, right_byte) in left.iter().zip(right) {
        difference |= left_byte ^ right_byte;
    }

    // `black_box` dificulta que el optimizador reintroduzca un corte temprano.
    std::hint::black_box(difference) == 0
}

fn xor_into(block: &mut [u8; BLOCK_LEN], chain: &[u8; BLOCK_LEN]) {
    for (byte, previous) in block.iter_mut().zip(chain) {
        *byte ^= previous;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(hex: &str) -> [u8; 8] {
        hex_bytes(hex)
    }

    fn hex_bytes(hex: &str) -> [u8; 8] {
        let bytes: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|index| u8::from_str_radix(&hex[index..index + 2], 16).unwrap())
            .collect();
        bytes.try_into().unwrap()
    }

    #[test]
    fn x99_vector_uses_the_full_64_bit_mac() {
        // Vector de FIPS 81 / ANSI X9.9 con IV = 0. La mitad izquierda
        // (70A30640) coincide con el vector publicado de ISO 9797-1.
        let mac = compute_mac(&key("0123456789ABCDEF"), b"Now is the time for all ");
        assert_eq!(mac, Mac::from_bytes(hex_bytes("70A30640CC76DD8B")));
        assert_eq!(&mac.to_hex()[..8], "70A30640");
    }

    #[test]
    fn padded_message_vector() {
        let mac = compute_mac(&key("0123456789ABCDEF"), b"1234567890");
        assert_eq!(mac, Mac::from_bytes(hex_bytes("EFEE296AA6269548")));
    }

    #[test]
    fn empty_message_uses_one_zero_block() {
        let key = key("0123456789ABCDEF");

        // Convención del proyecto: el mensaje vacío se trata como un bloque
        // de ocho ceros. Por eso ambos valores producen el mismo MAC.
        assert_eq!(compute_mac(&key, b""), compute_mac(&key, &[0u8; BLOCK_LEN]));
    }

    #[test]
    fn two_zero_blocks_are_not_the_empty_message() {
        let key = key("0123456789ABCDEF");

        assert_ne!(
            compute_mac(&key, b""),
            compute_mac(&key, &[0u8; 2 * BLOCK_LEN])
        );
    }

    #[test]
    fn zero_iv_matches_the_public_contract() {
        let key = key("0123456789ABCDEF");
        let data = b"Now is the time for all ";

        assert_eq!(
            compute_mac(&key, data),
            compute_mac_with_iv(&key, data, &[0u8; BLOCK_LEN])
        );
    }

    #[test]
    fn non_zero_iv_matches_an_independent_reference() {
        // Referencia calculada con OpenSSL DES-CBC sin relleno:
        //   printf 'Now is the time for all ' | \
        //     openssl enc -des-cbc -K 0123456789ABCDEF -iv 1234567890ABCDEF -nopad
        // Los 24 bytes de salida son tres bloques; el MAC es el último.
        let key = key("0123456789ABCDEF");
        let iv = hex_bytes("1234567890ABCDEF");

        let aligned = compute_mac_with_iv(&key, b"Now is the time for all ", &iv);
        assert_eq!(aligned, Mac::from_bytes(hex_bytes("683788499A7C05F6")));

        // El mensaje de 10 bytes se completa con ceros hasta 16 bytes; el MAC
        // vuelve a ser el último bloque CBC.
        let padded = compute_mac_with_iv(&key, b"1234567890", &iv);
        assert_eq!(padded, Mac::from_bytes(hex_bytes("5AA6FC549D73BAAB")));
    }

    #[test]
    fn changing_only_the_iv_changes_the_mac() {
        let key = key("0123456789ABCDEF");
        let data = b"Now is the time for all ";

        let zero_iv = compute_mac_with_iv(&key, data, &[0u8; BLOCK_LEN]);
        let other_iv = compute_mac_with_iv(&key, data, &hex_bytes("1234567890ABCDEF"));

        assert_ne!(zero_iv, other_iv);
    }

    #[test]
    fn changing_the_key_changes_the_mac_with_the_same_iv() {
        let iv = hex_bytes("1234567890ABCDEF");
        let data = b"Now is the time for all ";

        let first = compute_mac_with_iv(&key("0123456789ABCDEF"), data, &iv);
        let second = compute_mac_with_iv(&key("FEDCBA9876543210"), data, &iv);

        assert_ne!(first, second);
    }

    #[test]
    fn padding_distinguishes_aligned_from_unaligned_messages() {
        let key = key("0123456789ABCDEF");

        // 9 bytes: el bloque parcial se completa con ceros y coincide con el
        // mismo dato ya rellenado hasta 16 bytes.
        assert_eq!(
            compute_mac(&key, b"123456789"),
            compute_mac(&key, b"123456789\0\0\0\0\0\0\0")
        );

        // 8 bytes: ya está alineado, así que no se añade un bloque extra.
        assert_ne!(
            compute_mac(&key, b"12345678"),
            compute_mac(&key, b"12345678\0\0\0\0\0\0\0\0")
        );
    }

    #[test]
    fn mac_is_deterministic_and_key_dependent() {
        let mac = compute_mac(b"SIMKEY01", b"1234567890");

        assert_eq!(mac, compute_mac(b"SIMKEY01", b"1234567890"));
        assert_ne!(mac, compute_mac(b"SIMKEY02", b"1234567890"));
        assert_ne!(mac, compute_mac(b"SIMKEY01", b"1234567891"));
    }

    #[test]
    fn field_value_is_the_full_mac() {
        let mac = Mac::from_bytes(hex_bytes("70A30640CC76DD8B"));
        assert_eq!(mac.to_field_value(), "70A30640CC76DD8B");
        assert_eq!(
            Mac::parse_field("70A30640CC76DD8B"),
            Some(mac),
            "acepta mayúsculas"
        );
        assert_eq!(
            Mac::parse_field("70a30640cc76dd8b"),
            Some(mac),
            "acepta minúsculas"
        );
    }

    #[test]
    fn parse_rejects_wrong_length_or_non_hex() {
        assert_eq!(Mac::parse_field("70A30640"), None);
        assert_eq!(Mac::parse_field("70A30640CC76DD8B00"), None);
        assert_eq!(Mac::parse_field("ZZZZZZZZZZZZZZZZ"), None);
    }

    #[test]
    fn constant_time_eq_accepts_only_the_same_bytes() {
        let mac = hex_bytes("70A30640CC76DD8B");

        assert!(constant_time_eq(&mac, &mac));
        assert!(constant_time_eq(&[0u8; MAC_LEN], &[0u8; MAC_LEN]));

        // Cambiar cualquier bit de cualquier byte debe romper la igualdad.
        for index in 0..MAC_LEN {
            for bit in 0..8 {
                let mut other = mac;
                other[index] ^= 1 << bit;
                assert!(
                    !constant_time_eq(&mac, &other),
                    "no detectó el cambio del bit {bit} del byte {index}"
                );
            }
        }

        assert!(!constant_time_eq(&mac, &[0u8; MAC_LEN]));
        assert!(!constant_time_eq(&mac, &[0xFF; MAC_LEN]));
    }

    #[test]
    fn constant_time_eq_is_symmetric() {
        let left = hex_bytes("70A30640CC76DD8B");
        let right = hex_bytes("70A30640CC76DD8C");

        assert_eq!(
            constant_time_eq(&left, &right),
            constant_time_eq(&right, &left)
        );
    }

    #[test]
    fn equality_rejects_every_single_bit_change() {
        let mac = Mac::from_bytes(hex_bytes("70A30640CC76DD8B"));
        assert_eq!(mac, mac);

        for index in 0..MAC_LEN {
            for bit in 0..8 {
                let mut bytes = mac.as_bytes();
                bytes[index] ^= 1 << bit;
                let changed = Mac::from_bytes(bytes);
                assert_ne!(
                    mac, changed,
                    "no detectó el cambio del bit {bit} del byte {index}"
                );
            }
        }

        assert_ne!(mac, Mac::from_bytes([0u8; MAC_LEN]));
        assert_ne!(mac, Mac::from_bytes([0xFF; MAC_LEN]));
    }
}
