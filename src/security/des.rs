//! DES (FIPS 46) para el cálculo del MAC X9.9.
//!
//! Implementación didáctica, en Rust seguro y sin dependencias externas. Sigue
//! las permutaciones, las S-boxes y el calendario de subclaves del estándar,
//! pero **no** está endurecida contra ataques de canal lateral ni pretende ser
//! una biblioteca criptográfica de producción. El simulador sólo la usa para
//! reproducir el CBC-MAC de ANSI X9.9.
//!
//! Los bits de paridad de la llave se ignoran, como es habitual en DES: la
//! implementación usa los 56 bits efectivos y no valida la paridad de cada
//! octeto.

/// Longitud de bloque de DES, en bytes.
pub(crate) const BLOCK_LEN: usize = 8;

/// Llave DES con su calendario de 16 subclaves de 48 bits.
///
/// Se calcula una vez y se reutiliza para todos los bloques del mensaje.
pub(crate) struct DesKey {
    subkeys: [u64; ROUNDS],
}

impl DesKey {
    /// Expande una llave de 8 bytes al calendario de subclaves.
    pub(crate) fn new(key: &[u8; BLOCK_LEN]) -> Self {
        let key = u64::from_be_bytes(*key);
        let permuted = permute(key, &PC1, 64);

        let mut c = (permuted >> 28) & 0x0FFF_FFFF;
        let mut d = permuted & 0x0FFF_FFFF;
        let mut subkeys = [0u64; ROUNDS];

        for (round, subkey) in subkeys.iter_mut().enumerate() {
            let shift = SHIFTS[round];
            c = rotate_left_28(c, shift);
            d = rotate_left_28(d, shift);
            *subkey = permute((c << 28) | d, &PC2, 56);
        }

        Self { subkeys }
    }

    /// Cifra un bloque de 8 bytes.
    pub(crate) fn encrypt(&self, block: [u8; BLOCK_LEN]) -> [u8; BLOCK_LEN] {
        self.crypt(block, false)
    }

    /// Descifra un bloque de 8 bytes.
    ///
    /// El CBC-MAC de X9.9 solo cifra; el descifrado existe para comprobar en
    /// las pruebas que el núcleo es reversible.
    #[cfg(test)]
    pub(crate) fn decrypt(&self, block: [u8; BLOCK_LEN]) -> [u8; BLOCK_LEN] {
        self.crypt(block, true)
    }

    fn crypt(&self, block: [u8; BLOCK_LEN], decrypt: bool) -> [u8; BLOCK_LEN] {
        let permuted = permute(u64::from_be_bytes(block), &IP, 64);
        let mut left = (permuted >> 32) as u32;
        let mut right = permuted as u32;

        for round in 0..ROUNDS {
            let subkey = if decrypt {
                self.subkeys[ROUNDS - 1 - round]
            } else {
                self.subkeys[round]
            };
            let next = left ^ feistel(right, subkey);
            left = right;
            right = next;
        }

        // La permutación final recibe R16 || L16, no L16 || R16.
        let preoutput = (u64::from(right) << 32) | u64::from(left);
        permute(preoutput, &FP, 64).to_be_bytes()
    }
}

/// Número de rondas de Feistel de DES.
const ROUNDS: usize = 16;

/// Rotaciones del calendario de subclaves, una por ronda.
const SHIFTS: [u32; ROUNDS] = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1];

/// Aplica una permutación de bits.
///
/// Las tablas del estándar numeran los bits de 1 (más significativo) a
/// `input_bits` (menos significativo).
fn permute(input: u64, table: &[u8], input_bits: u32) -> u64 {
    table.iter().fold(0, |output, &position| {
        let bit = (input >> (input_bits - u32::from(position))) & 1;
        (output << 1) | bit
    })
}

/// Rotación izquierda dentro de los 28 bits de una mitad del calendario.
fn rotate_left_28(value: u64, shift: u32) -> u64 {
    ((value << shift) | (value >> (28 - shift))) & 0x0FFF_FFFF
}

/// Función de ronda de Feistel: expansión, subclave, S-boxes y permutación P.
fn feistel(right: u32, subkey: u64) -> u32 {
    let expanded = permute(u64::from(right), &E, 32) ^ subkey;
    let mut substituted = 0u32;

    for (index, sbox) in SBOXES.iter().enumerate() {
        let shift = 42 - 6 * index;
        let six_bits = ((expanded >> shift) & 0x3F) as usize;
        let row = ((six_bits & 0x20) >> 4) | (six_bits & 0x01);
        let column = (six_bits >> 1) & 0x0F;
        let value = u32::from(sbox[row * 16 + column]);
        substituted = (substituted << 4) | value;
    }

    permute(u64::from(substituted), &P, 32) as u32
}

/// Permutación inicial.
const IP: [u8; 64] = [
    58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4, 62, 54, 46, 38, 30, 22, 14, 6,
    64, 56, 48, 40, 32, 24, 16, 8, 57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3, 61,
    53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7,
];

/// Permutación final (inversa de [`IP`]).
const FP: [u8; 64] = [
    40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31, 38, 6, 46, 14, 54, 22, 62, 30,
    37, 5, 45, 13, 53, 21, 61, 29, 36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27,
    34, 2, 42, 10, 50, 18, 58, 26, 33, 1, 41, 9, 49, 17, 57, 25,
];

/// Permutación 1 del calendario: 64 → 56 bits (descarta paridad).
const PC1: [u8; 56] = [
    57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18, 10, 2, 59, 51, 43, 35, 27, 19, 11, 3, 60,
    52, 44, 36, 63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22, 14, 6, 61, 53, 45, 37, 29,
    21, 13, 5, 28, 20, 12, 4,
];

/// Permutación 2 del calendario: 56 → 48 bits.
const PC2: [u8; 48] = [
    14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2, 41, 52,
    31, 37, 47, 55, 30, 40, 51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32,
];

/// Expansión de la función de ronda: 32 → 48 bits.
const E: [u8; 48] = [
    32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9, 8, 9, 10, 11, 12, 13, 12, 13, 14, 15, 16, 17, 16, 17, 18,
    19, 20, 21, 20, 21, 22, 23, 24, 25, 24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1,
];

/// Permutación P de la función de ronda: 32 → 32 bits.
const P: [u8; 32] = [
    16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10, 2, 8, 24, 14, 32, 27, 3, 9, 19,
    13, 30, 6, 22, 11, 4, 25,
];

/// S-boxes de DES, cada una como 4 filas de 16 entradas.
const SBOXES: [[u8; 64]; 8] = [
    [
        14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7, 0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12,
        11, 9, 5, 3, 8, 4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0, 15, 12, 8, 2, 4, 9,
        1, 7, 5, 11, 3, 14, 10, 0, 6, 13,
    ],
    [
        15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10, 3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1,
        10, 6, 9, 11, 5, 0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15, 13, 8, 10, 1, 3, 15,
        4, 2, 11, 6, 7, 12, 0, 5, 14, 9,
    ],
    [
        10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8, 13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5,
        14, 12, 11, 15, 1, 13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7, 1, 10, 13, 0, 6,
        9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12,
    ],
    [
        7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15, 13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2,
        12, 1, 10, 14, 9, 10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4, 3, 15, 0, 6, 10, 1,
        13, 8, 9, 4, 5, 11, 12, 7, 2, 14,
    ],
    [
        2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9, 14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15,
        10, 3, 9, 8, 6, 4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14, 11, 8, 12, 7, 1, 14,
        2, 13, 6, 15, 0, 9, 10, 4, 5, 3,
    ],
    [
        12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11, 10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13,
        14, 0, 11, 3, 8, 9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6, 4, 3, 2, 12, 9, 5,
        15, 10, 11, 14, 1, 7, 6, 0, 8, 13,
    ],
    [
        4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1, 13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5,
        12, 2, 15, 8, 6, 1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2, 6, 11, 13, 8, 1, 4,
        10, 7, 9, 5, 0, 15, 14, 2, 3, 12,
    ],
    [
        13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7, 1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6,
        11, 0, 14, 9, 2, 7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8, 2, 1, 14, 7, 4, 10,
        8, 13, 15, 12, 9, 0, 3, 5, 6, 11,
    ],
];

#[cfg(test)]
mod tests {
    use super::*;

    fn key(bytes: [u8; 8]) -> DesKey {
        DesKey::new(&bytes)
    }

    fn hex(value: &str) -> [u8; 8] {
        let bytes: Vec<u8> = (0..value.len())
            .step_by(2)
            .map(|index| u8::from_str_radix(&value[index..index + 2], 16).unwrap())
            .collect();
        bytes.try_into().unwrap()
    }

    #[test]
    fn fips_81_ecb_vectors() {
        let des = key(hex("0123456789ABCDEF"));
        assert_eq!(
            des.encrypt(hex("4E6F772069732074")),
            hex("3FA40E8A984D4815")
        );
        assert_eq!(
            des.encrypt(hex("68652074696D6520")),
            hex("6A271787AB8883F9")
        );
        assert_eq!(
            des.encrypt(hex("666F7220616C6C20")),
            hex("893D51EC4B563B53")
        );
    }

    #[test]
    fn known_vector_with_zero_output() {
        let des = key(hex("0E329232EA6D0D73"));
        assert_eq!(des.encrypt(hex("8787878787878787")), [0u8; BLOCK_LEN]);
    }

    #[test]
    fn known_answer_vectors_with_zero_blocks() {
        // KAT clásicos de DES; reproducidos con OpenSSL 3 (DES-ECB, sin relleno).
        let all_zero = key(hex("0000000000000000"));
        assert_eq!(
            all_zero.encrypt(hex("0000000000000000")),
            hex("8CA64DE9C1B123A7")
        );

        let des = key(hex("0123456789ABCDEF"));
        assert_eq!(
            des.encrypt(hex("0000000000000000")),
            hex("D5D44FF720683D0D")
        );
    }

    #[test]
    fn known_answer_vectors_with_ones_blocks() {
        // KAT clásicos de DES; reproducidos con OpenSSL 3 (DES-ECB, sin relleno).
        let all_ones = key(hex("FFFFFFFFFFFFFFFF"));
        assert_eq!(
            all_ones.encrypt(hex("FFFFFFFFFFFFFFFF")),
            hex("7359B2163E4EDC58")
        );

        let des = key(hex("0123456789ABCDEF"));
        assert_eq!(
            des.encrypt(hex("FFFFFFFFFFFFFFFF")),
            hex("59732356F36FDE06")
        );
    }

    #[test]
    fn fips_81_cbc_example() {
        // FIPS 81, ejemplo CBC: clave 0123456789ABCDEF, IV 1234567890ABCDEF y
        // el texto "Now is the time for all ". Se comprueban los tres bloques.
        let des = key(hex("0123456789ABCDEF"));
        let mut chain = hex("1234567890ABCDEF");

        let plaintext = [
            hex("4E6F772069732074"),
            hex("68652074696D6520"),
            hex("666F7220616C6C20"),
        ];
        let expected = [
            hex("E5C7CDDE872BF27C"),
            hex("43E934008C389C0F"),
            hex("683788499A7C05F6"),
        ];

        for (block, expected) in plaintext.iter().zip(expected) {
            let mut input = *block;
            for (byte, previous) in input.iter_mut().zip(chain) {
                *byte ^= previous;
            }
            chain = des.encrypt(input);
            assert_eq!(chain, expected);
        }
    }

    #[test]
    fn decrypt_reverses_encrypt() {
        let des = key(hex("0123456789ABCDEF"));
        for block in [
            hex("0000000000000000"),
            hex("FFFFFFFFFFFFFFFF"),
            hex("4E6F772069732074"),
            hex("0123456789ABCDEF"),
        ] {
            assert_eq!(des.decrypt(des.encrypt(block)), block);
        }
    }

    #[test]
    fn key_parity_bits_do_not_change_the_result() {
        let mut with_parity = hex("0123456789ABCDEF");
        // Alterar el bit de paridad de cada octeto no debe cambiar el cifrado.
        for byte in &mut with_parity {
            *byte ^= 0x01;
        }
        assert_eq!(with_parity, hex("0022446688AACCEE"));

        let normal = key(hex("0123456789ABCDEF"));
        let parity = key(with_parity);

        for plain in [
            hex("0000000000000000"),
            hex("FFFFFFFFFFFFFFFF"),
            hex("4E6F772069732074"),
            hex("0123456789ABCDEF"),
        ] {
            assert_eq!(normal.encrypt(plain), parity.encrypt(plain));
        }
    }
}
