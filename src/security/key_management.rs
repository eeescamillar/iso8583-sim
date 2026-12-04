//! Llaves sintéticas del perfil simulado.
//!
//! Esto **no** es un almacén de secretos real. Las llaves son fijas, conocidas
//! y viven en el código para que las pruebas y el simulador sean reproducibles.
//! No uses este módulo para proteger información real.

use std::fmt;

/// Longitud de una llave de prueba, en bytes.
pub const TEST_KEY_LEN: usize = 8;

/// Llave de prueba de 8 bytes.
///
/// Su `Debug` está redactado a propósito: aunque sea sintética, no queremos
/// que aparezca en un log por accidente.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct TestKey([u8; TEST_KEY_LEN]);

impl TestKey {
    /// Crea una llave a partir de sus 8 bytes.
    pub const fn new(bytes: [u8; TEST_KEY_LEN]) -> Self {
        Self(bytes)
    }

    /// Llave fija usada por el simulador cuando no se indica otra.
    pub const fn synthetic() -> Self {
        Self(*b"SIMKEY01")
    }

    /// Llave sintética que instala una rotación MAC completada.
    ///
    /// Sigue siendo material fijo de prueba: la rotación es simulada, no hay
    /// intercambio real de secretos.
    pub const fn synthetic_rotated() -> Self {
        Self(*b"SIMKEY02")
    }

    /// Bytes de la llave.
    pub const fn as_bytes(&self) -> &[u8; TEST_KEY_LEN] {
        &self.0
    }
}

impl fmt::Debug for TestKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TestKey(***)")
    }
}

/// Almacén mínimo de llaves de prueba.
///
/// De momento sólo conserva la llave de MAC. El día que el switch necesite
/// llaves PIN o por dirección, este es el punto donde añadirlas sin mezclar
/// material criptográfico con la secuencia administrativa de `S-70`.
#[derive(Clone, Copy, Debug)]
pub struct TestKeyStore {
    mac: TestKey,
}

impl Default for TestKeyStore {
    fn default() -> Self {
        Self::synthetic()
    }
}

impl TestKeyStore {
    /// Crea un almacén con la llave de MAC indicada.
    pub const fn new(mac: TestKey) -> Self {
        Self { mac }
    }

    /// Almacén con la llave sintética por defecto.
    pub const fn synthetic() -> Self {
        Self::new(TestKey::synthetic())
    }

    /// Almacén con la llave sintética posterior a una rotación.
    pub const fn synthetic_rotated() -> Self {
        Self::new(TestKey::synthetic_rotated())
    }

    /// Llave de MAC de prueba.
    pub const fn mac(&self) -> TestKey {
        self.mac
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn synthetic_key_is_fixed() {
        assert_eq!(TestKey::synthetic().as_bytes(), b"SIMKEY01");
        assert_eq!(
            TestKey::synthetic_rotated().as_bytes(),
            b"SIMKEY02",
            "la rotación simulada usa una segunda llave fija"
        );
        assert_eq!(TestKeyStore::default().mac(), TestKey::synthetic());
        assert_eq!(
            TestKeyStore::synthetic_rotated().mac(),
            TestKey::synthetic_rotated()
        );
    }

    #[test]
    fn debug_does_not_print_the_key() {
        let debug = format!("{:?}", TestKey::synthetic());
        assert_eq!(debug, "TestKey(***)");
        assert!(!debug.contains("SIMKEY01"));
    }

    #[test]
    fn custom_key_round_trips() {
        let key = TestKey::new(*b"12345678");
        assert_eq!(key.as_bytes(), b"12345678");
    }
}
