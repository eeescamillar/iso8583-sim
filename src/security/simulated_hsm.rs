//! HSM simulado: conserva llaves de prueba y aplica el MAC del perfil.
//!
//! No es un HSM real, no usa hardware seguro y no protege secretos. Su único
//! objetivo es demostrar el flujo completo: el emisor calcula el MAC, lo pone
//! en P-64/S-128, el receptor lo recalcula y rechaza un mensaje alterado.

use crate::Message;
use crate::MessageError;

use super::key_management::TestKeyStore;
use super::mac::{Mac, compute_mac};

/// Campo donde viaja el MAC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MacField {
    /// P-64, MAC primario.
    Primary,
    /// S-128, MAC secundario.
    Secondary,
}

impl MacField {
    /// Número de campo ISO 8583.
    pub const fn number(self) -> u8 {
        match self {
            Self::Primary => 64,
            Self::Secondary => 128,
        }
    }

    const fn other(self) -> Self {
        match self {
            Self::Primary => Self::Secondary,
            Self::Secondary => Self::Primary,
        }
    }
}

const PRIMARY_FIELD: u8 = 64;
const SECONDARY_FIELD: u8 = 128;
const ZERO_MAC_FIELD: &str = "0000000000000000";

/// Motivos por los que el HSM no puede completar la operación.
#[derive(Debug, thiserror::Error)]
pub enum HsmError {
    /// El mensaje no lleva MAC en P-64 ni en S-128.
    #[error("el mensaje no lleva MAC en P-64 ni en S-128")]
    MissingMac,
    /// El mensaje lleva MAC en los dos campos a la vez.
    #[error("el mensaje lleva MAC en P-64 y S-128 a la vez")]
    AmbiguousMac,
    /// El campo MAC no tiene el formato de este perfil.
    #[error("el campo {field} no tiene el formato de MAC de este perfil")]
    MalformedMac {
        /// Campo que no se pudo interpretar.
        field: u8,
    },
    /// No se pudo leer o escribir un campo del mensaje.
    #[error(transparent)]
    Message(#[from] MessageError),
}

/// HSM de prueba.
#[derive(Debug, Clone)]
pub struct SimulatedHsm {
    keys: TestKeyStore,
}

impl SimulatedHsm {
    /// Crea un HSM con las llaves indicadas.
    pub const fn new(keys: TestKeyStore) -> Self {
        Self { keys }
    }

    /// Llaves de prueba que conserva el HSM.
    pub const fn keys(&self) -> &TestKeyStore {
        &self.keys
    }

    /// Calcula el MAC del mensaje sin modificar el campo MAC.
    ///
    /// Autentica desde el MTI y el bitmap, y omite los valores de P-64/S-128.
    /// Si el mensaje aún no tiene el campo MAC, su bit no estará en el bitmap;
    /// para el flujo normal usa [`authenticate`](Self::authenticate), que lo
    /// rellena con ceros antes de calcular.
    ///
    /// # Errors
    ///
    /// Devuelve [`HsmError::Message`] si el mensaje no se puede codificar.
    pub fn compute(&self, message: &Message) -> Result<Mac, HsmError> {
        let data = message.encode_without_fields(&[PRIMARY_FIELD, SECONDARY_FIELD])?;
        Ok(compute_mac(self.keys.mac().as_bytes(), &data))
    }

    /// Calcula el MAC y lo incorpora al mensaje en `field`.
    ///
    /// El campo se rellena con ceros antes de calcular para que su bit quede
    /// en el bitmap, y después se sustituye por el MAC definitivo.
    ///
    /// # Errors
    ///
    /// Devuelve [`HsmError::AmbiguousMac`] si ya hay un MAC en el otro campo,
    /// y [`HsmError::Message`] si no se puede modificar o codificar el mensaje.
    pub fn authenticate(&self, message: &mut Message, field: MacField) -> Result<Mac, HsmError> {
        if message.field(field.other().number()).is_some() {
            return Err(HsmError::AmbiguousMac);
        }

        message.set_field(field.number(), ZERO_MAC_FIELD)?;
        let mac = self.compute(message)?;
        message.set_field(field.number(), &mac.to_field_value())?;
        Ok(mac)
    }

    /// Recalcula el MAC y lo compara con el que lleva el mensaje.
    ///
    /// Devuelve `Ok(false)` cuando el mensaje fue alterado o la llave no
    /// coincide. Un mensaje sin MAC o con los dos campos es un error de uso.
    ///
    /// # Errors
    ///
    /// Devuelve [`HsmError::MissingMac`] si no hay P-64 ni S-128,
    /// [`HsmError::AmbiguousMac`] si están los dos, [`HsmError::MalformedMac`]
    /// si el valor no tiene el formato esperado y [`HsmError::Message`] si el
    /// mensaje no se puede codificar.
    pub fn verify(&self, message: &Message) -> Result<bool, HsmError> {
        let field = match (
            message.field(PRIMARY_FIELD).is_some(),
            message.field(SECONDARY_FIELD).is_some(),
        ) {
            (true, false) => MacField::Primary,
            (false, true) => MacField::Secondary,
            (false, false) => return Err(HsmError::MissingMac),
            (true, true) => return Err(HsmError::AmbiguousMac),
        };

        let number = field.number();
        let value = message.field(number).ok_or(HsmError::MissingMac)?;
        let stored = Mac::parse_field(value).ok_or(HsmError::MalformedMac { field: number })?;

        Ok(self.compute(message)? == stored)
    }
}

impl Default for SimulatedHsm {
    fn default() -> Self {
        Self::new(TestKeyStore::synthetic())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TestKey;

    fn purchase() -> Message {
        let mut message = Message::new("0200").unwrap();
        message.set_field(3, "000000").unwrap();
        message.set_field(4, "000000010000").unwrap();
        message.set_field(11, "000001").unwrap();
        message.set_field(41, "TERM0001").unwrap();
        message
    }

    #[test]
    fn authenticates_and_verifies_primary_mac() {
        let hsm = SimulatedHsm::default();
        let mut message = purchase();

        let mac = hsm.authenticate(&mut message, MacField::Primary).unwrap();

        assert_eq!(message.field(64), Some(mac.to_field_value().as_str()));
        assert!(hsm.verify(&message).unwrap());
    }

    #[test]
    fn authenticates_and_verifies_secondary_mac() {
        let hsm = SimulatedHsm::default();
        let mut message = purchase();

        hsm.authenticate(&mut message, MacField::Secondary).unwrap();

        assert!(message.field(64).is_none());
        assert!(message.field(128).is_some());
        assert!(hsm.verify(&message).unwrap());
    }

    #[test]
    fn mac_value_is_excluded_but_other_fields_are_not() {
        let hsm = SimulatedHsm::default();
        let mut message = purchase();
        let mac = hsm.authenticate(&mut message, MacField::Primary).unwrap();

        assert_eq!(hsm.compute(&message).unwrap(), mac);

        message.set_field(64, ZERO_MAC_FIELD).unwrap();
        assert_eq!(
            hsm.compute(&message).unwrap(),
            mac,
            "cambiar el propio MAC no cambia el MAC calculado"
        );
        assert!(!hsm.verify(&message).unwrap());

        message.set_field(4, "000000020000").unwrap();
        assert_ne!(
            hsm.compute(&message).unwrap(),
            mac,
            "cambiar otro campo sí cambia el MAC calculado"
        );
    }

    #[test]
    fn rejects_a_tampered_message() {
        let hsm = SimulatedHsm::default();
        let mut message = purchase();
        hsm.authenticate(&mut message, MacField::Primary).unwrap();

        message.set_field(4, "000000020000").unwrap();

        assert!(!hsm.verify(&message).unwrap());
    }

    #[test]
    fn rejects_a_tampered_mac() {
        let hsm = SimulatedHsm::default();
        let mut message = purchase();
        hsm.authenticate(&mut message, MacField::Primary).unwrap();

        message.set_field(64, ZERO_MAC_FIELD).unwrap();

        assert!(!hsm.verify(&message).unwrap());
    }

    #[test]
    fn rejects_a_different_key() {
        let sender = SimulatedHsm::default();
        let receiver = SimulatedHsm::new(TestKeyStore::new(TestKey::new(*b"OTHERKEY")));
        let mut message = purchase();
        sender
            .authenticate(&mut message, MacField::Primary)
            .unwrap();

        assert!(!receiver.verify(&message).unwrap());
    }

    #[test]
    fn reports_missing_and_ambiguous_macs() {
        let hsm = SimulatedHsm::default();
        let mut message = purchase();

        assert!(matches!(hsm.verify(&message), Err(HsmError::MissingMac)));

        hsm.authenticate(&mut message, MacField::Primary).unwrap();
        message.set_field(128, ZERO_MAC_FIELD).unwrap();
        assert!(matches!(hsm.verify(&message), Err(HsmError::AmbiguousMac)));
    }

    #[test]
    fn authenticate_refuses_the_other_mac_field() {
        let hsm = SimulatedHsm::default();
        let mut message = purchase();
        message.set_field(128, ZERO_MAC_FIELD).unwrap();

        assert!(matches!(
            hsm.authenticate(&mut message, MacField::Primary),
            Err(HsmError::AmbiguousMac)
        ));
    }
}
