//! HSM simulado: conserva llaves de prueba y aplica el MAC del perfil.
//!
//! No es un HSM real, no usa hardware seguro y no protege secretos. Su único
//! objetivo es demostrar el flujo completo: el emisor calcula el MAC, lo pone
//! en P-64/S-128, el receptor lo recalcula y rechaza un mensaje alterado.

use crate::Message;
use crate::MessageError;

use super::key_management::TestKeyStore;
use super::mac::{Mac, compute_mac, constant_time_eq};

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

    /// Campo que corresponde a la cobertura del mensaje.
    ///
    /// Si hay algún campo por encima de P-64, el MAC va en S-128; en caso
    /// contrario va en P-64. El propio S-128 cuenta como campo alto, así que un
    /// mensaje que ya lo lleva se queda en el campo secundario.
    pub fn for_message(message: &Message) -> Self {
        if message.fields().any(|(number, _)| number > PRIMARY_FIELD) {
            Self::Secondary
        } else {
            Self::Primary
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
    /// Devuelve [`MessageError`] si el mensaje no se puede codificar.
    pub fn compute(&self, message: &Message) -> Result<Mac, MessageError> {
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

        Ok(self.sign(message, field)?)
    }

    /// Rellena el campo MAC con ceros, calcula el MAC y lo escribe.
    ///
    /// A diferencia de [`authenticate`](Self::authenticate), no comprueba el
    /// otro campo MAC. El switch la usa para firmar una respuesta que acaba de
    /// construir y que, por diseño, no trae ningún MAC.
    pub(crate) fn sign(&self, message: &mut Message, field: MacField) -> Result<Mac, MessageError> {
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

        self.verify_in(message, field)
    }

    /// Comprueba el MAC que el mensaje lleva en `field`, sin mirar el otro
    /// campo.
    ///
    /// Es la variante que usa el switch cuando ya decidió, según los campos
    /// presentes, si el MAC debe estar en P-64 o en S-128. Si `field` no está
    /// en el mensaje devuelve [`HsmError::MissingMac`], aunque el otro campo
    /// tenga un valor: ese valor no cubre la cobertura esperada.
    ///
    /// Un mensaje con P-64 y S-128 a la vez se rechaza siempre con
    /// [`HsmError::AmbiguousMac`], aunque uno de los dos tenga un MAC válido.
    /// La comprobación vive aquí para que la ambigüedad no dependa de que cada
    /// llamador recuerde validarla.
    ///
    /// # Errors
    ///
    /// Las mismas que [`verify`](Self::verify), incluida
    /// [`HsmError::AmbiguousMac`] cuando están los dos campos.
    pub fn verify_in(&self, message: &Message, field: MacField) -> Result<bool, HsmError> {
        if message.field(PRIMARY_FIELD).is_some() && message.field(SECONDARY_FIELD).is_some() {
            return Err(HsmError::AmbiguousMac);
        }

        let number = field.number();
        let value = message.field(number).ok_or(HsmError::MissingMac)?;
        let stored = Mac::parse_field(value).ok_or(HsmError::MalformedMac { field: number })?;
        let computed = self.compute(message)?;

        Ok(constant_time_eq(&computed.as_bytes(), &stored.as_bytes()))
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
    fn field_selection_depends_on_the_highest_field() {
        let mut message = purchase();
        assert_eq!(MacField::for_message(&message), MacField::Primary);

        message.set_field(70, "001").unwrap();
        assert_eq!(MacField::for_message(&message), MacField::Secondary);
    }

    #[test]
    fn verify_in_does_not_accept_the_wrong_mac_field() {
        let hsm = SimulatedHsm::default();
        let mut message = purchase();
        hsm.authenticate(&mut message, MacField::Secondary).unwrap();

        assert!(hsm.verify_in(&message, MacField::Secondary).unwrap());
        assert!(matches!(
            hsm.verify_in(&message, MacField::Primary),
            Err(HsmError::MissingMac)
        ));
    }

    #[test]
    fn verify_in_accepts_each_single_mac_field() {
        let hsm = SimulatedHsm::default();

        for field in [MacField::Primary, MacField::Secondary] {
            let mut message = purchase();
            hsm.authenticate(&mut message, field).unwrap();

            assert!(
                hsm.verify_in(&message, field).unwrap(),
                "el campo {field:?} por sí solo debe verificarse"
            );
        }
    }

    #[test]
    fn verify_in_rejects_both_mac_fields() {
        let hsm = SimulatedHsm::default();
        let mut message = purchase();
        message.set_field(PRIMARY_FIELD, ZERO_MAC_FIELD).unwrap();
        message.set_field(SECONDARY_FIELD, ZERO_MAC_FIELD).unwrap();

        assert!(matches!(
            hsm.verify_in(&message, MacField::Primary),
            Err(HsmError::AmbiguousMac)
        ));
        assert!(matches!(
            hsm.verify_in(&message, MacField::Secondary),
            Err(HsmError::AmbiguousMac)
        ));
    }

    #[test]
    fn verify_in_rejects_both_mac_fields_even_when_one_is_valid() {
        let hsm = SimulatedHsm::default();
        let mut message = purchase();
        // Dejamos el P-64 presente y firmamos el S-128 sobre un bitmap que ya
        // incluye ambos bits: el MAC de S-128 es válido, pero el mensaje sigue
        // siendo ambiguo y no debe autenticarse.
        message.set_field(PRIMARY_FIELD, ZERO_MAC_FIELD).unwrap();
        hsm.sign(&mut message, MacField::Secondary).unwrap();

        assert!(matches!(
            hsm.verify_in(&message, MacField::Secondary),
            Err(HsmError::AmbiguousMac)
        ));
        assert!(matches!(
            hsm.verify_in(&message, MacField::Primary),
            Err(HsmError::AmbiguousMac)
        ));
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
    fn verify_rejects_a_change_in_any_mac_nibble() {
        let hsm = SimulatedHsm::default();
        let mut message = purchase();
        let original = hsm
            .authenticate(&mut message, MacField::Primary)
            .unwrap()
            .to_field_value();

        for index in 0..original.len() {
            let mut altered = original.clone().into_bytes();
            altered[index] = if altered[index] == b'0' { b'1' } else { b'0' };
            message
                .set_field(64, &String::from_utf8(altered).unwrap())
                .unwrap();

            assert!(!hsm.verify(&message).unwrap(), "nibble {index}");
        }

        message.set_field(64, &original).unwrap();
        assert!(hsm.verify(&message).unwrap());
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
