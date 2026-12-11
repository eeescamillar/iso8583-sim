//! POS de prueba: compra contra el switch, opcionalmente tras rotar su llave.
//!
//! Uso:
//!   cargo run --quiet --bin switch                              # terminal 1
//!   cargo run --quiet --bin pos -- --amount 10000 --stan 1      # terminal 2
//!   cargo run --quiet --bin pos -- --amount 10000 --stan 2 --rotate
//!   cargo run --quiet --bin pos -- --amount 10000 --stan 3 --rotate --slot 0101
//!
//! El switch escucha en `127.0.0.1:8583` por defecto; ambos binarios aceptan
//! `--addr 127.0.0.1:9000` para cambiarlo.
//!
//! `--slot` acepta `0101` (outbound), `0102` (inbound) o `0103` (ambas, por
//! defecto). El POS mantiene dos llaves: firma sus peticiones con outbound y
//! verifica las respuestas con inbound. El `164` que cierra una rotación
//! outbound es la excepción: su respuesta se verifica con la llave vieja de
//! outbound. Cada llave vive en el proceso: una ejecución nueva del POS vuelve
//! a empezar con `SIMKEY01` en ambas direcciones.
//!
//! `--p7` fija el campo 7 (exactamente 10 dígitos) para pruebas deterministas;
//! por defecto se genera un valor opaco por ejecución.

use std::error::Error;
use std::io::{self, ErrorKind};
use std::net::TcpStream;
use std::time::{SystemTime, UNIX_EPOCH};

use iso8583_sim::DEFAULT_ADDR;
use iso8583_sim::Message;
use iso8583_sim::framing::{read_frame, write_frame};
use iso8583_sim::{HsmError, MacField, SimulatedHsm, TestKey, TestKeyStore};

mod common;

use common::flag_value;

/// Terminal que ejecuta la rotación. P-41 particiona el estado del switch.
const TERMINAL: &str = "TERM0001";

/// Longitud de P-7 en el perfil: `N Fixed(10)`.
const P7_LEN: usize = 10;

/// Prefijos de P-53 para las direcciones MAC.
const MAC_OUTBOUND_SLOT: &str = "0101";
const MAC_INBOUND_SLOT: &str = "0102";
const MAC_BOTH_SLOT: &str = "0103";

/// Códigos que ejecuta la rotación: petición, entrega y verificación.
#[derive(Clone, Copy, PartialEq, Eq)]
enum RotationCode {
    ChangeRequest,
    NewKey,
    Verification,
}

impl RotationCode {
    const ALL: [Self; 3] = [Self::ChangeRequest, Self::NewKey, Self::Verification];

    /// Valor de S-70 en el wire.
    const fn as_str(self) -> &'static str {
        match self {
            Self::ChangeRequest => "161",
            Self::NewKey => "162",
            Self::Verification => "164",
        }
    }
}

/// Dirección que se rota con `--slot`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Slot {
    Outbound,
    Inbound,
    Both,
}

impl Slot {
    /// Valida `--slot` antes de abrir ninguna conexión.
    fn parse(value: &str) -> Result<Self, Box<dyn Error>> {
        match value {
            MAC_OUTBOUND_SLOT => Ok(Self::Outbound),
            MAC_INBOUND_SLOT => Ok(Self::Inbound),
            MAC_BOTH_SLOT => Ok(Self::Both),
            _ => Err(io::Error::new(
                ErrorKind::InvalidInput,
                format!(
                    "--slot debe ser {MAC_OUTBOUND_SLOT}, {MAC_INBOUND_SLOT} o {MAC_BOTH_SLOT}"
                ),
            )
            .into()),
        }
    }

    /// Valor completo de P-53: prefijo de dirección y relleno.
    fn p53(self) -> String {
        let prefix = match self {
            Self::Outbound => MAC_OUTBOUND_SLOT,
            Self::Inbound => MAC_INBOUND_SLOT,
            Self::Both => MAC_BOTH_SLOT,
        };
        format!("{prefix}000000000000")
    }
}

/// Par de llaves MAC que el POS conoce para su terminal.
#[derive(Clone, Copy)]
struct TerminalKeys {
    outbound: TestKey,
    inbound: TestKey,
}

impl TerminalKeys {
    fn initial() -> Self {
        Self {
            outbound: TestKey::synthetic(),
            inbound: TestKey::synthetic(),
        }
    }

    /// Activa `SIMKEY02` en las direcciones rotadas.
    ///
    /// Sólo se llama cuando el `164` fue aprobado y su respuesta se verificó.
    fn activate(&mut self, slot: Slot) {
        let rotated = TestKey::synthetic_rotated();
        match slot {
            Slot::Outbound => self.outbound = rotated,
            Slot::Inbound => self.inbound = rotated,
            Slot::Both => {
                self.outbound = rotated;
                self.inbound = rotated;
            }
        }
    }
}

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let rotate = args.iter().any(|arg| arg == "--rotate");
    // La dirección se valida aunque no se use `--rotate`: un argumento erróneo
    // no debe ignorarse.
    let slot = match args.iter().position(|arg| arg == "--slot") {
        Some(index) => {
            let value = args.get(index + 1).ok_or_else(|| {
                io::Error::new(ErrorKind::InvalidInput, "falta un valor para --slot")
            })?;
            Slot::parse(value)?
        }
        None => Slot::Both,
    };

    let amount = flag_value(&args, "--amount")
        .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "falta --amount"))?;
    let stan = flag_value(&args, "--stan")
        .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "falta --stan"))?;
    // P-7 se valida antes de conectar, igual que --slot.
    let p7 = transmission_time(&args)?;
    let addr = flag_value(&args, "--addr").unwrap_or_else(|| DEFAULT_ADDR.to_string());

    let mut stream = TcpStream::connect(&addr)?;
    let mut keys = TerminalKeys::initial();

    if rotate {
        rotate_mac_key(&mut stream, &mut keys, slot)?;
    }

    let request = purchase(&amount, &stan, &p7)?;
    let response = exchange(&mut stream, request, keys.outbound, keys.inbound)?;
    print!("{response}");

    Ok(())
}

/// P-7 de la compra: `--p7` explícito o un valor opaco por ejecución.
///
/// El simulador no interpreta P-7 como fecha; sólo lo usa como parte de la
/// identidad de la operación. Se exigen exactamente 10 dígitos antes de abrir
/// la conexión para no depender del padding que aplique el campo ISO.
fn transmission_time(args: &[String]) -> Result<String, Box<dyn Error>> {
    let value = match args.iter().position(|arg| arg == "--p7") {
        Some(index) => args
            .get(index + 1)
            .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "falta un valor para --p7"))?
            .clone(),
        None => {
            let seconds = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
            format!("{:010}", seconds % 10_000_000_000)
        }
    };

    if value.len() != P7_LEN || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "--p7 debe tener exactamente 10 dígitos",
        )
        .into());
    }

    Ok(value)
}

/// Compra mínima que el switch puede autorizar.
fn purchase(amount: &str, stan: &str, p7: &str) -> Result<Message, Box<dyn Error>> {
    let mut request = Message::new("0200")?;
    request.set_field(3, "000000")?;
    request.set_field(4, amount)?;
    request.set_field(7, p7)?;
    request.set_field(11, stan)?;
    request.set_field(41, TERMINAL)?;
    request.set_field(42, "MERCHANT0001")?;
    Ok(request)
}

/// Mensaje administrativo de la secuencia de rotación.
fn rotation_message(code: RotationCode, slot: Slot) -> Result<Message, Box<dyn Error>> {
    let mut request = Message::new("0800")?;
    request.set_field(41, TERMINAL)?;
    request.set_field(70, code.as_str())?;
    request.set_field(53, &slot.p53())?;

    match code {
        RotationCode::ChangeRequest => request.set_field(123, "CSM(SIM/OK)")?,
        RotationCode::NewKey => {
            request.set_field(120, "CHECK1")?;
            request.set_field(123, "CSM(SIM/OK)")?;
        }
        RotationCode::Verification => request.set_field(120, "CHECK1")?,
    }

    Ok(request)
}

/// Elige las llaves del POS para un paso de la rotación.
///
/// El terminal firma con la dirección que está rotando. La respuesta se verifica
/// con inbound, salvo el `164` de outbound, que se responde con la llave vieja
/// de esa misma dirección.
fn rotation_keys(keys: TerminalKeys, slot: Slot, code: RotationCode) -> (TestKey, TestKey) {
    match (code, slot) {
        (RotationCode::Verification, Slot::Outbound) => (keys.outbound, keys.outbound),
        (_, Slot::Inbound) => (keys.inbound, keys.inbound),
        (_, Slot::Outbound | Slot::Both) => (keys.outbound, keys.inbound),
    }
}

/// Firma la petición, la envía y verifica el MAC de la respuesta.
///
/// La petición se firma con `sign_key`; la respuesta se comprueba con
/// `verify_key`. En el `164` que completa la rotación outbound ambas son la
/// llave vieja de outbound, porque el switch cambia de generación después de
/// responder.
fn exchange(
    stream: &mut TcpStream,
    mut request: Message,
    sign_key: TestKey,
    verify_key: TestKey,
) -> Result<Message, Box<dyn Error>> {
    let field = MacField::for_message(&request);
    hsm(sign_key).authenticate(&mut request, field)?;

    let bytes = request.encode()?;
    write_frame(stream, &bytes)?;

    let response_bytes = read_frame(stream)?
        .ok_or_else(|| io::Error::new(ErrorKind::UnexpectedEof, "el switch cerró sin responder"))?;
    let response = Message::decode(&response_bytes)?;

    // La respuesta a una petición autenticada también debe venir firmada.
    let field = MacField::for_message(&response);
    match hsm(verify_key).verify_in(&response, field) {
        Ok(true) => {}
        Ok(false) => {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "el MAC de la respuesta no es válido",
            )
            .into());
        }
        Err(HsmError::MissingMac) => {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "la respuesta no vino firmada; la llave del POS no coincide con la del switch",
            )
            .into());
        }
        Err(error) => return Err(error.into()),
    }

    Ok(response)
}

/// Ejecuta `161 → 162 → 164` y activa las llaves sólo si todo se aprueba.
fn rotate_mac_key(
    stream: &mut TcpStream,
    keys: &mut TerminalKeys,
    slot: Slot,
) -> Result<(), Box<dyn Error>> {
    for code in RotationCode::ALL {
        let (sign_key, verify_key) = rotation_keys(*keys, slot, code);
        let response = exchange(stream, rotation_message(code, slot)?, sign_key, verify_key)?;

        if response.field(39) != Some("00") {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                format!(
                    "el switch rechazó {}: 39={:?}",
                    code.as_str(),
                    response.field(39)
                ),
            )
            .into());
        }
    }

    // Todas las respuestas, incluida la del 164, se verificaron en `exchange`.
    keys.activate(slot);
    Ok(())
}

fn hsm(key: TestKey) -> SimulatedHsm {
    SimulatedHsm::new(TestKeyStore::new(key))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_rotation_code_has_its_wire_value() {
        assert_eq!(
            RotationCode::ALL.map(RotationCode::as_str),
            ["161", "162", "164"]
        );
    }

    #[test]
    fn rotation_messages_carry_the_conditional_fields() {
        let change = rotation_message(RotationCode::ChangeRequest, Slot::Both).unwrap();
        assert_eq!(change.field(70), Some("161"));
        assert_eq!(change.field(120), None);
        assert_eq!(change.field(123), Some("CSM(SIM/OK)"));

        let new_key = rotation_message(RotationCode::NewKey, Slot::Both).unwrap();
        assert_eq!(new_key.field(70), Some("162"));
        assert_eq!(new_key.field(120), Some("CHECK1"));
        assert_eq!(new_key.field(123), Some("CSM(SIM/OK)"));

        let verification = rotation_message(RotationCode::Verification, Slot::Both).unwrap();
        assert_eq!(verification.field(70), Some("164"));
        assert_eq!(verification.field(120), Some("CHECK1"));
        assert_eq!(verification.field(123), None);
    }

    #[test]
    fn rotation_keys_cover_every_code_and_slot() {
        let keys = TerminalKeys::initial();
        let outbound = keys.outbound;
        let inbound = keys.inbound;

        for code in RotationCode::ALL {
            for slot in [Slot::Outbound, Slot::Inbound, Slot::Both] {
                let (sign, verify) = rotation_keys(keys, slot, code);

                match (code, slot) {
                    (RotationCode::Verification, Slot::Outbound) => {
                        assert_eq!(sign, outbound);
                        assert_eq!(verify, outbound);
                    }
                    (_, Slot::Inbound) => {
                        assert_eq!(sign, inbound);
                        assert_eq!(verify, inbound);
                    }
                    (_, Slot::Outbound | Slot::Both) => {
                        assert_eq!(sign, outbound);
                        assert_eq!(verify, inbound);
                    }
                }
            }
        }
    }
}
