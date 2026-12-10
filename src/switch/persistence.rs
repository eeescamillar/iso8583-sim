//! Archivo de estado del switch.
//!
//! Sólo se persiste el estado administrativo: la fase de cada ranura y la
//! generación MAC por terminal. El material de las llaves sigue siendo fijo en
//! el código; el archivo no contiene secretos.
//!
//! El formato es texto versionado, con una fila por ranura. El terminal se
//! guarda en hexadecimal para no depender de espacios ni del relleno de P-41.
//! La escritura usa un archivo temporal y `rename` para que un fallo a mitad de
//! escritura no deje el estado real truncado.

use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, ErrorKind, Write};
use std::path::{Path, PathBuf};

use super::administrative::key_management::{KeyRotationStatus, KeyStore, SlotSnapshot};
const HEADER: &str = "iso8583-sim key state v1";

/// Carga el estado desde `path`.
///
/// Un archivo ausente no es un error de formato: el llamador decide si arranca
/// con un [`KeyStore`] vacío. Cualquier otra lectura o contenido inválido se
/// propaga como [`ErrorKind::InvalidData`].
pub(crate) fn load(path: &Path) -> io::Result<KeyStore> {
    let file = File::open(path)?;
    let mut lines = BufReader::new(file).lines();

    let Some(header) = lines.next().transpose()? else {
        return Err(invalid("el archivo de estado está vacío"));
    };
    if header != HEADER {
        return Err(invalid(format!(
            "cabecera de estado desconocida: {header:?}"
        )));
    }

    let mut snapshots = Vec::new();
    for (index, line) in lines.enumerate() {
        let line = line?;
        if line.is_empty() {
            continue;
        }
        snapshots.push(parse_line(&line, index + 2)?);
    }

    KeyStore::from_snapshots(snapshots).ok_or_else(|| {
        invalid(
            "el archivo de estado contiene un terminal inválido, una fila duplicada o una generación MAC en ranura no direccional",
        )
    })
}

/// Guarda el estado en `path` de forma atómica.
///
/// El temporal queda junto al archivo final. Si la escritura o el `rename`
/// fallan, se intenta borrar el temporal y se devuelve el error original.
pub(crate) fn save(path: &Path, store: &KeyStore) -> io::Result<()> {
    let mut temp = path.as_os_str().to_owned();
    temp.push(".tmp");
    let temp = PathBuf::from(temp);

    let result = write_state(&temp, store).and_then(|()| fs::rename(&temp, path));
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}

fn write_state(path: &Path, store: &KeyStore) -> io::Result<()> {
    let mut file = File::create(path)?;
    writeln!(file, "{HEADER}")?;

    for snapshot in store.snapshots() {
        writeln!(
            file,
            "{} {} {} {}",
            encode_terminal(&snapshot.terminal),
            snapshot.slot,
            snapshot.status.as_token(),
            snapshot.mac_generation
        )?;
    }

    file.sync_all()
}

fn parse_line(line: &str, line_number: usize) -> io::Result<SlotSnapshot> {
    let mut parts = line.split(' ');
    let (Some(terminal), Some(slot), Some(status), Some(generation), None) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return Err(invalid(format!(
            "línea {line_number}: se esperaban cuatro columnas"
        )));
    };

    let terminal = decode_terminal(terminal).ok_or_else(|| {
        invalid(format!(
            "línea {line_number}: terminal hexadecimal inválido"
        ))
    })?;
    if !is_slot(slot) {
        return Err(invalid(format!(
            "línea {line_number}: ranura inválida {slot:?}"
        )));
    }
    let status = KeyRotationStatus::from_token(status).ok_or_else(|| {
        invalid(format!(
            "línea {line_number}: estado de rotación desconocido {status:?}"
        ))
    })?;
    let mac_generation: u8 = generation.parse().map_err(|_| {
        invalid(format!(
            "línea {line_number}: generación inválida {generation:?}"
        ))
    })?;

    Ok(SlotSnapshot {
        terminal,
        slot: slot.to_string(),
        status,
        mac_generation,
    })
}

/// La ranura son los cuatro primeros caracteres de P-53 y el perfil la define
/// numérica.
fn is_slot(value: &str) -> bool {
    value.len() == 4 && value.bytes().all(|byte| byte.is_ascii_digit())
}

fn encode_terminal(terminal: &str) -> String {
    use std::fmt::Write as _;

    let mut encoded = String::with_capacity(terminal.len() * 2);
    for byte in terminal.bytes() {
        let _ = write!(encoded, "{byte:02x}");
    }
    encoded
}

fn decode_terminal(value: &str) -> Option<String> {
    if value.is_empty() || value.len() % 2 != 0 {
        return None;
    }

    let mut bytes = Vec::with_capacity(value.len() / 2);
    for chunk in value.as_bytes().chunks_exact(2) {
        let chunk = std::str::from_utf8(chunk).ok()?;
        bytes.push(u8::from_str_radix(chunk, 16).ok()?);
    }
    String::from_utf8(bytes).ok()
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(ErrorKind::InvalidData, message.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_path(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "iso8583-sim-persist-{name}-{}.state",
            std::process::id()
        ))
    }

    fn sample_store() -> KeyStore {
        KeyStore::from_snapshots([
            SlotSnapshot {
                terminal: "TERM0001".into(),
                slot: "0101".into(),
                status: KeyRotationStatus::Completed,
                mac_generation: 1,
            },
            SlotSnapshot {
                terminal: "TERM0001".into(),
                slot: "0102".into(),
                status: KeyRotationStatus::NewKeyReceived,
                mac_generation: 0,
            },
            SlotSnapshot {
                terminal: "TERM 0002".into(),
                slot: "0001".into(),
                status: KeyRotationStatus::ChangeRequested,
                mac_generation: 0,
            },
        ])
        .unwrap()
    }

    #[test]
    fn roundtrips_statuses_and_generations() {
        let path = temp_path("roundtrip");
        let store = sample_store();

        save(&path, &store).unwrap();
        let loaded = load(&path).unwrap();

        assert_eq!(loaded.snapshots(), store.snapshots());
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn missing_file_is_not_a_format_error() {
        let path = temp_path("missing");
        let _ = fs::remove_file(&path);

        let error = load(&path).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::NotFound);
    }

    #[test]
    fn rejects_an_unknown_header() {
        let path = temp_path("header");
        fs::write(&path, "otra cosa v9\n").unwrap();

        let error = load(&path).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidData);
        assert!(error.to_string().contains("cabecera"));
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn rejects_malformed_rows() {
        let path = temp_path("malformed");
        for row in [
            "5445524d30303031 0101\n",
            "5445524d30303031 01 0101 1\n",
            "5445524d30303031 0101 completed 256\n",
            "zz 0101 completed 1\n",
            "5445524d30303031 0101 unknown 1\n",
            "5445524d30303031 0101 completed 1 extra\n",
            "5445524d30303031 0101 completed 1\n5445524d30303031 0101 idle 0\n",
        ] {
            fs::write(&path, format!("{HEADER}\n{row}")).unwrap();
            let error = load(&path).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::InvalidData, "fila: {row:?}");
        }
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn reports_duplicate_rows_as_invalid_state() {
        let path = temp_path("duplicate");
        fs::write(
            &path,
            format!("{HEADER}\n5445524d30303031 0101 completed 1\n5445524d30303031 0101 idle 0\n"),
        )
        .unwrap();

        let error = load(&path).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidData);
        assert!(error.to_string().contains("fila duplicada"));
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn rejects_generations_outside_mac_direction_slots() {
        let path = temp_path("invalid-generation-slot");
        for slot in ["0001", "0103"] {
            fs::write(
                &path,
                format!("{HEADER}\n5445524d30303031 {slot} completed 1\n"),
            )
            .unwrap();

            let error = load(&path).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::InvalidData, "slot: {slot}");
            assert!(
                error.to_string().contains("generación MAC"),
                "error inesperado para {slot}: {error}"
            );
        }
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn rejects_an_empty_file() {
        let path = temp_path("empty");
        fs::write(&path, "").unwrap();

        let error = load(&path).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidData);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn save_does_not_leave_a_temporary_file_on_success() {
        let path = temp_path("temp-cleanup");
        save(&path, &sample_store()).unwrap();

        let mut temp = path.as_os_str().to_owned();
        temp.push(".tmp");
        assert!(!Path::new(&temp).exists());
        let _ = fs::remove_file(&path);
    }
}
