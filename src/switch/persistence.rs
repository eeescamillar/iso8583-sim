//! Archivo de estado del switch.
//!
//! Sólo se persiste el estado administrativo: la fase de cada ranura y la
//! generación MAC por terminal. El material de las llaves sigue siendo fijo en
//! el código; el archivo no contiene secretos.
//!
//! El formato es texto versionado, con una fila por ranura. El terminal se
//! guarda en hexadecimal para no depender de espacios ni del relleno de P-41.
//! La escritura usa un archivo temporal y `rename` para que un fallo a mitad de
//! escritura no deje el estado real truncado. En Unix, después del `rename` se
//! sincroniza también el directorio padre para reducir la ventana de pérdida
//! ante un corte de energía.

use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, ErrorKind, Write};
use std::path::{Path, PathBuf};

use tracing::warn;

use super::administrative::key_management::{
    KeyRotationStatus, KeyStore, SlotSnapshot, TerminalId, is_storable_slot,
};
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
            "el archivo de estado contiene un terminal o una ranura inválidos, una fila duplicada o una generación MAC en ranura no direccional",
        )
    })
}

/// Guarda el estado en `path` de forma atómica.
///
/// El temporal queda junto al archivo final. Si la escritura o el `rename`
/// fallan, se intenta borrar el temporal y se devuelve el error original.
/// Después de un `rename` correcto, el archivo nuevo ya es visible: si falla la
/// sincronización del directorio padre se emite un aviso, pero no se devuelve
/// error para no hacer que el llamador revierta la memoria y deje disco y
/// memoria discrepantes.
pub(crate) fn save(path: &Path, store: &KeyStore) -> io::Result<()> {
    save_with_sync(path, store, sync_parent_dir)
}

fn save_with_sync(
    path: &Path,
    store: &KeyStore,
    sync_parent: impl FnOnce(&Path) -> io::Result<()>,
) -> io::Result<()> {
    let temp = temp_file_path(path);

    if let Err(error) = write_state(&temp, store).and_then(|()| fs::rename(&temp, path)) {
        let _ = fs::remove_file(&temp);
        return Err(error);
    }

    if let Err(error) = sync_parent(path) {
        warn!(
            path = %path.display(),
            %error,
            "estado renombrado, pero no se pudo sincronizar el directorio"
        );
    }
    Ok(())
}

fn temp_file_path(path: &Path) -> PathBuf {
    let mut temp = path.as_os_str().to_owned();
    temp.push(".tmp");
    PathBuf::from(temp)
}

#[cfg(unix)]
fn sync_parent_dir(path: &Path) -> io::Result<()> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    File::open(parent)?.sync_all()
}

#[cfg(not(unix))]
fn sync_parent_dir(_path: &Path) -> io::Result<()> {
    // Fuera de Unix se omite la sincronización del directorio: la durabilidad
    // del `rename` depende de la plataforma y del filesystem.
    Ok(())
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
    if TerminalId::new(&terminal).is_none() {
        return Err(invalid(format!("línea {line_number}: terminal inválido")));
    }
    if !is_storable_slot(slot) {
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
        fs::write(
            &path,
            format!("{HEADER}\n5445524d30303031 0001 completed 1\n"),
        )
        .unwrap();

        let error = load(&path).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidData);
        assert!(
            error.to_string().contains("generación MAC"),
            "error inesperado: {error}"
        );
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn rejects_slots_outside_the_protocol() {
        let path = temp_path("invalid-slot");
        for slot in ["0103", "0104", "9901", "01x1", "0004"] {
            fs::write(
                &path,
                format!("{HEADER}\n5445524d30303031 {slot} completed 0\n"),
            )
            .unwrap();

            let error = load(&path).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::InvalidData, "slot: {slot}");
            assert!(
                error.to_string().contains("ranura"),
                "error inesperado para {slot}: {error}"
            );
        }
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn rejects_terminals_outside_the_p41_contract() {
        let path = temp_path("invalid-terminal");
        for terminal in ["T1", "TERM001", "TERM\t0001", "ÑERM0001", "        "] {
            fs::write(
                &path,
                format!("{HEADER}\n{} 0101 idle 0\n", encode_terminal(terminal)),
            )
            .unwrap();

            let error = load(&path).unwrap_err();
            assert_eq!(
                error.kind(),
                ErrorKind::InvalidData,
                "terminal: {terminal:?}"
            );
            assert!(
                error.to_string().contains("terminal inválido"),
                "error inesperado para {terminal:?}: {error}"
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

    #[test]
    fn sync_failure_after_rename_keeps_the_new_file() {
        let path = temp_path("sync-failure");
        let store = sample_store();

        let result = save_with_sync(&path, &store, |_| {
            Err(io::Error::other("fallo de sincronización inyectado"))
        });

        assert!(result.is_ok());
        assert_eq!(load(&path).unwrap().snapshots(), store.snapshots());
        assert!(!temp_file_path(&path).exists());
        let _ = fs::remove_file(&path);
    }
}
