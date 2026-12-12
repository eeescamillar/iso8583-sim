//! Switch mínimo: escucha en TCP y delega en `iso8583_sim::switch::serve`.
//!
//! Prueba rápida, en otra terminal (según tu `nc`, usa `-N` o `-q 1`):
//!   cargo run --quiet --example real_0200 -- --framed | nc -N 127.0.0.1 8583
//!
//! Escucha en `127.0.0.1:8583` por defecto; `--addr 127.0.0.1:9000` lo cambia.
//! `--state <ruta>` persiste el estado de las rotaciones `161`–`164` entre
//! ejecuciones. Sin `--state` el switch no escribe nada en disco.
//! `--workers`, `--queue-capacity`, `--read-timeout-ms` y
//! `--write-timeout-ms` ajustan el pool y los timeouts; `--admin-mac-policy`
//! elige la política MAC de `161`–`164` (`optional`, `required` o `disabled`).
//! `--help` muestra todas las opciones.

use std::error::Error;
use std::io::{self, ErrorKind};
use std::net::TcpListener;
use std::path::PathBuf;
use std::time::Duration;

use iso8583_sim::DEFAULT_ADDR;
use iso8583_sim::switch::{
    DEFAULT_QUEUE_CAPACITY, DEFAULT_READ_TIMEOUT, DEFAULT_WORKERS, DEFAULT_WRITE_TIMEOUT,
    MacKeyManagementPolicy, ReplayLimits, ServerConfig, serve,
};
use tracing::info;

fn main() -> Result<(), Box<dyn Error>> {
    init_tracing()?;

    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|arg| arg == "--help" || arg == "-h") {
        print!("{}", help_text());
        return Ok(());
    }

    let options = options_from_args(&args)?;

    let listener = TcpListener::bind(&options.addr)?;
    info!(
        addr = %options.addr,
        workers = options.config.workers,
        queue_capacity = options.config.queue_capacity,
        read_timeout = ?options.config.read_timeout,
        write_timeout = ?options.config.write_timeout,
        state = ?options.config.state_file,
        "switch escuchando"
    );
    serve(listener, options.config)?;
    Ok(())
}

/// Opciones ya validadas del binario.
#[derive(Debug)]
struct SwitchOptions {
    addr: String,
    #[allow(dead_code)]
    state: Option<String>,
    config: ServerConfig,
}

/// Parsea los argumentos y valida la configuración antes de usarla.
fn options_from_args(args: &[String]) -> io::Result<SwitchOptions> {
    validate_known_args(args)?;

    let defaults = ServerConfig::default();
    let addr = option_value(args, "--addr")?
        .unwrap_or(DEFAULT_ADDR)
        .to_string();
    let state = state_path(args)?;
    let workers = parse_usize(args, "--workers")?.unwrap_or(defaults.workers);
    let queue_capacity = parse_usize(args, "--queue-capacity")?.unwrap_or(defaults.queue_capacity);
    let read_timeout_ms =
        parse_u64(args, "--read-timeout-ms")?.unwrap_or(defaults.read_timeout.as_millis() as u64);
    let write_timeout_ms =
        parse_u64(args, "--write-timeout-ms")?.unwrap_or(defaults.write_timeout.as_millis() as u64);
    let mac_key_management_policy = mac_policy(args)?.unwrap_or(defaults.mac_key_management_policy);

    let config = ServerConfig {
        workers,
        queue_capacity,
        read_timeout: Duration::from_millis(read_timeout_ms),
        write_timeout: Duration::from_millis(write_timeout_ms),
        mac_key_management_policy,
        state_file: state.as_ref().map(PathBuf::from),
        replay: ReplayLimits::default_limits(),
    };
    config.validate()?;

    Ok(SwitchOptions {
        addr,
        state,
        config,
    })
}

/// Rechaza opciones desconocidas y valores ausentes antes de interpretarlas.
///
/// Sin este recorrido, un typo como `--workres 8` se ignoraría y el servidor
/// arrancaría con los valores por defecto.
fn validate_known_args(args: &[String]) -> io::Result<()> {
    let mut index = 0;
    while let Some(arg) = args.get(index) {
        match arg.as_str() {
            "--addr" | "--state" | "--workers" | "--queue-capacity" | "--read-timeout-ms"
            | "--write-timeout-ms" | "--admin-mac-policy" => {
                args.get(index + 1)
                    .filter(|value| !value.is_empty() && !value.starts_with("--"))
                    .ok_or_else(|| invalid_input(format!("falta un valor para {arg}")))?;
                index += 2;
            }
            "--help" | "-h" => index += 1,
            unknown => return Err(invalid_input(format!("opción desconocida: {unknown}"))),
        }
    }
    Ok(())
}

/// Devuelve el valor que sigue a `name`, sin confundirlo con otra opción.
fn option_value<'a>(args: &'a [String], name: &str) -> io::Result<Option<&'a str>> {
    let Some(index) = args.iter().position(|arg| arg == name) else {
        return Ok(None);
    };
    let value = args
        .get(index + 1)
        .filter(|value| !value.is_empty() && !value.starts_with("--"))
        .ok_or_else(|| invalid_input(format!("falta un valor para {name}")))?;
    Ok(Some(value))
}

fn parse_usize(args: &[String], name: &str) -> io::Result<Option<usize>> {
    let Some(value) = option_value(args, name)? else {
        return Ok(None);
    };
    value
        .parse::<usize>()
        .map(Some)
        .map_err(|_| invalid_value(name, value))
}

fn parse_u64(args: &[String], name: &str) -> io::Result<Option<u64>> {
    let Some(value) = option_value(args, name)? else {
        return Ok(None);
    };
    value
        .parse::<u64>()
        .map(Some)
        .map_err(|_| invalid_value(name, value))
}

/// Interpreta la política MAC de la secuencia administrativa `161`–`164`.
fn mac_policy(args: &[String]) -> io::Result<Option<MacKeyManagementPolicy>> {
    let Some(value) = single_option_value(args, "--admin-mac-policy")? else {
        return Ok(None);
    };
    match value {
        "optional" => Ok(Some(MacKeyManagementPolicy::Optional)),
        "required" => Ok(Some(MacKeyManagementPolicy::Required)),
        "disabled" => Ok(Some(MacKeyManagementPolicy::Disabled)),
        _ => Err(invalid_value("--admin-mac-policy", value)),
    }
}

/// Como [`option_value`], pero rechaza que la opción aparezca más de una vez.
fn single_option_value<'a>(args: &'a [String], name: &str) -> io::Result<Option<&'a str>> {
    let mut matches = args
        .iter()
        .enumerate()
        .filter(|(_, arg)| arg.as_str() == name)
        .map(|(index, _)| index);
    let Some(index) = matches.next() else {
        return Ok(None);
    };
    if matches.next().is_some() {
        return Err(invalid_input(format!("opción repetida: {name}")));
    }
    let value = args
        .get(index + 1)
        .filter(|value| !value.is_empty() && !value.starts_with("--"))
        .ok_or_else(|| invalid_input(format!("falta un valor para {name}")))?;
    Ok(Some(value))
}

fn invalid_input(message: impl Into<String>) -> io::Error {
    io::Error::new(ErrorKind::InvalidInput, message.into())
}

fn invalid_value(name: &str, value: &str) -> io::Error {
    invalid_input(format!("valor inválido para {name}: {value:?}"))
}

fn state_path(args: &[String]) -> io::Result<Option<String>> {
    option_value(args, "--state").map(|path| path.map(str::to_string))
}

fn help_text() -> String {
    format!(
        "\
switch — simulador ISO 8583 con datos sintéticos

Uso:
  switch [opciones]

Opciones:
  --addr <dirección>         Dirección de escucha (por defecto {addr})
  --state <ruta>             Persiste el estado de las rotaciones 161-164
  --workers <n>              Hilos del pool (por defecto {workers})
  --queue-capacity <n>       Conexiones en cola (por defecto {queue})
  --read-timeout-ms <ms>     Timeout de lectura en milisegundos (por defecto {read_ms})
  --write-timeout-ms <ms>    Timeout de escritura en milisegundos (por defecto {write_ms})
  --admin-mac-policy <p>     MAC de 161-164: optional, required o disabled
                             (por defecto optional)
  -h, --help                 Muestra esta ayuda

La política MAC administrativa sólo afecta a 161-164; las compras 0200 siguen
exigiendo MAC. Sin --state el switch no escribe en disco.
Este simulador usa datos sintéticos y no sirve para transacciones reales.
",
        addr = DEFAULT_ADDR,
        workers = DEFAULT_WORKERS,
        queue = DEFAULT_QUEUE_CAPACITY,
        read_ms = DEFAULT_READ_TIMEOUT.as_millis(),
        write_ms = DEFAULT_WRITE_TIMEOUT.as_millis(),
    )
}

/// Configura el suscriptor de `tracing` sólo para este binario.
///
/// La biblioteca emite eventos pero no instala un suscriptor global: quien la
/// use decide cómo recolectarlos. `RUST_LOG` ajusta el filtro; si no está
/// definido, se usa `info`. Un fallo al instalar el suscriptor se propaga en
/// vez de silenciarse.
fn init_tracing() -> io::Result<()> {
    #[cfg(feature = "logging")]
    {
        use tracing_subscriber::EnvFilter;

        let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
        tracing_subscriber::fmt()
            .with_env_filter(filter)
            .try_init()
            .map_err(|error| {
                io::Error::other(format!("no se pudo inicializar tracing: {error}"))
            })?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_match_the_existing_server_config() {
        let options = options_from_args(&[]).unwrap();

        assert_eq!(options.addr, DEFAULT_ADDR);
        assert_eq!(options.state, None);
        assert_eq!(options.config, ServerConfig::default());
    }

    #[test]
    fn overrides_pool_and_timeouts_leaving_the_default_mac_policy() {
        let args = [
            "--workers",
            "2",
            "--queue-capacity",
            "5",
            "--read-timeout-ms",
            "1500",
            "--write-timeout-ms",
            "2500",
        ]
        .map(String::from);
        let options = options_from_args(&args).unwrap();

        assert_eq!(options.config.workers, 2);
        assert_eq!(options.config.queue_capacity, 5);
        assert_eq!(options.config.read_timeout, Duration::from_millis(1500));
        assert_eq!(options.config.write_timeout, Duration::from_millis(2500));
        assert_eq!(
            options.config.mac_key_management_policy,
            ServerConfig::default().mac_key_management_policy
        );
    }

    #[test]
    fn rejects_malformed_and_missing_values() {
        let malformed = ["--workers", "many"].map(String::from);
        let error = options_from_args(&malformed).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
        assert!(error.to_string().contains("--workers"));

        let missing = ["--queue-capacity"].map(String::from);
        let error = options_from_args(&missing).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
        assert!(error.to_string().contains("--queue-capacity"));
    }

    #[test]
    fn rejects_unknown_options() {
        let typo = ["--workres", "8"].map(String::from);
        let error = options_from_args(&typo).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
        assert!(error.to_string().contains("--workres"));

        let positional = ["8"].map(String::from);
        let error = options_from_args(&positional).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
        assert!(error.to_string().contains('8'));
    }

    #[test]
    fn rejects_zero_values_during_validation() {
        for args in [
            ["--workers", "0"],
            ["--queue-capacity", "0"],
            ["--read-timeout-ms", "0"],
            ["--write-timeout-ms", "0"],
        ] {
            let args = args.map(String::from);
            let error = options_from_args(&args).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::InvalidInput, "{args:?}");
        }
    }

    #[test]
    fn addr_and_state_remain_compatible_with_pool_options() {
        let args = [
            "--addr",
            "127.0.0.1:9000",
            "--state",
            "switch-state.txt",
            "--workers",
            "3",
        ]
        .map(String::from);
        let options = options_from_args(&args).unwrap();

        assert_eq!(options.addr, "127.0.0.1:9000");
        assert_eq!(options.state.as_deref(), Some("switch-state.txt"));
        assert_eq!(options.config.workers, 3);
    }

    #[test]
    fn accepts_each_documented_mac_policy() {
        for (value, expected) in [
            ("optional", MacKeyManagementPolicy::Optional),
            ("required", MacKeyManagementPolicy::Required),
            ("disabled", MacKeyManagementPolicy::Disabled),
        ] {
            let args = ["--admin-mac-policy", value].map(String::from);
            let options = options_from_args(&args).unwrap();

            assert_eq!(options.config.mac_key_management_policy, expected);
        }
    }

    #[test]
    fn rejects_invalid_missing_or_repeated_mac_policy() {
        let invalid = ["--admin-mac-policy", "sometimes"].map(String::from);
        let error = options_from_args(&invalid).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
        assert!(error.to_string().contains("--admin-mac-policy"));

        let missing = ["--admin-mac-policy"].map(String::from);
        let error = options_from_args(&missing).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
        assert!(error.to_string().contains("--admin-mac-policy"));

        let repeated = [
            "--admin-mac-policy",
            "optional",
            "--admin-mac-policy",
            "required",
        ]
        .map(String::from);
        let error = options_from_args(&repeated).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
        assert!(error.to_string().contains("repetida"));
    }

    #[test]
    fn help_documents_flags_and_mac_policy_scope() {
        let help = help_text();

        for flag in [
            "--workers",
            "--queue-capacity",
            "--read-timeout-ms",
            "--write-timeout-ms",
            "--admin-mac-policy",
            "--help",
        ] {
            assert!(help.contains(flag), "falta {flag}");
        }
        assert!(help.contains("optional"));
        assert!(help.contains("required"));
        assert!(help.contains("disabled"));
        assert!(help.contains("sólo afecta a 161-164"));
        assert!(help.contains("0200 siguen"));
    }

    #[test]
    fn state_flag_does_not_consume_the_next_option_as_its_value() {
        let args = ["--state", "--addr", "127.0.0.1:8583"].map(String::from);
        let error = state_path(&args).unwrap_err();

        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[test]
    fn state_flag_rejects_an_empty_path() {
        let args = ["--state", ""].map(String::from);
        let error = state_path(&args).unwrap_err();

        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    }
}
