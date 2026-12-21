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
use std::io;
use std::net::TcpListener;
use std::path::PathBuf;
use std::time::Duration;

use clap::{Parser, ValueEnum};
use iso8583_sim::DEFAULT_ADDR;
use iso8583_sim::switch::{
    DEFAULT_QUEUE_CAPACITY, DEFAULT_WORKERS, MacKeyManagementPolicy, ReplayLimits, ServerConfig,
    serve,
};
use tracing::info;

#[derive(Debug, Parser)]
#[command(
    name = "switch",
    version,
    about = "Switch ISO 8583 con datos sintéticos",
    disable_help_flag = true,
    disable_version_flag = true,
    next_help_heading = "Opciones",
    help_template = "{about}\n\nUso: {bin} [OPCIONES]\n\n{all-args}\n\n{after-help}",
    after_help = "La política MAC administrativa sólo afecta a 161-164; las compras 0200 siguen exigiendo MAC.\nSin --state el switch no escribe en disco.\nEste simulador usa datos sintéticos y no sirve para transacciones reales."
)]
struct Cli {
    /// Dirección de escucha.
    #[arg(long, default_value = DEFAULT_ADDR)]
    addr: String,

    /// Persiste el estado de las rotaciones 161-164.
    #[arg(long, value_parser = parse_state_path)]
    state: Option<PathBuf>,

    /// Número de hilos del pool.
    #[arg(long, default_value_t = DEFAULT_WORKERS)]
    workers: usize,

    /// Capacidad de la cola de conexiones.
    #[arg(long, default_value_t = DEFAULT_QUEUE_CAPACITY)]
    queue_capacity: usize,

    /// Timeout de lectura en milisegundos.
    #[arg(
        long = "read-timeout-ms",
        value_name = "MS",
        value_parser = parse_milliseconds,
        help = format!(
            "Timeout de lectura en milisegundos (por defecto {} ms)",
            ServerConfig::default().read_timeout.as_millis()
        )
    )]
    read_timeout: Option<Duration>,

    /// Timeout de escritura en milisegundos.
    #[arg(
        long = "write-timeout-ms",
        value_name = "MS",
        value_parser = parse_milliseconds,
        help = format!(
            "Timeout de escritura en milisegundos (por defecto {} ms)",
            ServerConfig::default().write_timeout.as_millis()
        )
    )]
    write_timeout: Option<Duration>,

    /// Política MAC administrativa para 161-164.
    #[arg(long = "admin-mac-policy", value_enum, default_value_t = CliMacPolicy::Optional)]
    admin_mac_policy: CliMacPolicy,

    /// Base SQLite del catálogo financiero. Si se omite, el switch funciona sin DB.
    #[cfg(feature = "database")]
    #[arg(long = "db", value_name = "RUTA")]
    db: Option<PathBuf>,

    /// Muestra esta ayuda.
    #[arg(short = 'h', long, action = clap::ArgAction::Help)]
    help: Option<bool>,

    /// Muestra la versión.
    #[arg(short = 'V', long, action = clap::ArgAction::Version)]
    version: Option<bool>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
enum CliMacPolicy {
    #[default]
    Optional,
    Required,
    Disabled,
}

impl From<CliMacPolicy> for MacKeyManagementPolicy {
    fn from(policy: CliMacPolicy) -> Self {
        match policy {
            CliMacPolicy::Optional => Self::Optional,
            CliMacPolicy::Required => Self::Required,
            CliMacPolicy::Disabled => Self::Disabled,
        }
    }
}

fn parse_milliseconds(value: &str) -> Result<Duration, String> {
    value
        .parse::<u64>()
        .map(Duration::from_millis)
        .map_err(|error| error.to_string())
}

fn parse_state_path(value: &str) -> Result<PathBuf, String> {
    if value.is_empty() {
        return Err("la ruta no puede estar vacía".to_string());
    }
    Ok(PathBuf::from(value))
}

fn main() -> Result<(), Box<dyn Error>> {
    let options = options_from_cli(Cli::parse())?;
    init_tracing()?;

    let listener = TcpListener::bind(&options.addr)?;
    #[cfg(feature = "database")]
    let db_path_for_log = options.config.db_path.as_deref();
    #[cfg(not(feature = "database"))]
    let db_path_for_log: Option<&std::path::Path> = None;
    info!(
        addr = %options.addr,
        workers = options.config.workers,
        queue_capacity = options.config.queue_capacity,
        read_timeout = ?options.config.read_timeout,
        write_timeout = ?options.config.write_timeout,
        state = ?options.config.state_file,
        db = ?db_path_for_log,
        "switch escuchando"
    );
    serve(listener, options.config)?;
    Ok(())
}

#[derive(Debug)]
struct SwitchOptions {
    addr: String,
    config: ServerConfig,
}

fn options_from_cli(cli: Cli) -> io::Result<SwitchOptions> {
    let defaults = ServerConfig::default();
    let config = ServerConfig {
        workers: cli.workers,
        queue_capacity: cli.queue_capacity,
        read_timeout: cli.read_timeout.unwrap_or(defaults.read_timeout),
        write_timeout: cli.write_timeout.unwrap_or(defaults.write_timeout),
        mac_key_management_policy: cli.admin_mac_policy.into(),
        state_file: cli.state,
        #[cfg(feature = "database")]
        db_path: cli.db,
        replay: ReplayLimits::default_limits(),
    };
    config.validate()?;

    Ok(SwitchOptions {
        addr: cli.addr,
        config,
    })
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
    use clap::CommandFactory;

    fn parse_options(args: &[&str]) -> Result<SwitchOptions, Box<dyn Error>> {
        let cli = Cli::try_parse_from(std::iter::once("switch").chain(args.iter().copied()))?;
        Ok(options_from_cli(cli)?)
    }

    #[test]
    fn defaults_match_the_existing_server_config() {
        let options = parse_options(&[]).unwrap();

        assert_eq!(options.addr, DEFAULT_ADDR);
        assert_eq!(options.config, ServerConfig::default());
    }

    #[test]
    fn overrides_pool_and_timeouts_leaving_the_default_mac_policy() {
        let options = parse_options(&[
            "--workers",
            "2",
            "--queue-capacity",
            "5",
            "--read-timeout-ms",
            "1500",
            "--write-timeout-ms",
            "2500",
        ])
        .unwrap();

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
        let error = parse_options(&["--workers", "many"]).unwrap_err();
        assert!(error.to_string().contains("--workers"));

        let error = parse_options(&["--queue-capacity"]).unwrap_err();
        assert!(error.to_string().contains("--queue-capacity"));
    }

    #[test]
    fn rejects_unknown_options() {
        let error = parse_options(&["--workres", "8"]).unwrap_err();
        assert!(error.to_string().contains("--workres"));

        let error = parse_options(&["8"]).unwrap_err();
        assert!(error.to_string().contains("8"));
    }

    #[test]
    fn rejects_zero_values_during_validation() {
        for args in [
            ["--workers", "0"],
            ["--queue-capacity", "0"],
            ["--read-timeout-ms", "0"],
            ["--write-timeout-ms", "0"],
        ] {
            let error = parse_options(&args).unwrap_err();
            assert_eq!(
                error
                    .downcast_ref::<io::Error>()
                    .expect("config validation returns io::Error")
                    .kind(),
                io::ErrorKind::InvalidInput,
                "{args:?}"
            );
        }
    }

    #[test]
    fn addr_and_state_remain_compatible_with_pool_options() {
        let options = parse_options(&[
            "--addr",
            "127.0.0.1:9000",
            "--state",
            "switch-state.txt",
            "--workers",
            "3",
        ])
        .unwrap();

        assert_eq!(options.addr, "127.0.0.1:9000");
        assert_eq!(
            options.config.state_file.as_deref(),
            Some(std::path::Path::new("switch-state.txt"))
        );
        assert_eq!(options.config.workers, 3);
    }

    #[test]
    fn accepts_each_documented_mac_policy() {
        for (value, expected) in [
            ("optional", MacKeyManagementPolicy::Optional),
            ("required", MacKeyManagementPolicy::Required),
            ("disabled", MacKeyManagementPolicy::Disabled),
        ] {
            let options = parse_options(&["--admin-mac-policy", value]).unwrap();

            assert_eq!(options.config.mac_key_management_policy, expected);
        }
    }

    #[test]
    fn rejects_invalid_missing_or_repeated_mac_policy() {
        let error = parse_options(&["--admin-mac-policy", "sometimes"]).unwrap_err();
        assert!(error.to_string().contains("--admin-mac-policy"));

        let error = parse_options(&["--admin-mac-policy"]).unwrap_err();
        assert!(error.to_string().contains("--admin-mac-policy"));

        let error = parse_options(&[
            "--admin-mac-policy",
            "optional",
            "--admin-mac-policy",
            "required",
        ])
        .unwrap_err();
        assert!(error.to_string().contains("--admin-mac-policy"));
    }

    #[test]
    fn help_documents_flags_and_mac_policy_scope() {
        let help = Cli::command().render_help().to_string();

        let mut flags = vec![
            "--addr",
            "--state",
            "--workers",
            "--queue-capacity",
            "--read-timeout-ms",
            "--write-timeout-ms",
            "--admin-mac-policy",
            "--help",
            "--version",
        ];
        #[cfg(feature = "database")]
        flags.push("--db");

        for flag in flags {
            assert!(help.contains(flag), "falta {flag}");
        }
        assert!(help.contains("Uso:"));
        assert!(help.contains("Opciones:"));
        assert!(help.contains(&format!(
            "por defecto {} ms",
            ServerConfig::default().read_timeout.as_millis()
        )));
        assert!(help.contains("optional"));
        assert!(help.contains("required"));
        assert!(help.contains("disabled"));
        assert!(help.contains("sólo afecta a 161-164"));
        #[cfg(feature = "database")]
        assert!(help.contains("--db"));
        assert!(help.contains("0200 siguen exigiendo MAC"));
    }

    #[test]
    fn state_flag_does_not_consume_the_next_option_as_its_value() {
        assert!(parse_options(&["--state", "--addr", "127.0.0.1:8583"]).is_err());
    }

    #[test]
    fn state_flag_rejects_an_empty_path() {
        assert!(parse_options(&["--state", ""]).is_err());
    }
}
