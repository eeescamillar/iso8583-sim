//! Switch mínimo: escucha en TCP y delega en `iso8583_sim::switch::serve`.
//!
//! Prueba rápida, en otra terminal (según tu `nc`, usa `-N` o `-q 1`):
//!   cargo run --quiet --example real_0200 -- --framed | nc -N 127.0.0.1 8583
//!
//! Escucha en `127.0.0.1:8583` por defecto; `--addr 127.0.0.1:9000` lo cambia.
//! `--state <ruta>` persiste el estado de las rotaciones `161`–`164` entre
//! ejecuciones. Sin `--state` el switch no escribe nada en disco.

use std::error::Error;
use std::io::{self, ErrorKind};
use std::net::TcpListener;

use iso8583_sim::DEFAULT_ADDR;
use iso8583_sim::switch::{serve, serve_with_state_file};
use tracing::info;

mod common;

use common::flag_value;

fn main() -> Result<(), Box<dyn Error>> {
    init_tracing()?;

    let args: Vec<String> = std::env::args().skip(1).collect();
    let addr = flag_value(&args, "--addr").unwrap_or_else(|| DEFAULT_ADDR.to_string());
    let state = state_path(&args)?;

    let listener = TcpListener::bind(&addr)?;
    info!(addr = %addr, "switch escuchando");
    match state {
        Some(path) => serve_with_state_file(listener, path)?,
        None => serve(listener)?,
    }
    Ok(())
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

fn state_path(args: &[String]) -> io::Result<Option<String>> {
    let Some(index) = args.iter().position(|arg| arg == "--state") else {
        return Ok(None);
    };
    let path = args
        .get(index + 1)
        .filter(|value| !value.is_empty() && !value.starts_with("--"))
        .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "falta un valor para --state"))?;
    Ok(Some(path.clone()))
}

#[cfg(test)]
mod tests {
    use super::state_path;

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
