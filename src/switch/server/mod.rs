//! Servidor TCP del switch.
//!
//! Las conexiones, respuestas y fallos se reportan como eventos de `tracing`.
//! La biblioteca no instala un suscriptor global: el binario `switch` configura
//! el suyo con filtro `RUST_LOG` y nivel predeterminado `info`.

mod config;
mod connection;
mod pool;
mod state;

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};

pub use config::{
    DEFAULT_QUEUE_CAPACITY, DEFAULT_READ_TIMEOUT, DEFAULT_WORKERS, DEFAULT_WRITE_TIMEOUT,
    ServerConfig,
};
use pool::serve_with_stop;
use state::SwitchState;

/// Dirección a la que conectar para despertar el `accept`.
///
/// Un listener en `0.0.0.0` o `::` no es una dirección de destino válida; se
/// sustituye por la loopback conservando el puerto.
fn wake_addr_for(local: SocketAddr) -> SocketAddr {
    match local.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), local.port())
        }
        IpAddr::V6(ip) if ip.is_unspecified() => {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), local.port())
        }
        _ => local,
    }
}

/// Atiende conexiones con la configuración indicada.
///
/// # Errors
///
/// Propaga los errores de [`ServerConfig::validate`], de creación o unión de
/// hilos y de un worker que paniquee.
pub fn serve(listener: TcpListener, config: ServerConfig) -> io::Result<()> {
    config.validate()?;
    let state = SwitchState::new(&config)?;
    serve_with_stop(listener, config, Arc::new(AtomicBool::new(false)), state)
}

/// Servidor en segundo plano con parada ordenada.
///
/// ```
/// use std::net::TcpListener;
/// use iso8583_sim::switch::{Server, ServerConfig};
///
/// let listener = TcpListener::bind("127.0.0.1:0").unwrap();
/// let server = Server::spawn(listener, ServerConfig::default()).unwrap();
/// server.shutdown().unwrap();
/// ```
pub struct Server {
    handle: Option<JoinHandle<io::Result<()>>>,
    stop: Arc<AtomicBool>,
    wake_addr: SocketAddr,
}

impl Server {
    /// Arranca el pool en un hilo propio y devuelve el control enseguida.
    ///
    /// # Errors
    ///
    /// Devuelve [`io::ErrorKind::InvalidInput`] si `workers` es `0`, y propaga
    /// los errores de `local_addr` o de creación del hilo.
    pub fn spawn(listener: TcpListener, config: ServerConfig) -> io::Result<Self> {
        config.validate()?;
        let state = SwitchState::new(&config)?;
        Self::spawn_inner(listener, config, state)
    }

    fn spawn_inner(
        listener: TcpListener,
        config: ServerConfig,
        state: SwitchState,
    ) -> io::Result<Self> {
        config.validate()?;

        let wake_addr = wake_addr_for(listener.local_addr()?);
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop);

        let handle = thread::Builder::new()
            .name("switch-accept".into())
            .spawn(move || serve_with_stop(listener, config, thread_stop, state))?;

        Ok(Self {
            handle: Some(handle),
            stop,
            wake_addr,
        })
    }

    /// Pide al accept que termine y espera a que los workers acaben.
    ///
    /// Las conexiones en curso terminan su trama actual; si un cliente sigue
    /// conectado y callado, la espera puede llegar hasta el timeout de lectura
    /// del servidor. Las conexiones que aún esperan en la cola se descartan.
    ///
    /// # Errors
    ///
    /// Devuelve el error del hilo del switch o si éste paniqueó. También
    /// devuelve error si el servidor se detuvo porque el estado quedó
    /// envenenado.
    pub fn shutdown(mut self) -> io::Result<()> {
        self.stop_and_join()
    }

    fn stop_and_join(&mut self) -> io::Result<()> {
        let Some(handle) = self.handle.take() else {
            return Ok(());
        };

        self.stop.store(true, Ordering::SeqCst);
        // El `accept` está bloqueado: una conexión local lo despierta. El bucle
        // ve la bandera y sale antes de enviarla a ningún worker.
        let _ = TcpStream::connect(self.wake_addr);

        match handle.join() {
            Ok(result) => result,
            Err(_) => Err(io::Error::other("el hilo del switch paniqueó")),
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.stop_and_join();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn serve_validates_config_before_loading_state() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let error = serve(
            listener,
            ServerConfig {
                workers: 0,
                state_file: Some(PathBuf::from("/no/debe/leerse/state.json")),
                ..ServerConfig::default()
            },
        )
        .unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert!(!error.to_string().contains("no debe leerse"));
    }

    #[test]
    fn wildcard_wake_addresses_use_loopback() {
        let v4: SocketAddr = "0.0.0.0:8583".parse().unwrap();
        assert_eq!(
            wake_addr_for(v4),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8583)
        );

        let v6: SocketAddr = "[::]:8583".parse().unwrap();
        assert_eq!(
            wake_addr_for(v6),
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 8583)
        );

        let loopback: SocketAddr = "127.0.0.1:1234".parse().unwrap();
        assert_eq!(wake_addr_for(loopback), loopback);
    }
}
