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
use std::path::Path;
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

/// Atiende conexiones con la configuración indicada (compatibilidad).
///
/// Equivale a [`serve`]; se conserva como función libre para no romper el
/// código que usaba esta entrada de la API antes de la consolidación.
///
/// # Errors
///
/// Las mismas que [`serve`].
#[deprecated(note = "usa `serve(listener, config)`")]
pub fn serve_with_config(listener: TcpListener, config: ServerConfig) -> io::Result<()> {
    serve(listener, config)
}

/// Atiende conexiones para siempre con [`DEFAULT_WORKERS`] hilos y la
/// configuración por defecto.
///
/// # Errors
///
/// Devuelve error si no se puede arrancar el pool (por ejemplo, con `0`
/// workers) o si un worker paniquea.
#[deprecated(note = "usa `serve(listener, ServerConfig::default())`")]
pub fn serve_with_default_config(listener: TcpListener) -> io::Result<()> {
    serve(listener, ServerConfig::default())
}

/// Atiende conexiones con un pool fijo de `workers` hilos.
///
/// Cada conexión completa (varias tramas) la atiende un único worker, así que
/// el framing sigue siendo persistente. El `accept` lo hace el hilo llamante.
/// Las conexiones esperan en una cola de [`DEFAULT_QUEUE_CAPACITY`]; si se
/// llena, el `accept` se bloquea hasta que un worker quede libre.
///
/// # Errors
///
/// Devuelve [`io::ErrorKind::InvalidInput`] si `workers` es `0`, propaga los
/// errores al crear o unir los hilos y devuelve un error si algún worker
/// paniquea.
#[deprecated(note = "usa `serve(listener, ServerConfig { workers, ..ServerConfig::default() })`")]
pub fn serve_with_workers(listener: TcpListener, workers: usize) -> io::Result<()> {
    serve(
        listener,
        ServerConfig {
            workers,
            ..ServerConfig::default()
        },
    )
}

/// Atiende conexiones persistiendo el estado administrativo en `path`.
///
/// El archivo se carga antes de aceptar conexiones: si existe y es inválido, la
/// función falla y no se atiende a nadie. Si no existe, se arranca con todas las
/// terminales en la generación inicial.
///
/// # Errors
///
/// Propaga los errores de lectura/escritura del archivo de estado, además de
/// los de [`serve`].
#[deprecated(
    note = "usa `serve(listener, ServerConfig { state_file: Some(path), ..ServerConfig::default() })`"
)]
pub fn serve_with_state_file(listener: TcpListener, path: impl AsRef<Path>) -> io::Result<()> {
    serve(
        listener,
        ServerConfig {
            state_file: Some(path.as_ref().to_path_buf()),
            ..ServerConfig::default()
        },
    )
}

/// Como [`serve_with_state_file`], con configuración explícita.
///
/// # Errors
///
/// Las mismas que [`serve_with_state_file`].
#[deprecated(note = "usa `serve(listener, config)` donde `config.state_file` apunte a `path`")]
pub fn serve_with_config_and_state_file(
    listener: TcpListener,
    mut config: ServerConfig,
    path: impl AsRef<Path>,
) -> io::Result<()> {
    config.state_file = Some(path.as_ref().to_path_buf());
    serve(listener, config)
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

    /// Como [`Server::spawn`], con configuración explícita.
    ///
    /// # Errors
    ///
    /// Las mismas que [`Server::spawn`], más las de [`ServerConfig::validate`].
    #[deprecated(note = "usa `Server::spawn(listener, config)` directamente")]
    pub fn spawn_with_config(listener: TcpListener, config: ServerConfig) -> io::Result<Self> {
        Self::spawn(listener, config)
    }

    /// Como [`Server::spawn`], pero carga el estado administrativo de `path` y
    /// lo guarda tras cada secuencia `161`–`164`.
    ///
    /// La carga ocurre antes de lanzar el hilo: un archivo inválido devuelve
    /// error sin arrancar el pool. Un archivo ausente arranca con el estado
    /// inicial.
    ///
    /// # Errors
    ///
    /// Las mismas que [`Server::spawn`], más los errores al leer el archivo de
    /// estado.
    #[deprecated(
        note = "usa `Server::spawn(listener, ServerConfig { state_file: Some(path), ..ServerConfig::default() })`"
    )]
    pub fn spawn_with_state_file(
        listener: TcpListener,
        workers: usize,
        path: impl AsRef<Path>,
    ) -> io::Result<Self> {
        Self::spawn(
            listener,
            ServerConfig {
                workers,
                state_file: Some(path.as_ref().to_path_buf()),
                ..ServerConfig::default()
            },
        )
    }

    /// Como [`Server::spawn_with_state_file`], con configuración explícita.
    ///
    /// # Errors
    ///
    /// Las mismas que [`Server::spawn_with_state_file`], más las de
    /// [`ServerConfig::validate`].
    #[deprecated(
        note = "usa `Server::spawn(listener, config)` donde `config.state_file` apunte a `path`"
    )]
    pub fn spawn_with_config_and_state_file(
        listener: TcpListener,
        mut config: ServerConfig,
        path: impl AsRef<Path>,
    ) -> io::Result<Self> {
        config.state_file = Some(path.as_ref().to_path_buf());
        Self::spawn(listener, config)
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
