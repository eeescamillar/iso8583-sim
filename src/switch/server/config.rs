//! Configuración del servidor TCP.

use std::io::{self, ErrorKind};
use std::path::PathBuf;
use std::time::Duration;

use super::super::replay::ReplayLimits;
use super::super::validation::MacKeyManagementPolicy;

/// Hilos que atienden conexiones cuando no se indica otra cosa.
pub const DEFAULT_WORKERS: usize = 4;

/// Conexiones que pueden esperar a que un worker quede libre.
///
/// Cuando la cola se llena, el `accept` deja de aceptar y las conexiones
/// nuevas esperan en el backlog del sistema operativo. Es backpressure real:
/// no acumulamos sockets sin límite en memoria.
pub const DEFAULT_QUEUE_CAPACITY: usize = 16;

/// Tiempo máximo para completar una trama entrante.
pub const DEFAULT_READ_TIMEOUT: Duration = Duration::from_secs(60);

/// Tiempo máximo para completar una respuesta.
pub const DEFAULT_WRITE_TIMEOUT: Duration = Duration::from_secs(60);

/// Configuración del servidor.
///
/// Los valores por defecto reproducen el comportamiento histórico del switch.
/// `Server::spawn` y `serve` los usan; las variantes `*_with_config` permiten
/// fijar timeouts, cola y política MAC sin romper la API existente.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerConfig {
    /// Hilos que atienden conexiones.
    pub workers: usize,
    /// Conexiones que pueden esperar en la cola antes de aplicar backpressure.
    pub queue_capacity: usize,
    /// Tiempo máximo para completar una lectura.
    pub read_timeout: Duration,
    /// Tiempo máximo para completar una escritura.
    pub write_timeout: Duration,
    /// Política MAC de la secuencia administrativa `161`–`164`.
    pub mac_key_management_policy: MacKeyManagementPolicy,
    /// Ruta del archivo de estado administrativo. Si es `None`, no se persiste
    /// nada en disco.
    pub state_file: Option<PathBuf>,
    /// Límites del registro de replay (anti-reenvío en memoria).
    pub replay: ReplayLimits,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            workers: DEFAULT_WORKERS,
            queue_capacity: DEFAULT_QUEUE_CAPACITY,
            read_timeout: DEFAULT_READ_TIMEOUT,
            write_timeout: DEFAULT_WRITE_TIMEOUT,
            mac_key_management_policy: MacKeyManagementPolicy::Optional,
            state_file: None,
            replay: ReplayLimits::default_limits(),
        }
    }
}

impl ServerConfig {
    /// Comprueba que la configuración se pueda aplicar.
    ///
    /// # Errors
    ///
    /// Devuelve [`io::ErrorKind::InvalidInput`] si no hay workers, la cola es
    /// cero o algún timeout es cero.
    ///
    /// Cualquier cero en `replay` desactiva el registro (capacidad cero) y se
    /// acepta sin más comprobaciones. Sólo cuando todos los límites son
    /// mayores que cero se rechazan combinaciones incoherentes: el máximo por
    /// terminal no puede superar el máximo global, ni el máximo global puede
    /// superar el espacio que permiten los terminales
    /// (`max_entries_per_terminal * max_terminals`). Un `ttl` de cero expira
    /// de inmediato todo lo registrado y se trata como capacidad cero.
    pub fn validate(&self) -> io::Result<()> {
        if self.workers == 0 {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "el switch necesita al menos un worker",
            ));
        }
        if self.queue_capacity == 0 {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "la cola del switch necesita al menos un hueco",
            ));
        }
        if self.read_timeout.is_zero() {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "el timeout de lectura debe ser mayor que cero",
            ));
        }
        if self.write_timeout.is_zero() {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "el timeout de escritura debe ser mayor que cero",
            ));
        }
        self.validate_replay_limits()
    }

    fn validate_replay_limits(&self) -> io::Result<()> {
        let limits = self.replay;
        // Un cero desactiva el registro: no hay relaciones que comprobar, aunque
        // el resto de límites no sean coherentes entre sí.
        if limits.is_disabled() {
            return Ok(());
        }
        if limits.max_entries_per_terminal > limits.max_entries {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "el máximo de replay por terminal no puede superar el máximo global",
            ));
        }
        if limits
            .max_entries_per_terminal
            .checked_mul(limits.max_terminals)
            .is_none_or(|capacity| limits.max_entries > capacity)
        {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "el máximo global de replay supera el espacio permitido por terminal y terminales",
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_is_valid() {
        ServerConfig::default().validate().unwrap();
    }

    #[test]
    fn config_rejects_zero_workers_queue_and_timeouts() {
        assert!(
            ServerConfig {
                workers: 0,
                ..ServerConfig::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            ServerConfig {
                queue_capacity: 0,
                ..ServerConfig::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            ServerConfig {
                read_timeout: Duration::ZERO,
                ..ServerConfig::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            ServerConfig {
                write_timeout: Duration::ZERO,
                ..ServerConfig::default()
            }
            .validate()
            .is_err()
        );
    }

    #[test]
    fn each_replay_limit_can_be_zero_on_its_own() {
        // Cada cero desactiva el registro aunque los demás límites sigan con
        // sus valores por defecto: no se comprueban relaciones entre límites.
        let disabled = [
            (
                "ttl",
                ReplayLimits {
                    ttl: Duration::ZERO,
                    ..ReplayLimits::default()
                },
            ),
            (
                "max_entries_per_terminal",
                ReplayLimits {
                    max_entries_per_terminal: 0,
                    ..ReplayLimits::default()
                },
            ),
            (
                "max_entries",
                ReplayLimits {
                    max_entries: 0,
                    ..ReplayLimits::default()
                },
            ),
            (
                "max_terminals",
                ReplayLimits {
                    max_terminals: 0,
                    ..ReplayLimits::default()
                },
            ),
        ];

        for (field, limits) in disabled {
            assert!(limits.is_disabled(), "{field} debería desactivar replay");
            ServerConfig {
                replay: limits,
                ..ServerConfig::default()
            }
            .validate()
            .unwrap_or_else(|error| panic!("{field} es un cero válido: {error}"));
        }
    }

    #[test]
    fn inconsistent_replay_limits_are_rejected_when_none_is_zero() {
        let per_terminal_above_global = ReplayLimits {
            max_entries_per_terminal: 11,
            max_entries: 10,
            ..ReplayLimits::default()
        };
        assert!(!per_terminal_above_global.is_disabled());
        assert!(
            ServerConfig {
                replay: per_terminal_above_global,
                ..ServerConfig::default()
            }
            .validate()
            .is_err()
        );

        let global_above_capacity = ReplayLimits {
            max_entries_per_terminal: 2,
            max_entries: 7,
            max_terminals: 3,
            ..ReplayLimits::default()
        };
        assert!(
            ServerConfig {
                replay: global_above_capacity,
                ..ServerConfig::default()
            }
            .validate()
            .is_err()
        );
    }

    #[test]
    fn default_replay_limits_are_documentados() {
        let config = ServerConfig::default();
        assert_eq!(config.replay.ttl, ReplayLimits::default_limits().ttl);
        assert_eq!(
            config.replay.max_entries_per_terminal,
            ReplayLimits::default_limits().max_entries_per_terminal
        );
        assert_eq!(
            config.replay.max_entries,
            ReplayLimits::default_limits().max_entries
        );
        assert_eq!(
            config.replay.max_terminals,
            ReplayLimits::default_limits().max_terminals
        );
        assert_eq!(config.state_file, None);
    }
}
