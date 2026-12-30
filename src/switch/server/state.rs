//! Estado compartido y mecanismo de parada de emergencia del servidor.

use std::io::{self, ErrorKind};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, LockResult, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use super::super::administrative::key_management::KeyStore;
use super::super::authorization::{AuthorizationError, Authorizer, DbDecisionError, Job, Step};
#[cfg(test)]
use super::super::validation::MacKeyManagementPolicy;
use super::super::{persistence, validation};
use super::config::ServerConfig;
use crate::domain::PurchaseLedger;
#[cfg(feature = "database")]
use crate::infrastructure::database::{Database, GroupCommitLedger};
use crate::{Message, ResponseCode};
use tracing::error;

/// Estado compartido por todos los workers: un único [`Authorizer`], que posee
/// las llaves administrativas y el registro de operaciones vistas, y, si se
/// pidió, el archivo donde persistir las llaves.
///
/// El flujo administrativo es una secuencia de mensajes y una compra no debe
/// decidirse dos veces: si cada worker tuviera su propio autorizador, un `162`
/// podría no ver el `161` que atendió otro hilo y dos reenvíos concurrentes
/// podrían ejecutar la compra dos veces. El mutex se sujeta durante
/// autenticación, reclamo, decisión, firma, persistencia y finalización, pero
/// no mientras se espera al cliente.
pub(super) struct SwitchState {
    authorizer: Authorizer,
    state_file: Option<PathBuf>,
}

/// Carga las llaves de `path`; un archivo ausente arranca con un `KeyStore`
/// vacío. Un archivo inválido falla cerrado.
fn load_keys(path: &Path) -> io::Result<KeyStore> {
    match persistence::load(path) {
        Ok(keys) => Ok(keys),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(KeyStore::new()),
        Err(error) => Err(io::Error::new(
            error.kind(),
            format!("no se pudo cargar {}: {error}", path.display()),
        )),
    }
}

impl SwitchState {
    /// Crea un estado a partir de la configuración del servidor.
    ///
    /// Si `config.state_file` es `Some`, carga el estado administrativo de esa
    /// ruta; de lo contrario arranca con un [`KeyStore`] vacío. Los límites de
    /// replay se toman de `config.replay`.
    pub(super) fn new(config: &ServerConfig) -> io::Result<Self> {
        let keys = match &config.state_file {
            Some(path) => load_keys(path)?,
            None => KeyStore::new(),
        };
        let ledger: Option<Arc<dyn PurchaseLedger>> = {
            #[cfg(feature = "database")]
            {
                match &config.db_path {
                    Some(path) => {
                        let db = Database::open(path).map_err(|error| {
                            io::Error::new(
                                ErrorKind::InvalidInput,
                                format!("no se pudo abrir la base {}: {error}", path.display()),
                            )
                        })?;
                        let writer = GroupCommitLedger::spawn(db, 32, Duration::from_micros(300))
                            .map_err(|error| {
                            io::Error::new(
                                ErrorKind::InvalidInput,
                                format!("no se pudo iniciar el escritor de compras: {error}"),
                            )
                        })?;
                        Some(Arc::new(writer))
                    }
                    None => None,
                }
            }
            #[cfg(not(feature = "database"))]
            {
                None
            }
        };

        let mut authorizer = Authorizer::with_key_store_and_replay(
            keys,
            config.mac_key_management_policy,
            config.replay,
        );
        if let Some(ledger) = ledger {
            authorizer = authorizer.with_ledger(ledger);
        }

        Ok(Self {
            authorizer,
            state_file: config.state_file.clone(),
        })
    }

    /// Crea un estado con la política MAC indicada y sin persistencia.
    #[cfg(test)]
    pub(super) fn with_policy(policy: MacKeyManagementPolicy) -> Self {
        Self {
            authorizer: Authorizer::new(policy),
            state_file: None,
        }
    }

    /// Carga el estado administrativo de `path` si el archivo existe.
    ///
    /// Un archivo ausente arranca con un [`KeyStore`] vacío; un archivo
    /// presente pero inválido falla cerrado antes de aceptar conexiones.
    #[cfg(test)]
    pub(super) fn with_state_file_and_policy(
        path: PathBuf,
        policy: MacKeyManagementPolicy,
    ) -> io::Result<Self> {
        Ok(Self {
            authorizer: Authorizer::with_key_store(load_keys(&path)?, policy),
            state_file: Some(path),
        })
    }

    /// ¿Este mensaje puede cambiar el estado administrativo que se persiste?
    ///
    /// Sólo la secuencia `161`–`164` muta las llaves; además hace falta haber
    /// arrancado con un archivo de estado.
    pub(super) fn should_persist(&self, message: &Message) -> bool {
        self.state_file.is_some() && validation::may_update_key_state(message)
    }

    pub(super) fn keys(&self) -> &KeyStore {
        self.authorizer.key_store()
    }

    pub(super) fn authorize(
        &mut self,
        message: &Message,
        now: Instant,
    ) -> Result<Message, AuthorizationError> {
        self.authorizer.authorize_at(message, now)
    }

    /// Persiste el estado administrativo después de una secuencia `161`–`164`.
    ///
    /// Si la escritura o el `rename` fallan, se restaura `previous` y se
    /// devuelve el error para que el cliente reciba un rechazo en vez de un
    /// avance que no sobreviviría al reinicio. Si falla la sincronización del
    /// directorio después del `rename`, el archivo nuevo ya es visible: `save`
    /// emite un aviso y devuelve `Ok`, así que se conserva el estado nuevo.
    pub(super) fn persist(&mut self, previous: KeyStore) -> io::Result<()> {
        let Some(path) = self.state_file.as_deref() else {
            return Ok(());
        };

        if let Err(error) = persistence::save(path, self.authorizer.key_store()) {
            self.authorizer.restore_key_store(previous);
            return Err(io::Error::new(
                error.kind(),
                format!("no se pudo guardar {}: {error}", path.display()),
            ));
        }
        Ok(())
    }

    /// Fase 1 bajo lock: verifica MAC una vez y reclama en replay.
    pub(super) fn begin(
        &mut self,
        request: &Message,
        now: Instant,
    ) -> Result<Step, AuthorizationError> {
        self.authorizer.begin(request, now)
    }

    /// Fase 1 bajo lock (sin re-verificar MAC): re-ejecuta el reclamo.
    pub(super) fn claim_step(
        &mut self,
        request: &Message,
        now: Instant,
    ) -> Result<Step, AuthorizationError> {
        self.authorizer.claim_step(request, now)
    }

    /// Fase 2 bajo lock: aplica la decisión de la DB, firma y completa o libera.
    pub(super) fn finish(
        &mut self,
        job: &Job,
        decision: Result<ResponseCode, DbDecisionError>,
    ) -> Result<Message, AuthorizationError> {
        self.authorizer.finish(job, decision)
    }
}

/// Estado compartido y mecanismo de parada de emergencia.
///
/// Si el mutex del estado se envenena (un worker paniqueó mientras lo tenía),
/// el servidor falla cerrado: marca la parada, despierta al `accept` y deja de
/// aceptar trabajo. No se recupera el estado con `into_inner`, porque hacerlo
/// continuaría operando sobre una transición que pudo quedar a medias.
pub(super) struct SharedState {
    pub(super) state: Mutex<SwitchState>,
    pub(super) changed: Condvar,
    pub(super) stop: Arc<AtomicBool>,
    pub(super) wake_addr: SocketAddr,
    pub(super) fatal: AtomicBool,
}

impl SharedState {
    /// Crea un estado compartido listo para ser usado por varios workers.
    pub(super) fn new(state: SwitchState, stop: Arc<AtomicBool>, wake_addr: SocketAddr) -> Self {
        Self {
            state: Mutex::new(state),
            changed: Condvar::new(),
            stop,
            wake_addr,
            fatal: AtomicBool::new(false),
        }
    }

    fn check<'a>(
        &self,
        result: LockResult<MutexGuard<'a, SwitchState>>,
    ) -> io::Result<MutexGuard<'a, SwitchState>> {
        match result {
            Ok(guard) if !self.fatal.load(Ordering::SeqCst) => Ok(guard),
            Ok(_) => Err(io::Error::other("el switch está en fail-closed")),
            Err(_) => {
                self.fail_closed("el mutex del estado quedó envenenado");
                Err(io::Error::other("el estado del switch quedó envenenado"))
            }
        }
    }

    pub(super) fn lock(&self) -> io::Result<MutexGuard<'_, SwitchState>> {
        self.check(self.state.lock())
    }

    /// Espera a que se notifique un cambio y vuelve a tomar el lock, revisando
    /// que el switch no esté en `fail-closed` al despertar.
    pub(super) fn wait<'a>(
        &self,
        guard: MutexGuard<'a, SwitchState>,
    ) -> io::Result<MutexGuard<'a, SwitchState>> {
        self.check(self.changed.wait(guard))
    }

    /// Detiene el servidor y despierta al `accept` bloqueado.
    pub(super) fn fail_closed(&self, reason: &str) {
        error!("{reason}; el switch deja de aceptar trabajo");
        self.fatal.store(true, Ordering::SeqCst);
        self.stop.store(true, Ordering::SeqCst);
        // El `accept` está bloqueado: una conexión local lo despierta. El bucle
        // ve la bandera y sale antes de enviarla a ningún worker.
        let _ = TcpStream::connect(self.wake_addr);
    }
}

/// Armado mientras hay una compra fuera del lock. Si el hilo paniquea,
/// activa `fail_closed` y despierta a quien esperaba.
pub(super) struct PanicGuard<'a> {
    shared: &'a SharedState,
}

impl<'a> PanicGuard<'a> {
    pub(super) fn new(shared: &'a SharedState) -> Self {
        Self { shared }
    }
}

impl Drop for PanicGuard<'_> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            self.shared.fail_closed("pánico durante una compra");
            drop(self.shared.state.lock());
            self.shared.changed.notify_all();
        }
    }
}

pub(super) type Shared = Arc<SharedState>;

#[cfg(test)]
mod tests {
    use super::super::wake_addr_for;
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn poisoned_state_fails_closed_and_sets_stop() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let state: Shared = Arc::new(SharedState::new(
            SwitchState::with_policy(crate::switch::MacKeyManagementPolicy::Optional),
            Arc::new(AtomicBool::new(false)),
            wake_addr_for(listener.local_addr().unwrap()),
        ));

        let poisoned = Arc::clone(&state);
        let result = thread::spawn(move || {
            let _guard = poisoned.state.lock().unwrap();
            panic!("envenena el mutex");
        })
        .join();

        assert!(result.is_err(), "el hilo de prueba debe paniquear");
        assert!(state.lock().is_err(), "el estado envenenado falla cerrado");
        assert!(state.stop.load(Ordering::SeqCst));
        assert!(state.fatal.load(Ordering::SeqCst));
    }
}
