//! Escritor único que confirma compras en lotes con un solo `COMMIT`.
//!
//! Los workers envían compras por un canal y esperan la respuesta en otro.
//! El escritor agrupa hasta `max` compras o hasta que pase `window`, abre una
//! transacción `IMMEDIATE`, ejecuta cada compra bajo un `SAVEPOINT` y hace un
//! único `COMMIT` (un `fsync`) para todo el lote.

use std::io;
use std::sync::mpsc::{Receiver, SyncSender};
use std::thread;
use std::time::{Duration, Instant};

use crate::domain::LedgerError;
use crate::domain::{PurchaseLedger, PurchaseOutcome, PurchaseRequest, UnixSeconds};
use crate::infrastructure::database::{Database, purchase::authorize_purchase_batch};

struct Queued {
    purchase: PurchaseRequest,
    now: i64,
    reply: SyncSender<Result<PurchaseOutcome, LedgerError>>,
}

/// Ledger que delega cada compra a un único hilo escritor con group commit.
pub struct GroupCommitLedger {
    queue: SyncSender<Queued>,
}

impl GroupCommitLedger {
    /// Arranca el hilo escritor y devuelve el ledger.
    pub fn spawn(db: Database, max: usize, window: Duration) -> io::Result<Self> {
        let (queue, receiver) = std::sync::mpsc::sync_channel(max * 2);
        thread::Builder::new()
            .name("purchase-writer".into())
            .spawn(move || write_loop(db, receiver, max, window))?;
        Ok(Self { queue })
    }
}

impl PurchaseLedger for GroupCommitLedger {
    fn authorize_purchase(
        &self,
        request: &PurchaseRequest,
        now: UnixSeconds,
    ) -> Result<PurchaseOutcome, LedgerError> {
        let (reply, answer) = std::sync::mpsc::sync_channel(1);
        let queued = Queued {
            purchase: request.clone(),
            now: now.0,
            reply,
        };
        // Sin escritor no se puede seguir: el pánico activa PanicGuard.
        self.queue
            .send(queued)
            .expect("escritor de compras detenido");
        answer.recv().expect("escritor de compras detenido")
    }
}

fn write_loop(db: Database, queue: Receiver<Queued>, max: usize, window: Duration) {
    while let Ok(first) = queue.recv() {
        let deadline = Instant::now() + window;
        let mut batch = vec![first];
        while batch.len() < max {
            let left = deadline.saturating_duration_since(Instant::now());
            match queue.recv_timeout(left) {
                Ok(next) => batch.push(next),
                Err(_) => break,
            }
        }
        let (items, replies): (Vec<_>, Vec<_>) = batch
            .into_iter()
            .map(|q| ((q.purchase, q.now), q.reply))
            .unzip();
        match authorize_purchase_batch(&db, &items) {
            Ok(results) => {
                for (reply, result) in replies.into_iter().zip(results) {
                    let _ = reply.send(result.map_err(LedgerError::from));
                }
            }
            Err(error) => {
                let detail = error.to_string();
                for reply in replies {
                    let detail = detail.clone();
                    let _ = reply.send(Err(LedgerError::Unavailable { detail }));
                }
            }
        }
    }
}
