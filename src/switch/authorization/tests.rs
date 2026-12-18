use std::sync::{Arc, Mutex};
use std::time::Instant;

#[allow(unused_imports)]
use super::administrative::rejection_code;
#[allow(unused_imports)]
use super::{
    Authorizer, MacKeyManagementPolicy, authorize, authorize_with_replay, authorize_with_state,
    authorize_with_state_and_policy, error_response,
};
use crate::domain::{PurchaseLedger, PurchaseOutcome, PurchaseRequest, UnixSeconds};
use crate::switch::KeyStore;
#[allow(unused_imports)]
use crate::switch::replay::{ReplayDecision, ReplayGuard, ReplayLimits};
#[allow(unused_imports)]
use crate::switch::validation::Rejection;
#[allow(unused_imports)]
use crate::{MacField, Message, ResponseCode, SemanticError, SimulatedHsm, TestKey, TestKeyStore};

/// Registra la hora Unix que recibe el ledger y devuelve un resultado cante.
#[derive(Default)]
struct RecordingLedger {
    received: Mutex<Option<UnixSeconds>>,
    outcome: Mutex<Option<PurchaseOutcome>>,
}

impl RecordingLedger {
    fn received(&self) -> Option<UnixSeconds> {
        *self.received.lock().unwrap()
    }
}

impl PurchaseLedger for RecordingLedger {
    fn authorize_purchase(
        &self,
        _request: &PurchaseRequest,
        now: UnixSeconds,
    ) -> Result<PurchaseOutcome, crate::domain::LedgerError> {
        *self.received.lock().unwrap() = Some(now);
        Ok(self
            .outcome
            .lock()
            .unwrap()
            .clone()
            .unwrap_or(PurchaseOutcome::Approved {
                authorization_id: 1,
                response_code: "00".to_string(),
                idempotent_replay: false,
            }))
    }
}

fn signed(mut request: Message) -> Message {
    let field = MacField::for_message(&request);
    SimulatedHsm::default()
        .authenticate(&mut request, field)
        .unwrap();
    request
}

#[allow(dead_code)]
fn sign_with(key: TestKey, mut request: Message) -> Message {
    let field = MacField::for_message(&request);
    SimulatedHsm::new(TestKeyStore::new(key))
        .authenticate(&mut request, field)
        .unwrap();
    request
}

fn verify_with(key: TestKey, response: &Message) -> bool {
    let field = MacField::for_message(response);
    SimulatedHsm::new(TestKeyStore::new(key))
        .verify_in(response, field)
        .unwrap()
}

#[allow(dead_code)]
fn mac_key_message(slot: &str, code: &str, with_120: bool, with_123: bool) -> Message {
    let mut request = Message::new("0800").unwrap();
    request.set_field(41, "TERM0001").unwrap();
    request.set_field(70, code).unwrap();
    request
        .set_field(53, &format!("{slot}000000000000"))
        .unwrap();
    if with_120 {
        request.set_field(120, "CHECK1").unwrap();
    }
    if with_123 {
        request.set_field(123, "CSM(SIM/OK)").unwrap();
    }
    request
}

#[allow(dead_code)]
fn rotate_slot(store: &mut KeyStore, slot: &str) {
    for (code, with_120, with_123) in [
        ("161", false, true),
        ("162", true, true),
        ("164", true, false),
    ] {
        let request = sign_with(
            TestKey::synthetic(),
            mac_key_message(slot, code, with_120, with_123),
        );
        let response = authorize_with_state(&request, store).unwrap();
        assert_eq!(response.field(39), Some("00"), "rotación de {slot}: {code}");
    }
}

fn purchase(amount: &str, code: &str) -> Message {
    let mut msg = Message::new("0200").unwrap();
    msg.set_field(3, code).unwrap();
    msg.set_field(4, amount).unwrap();
    msg.set_field(7, "0101120000").unwrap();
    msg.set_field(11, "000001").unwrap();
    msg.set_field(41, "TERM0001").unwrap();
    msg
}

fn key_message(code: &str, with_120: bool, with_123: bool) -> Message {
    let mut request = Message::new("0800").unwrap();
    request.set_field(41, "TERM0001").unwrap();
    request.set_field(70, code).unwrap();
    request.set_field(53, "0001000000000000").unwrap();
    if with_120 {
        request.set_field(120, "CHECK1").unwrap();
    }
    if with_123 {
        request.set_field(123, "CSM(SIM/OK)").unwrap();
    }
    request
}

#[test]
fn approves_a_normal_purchase() {
    let response = authorize(&signed(purchase("000000010000", "000000"))).unwrap();

    assert_eq!(response.mti(), "0210");
    assert_eq!(response.field(39), Some("00"));
    assert_eq!(response.field(11), Some("000001"));
    assert_eq!(response.field(41), Some("TERM0001        "));
}

#[test]
fn declines_over_the_limit() {
    let response = authorize(&signed(purchase("000000060000", "000000"))).unwrap();
    assert_eq!(response.field(39), Some("51"));
}

#[test]
fn signs_the_response_when_the_request_has_a_valid_mac() {
    let request = signed(purchase("000000010000", "000000"));
    let response = authorize(&request).unwrap();

    assert_eq!(response.field(39), Some("00"));
    assert!(response.field(64).is_some());
    assert!(response.field(128).is_none());

    let field = MacField::for_message(&response);
    assert!(SimulatedHsm::default().verify_in(&response, field).unwrap());
}

#[test]
fn signs_a_declined_response() {
    let request = signed(purchase("000000060000", "000000"));
    let response = authorize(&request).unwrap();

    assert_eq!(response.field(39), Some("51"));
    let field = MacField::for_message(&response);
    assert!(SimulatedHsm::default().verify_in(&response, field).unwrap());
}

#[test]
fn does_not_sign_a_response_to_an_invalid_mac() {
    let mut request = signed(purchase("000000010000", "000000"));
    request.set_field(4, "000000020000").unwrap();

    let response = authorize(&request).unwrap();

    assert_eq!(response.field(39), Some("30"));
    assert!(response.field(64).is_none());
    assert!(response.field(128).is_none());
}

#[test]
fn signs_a_key_response_in_the_secondary_field() {
    let request = signed(key_message("161", false, true));
    let response = authorize(&request).unwrap();

    assert_eq!(response.field(39), Some("00"));
    assert!(response.field(64).is_none());
    assert!(response.field(128).is_some());

    let field = MacField::for_message(&response);
    assert!(SimulatedHsm::default().verify_in(&response, field).unwrap());
}

#[test]
fn policy_required_rejects_an_unsigned_key_message() {
    let mut store = KeyStore::new();
    let request = key_message("161", false, true);
    let response =
        authorize_with_state_and_policy(&request, &mut store, MacKeyManagementPolicy::Required)
            .unwrap();

    assert_eq!(response.field(39), Some("30"));
    assert!(response.field(64).is_none());
    assert!(response.field(128).is_none());
}

#[test]
fn authorizer_applies_its_mac_policy() {
    let request = key_message("161", false, true);

    let mut required = Authorizer::new(MacKeyManagementPolicy::Required);
    assert_eq!(required.policy(), MacKeyManagementPolicy::Required);
    let rejected = required.authorize(&request).unwrap();
    assert_eq!(rejected.field(39), Some("30"));
    assert!(rejected.field(64).is_none() && rejected.field(128).is_none());

    let mut disabled = Authorizer::new(MacKeyManagementPolicy::Disabled);
    let accepted = disabled.authorize(&request).unwrap();
    assert_eq!(accepted.field(39), Some("00"));
    assert!(accepted.field(64).is_none() && accepted.field(128).is_none());
}

#[test]
fn authorizer_retains_state_across_the_key_sequence() {
    let mut authorizer = Authorizer::new(MacKeyManagementPolicy::Required);

    for (code, with_120, with_123) in [
        ("161", false, true),
        ("162", true, true),
        ("163", true, true),
        ("164", true, false),
    ] {
        let request = signed(key_message(code, with_120, with_123));
        let response = authorizer.authorize(&request).unwrap();

        assert_eq!(response.field(39), Some("00"), "S-70 = {code}");
        assert!(verify_with(TestKey::synthetic(), &response));
    }
}

#[test]
fn authorizer_owns_an_active_replay_guard_by_default() {
    let mut authorizer = Authorizer::new(MacKeyManagementPolicy::Optional);
    assert!(authorizer.replay_limits().is_enabled());

    let request = signed(purchase("000000010000", "000000"));
    let first = authorizer.authorize(&request).unwrap();
    assert_eq!(first.field(39), Some("00"));

    // Misma identidad, contenido distinto: con replay activo se rechaza.
    let changed = signed(purchase("000000020000", "000000"));
    let retry = authorizer.authorize(&changed).unwrap();
    assert_eq!(retry.field(39), Some("30"));
    assert_eq!(authorizer.recorded_entries(), 1);
}

#[test]
fn authorizer_with_replay_disabled_reexecutes_repeated_purchases() {
    let mut authorizer = Authorizer::with_replay(
        MacKeyManagementPolicy::Optional,
        ReplayLimits {
            enabled: false,
            ..ReplayLimits::default()
        },
    );
    let request = signed(purchase("000000010000", "000000"));
    let first = authorizer.authorize(&request).unwrap();
    let second = authorizer.authorize(&request).unwrap();
    assert_eq!(first.field(39), Some("00"));
    assert_eq!(second.field(39), Some("00"));

    // Misma identidad, contenido distinto: con replay desactivado se vuelve a decidir
    // (no debe comportarse como respuesta cacheada ni como conflicto).
    let changed = signed(purchase("000000020000", "000000"));
    let third = authorizer.authorize(&changed).unwrap();
    assert_eq!(third.field(39), Some("00"));
    assert_eq!(authorizer.recorded_entries(), 0);
}

fn purchase_db(amount: &str, code: &str, stan: &str) -> Message {
    let mut msg = Message::new("0200").unwrap();
    msg.set_field(3, code).unwrap();
    msg.set_field(4, amount).unwrap();
    msg.set_field(7, "0101120000").unwrap();
    msg.set_field(11, stan).unwrap();
    msg.set_field(35, "0000010000000001=290110100000000")
        .unwrap();
    msg.set_field(41, "TERM0001").unwrap();
    msg.set_field(42, "MERCHANT0001").unwrap();
    msg.set_field(49, "170").unwrap();
    msg
}

fn seeded_db(
    name: &str,
) -> (
    std::path::PathBuf,
    Arc<crate::infrastructure::database::Database>,
) {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let path = std::env::temp_dir().join(format!("iso8583-{name}-{nanos}.db"));
    let _ = std::fs::remove_file(&path);
    let db = crate::infrastructure::database::Database::open(&path).unwrap();
    crate::infrastructure::database::seed::seed_synthetic(&db).unwrap();
    (path, Arc::new(db))
}

fn cleanup_db(path: &std::path::Path) {
    for suffix in ["", "-wal", "-shm"] {
        let mut p = path.as_os_str().to_os_string();
        p.push(suffix);
        let _ = std::fs::remove_file(std::path::PathBuf::from(p));
    }
}

#[test]
fn legacy_mode_without_db_keeps_existing_behavior() {
    let mut authorizer = Authorizer::new(MacKeyManagementPolicy::Optional);
    let request = signed(purchase("000000010000", "000000"));
    let response = authorizer.authorize(&request).unwrap();
    assert_eq!(response.field(39), Some("00"));
    assert!(verify_with(TestKey::synthetic(), &response));
}

#[test]
fn db_mode_uses_rotated_outbound_for_auth_and_inbound_for_signature() {
    let (path, db) = seeded_db("rotated");
    let mut authorizer = Authorizer::new(MacKeyManagementPolicy::Optional)
        .with_ledger(db.clone() as Arc<dyn PurchaseLedger>);
    rotate_slot(authorizer.key_store_mut_for_test(), "0101"); // outbound
    rotate_slot(authorizer.key_store_mut_for_test(), "0102"); // inbound

    let request = sign_with(
        TestKey::synthetic_rotated(),
        purchase_db("000000010000", "000000", "000001"),
    );
    let response = authorizer
        .authorize_at_with_unix(&request, Instant::now(), 1_000)
        .unwrap();
    assert_eq!(response.field(39), Some("00"));
    assert!(verify_with(TestKey::synthetic_rotated(), &response));
    assert!(!verify_with(TestKey::synthetic(), &response));

    // La llave inicial ya no debe autenticar compras; P-53 no selecciona llave en 0200.
    let mut old_key_req = purchase_db("000000010000", "000000", "000002");
    old_key_req.set_field(53, "0101000000000000").unwrap();
    let old_key_req = sign_with(TestKey::synthetic(), old_key_req);
    let rejected = authorizer
        .authorize_at_with_unix(&old_key_req, Instant::now(), 1_000)
        .unwrap();
    assert_eq!(rejected.field(39), Some("30"));
    assert!(
        rejected.field(64).is_none() && rejected.field(128).is_none(),
        "un MAC inválido no debe firmar la respuesta"
    );

    let conn = db.connection();
    let auths: i64 = conn
        .query_row("SELECT COUNT(*) FROM purchase_authorizations", [], |r| {
            r.get(0)
        })
        .unwrap();
    let resv: i64 = conn
        .query_row("SELECT COUNT(*) FROM reservations", [], |r| r.get(0))
        .unwrap();
    assert_eq!(auths, 1, "el rechazo por MAC no debe persistir");
    assert_eq!(resv, 1);
    drop(conn);
    drop(db);
    cleanup_db(&path);
}

#[test]
fn db_mode_approves_and_persists_decision() {
    let (path, db) = seeded_db("approve");
    let mut authorizer = Authorizer::new(MacKeyManagementPolicy::Optional)
        .with_ledger(db.clone() as Arc<dyn PurchaseLedger>);
    let request = signed(purchase_db("000000010000", "000000", "000001"));
    let response = authorizer
        .authorize_at_with_unix(&request, Instant::now(), 1_000)
        .unwrap();
    assert_eq!(response.field(39), Some("00"));
    assert!(verify_with(TestKey::synthetic(), &response));

    let conn = db.connection();
    let count: i64 = conn
        .query_row("SELECT COUNT(*) FROM purchase_authorizations", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(count, 1);
    let reservations: i64 = conn
        .query_row("SELECT COUNT(*) FROM reservations", [], |r| r.get(0))
        .unwrap();
    assert_eq!(reservations, 1);
    drop(conn);
    drop(db);
    cleanup_db(&path);
}

#[test]
fn db_mode_mac_rejection_has_no_sql_effects() {
    let (path, db) = seeded_db("mac");
    let mut authorizer = Authorizer::new(MacKeyManagementPolicy::Optional)
        .with_ledger(db.clone() as Arc<dyn PurchaseLedger>);
    let mut request = signed(purchase_db("000000010000", "000000", "000001"));
    request.set_field(4, "000000020000").unwrap(); // rompe MAC
    let response = authorizer
        .authorize_at_with_unix(&request, Instant::now(), 1_000)
        .unwrap();
    assert_eq!(response.field(39), Some("30"));
    assert!(response.field(64).is_none());

    let conn = db.connection();
    let count: i64 = conn
        .query_row("SELECT COUNT(*) FROM purchase_authorizations", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(count, 0);
    drop(conn);
    drop(db);
    cleanup_db(&path);
}

#[test]
fn db_mode_enforces_processing_code_and_merchant() {
    let (path, db) = seeded_db("p3merchant");
    let mut authorizer = Authorizer::new(MacKeyManagementPolicy::Optional)
        .with_ledger(db.clone() as Arc<dyn PurchaseLedger>);

    let bad_p3 = signed(purchase_db("000000010000", "009999", "000001"));
    let resp = authorizer
        .authorize_at_with_unix(&bad_p3, Instant::now(), 1_000)
        .unwrap();
    assert_eq!(resp.field(39), Some("12"));

    let mut bad_merchant = purchase_db("000000010000", "000000", "000002");
    bad_merchant.set_field(42, "MERCHANT9999").unwrap();
    let resp = authorizer
        .authorize_at_with_unix(&signed(bad_merchant), Instant::now(), 1_000)
        .unwrap();
    assert_eq!(resp.field(39), Some("58"));
    drop(db);
    cleanup_db(&path);
}

#[test]
fn db_mode_maps_conflict_to_30() {
    let (path, db) = seeded_db("conflict");
    let mut authorizer = Authorizer::new(MacKeyManagementPolicy::Optional)
        .with_ledger(db.clone() as Arc<dyn PurchaseLedger>);
    let req = signed(purchase_db("000000010000", "000000", "000001"));
    let first = authorizer
        .authorize_at_with_unix(&req, Instant::now(), 1_000)
        .unwrap();
    assert_eq!(first.field(39), Some("00"));

    // misma identidad pero contenido distinto => conflicto durable
    let mut changed = purchase_db("000000020000", "000000", "000001");
    changed
        .set_field(35, "0000010000000001=290110100000000")
        .unwrap();
    let second = authorizer
        .authorize_at_with_unix(&signed(changed), Instant::now(), 1_000)
        .unwrap();
    assert_eq!(second.field(39), Some("30"));
    drop(db);
    cleanup_db(&path);
}

#[test]
fn db_mode_retry_after_db_error_does_not_double_debit() {
    let (path, db) = seeded_db("retry");
    let mut authorizer = Authorizer::new(MacKeyManagementPolicy::Optional)
        .with_ledger(db.clone() as Arc<dyn PurchaseLedger>);
    let req = signed(purchase_db("000000010000", "000000", "000001"));

    {
        let conn = db.connection();
        conn.execute_batch(
                "CREATE TRIGGER fail_res BEFORE INSERT ON reservations BEGIN SELECT RAISE(ABORT,'boom'); END;",
            )
            .unwrap();
    }
    let failed = authorizer
        .authorize_at_with_unix(&req, Instant::now(), 1_000)
        .unwrap();
    assert_eq!(failed.field(39), Some("96"));
    {
        let conn = db.connection();
        let auths: i64 = conn
            .query_row("SELECT COUNT(*) FROM purchase_authorizations", [], |r| {
                r.get(0)
            })
            .unwrap();
        let resv: i64 = conn
            .query_row("SELECT COUNT(*) FROM reservations", [], |r| r.get(0))
            .unwrap();
        let avail: i64 = conn
            .query_row(
                "SELECT available_cents FROM accounts WHERE id = 1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(auths, 0);
        assert_eq!(resv, 0);
        assert_eq!(avail, 1_000_000);
        conn.execute_batch("DROP TRIGGER fail_res;").unwrap();
    }

    let retry = authorizer
        .authorize_at_with_unix(&req, Instant::now(), 1_000)
        .unwrap();
    assert_eq!(retry.field(39), Some("00"));

    let conn = db.connection();
    let auths: i64 = conn
        .query_row("SELECT COUNT(*) FROM purchase_authorizations", [], |r| {
            r.get(0)
        })
        .unwrap();
    let resv: i64 = conn
        .query_row("SELECT COUNT(*) FROM reservations", [], |r| r.get(0))
        .unwrap();
    let avail: i64 = conn
        .query_row(
            "SELECT available_cents FROM accounts WHERE id = 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(auths, 1);
    assert_eq!(resv, 1);
    assert_eq!(avail, 990_000);
    drop(conn);
    drop(db);
    cleanup_db(&path);
}

#[test]
fn db_mode_track2_without_separator_maps_to_30_without_row() {
    let (path, db) = seeded_db("nosep");
    let mut authorizer = Authorizer::new(MacKeyManagementPolicy::Optional)
        .with_ledger(db.clone() as Arc<dyn PurchaseLedger>);
    let mut req = purchase_db("000000010000", "000000", "000001");
    // Sin separador '='/'D' no se puede extraer PAN -> solicitud DB inválida => 30, sin fila durable.
    req.set_field(35, "0000010000000001290110100000000")
        .unwrap();
    let resp = authorizer
        .authorize_at_with_unix(&signed(req), Instant::now(), 1_000)
        .unwrap();
    assert_eq!(resp.field(39), Some("30"));
    let conn = db.connection();
    let auths: i64 = conn
        .query_row("SELECT COUNT(*) FROM purchase_authorizations", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(auths, 0);
    drop(conn);
    drop(db);
    cleanup_db(&path);
}

#[test]
fn db_mode_unknown_pan_maps_to_14() {
    let (path, db) = seeded_db("unknownpan");
    let mut authorizer = Authorizer::new(MacKeyManagementPolicy::Optional)
        .with_ledger(db.clone() as Arc<dyn PurchaseLedger>);
    let mut req = purchase_db("000000010000", "000000", "000001");
    req.set_field(35, "9999999999999999=290110100000000")
        .unwrap();
    let resp = authorizer
        .authorize_at_with_unix(&signed(req), Instant::now(), 1_000)
        .unwrap();
    assert_eq!(resp.field(39), Some("14"));
    drop(db);
    cleanup_db(&path);
}

#[test]
fn unix_time_inyectado_llega_al_ledger() {
    let ledger = Arc::new(RecordingLedger::default());
    let mut authorizer = Authorizer::new(MacKeyManagementPolicy::Optional)
        .with_ledger(Arc::clone(&ledger) as Arc<dyn PurchaseLedger>);

    let request = signed(purchase_db("000000010000", "000000", "000001"));
    let response = authorizer
        .authorize_at_with_unix(&request, Instant::now(), 1_700_000_000)
        .unwrap();

    assert_eq!(response.field(39), Some("00"));
    assert_eq!(ledger.received(), Some(UnixSeconds(1_700_000_000)));
}

#[test]
fn replay_usa_instante_inyectado_en_entrada_duplicada() {
    let ledger = Arc::new(RecordingLedger::default());
    let mut authorizer = Authorizer::new(MacKeyManagementPolicy::Optional)
        .with_ledger(Arc::clone(&ledger) as Arc<dyn PurchaseLedger>);

    let request = signed(purchase_db("000000010000", "000000", "000001"));
    let first = authorizer
        .authorize_at_with_unix(&request, Instant::now(), 1_000)
        .unwrap();
    assert_eq!(first.field(39), Some("00"));
    assert_eq!(ledger.received(), Some(UnixSeconds(1_000)));

    // Misma identidad e instante: replay devuelve la decisión cacheada sin
    // volver a consultar el ledger.
    let repeated = authorizer
        .authorize_at_with_unix(&request, Instant::now(), 2_000)
        .unwrap();
    assert_eq!(repeated.field(39), Some("00"));
    assert_eq!(
        ledger.received(),
        Some(UnixSeconds(1_000)),
        "el replay no debe volver a invocar al ledger con otro instante"
    );
}

#[test]
fn instant_inyectado_posterior_ttl_vuelve_a_consultar_ledger() {
    use std::time::Duration;

    let ledger = Arc::new(RecordingLedger::default());
    let mut authorizer = Authorizer::with_replay(
        MacKeyManagementPolicy::Optional,
        ReplayLimits {
            ttl: Duration::from_secs(1),
            ..ReplayLimits::default()
        },
    )
    .with_ledger(Arc::clone(&ledger) as Arc<dyn PurchaseLedger>);

    let base = Instant::now();
    let request = signed(purchase_db("000000010000", "000000", "000001"));

    // Primera consulta con T0: consulta al ledger y completa la entrada.
    let first = authorizer
        .authorize_at_with_unix(&request, base, 1_000)
        .unwrap();
    assert_eq!(first.field(39), Some("00"));
    assert_eq!(ledger.received(), Some(UnixSeconds(1_000)));

    // Segunda consulta con T0 + TTL + 1s: la entrada expiró, vuelve al ledger.
    let later = base + Duration::from_secs(1) + Duration::from_secs(1);
    let second = authorizer
        .authorize_at_with_unix(&request, later, 2_000)
        .unwrap();
    assert_eq!(second.field(39), Some("00"));
    assert_eq!(ledger.received(), Some(UnixSeconds(2_000)));
}
