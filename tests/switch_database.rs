use std::fs;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use iso8583_sim::framing::{read_frame, write_frame};
use iso8583_sim::infrastructure::database::{Database, seed};
use iso8583_sim::switch::{Server, ServerConfig};
use iso8583_sim::{MacField, Message, SimulatedHsm};

struct TempDb {
    path: PathBuf,
}

impl TempDb {
    fn new(name: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "iso8583-sim-switch-db-{name}-{}-{nanos}.sqlite",
            std::process::id()
        ));
        remove_db_files(&path);
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDb {
    fn drop(&mut self) {
        remove_db_files(&self.path);
    }
}

fn remove_db_files(path: &Path) {
    for suffix in ["", "-wal", "-shm"] {
        let mut p = path.as_os_str().to_os_string();
        p.push(suffix);
        fs::remove_file(PathBuf::from(p)).ok();
    }
}

fn start(db_path: &Path) -> (Server, SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = Server::spawn(
        listener,
        ServerConfig {
            db_path: Some(db_path.to_path_buf()),
            ..ServerConfig::default()
        },
    )
    .unwrap();
    (server, addr)
}

fn connect(addr: SocketAddr) -> TcpStream {
    let stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream
}

fn signed(mut request: Message) -> Message {
    let field = MacField::for_message(&request);
    SimulatedHsm::default()
        .authenticate(&mut request, field)
        .unwrap();
    request
}

fn purchase(amount: &str, stan: &str) -> Message {
    let mut request = Message::new("0200").unwrap();
    request.set_field(3, "000000").unwrap();
    request.set_field(4, amount).unwrap();
    request.set_field(7, "0101120000").unwrap();
    request.set_field(11, stan).unwrap();
    request
        .set_field(35, "0000010000000001=301210100000000")
        .unwrap();
    request.set_field(41, "TERM0001").unwrap();
    request.set_field(42, "MERCHANT0001").unwrap();
    request.set_field(49, "170").unwrap();
    request
}

fn exchange(stream: &mut TcpStream, request: &Message) -> Message {
    write_frame(stream, &request.encode().unwrap()).unwrap();
    let bytes = read_frame(stream)
        .unwrap()
        .expect("el switch debería responder");
    Message::decode(&bytes).unwrap()
}

fn open_db(path: &Path) -> Database {
    Database::open(path).unwrap()
}

fn raw_conn(path: &Path) -> rusqlite::Connection {
    let conn = rusqlite::Connection::open(path).unwrap();
    conn.busy_timeout(Duration::from_secs(5)).unwrap();
    conn
}

fn assert_seed_card_valid_now(path: &Path) {
    let conn = raw_conn(path);
    let (year, month): (i64, i64) = conn
        .query_row(
            "SELECT expiry_year, expiry_month FROM cards WHERE pan = '0000010000000001'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!((year, month), (2030, 12));
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    // 2031-01-01T00:00:00Z: la tarjeta semilla (2030/12) sigue vigente con el reloj real.
    assert!(
        now < 1_925_020_800,
        "el test asume que la tarjeta sintética sigue vigente"
    );
}

fn query_i64(path: &Path, sql: &str) -> i64 {
    raw_conn(path).query_row(sql, [], |row| row.get(0)).unwrap()
}

fn query_3_i64(path: &Path, sql: &str) -> (i64, i64, i64) {
    raw_conn(path)
        .query_row(sql, [], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
        .unwrap()
}

fn query_4_i64(path: &Path, sql: &str) -> (i64, i64, i64, i64) {
    raw_conn(path)
        .query_row(sql, [], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
        })
        .unwrap()
}

#[test]
fn approved_purchase_over_tcp_persists_db_decision() {
    let db_file = TempDb::new("approved");
    let db = open_db(db_file.path());
    seed::seed_synthetic(&db).unwrap();
    drop(db);
    assert_seed_card_valid_now(db_file.path());
    let before_available = query_i64(
        db_file.path(),
        "SELECT available_cents FROM accounts WHERE id = 1",
    );

    let (server, addr) = start(db_file.path());
    let mut stream = connect(addr);
    let response = exchange(&mut stream, &signed(purchase("000000010000", "000001")));
    assert_eq!(response.mti(), "0210");
    assert_eq!(response.field(39), Some("00"));

    let field = MacField::for_message(&response);
    assert!(response.field(field.number()).is_some());
    assert!(
        SimulatedHsm::default().verify_in(&response, field).unwrap(),
        "la respuesta aprobada debe llevar MAC válido"
    );

    drop(stream);
    server.shutdown().unwrap();

    let (auths, reservations, available) = query_3_i64(
        db_file.path(),
        "SELECT
            (SELECT COUNT(*) FROM purchase_authorizations),
            (SELECT COUNT(*) FROM reservations),
            (SELECT available_cents FROM accounts WHERE id = 1)",
    );
    assert_eq!(auths, 1);
    assert_eq!(reservations, 1);
    assert_eq!(available, before_available - 10_000);
}

#[test]
fn replay_in_process_and_after_restart_returns_original_without_new_effects() {
    let db_file = TempDb::new("replay");
    let db = open_db(db_file.path());
    seed::seed_synthetic(&db).unwrap();
    drop(db);

    let request = signed(purchase("000000010000", "000010"));

    let (server, addr) = start(db_file.path());
    let mut stream = connect(addr);
    let first = exchange(&mut stream, &request);
    let second = exchange(&mut stream, &request);
    assert_eq!(first.field(39), Some("00"));
    assert_eq!(second.field(39), Some("00"));

    drop(stream);
    server.shutdown().unwrap();

    let (auths, reservations, available) = query_3_i64(
        db_file.path(),
        "SELECT
            (SELECT COUNT(*) FROM purchase_authorizations),
            (SELECT COUNT(*) FROM reservations),
            (SELECT available_cents FROM accounts WHERE id = 1)",
    );
    assert_eq!(auths, 1);
    assert_eq!(reservations, 1);
    assert_eq!(available, 990_000);

    // Reinicio contra el mismo archivo: la identidad durable debe devolver la decisión original.
    let (server, addr) = start(db_file.path());
    let mut stream = connect(addr);
    let after_restart = exchange(&mut stream, &request);
    assert_eq!(after_restart.field(39), Some("00"));

    drop(stream);
    server.shutdown().unwrap();

    let (auths, reservations, available) = query_3_i64(
        db_file.path(),
        "SELECT
            (SELECT COUNT(*) FROM purchase_authorizations),
            (SELECT COUNT(*) FROM reservations),
            (SELECT available_cents FROM accounts WHERE id = 1)",
    );
    assert_eq!(auths, 1);
    assert_eq!(reservations, 1);
    assert_eq!(available, 990_000);
}

#[test]
fn durable_conflict_after_restart_returns_30_without_side_effects() {
    let db_file = TempDb::new("conflict");
    let db = open_db(db_file.path());
    seed::seed_synthetic(&db).unwrap();
    drop(db);

    let original = signed(purchase("000000010000", "000020"));
    let (server, addr) = start(db_file.path());
    let mut stream = connect(addr);
    let first = exchange(&mut stream, &original);
    assert_eq!(first.field(39), Some("00"));
    drop(stream);
    server.shutdown().unwrap();

    let before = query_3_i64(
        db_file.path(),
        "SELECT
            (SELECT COUNT(*) FROM purchase_authorizations),
            (SELECT COUNT(*) FROM reservations),
            (SELECT available_cents FROM accounts WHERE id = 1)",
    );
    assert_eq!(before, (1, 1, 990_000));

    // Misma identidad (stan/transmission/terminal/mti) pero contenido distinto.
    let mut changed = purchase("000000020000", "000020");
    changed
        .set_field(35, "0000010000000001=301210100000000")
        .unwrap();
    let changed = signed(changed);

    let (server, addr) = start(db_file.path());
    let mut stream = connect(addr);
    let conflict = exchange(&mut stream, &changed);
    assert_eq!(conflict.field(39), Some("30"));
    let field = MacField::for_message(&conflict);
    assert!(conflict.field(field.number()).is_some());
    assert!(
        SimulatedHsm::default().verify_in(&conflict, field).unwrap(),
        "la respuesta de conflicto debe llevar MAC válido"
    );

    drop(stream);
    server.shutdown().unwrap();

    let after = query_3_i64(
        db_file.path(),
        "SELECT
            (SELECT COUNT(*) FROM purchase_authorizations),
            (SELECT COUNT(*) FROM reservations),
            (SELECT available_cents FROM accounts WHERE id = 1)",
    );
    assert_eq!(
        after, before,
        "el conflicto no debe crear filas ni mover saldo"
    );
}

#[test]
fn invalid_mac_over_tcp_is_rejected_without_sql_effects() {
    let db_file = TempDb::new("badmac");
    let db = open_db(db_file.path());
    seed::seed_synthetic(&db).unwrap();
    drop(db);

    let mut tampered = signed(purchase("000000010000", "000030"));
    tampered.set_field(4, "000000020000").unwrap(); // rompe MAC pero conserva firma anterior

    let (server, addr) = start(db_file.path());
    let mut stream = connect(addr);
    let response = exchange(&mut stream, &tampered);
    assert_eq!(response.field(39), Some("30"));
    assert!(
        response.field(64).is_none() && response.field(128).is_none(),
        "MAC inválido no debe producir respuesta firmada"
    );

    drop(stream);
    server.shutdown().unwrap();

    let (auths, reservations, available) = query_3_i64(
        db_file.path(),
        "SELECT
            (SELECT COUNT(*) FROM purchase_authorizations),
            (SELECT COUNT(*) FROM reservations),
            (SELECT available_cents FROM accounts WHERE id = 1)",
    );
    assert_eq!(auths, 0);
    assert_eq!(reservations, 0);
    assert_eq!(available, 1_000_000);
}

#[test]
fn db_mode_without_seed_does_not_auto_seed_and_declines_unknown_catalog() {
    let db_file = TempDb::new("noseed");
    // Abrir+migrar sin seed (como el switch al arrancar con --db).
    let db = open_db(db_file.path());
    drop(db);
    let cards = query_i64(db_file.path(), "SELECT COUNT(*) FROM cards");
    let merchants = query_i64(db_file.path(), "SELECT COUNT(*) FROM merchants");
    let issuers = query_i64(db_file.path(), "SELECT COUNT(*) FROM issuers");
    let bins = query_i64(db_file.path(), "SELECT COUNT(*) FROM bins");
    let terminals = query_i64(db_file.path(), "SELECT COUNT(*) FROM terminals");
    let accounts = query_i64(db_file.path(), "SELECT COUNT(*) FROM accounts");
    assert_eq!(cards, 0);
    assert_eq!(merchants, 0);
    assert_eq!(issuers, 0);
    assert_eq!(bins, 0);
    assert_eq!(terminals, 0);
    assert_eq!(accounts, 0);

    let (server, addr) = start(db_file.path());
    let mut stream = connect(addr);
    let response = exchange(&mut stream, &signed(purchase("000000010000", "000040")));
    // Sin catálogo sembrado, terminal/comercio/PAN no existen: no debe aprobar.
    assert_ne!(response.field(39), Some("00"));
    assert!(matches!(
        response.field(39),
        Some("14") | Some("30") | Some("58")
    ));

    drop(stream);
    server.shutdown().unwrap();

    let (cards, merchants, issuers, bins) = query_4_i64(
        db_file.path(),
        "SELECT
            (SELECT COUNT(*) FROM cards),
            (SELECT COUNT(*) FROM merchants),
            (SELECT COUNT(*) FROM issuers),
            (SELECT COUNT(*) FROM bins)",
    );
    let (terminals, accounts, auths, reservations) = query_4_i64(
        db_file.path(),
        "SELECT
            (SELECT COUNT(*) FROM terminals),
            (SELECT COUNT(*) FROM accounts),
            (SELECT COUNT(*) FROM purchase_authorizations),
            (SELECT COUNT(*) FROM reservations)",
    );
    assert_eq!(cards, 0, "el switch no debe sembrar automáticamente");
    assert_eq!(merchants, 0, "el switch no debe sembrar automáticamente");
    assert_eq!(issuers, 0, "el switch no debe sembrar automáticamente");
    assert_eq!(bins, 0, "el switch no debe sembrar automáticamente");
    assert_eq!(terminals, 0, "el switch no debe sembrar automáticamente");
    assert_eq!(accounts, 0, "el switch no debe sembrar automáticamente");
    assert_eq!(reservations, 0);
    // Puede haber un rechazo durable (p.ej. terminal/merchant/PAN no encontrado) o ninguno,
    // pero nunca una aprobación.
    let approvals = query_i64(
        db_file.path(),
        "SELECT COUNT(*) FROM purchase_authorizations WHERE response_code = '00'",
    );
    assert_eq!(approvals, 0);
    assert!(auths <= 1);
}
