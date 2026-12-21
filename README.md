# iso8583-sim

**Version 0.1.0** - an educational ISO 8583 simulator written in Rust. It
includes a message codec, a TCP switch, a sample POS client, administrative
key-rotation flows, a simulated MAC, and an optional SQLite authorization
catalog.

> **Educational use only.** This project is not a payment processor, a banking
> switch, or a replacement for Postilion, BASE24, or production infrastructure.
> It does not process real payments. Use only synthetic data and test keys.

[Read this README in Spanish](README.es.md).

## What it demonstrates

- ISO 8583 MTIs, bitmaps, field profiles, canonical encoding, and TCP framing.
- A synchronous TCP server built with threads and a bounded worker queue.
- Simulated ANSI X9.9 DES CBC-MAC in P-64 or S-128, with test-only keys
  `SIMKEY01` and `SIMKEY02`.
- Administrative network messages and key rotation (`0800`/`0810`, S-70
  `001`, `002`, `301`, and `161`-`164`).
- Independent outbound and inbound MAC-key generations, partitioned by
  terminal P-41.
- Optional SQLite-backed purchase decisions and reservations. Schema
  migrations run on startup; synthetic data is never seeded automatically.
- An in-memory replay guard, property tests, protocol tests, and synthetic
  reference vectors.

The simulator profile and its semantic rules are project-specific, not
universal ISO 8583 rules.

## Requirements

- Rust 1.85 or later and Cargo.

## Quick start

The commands below use the legacy mode: without `--db`, purchases are evaluated
by the switch's built-in demonstration rules. Amounts are expressed in cents.

Start the switch in one terminal:

```sh
cargo run --quiet --bin switch
```

In another terminal, send a purchase:

```sh
cargo run --quiet --bin pos -- --amount 10000 --stan 1
```

The sample purchase is approved with response code `00`. A legacy-mode amount
over 50,000 cents is declined with `51`:

```sh
cargo run --quiet --bin pos -- --amount 60000 --stan 2
```

Both binaries accept `--addr` to use a different address, for example
`127.0.0.1:9000`.

The POS can also demonstrate a MAC-key rotation followed by a purchase:

```sh
cargo run --quiet --bin pos -- --amount 10000 --stan 3 --rotate
```

By default, `--rotate` rotates both MAC directions. Use `--slot 0101` for
outbound or `--slot 0102` for inbound. The POS keeps its keys in memory; a new
POS process starts with `SIMKEY01`.

To persist switch key-rotation state across restarts, use `--state`:

```sh
cargo run --quiet --bin switch -- --state switch-state.txt
```

`--state` is separate from the optional financial database described below.

## Example messages

### Purchase: `0200` -> `0210`

This synthetic request illustrates a purchase. The MAC value is calculated
over the message; the placeholder is not a literal field value.

```text
Request 0200
  P-3   = 000000
  P-4   = 000000010000
  P-7   = 0101120000
  P-11  = 000001
  P-35  = 0000010000000001=301210100000000
  P-41  = TERM0001
  P-42  = MERCHANT0001
  P-49  = 170
  P-64  = <computed 16-character MAC>

Response 0210
  P-11  = 000001
  P-39  = 00
  P-41  = TERM0001
  P-64  = <computed response MAC>
```

The optional SQLite path requires P-35, P-42, and P-49 in addition to the
purchase's required fields. The bundled POS is a legacy-mode demonstration; it
does not populate every field required by SQLite mode.

### Network management: `0800` -> `0810`

S-70 `301` is the simulator's MAC-free ECHO TEST:

```text
Request 0800
  S-70  = 301

Response 0810
  S-70  = 301
  P-39  = 00
```

The simulator also models LOGON (`001`), LOGOFF (`002`), and key-management
messages (`161`-`164`). These are educational flows, not a complete network
management implementation.

## Optional SQLite authorization

This feature is active by default (`database` feature, which enables `rusqlite`).
Build with `--no-default-features` to compile without SQLite; in that mode
`switch --db` is not available and the `switch` binary is not built unless you
also enable `cli` (`cargo build --no-default-features --features cli --bin switch`).

Start the switch with a database path:

```sh
cargo run --quiet --bin switch -- --db switch.sqlite
```

On startup, the switch opens the database and applies migrations. It does **not**
seed the catalog. A new, empty database cannot approve purchases.

For a synthetic demonstration catalog, initialize the database explicitly from
an application that uses this crate:

```rust
use iso8583_sim::infrastructure::database::{seed, Database};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let db = Database::open("switch.sqlite")?;
    seed::seed_synthetic(&db)?;
    Ok(())
}
```

In database mode, a purchase must provide a valid Track 2 in P-35 (the PAN is
looked up from it), a configured merchant code in P-42, COP currency `170` in
P-49, and a supported P-3: `000000`, `001000`, `002000`, or `003000`. The amount
must be positive. The switch checks the terminal, merchant, card, account, and
available funds transactionally. The 50,000-cent limit applies only to legacy
mode.

Approvals and durable business declines are recorded in SQLite. An approved
purchase debits available funds and creates a 900-second reservation; expired
reservations are released lazily when a later authorization processes that
account. An exact retry returns the saved decision, including after a switch
restart. Reusing the same financial identity with different content returns
`30`. Database errors return `96` and are not stored as business decisions.

The synthetic demo catalog stores PANs in `cards.pan` (for lookup). The
purchase authorization table does not store PAN or Track 2 columns; it stores a
SHA-256 purchase fingerprint for durable idempotency. That digest is not
anonymization and should not be treated as a security boundary. Keep all data
synthetic; do not use real PANs.

## Architecture

```mermaid
flowchart LR
    Client[POS or ISO 8583 client] --> Framing[TCP framing]
    Framing --> Codec[ISO 8583 codec]
    Codec --> Pool[Switch worker pool]
    Pool --> Auth[Validation and authorization]
    Auth --> MAC[Simulated HSM and MAC]
    Auth --> Keys[Administrative key state]
    Auth --> Replay[In-memory replay guard]
    Auth --> DB[(Optional SQLite database)]
    Keys --> StateFile[Optional --state file]
```

The crate is organized around these components:

- `field`, `codec`, and `message`: field specifications, bitmaps, encoding,
  decoding, and message construction.
- `domain` and `infrastructure/database`: catalog types, SQLite migrations,
  repositories, synthetic seed data, and purchase authorization.
- `security`: DES, MAC handling, masking, and the simulated HSM.
- `switch`: validation, authorization, administrative flows, key selection,
  replay handling, and TCP server lifecycle.
- `src/bin/switch.rs` and `src/bin/pos.rs`: command-line wrappers.

The server uses standard threads and a bounded `sync_channel`; it does not use
Tokio.

As a library, start and stop a server with `ServerConfig`:

```rust
use std::net::TcpListener;
use iso8583_sim::switch::{Server, ServerConfig};

fn main() -> std::io::Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let server = Server::spawn(listener, ServerConfig::default())?;
    server.shutdown()?;
    Ok(())
}
```

## Important behavior and limitations

- TCP frames use a 2-byte big-endian length prefix and are limited to 4096 bytes.
- The default switch listens on `127.0.0.1:8583`. Worker count, queue capacity,
  and read/write timeouts are configurable.
- MAC keys are fixed test values. DES is obsolete and the implementation is
  educational; it is not a hardened cryptographic library or a real HSM.
- TCP does not use TLS. A MAC provides neither encryption nor production-grade
  key management.
- `Debug` and `Display` mask sensitive message fields, but accessing a value
  through `Message::field` returns the unmasked value.
- `ReplayGuard` is in memory and does not survive a restart. SQLite mode adds
  durable idempotency for purchase identity and content; it is not a general
  distributed replay service.
- The administrative `--state` file stores key-rotation state, not financial
  data. It is independent of the SQLite database and replay guard.
- All example and seed values are synthetic. Do not use real PANs, keys, or
  production traffic with this simulator.

For implementation details, see the [cryptographic vectors](docs/crypto-vectors.md)
and [key-recovery notes](docs/key-recovery.md). Those documents are currently
in Spanish.

## Verification

```sh
cargo fmt --check
cargo test
cargo test --all-targets --locked
cargo test --all-targets --locked --no-default-features
cargo test --doc
cargo clippy --all-targets -- -D warnings
cargo build --no-default-features
cargo build --no-default-features --features database
cargo build --no-default-features --features cli --bin switch
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps
```

By default the `database` and `cli` features are enabled, so `rusqlite` is part of
the build and the `switch` binary (which requires `cli`) exposes `--db`. To
compile without SQLite (library-only, legacy mode):

```sh
cargo build --no-default-features --locked
cargo test --all-targets --locked --no-default-features
```

The `database` feature is intentionally optional: without it, the
`infrastructure::database` module does not exist, `switch --db` is not
available, and the switch runs in legacy mode. `sha2` remains a required
dependency because it is also used by the purchase fingerprint outside SQLite.

## License

This project is dual-licensed under either of the following licenses, at your
option:

- [MIT](LICENSE-MIT)
- [Apache License 2.0](LICENSE-APACHE)
