# AGENTS.md

Single-crate Rust (edition 2024) ISO 8583 simulator. No README, CI, or other agent-instruction files; `Cargo.toml`, source, and tests are the source of truth.

## Verify

- `cargo test` is the full suite: unit tests in `src/lib.rs` and `src/bin/switch.rs`, two public-API integration files, and doctests in `src/lib.rs`.
- `cargo test --all-targets` also compiles the examples but skips doctests — run both when touching public API or examples.
- Focus: `cargo test --lib <filter>`, `cargo test --bin switch <filter>`, `cargo test --test reference_vectors <filter>`, `cargo test --doc`.

## Where things live

- `src/lib.rs`: the whole wire model — `spec()` field table, `Message` encode/decode/response, `framing`, and masking.
- `src/bin/switch.rs`: TCP switch on `127.0.0.1:8583`; one connection handles many frames until clean EOF. Approval rules live in the pure `authorize()` function and its unit tests **in this binary**, not in the library: 50,000-cent limit, required fields 3/4/11/41, processing code `000000`, `0800` as network management. `Message::response()` only echoes `ECHO_FIELDS`; field 39 is set by `authorize`.
- `tests/*.rs`: external-consumer view; only the public API is available there.
- `examples/real_0200.rs`: synthetic 0200. Writes raw bytes to stdout by default (byte count on stderr); `--framed` prepends the u16 big-endian length prefix for the switch.

## Gotchas the tests enforce

- TCP frames are `[u16 BE length][ISO message]`, max 4096 (`framing::MAX_FRAME`). A truncated header/body is an error; clean EOF before the first byte is not.
- Only fields in `spec()` are legal; field 2 is deliberately absent and asserted unknown. `Fixed(n)` is a maximum: `set_field` stores a canonical padded value, so `field()` returns padding too. Padding is zeros-left for `N`, zeros-right for `Hex` (field 128), spaces-right for `AN`/`ANS`; field 41 zero-fills to 8 then spaces to 16 via `min_len` in the spec.
- Decode intentionally accepts empty LL/LLL variables and blank fixed `AN`/`ANS` padding, but still rejects empty fixed `N`/`Hex`. Length prefixes must be ASCII digits (no leading `+`). Character validation runs before length, so non-ASCII yields `InvalidCharacter`. Do not simplify these without updating the matching tests.
- `Message`'s custom `Debug` uses the `SAFE_FIELDS` allow-list; every other field is masked. Tests assert PAN/track 2/PIN/MAC do not leak — keep the allow-list narrow and example values synthetic.

## Manual switch smoke test

- Terminal 1: `cargo run --quiet --bin switch`
- Terminal 2: `cargo run --quiet --example real_0200 -- --framed | nc -N 127.0.0.1 8583` (use `nc -q 1` where `-N` is unsupported). Without `--framed` the switch reads the first ISO bytes as a length.
