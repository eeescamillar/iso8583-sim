-- Autorizaciones de compra y reservas (v2, aditiva).
-- No modifica v1. Los importes son centavos enteros (COP).
-- P-41 se guarda normalizado sin espacios finales (no se quitan iniciales).
-- P-42 se guarda normalizado sin padding final. No se guarda PAN/Track 2.

ALTER TABLE merchants ADD COLUMN merchant_code_42 TEXT
    CHECK (
        merchant_code_42 IS NULL
        OR (
            length(merchant_code_42) BETWEEN 1 AND 15
            AND merchant_code_42 = rtrim(merchant_code_42)
            AND merchant_code_42 NOT GLOB '*[^ -~]*'
        )
    );

CREATE UNIQUE INDEX merchants_merchant_code_42_uq
    ON merchants(merchant_code_42)
    WHERE merchant_code_42 IS NOT NULL;

CREATE TABLE purchase_authorizations (
    id INTEGER PRIMARY KEY,
    terminal_id_41 TEXT NOT NULL
        CHECK (
            length(terminal_id_41) BETWEEN 8 AND 16
            AND terminal_id_41 = rtrim(terminal_id_41)
            AND terminal_id_41 NOT GLOB '*[^ -~]*'
        ),
    mti TEXT NOT NULL
        CHECK (mti = '0200'),
    stan TEXT NOT NULL
        CHECK (length(stan) = 6 AND stan NOT GLOB '*[^0-9]*'),
    transmission_dt TEXT NOT NULL
        CHECK (length(transmission_dt) = 10 AND transmission_dt NOT GLOB '*[^0-9]*'),
    processing_code TEXT NOT NULL
        CHECK (processing_code IN ('000000', '001000', '002000', '003000')),
    amount_cents INTEGER NOT NULL
        CHECK (typeof(amount_cents) = 'integer' AND amount_cents > 0),
    currency TEXT NOT NULL
        CHECK (currency = 'COP'),
    merchant_code_42 TEXT NOT NULL
        CHECK (
            length(merchant_code_42) BETWEEN 1 AND 15
            AND merchant_code_42 = rtrim(merchant_code_42)
            AND merchant_code_42 NOT GLOB '*[^ -~]*'
        ),
    terminal_id INTEGER REFERENCES terminals(id) ON DELETE RESTRICT,
    merchant_id INTEGER REFERENCES merchants(id) ON DELETE RESTRICT,
    card_id INTEGER REFERENCES cards(id) ON DELETE RESTRICT,
    account_id INTEGER REFERENCES accounts(id) ON DELETE RESTRICT,
    content_fingerprint BLOB NOT NULL
        CHECK (typeof(content_fingerprint) = 'blob' AND length(content_fingerprint) = 32),
    fingerprint_version INTEGER NOT NULL
        CHECK (typeof(fingerprint_version) = 'integer' AND fingerprint_version = 1),
    response_code TEXT NOT NULL
        CHECK (response_code IN ('00', '12', '14', '30', '51', '54', '57', '58')),
    created_at INTEGER NOT NULL
        CHECK (typeof(created_at) = 'integer' AND created_at >= 0),
    CHECK (
        response_code <> '00'
        OR (
            terminal_id IS NOT NULL
            AND merchant_id IS NOT NULL
            AND card_id IS NOT NULL
            AND account_id IS NOT NULL
        )
    ),
    UNIQUE (terminal_id_41, mti, stan, transmission_dt),
    UNIQUE (id, account_id, amount_cents)
);

CREATE INDEX purchase_authorizations_card_id_idx ON purchase_authorizations(card_id);
CREATE INDEX purchase_authorizations_account_id_idx ON purchase_authorizations(account_id);

CREATE TABLE reservations (
    id INTEGER PRIMARY KEY,
    authorization_id INTEGER NOT NULL UNIQUE REFERENCES purchase_authorizations(id) ON DELETE RESTRICT,
    account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE RESTRICT,
    amount_cents INTEGER NOT NULL
        CHECK (typeof(amount_cents) = 'integer' AND amount_cents > 0),
    status TEXT NOT NULL
        CHECK (status IN ('RESERVED', 'RELEASED', 'EXPIRED')),
    created_at INTEGER NOT NULL
        CHECK (typeof(created_at) = 'integer' AND created_at >= 0),
    expires_at INTEGER NOT NULL
        CHECK (typeof(expires_at) = 'integer' AND expires_at > created_at),
    resolved_at INTEGER
        CHECK (resolved_at IS NULL OR (typeof(resolved_at) = 'integer' AND resolved_at >= created_at)),
    CHECK (
        (status = 'RESERVED' AND resolved_at IS NULL)
        OR (status IN ('RELEASED', 'EXPIRED') AND resolved_at IS NOT NULL)
    ),
    FOREIGN KEY (authorization_id, account_id, amount_cents)
        REFERENCES purchase_authorizations(id, account_id, amount_cents)
        ON DELETE RESTRICT
);

CREATE INDEX reservations_account_status_idx ON reservations(account_id, status);
CREATE INDEX reservations_expires_at_idx ON reservations(expires_at);
