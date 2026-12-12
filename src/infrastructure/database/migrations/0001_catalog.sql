-- Catálogo financiero sintético del simulador.
-- Los importes son centavos enteros; las cuentas de crédito son las únicas
-- que llevan límite. El PAN y el BIN son texto para conservar ceros iniciales.

CREATE TABLE issuers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE CHECK (trim(name) <> '')
);

CREATE TABLE bins (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    prefix TEXT NOT NULL UNIQUE
        CHECK (length(prefix) BETWEEN 1 AND 8 AND prefix NOT GLOB '*[^0-9]*'),
    issuer_id INTEGER NOT NULL REFERENCES issuers(id) ON DELETE RESTRICT
);

CREATE INDEX bins_issuer_id ON bins(issuer_id);

CREATE TABLE merchants (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE CHECK (trim(name) <> '')
);

CREATE TABLE terminals (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    terminal_id_41 TEXT NOT NULL UNIQUE
        CHECK (
            length(terminal_id_41) BETWEEN 8 AND 16
            AND terminal_id_41 NOT GLOB '*[^ -~]*'
        ),
    merchant_id INTEGER NOT NULL REFERENCES merchants(id) ON DELETE RESTRICT
);

CREATE INDEX terminals_merchant_id ON terminals(merchant_id);

CREATE TABLE accounts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    account_type TEXT NOT NULL
        CHECK (account_type IN ('SAVINGS', 'CHECKING', 'CREDIT')),
    currency TEXT NOT NULL CHECK (currency IN ('COP')),
    status TEXT NOT NULL CHECK (status IN ('ACTIVE', 'BLOCKED', 'CLOSED')),
    balance_cents INTEGER NOT NULL
        CHECK (balance_cents >= 0 AND typeof(balance_cents) = 'integer'),
    available_cents INTEGER NOT NULL
        CHECK (available_cents >= 0 AND typeof(available_cents) = 'integer'),
    credit_limit_cents INTEGER
        CHECK (
            credit_limit_cents IS NULL
            OR (credit_limit_cents >= 0 AND typeof(credit_limit_cents) = 'integer')
        ),
    CHECK (
        (account_type = 'CREDIT'
         AND credit_limit_cents IS NOT NULL
         AND available_cents <= credit_limit_cents)
        OR (account_type <> 'CREDIT'
            AND credit_limit_cents IS NULL
            AND available_cents <= balance_cents)
    )
);

CREATE TABLE cards (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    pan TEXT NOT NULL UNIQUE
        CHECK (length(pan) BETWEEN 12 AND 19 AND pan NOT GLOB '*[^0-9]*'),
    bin_id INTEGER NOT NULL REFERENCES bins(id) ON DELETE RESTRICT,
    account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE RESTRICT,
    status TEXT NOT NULL CHECK (status IN ('ACTIVE', 'BLOCKED', 'EXPIRED')),
    expiry_year INTEGER NOT NULL
        CHECK (expiry_year BETWEEN 2000 AND 2099 AND typeof(expiry_year) = 'integer'),
    expiry_month INTEGER NOT NULL
        CHECK (expiry_month BETWEEN 1 AND 12 AND typeof(expiry_month) = 'integer')
);

CREATE INDEX cards_bin_id ON cards(bin_id);
CREATE INDEX cards_account_id ON cards(account_id);

-- El PAN de una tarjeta debe empezar por el prefijo del BIN al que pertenece.
-- Se aplica tanto en inserción como en actualización de pan o bin_id.
CREATE TRIGGER cards_pan_starts_with_bin_prefix_insert
BEFORE INSERT ON cards
FOR EACH ROW
WHEN NEW.pan NOT GLOB (
    (SELECT prefix FROM bins WHERE id = NEW.bin_id) || '*'
)
BEGIN
    SELECT RAISE(ABORT, 'PAN must start with the prefix of its BIN');
END;

CREATE TRIGGER cards_pan_starts_with_bin_prefix_update
BEFORE UPDATE OF pan, bin_id ON cards
FOR EACH ROW
WHEN NEW.pan NOT GLOB (
    (SELECT prefix FROM bins WHERE id = NEW.bin_id) || '*'
)
BEGIN
    SELECT RAISE(ABORT, 'PAN must start with the prefix of its BIN');
END;
