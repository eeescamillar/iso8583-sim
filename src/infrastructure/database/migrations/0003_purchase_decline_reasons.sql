-- Razón tipada durable de autorizaciones de compra (v3, aditiva).
-- El P-39 no identifica de forma única la razón: 58 comparten
-- TerminalNotFound/MerchantMismatch y 57 comparten
-- AccountTypeMismatch/CardOrAccountBlocked. Esta columna conserva la razón
-- original para replays idempotentes sin reconstruirla desde el código ISO.
-- NULL significa aprobación o decisión anterior a esta migración.

ALTER TABLE purchase_authorizations ADD COLUMN decline_reason_id TEXT
    CHECK (
        decline_reason_id IS NULL
        OR decline_reason_id IN (
            'terminal_not_found',
            'merchant_mismatch',
            'pan_not_found',
            'card_expired',
            'card_or_account_blocked',
            'account_type_mismatch',
            'insufficient_funds'
        )
    );
