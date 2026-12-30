-- Índices adicionales para consultas de autorización (v4, aditiva).
-- cards.pan se consulta por find_card_by_pan.
-- terminals.terminal_id_41 se consulta por find_terminal.
-- reservas vencidas se filtran por account_id + status='RESERVED' + expires_at.
CREATE INDEX IF NOT EXISTS idx_cards_pan ON cards(pan);
CREATE INDEX IF NOT EXISTS idx_terminals_terminal_id_41 ON terminals(terminal_id_41);
CREATE INDEX IF NOT EXISTS idx_reservations_expiry_reserved
    ON reservations(account_id, expires_at)
    WHERE status = 'RESERVED';
