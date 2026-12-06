-- Migration 0012: Persist active verification status on Markov transition rules
-- Strictly additive & non-destructive; existing function_rules rows receive active = 1.

ALTER TABLE function_rules ADD COLUMN active INTEGER NOT NULL DEFAULT 1;

CREATE INDEX IF NOT EXISTS idx_function_rules_active
  ON function_rules(current_function, allowed_next_function, active);
