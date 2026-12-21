-- A signing link can offer QuickScan and AdvancedScan as well as verify tests.
ALTER TABLE agreement_drafts ADD COLUMN quickscan INTEGER NOT NULL DEFAULT 0;
ALTER TABLE agreement_drafts ADD COLUMN advancedscan INTEGER NOT NULL DEFAULT 0;
