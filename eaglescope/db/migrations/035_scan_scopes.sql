-- Agreements can cover security scans as well as verify checks. Existing agreements cover neither.
ALTER TABLE project_agreements ADD COLUMN quickscan_scope INTEGER NOT NULL DEFAULT 0;
ALTER TABLE project_agreements ADD COLUMN advancedscan_scope INTEGER NOT NULL DEFAULT 0;
