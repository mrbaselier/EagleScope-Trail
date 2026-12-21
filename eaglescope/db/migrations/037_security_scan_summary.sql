-- The summary of a finished QuickScan, kept on the record so the history survives a removed report.
-- NULL means the summary was not recorded (scans before this change); it is filled from the report file.
ALTER TABLE security_scans ADD COLUMN open_ports INTEGER;
ALTER TABLE security_scans ADD COLUMN alerts_high INTEGER;
ALTER TABLE security_scans ADD COLUMN alerts_medium INTEGER;
ALTER TABLE security_scans ADD COLUMN alerts_low INTEGER;
ALTER TABLE security_scans ADD COLUMN alerts_info INTEGER;
