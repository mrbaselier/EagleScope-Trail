-- AdvancedScan left the application: it is sold on the website. Its agreement scope columns go. The
-- agreements that used them were removed by the operator before this migration ran.
ALTER TABLE project_agreements DROP COLUMN advancedscan_scope;
ALTER TABLE agreement_drafts DROP COLUMN advancedscan;
