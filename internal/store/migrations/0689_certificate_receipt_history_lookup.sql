-- Each completion receipt also names what a later question looks up, so that the
-- question does not read the tenant's history again: a digest of the issuance key
-- ("did this command already sign?") and the public fingerprint of the issuance
-- evidence ("which authority issued this leaf?"). NULL means not filled: a receipt
-- written before these columns, by an older binary or restored from an older
-- snapshot. '' means filled, and the event carries none.
ALTER TABLE certificate_metadata_receipts
    ADD COLUMN issuance_key_digest text,
    ADD COLUMN evidence_fingerprint text;
