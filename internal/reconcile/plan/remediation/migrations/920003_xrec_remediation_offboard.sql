-- Offboarding a customer erases its remediation approvals and receipts.
GRANT DELETE ON xrec_remediation_authorizations, xrec_remediation_receipts TO trstctl_app;
