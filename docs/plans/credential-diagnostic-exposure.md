# Credential diagnostic exposure review (PL-04)

First slice of [the migration plan](https://github.com/pando85/passless/pull/657). Human authenticator callbacks and pass/local storage debug messages previously logged full credential IDs, RP IDs, and paths containing both. Those routine messages now preserve the operation, outcome, counts and (for registration) algorithm ID, not the credential identifier or RP.

This is not a complete exposure audit. Structured agent audit records are intentional and unchanged. Explicit local management output, Git history/paths and error propagation are not covered by this change. Follow-up review must inspect CTAP and agent transport/debug traces, browser CDP messages, external dependencies and error paths (including GnuPG stderr), and add captured-log regression tests for success and failure. Do not claim that public keys are confidential or that redaction mitigates a cryptographic break; it reduces avoidable exposure.
