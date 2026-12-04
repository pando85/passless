# RFC 9980 interoperability spike (PL-01)

Tracks [Passless #657](https://github.com/pando85/passless/pull/657). This is an evidence-producing test, not an enabled PQ storage policy. The upstream GnuPG package is installed in a dedicated CI runner; production dependencies are unchanged.

Run `bash tests/crypto/rfc9980-interop.sh` with a GnuPG build supporting `--allow-9980`, pass, Python 3, curl, and the normal Rust build dependencies. It creates a disposable GNUPGHOME and imports the public RFC 9980 Appendix A.2 test key (never use it for real data). It checks the imported ML-KEM-768+X25519 subkey, runs a pass CLI round trip, and exercises the real Passless credential writer, emitted recipient packet algorithm 35, and both configured decryption paths. Failures are diagnostic evidence, not proof of compatibility; do not make a failing test pass by falling back to LibrePGP Kyber or classical encryption.

The upstream GnuPG 2.5.23+ release notes describe RFC 9980 processing, not a guarantee of standards-compliant key generation. Remaining PL-01 work includes key generation/export and independent implementation checks, v6 coverage, mixed recipients, PIN storage, re-encryption, external clients, and explicit version evidence. Never claim PQ storage support based on a version string alone.

References: [RFC 9980](https://www.rfc-editor.org/rfc/rfc9980.html), [GnuPG release notes](https://dev.gnupg.org/T8425.html), [upstream package installation](https://www.gnupg.org/blog/20250827-new-repository.html).
