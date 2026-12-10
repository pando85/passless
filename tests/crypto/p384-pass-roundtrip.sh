#!/usr/bin/env bash
# Real pass-backend P-384 test using a disposable classical OpenPGP key.
set -euo pipefail
umask 077
work=$(mktemp -d)
export GNUPGHOME="$work/gnupg"
mkdir -m 700 "$GNUPGHOME"
cleanup() {
  gpgconf --homedir "$GNUPGHOME" --kill all || true
  rm -rf "$work"
}
trap cleanup EXIT
touch "$GNUPGHOME/passless-p384-test"
gpg --batch --pinentry-mode loopback --passphrase '' --quick-generate-key \
  'Passless CI <p384-test@example.invalid>' rsa2048 encr 1d
fingerprint=$(gpg --batch --with-colons --list-secret-keys | awk -F: '$1 == "fpr" && !found { print $10; found=1 }')
test -n "$fingerprint"
export PASSLESS_P384_TEST_RECIPIENT="$fingerprint"
cargo test --locked -p passless-rs --lib p384_pass_backend_roundtrip -- --ignored --nocapture
cargo test --locked -p passless-rs --features experimental-ml-dsa --lib p384_pass_backend_roundtrip -- --ignored --nocapture
cargo test --locked -p passless-rs --bin passless real_gpg_crypto_audit -- --ignored --nocapture
