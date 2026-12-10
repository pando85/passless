#!/bin/bash
# Throwaway keys and password store for contrib/raa/smoke-pass.sh, made in the RAA image (it has
# gpg, ssh-keygen and git) as its user, under /work:
#
#   keys/gpg-passkeys.asc    the passkeys' encryption subkey only (gpg --export-secret-subkeys)
#   keys/gpg-passphrase      its passphrase
#   keys/gpg-other.asc       an unrelated key (no passphrase): must be refused
#   keys/deploy              SSH deploy key (no passphrase); keys/authorized_keys its public half
#   keys/host_ed25519        the git server's host key; keys/known_hosts pins it for git.test
#   keys/known_hosts-wrong   pins another key for git.test: must be refused
#   seed.git                 the store: .gpg-id (the "other passwords" subkey), one password
#                            encrypted to it, fido2/.gpg-id (the passkeys subkey)
#
# Everything is left world-readable (and /work writable) so that the host user can read and delete
# it; the entrypoint copies what it keeps with mode 0600. Do not do that with real keys.
set -euo pipefail

umask 077
keys=/work/keys
mkdir -p "$keys"
export GNUPGHOME=/work/host-gnupg
mkdir -p "$GNUPGHOME"
echo 'trust-model always' >"$GNUPGHOME/gpg.conf"

passphrase=smoke-$RANDOM-$RANDOM
printf '%s\n' "$passphrase" >"$keys/gpg-passphrase"
gpg_host() { gpg --batch --quiet --pinentry-mode loopback --passphrase-file "$keys/gpg-passphrase" "$@"; }

gpg_host --quick-gen-key 'RAA Smoke <smoke@example.invalid>' ed25519 cert never
primary=$(gpg --batch --with-colons --list-keys smoke@example.invalid | awk -F: '$1 == "fpr" { print $10; exit }')
gpg_host --quick-add-key "$primary" cv25519 encr never
gpg_host --quick-add-key "$primary" cv25519 encr never
mapfile -t subkeys < <(gpg --batch --with-colons --list-keys "$primary" | awk -F: '$1 == "sub" { getline; print $10 }')
other_sub=${subkeys[0]}
passkeys_sub=${subkeys[1]}
gpg_host --armor --export-secret-subkeys "$passkeys_sub!" >"$keys/gpg-passkeys.asc"

GNUPGHOME=/work/other-gnupg
mkdir -p "$GNUPGHOME"
gpg --batch --quiet --pinentry-mode loopback --passphrase '' \
	--quick-gen-key 'Someone Else <else@example.invalid>' default default never
gpg --batch --armor --export-secret-keys else@example.invalid >"$keys/gpg-other.asc"
GNUPGHOME=/work/host-gnupg

ssh-keygen -q -t ed25519 -N '' -C raa-deploy -f "$keys/deploy"
cp "$keys/deploy.pub" "$keys/authorized_keys"
ssh-keygen -q -t ed25519 -N '' -C git.test -f "$keys/host_ed25519"
echo "git.test $(cut -d' ' -f1,2 "$keys/host_ed25519.pub")" >"$keys/known_hosts"
ssh-keygen -q -t ed25519 -N '' -f /work/wrong_host
echo "git.test $(cut -d' ' -f1,2 /work/wrong_host.pub)" >"$keys/known_hosts-wrong"

store=/work/seed-store
git init -q -b main "$store"
echo "$other_sub!" >"$store/.gpg-id"
mkdir -p "$store/email" "$store/fido2"
echo "$passkeys_sub!" >"$store/fido2/.gpg-id"
echo 'not for the agent' | gpg --batch --quiet --recipient "$other_sub!" \
	--output "$store/email/example.com.gpg" --encrypt
git -C "$store" add .
git -C "$store" -c user.name='RAA Smoke' -c user.email=smoke@example.invalid commit -q -m 'Initialize the store'
git clone -q --bare "$store" /work/seed.git

gpgconf --kill all
chmod -R a+rwX /work/*
echo "fixtures: passkeys subkey ${passkeys_sub:0:16}..., other passwords subkey ${other_sub:0:16}..."
