#!/usr/bin/env bash
# RFC 9980 capability probe: public test vectors only; no production key material.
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
touch "$GNUPGHOME/passless-rfc9980-test"
printf '%s\n' allow-9980 > "$GNUPGHOME/gpg.conf"
gpg --version
gpg --dump-options | grep -Fx -- --allow-9980
# Extract the second published private-key vector (Appendix A.2, v4) from
# the immutable RFC HTML. Import must yield the known subkey fingerprint.
curl --fail --silent --show-error --location \
  https://www.rfc-editor.org/rfc/rfc9980.html -o "$work/rfc.html"
python3 - "$work/rfc.html" "$work" <<'PY'
from html.parser import HTMLParser
from pathlib import Path
import re
import sys

class PreText(HTMLParser):
    def __init__(self):
        super().__init__()
        self.in_pre = False
        self.parts = []
    def handle_starttag(self, tag, attrs):
        if tag == "pre":
            self.in_pre = True
    def handle_endtag(self, tag):
        if tag == "pre":
            self.in_pre = False
            self.parts.append("\n")
    def handle_data(self, data):
        if self.in_pre:
            self.parts.append(data)

parser = PreText()
parser.feed(Path(sys.argv[1]).read_text())
blocks = re.findall(
    r"-----BEGIN PGP (?:PRIVATE KEY) BLOCK-----.*?-----END PGP (?:PRIVATE KEY) BLOCK-----",
    "".join(parser.parts), flags=re.S,
)
assert len(blocks) >= 2, "RFC test vectors not found"
def write_armor(name, block):
    (Path(sys.argv[2]) / name).write_text(
        "\n".join(line.strip() for line in block.splitlines()) + "\n"
    )

write_armor("key.asc", blocks[1])
messages = re.findall(
    r"-----BEGIN PGP MESSAGE-----.*?-----END PGP MESSAGE-----",
    "".join(parser.parts), flags=re.S,
)
assert len(messages) >= 3, "RFC encrypted message vectors not found"
write_armor("rfc-seipdv1.asc", messages[1])
write_armor("rfc-seipdv2.asc", messages[2])
PY
primary=342E5DB2DE345215CB2C944F7102FFED3B9CF12D
subkey=E51DBFEA51936988B5428FFFA4F95F985ED61A51
gpg --batch --import "$work/key.asc"
gpg --batch --with-colons --with-keygrip --list-secret-keys "$primary" > "$work/keys"
cat "$work/keys"
gpg-connect-agent 'KEYINFO --list' /bye
grep -F "$subkey" "$work/keys"
awk -F: '$1 == "ssb" && $4 == 35 { found=1 } END { exit !found }' "$work/keys"
# The vector is public; ownertrust is safe only in this disposable keyring.
printf '%s:6:\n' "$primary" | gpg --batch --import-ownertrust
export PASSLESS_RFC9980_TEST_RECIPIENT="$subkey!"
export PASSWORD_STORE_DIR="$work/password-store"
mkdir "$PASSWORD_STORE_DIR"
printf 'synthetic interoperability fixture\n' > "$work/expected"
status=0
# Keep each diagnostic independent: a failed decrypt must not hide the
# packet inspection or the results from the remaining integrations.
for vector in "$work/rfc-seipdv1.asc" "$work/rfc-seipdv2.asc"; do
  echo "RFC decrypt: $(basename "$vector")"
  if ! gpg --batch --output "$vector.out" --decrypt "$vector"; then
    echo "::error::RFC encrypted-message vector failed"
    status=1
  fi
done
echo "Direct GnuPG round trip"
if gpg --batch --recipient "$PASSLESS_RFC9980_TEST_RECIPIENT" \
    --output "$work/direct.gpg" --encrypt "$work/expected"; then
  gpg --batch --list-only --list-packets "$work/direct.gpg" || status=1
  if ! gpg --batch --output "$work/direct.out" --decrypt "$work/direct.gpg" ||
      ! cmp "$work/expected" "$work/direct.out"; then
    echo "::error::Direct GnuPG round trip failed"
    status=1
  fi
else
  echo "::error::Direct GnuPG encryption failed"
  status=1
fi
echo "pass CLI round trip"
if pass init "$PASSLESS_RFC9980_TEST_RECIPIENT" &&
    pass insert -m -f sample < "$work/expected"; then
  gpg --batch --list-only --list-packets "$PASSWORD_STORE_DIR/sample.gpg" || status=1
  if ! pass show sample > "$work/pass-output" ||
      ! cmp "$work/expected" "$work/pass-output"; then
    echo "::error::pass CLI round trip failed"
    status=1
  fi
else
  echo "::error::pass CLI encryption failed"
  status=1
fi
export PASSLESS_RFC9980_TEST_FIXTURES="$work"
echo "Passless published vector decryption"
if ! cargo test -p passless-rs --lib rfc9980_pass_backend_published_vectors -- --ignored --nocapture; then
  echo "::error::Passless published vector decryption failed"
  status=1
fi
echo "Passless backend round trip"
if ! cargo test -p passless-rs --lib rfc9980_pass_backend_roundtrip -- --ignored --nocapture; then
  echo "::error::Passless backend round trip failed"
  status=1
fi
exit "$status"
