#!/bin/bash
# RAA container entrypoint (run by tini): the agents-only daemon and the gateway. SIGTERM/SIGINT
# stop both; if either exits, the other is stopped and the container exits. A gateway with peers may
# let its sessions go on after SIGTERM (drain_timeout); SIGINT, or a second SIGTERM, ends them at once.
#
# RAA_BACKEND selects the credential store: `local` (/data/fido2) or `pass` (your password store,
# cloned from RAA_PASS_GIT_URL into /data/password-store and kept in sync by passless). Unset, the
# daemon configuration decides (the shipped one is `local`). See README.md and docs/raa/.
#
# The gateway reads RAA_GATEWAY_CONFIG (the image's /etc/raa-gateway/config.toml, from gateway.toml)
# and RAA_GATEWAY_* variables, which win over the file. It is checked before anything starts.
#
# PASSLESS_ENCRYPTION_KEY is required except with `pass`: passkeys are encrypted with it on /data and
# in Vault. Of the programs started here only the daemon gets it, and only the gateway gets
# RAA_GATEWAY_HANDLE_KEY. This shell and tini keep both in /proc/<pid>/environ (docs/raa/security.md).
#
# Any arguments are run instead (e.g. `docker run ... passless-raa passless config check`).
set -euo pipefail

if [ $# -gt 0 ]; then
	exec "$@"
fi

umask 077

# From here on they are variables of this shell, which no program inherits.
daemon_keys=(PASSLESS_ENCRYPTION_KEY PASSLESS_ENCRYPTION_PREVIOUS_KEY)
gateway_keys=(RAA_GATEWAY_HANDLE_KEY RAA_GATEWAY_HANDLE_PREVIOUS_KEY)
export -n "${daemon_keys[@]}" "${gateway_keys[@]}"

log() { echo "raa-entrypoint: $*" >&2; }
die() {
	echo "raa-entrypoint: error: $*" >&2
	exit 1
}

# A readable, non-empty regular file (a mounted file or a Docker secret).
require_file() {
	local what=$1 path=$2
	[ -f "$path" ] || die "$what: $path does not exist (mount it or set the variable to its path)"
	[ -r "$path" ] || die "$what: $path is not readable by UID $(id -u)"
	[ -s "$path" ] || die "$what: $path is empty"
}

setup_ssh() {
	local key=${RAA_PASS_SSH_KEY_FILE:-/run/secrets/raa_pass_ssh_key}
	local known_hosts=${RAA_PASS_KNOWN_HOSTS_FILE:-/run/secrets/raa_pass_known_hosts}
	require_file "SSH deploy key (RAA_PASS_SSH_KEY_FILE)" "$key"
	require_file "SSH known_hosts (RAA_PASS_KNOWN_HOSTS_FILE)" "$known_hosts"
	# Copies with mode 0600: ssh refuses a key that others can read, and a secret's mode is the
	# host file's. GIT_SSH_COMMAND (image environment) points at these two paths.
	rm -rf /data/ssh
	install -d -m 0700 /data/ssh
	install -m 0600 "$key" /data/ssh/id
	install -m 0600 "$known_hosts" /data/ssh/known_hosts
	ssh-keygen -y -P '' -f /data/ssh/id >/dev/null 2>&1 \
		|| die "SSH deploy key: not a private key, or it has a passphrase (a deploy key must have none)"
	ssh-keygen -l -f /data/ssh/known_hosts >/dev/null 2>&1 \
		|| die "SSH known_hosts: no host key in it (one line per host key, as ssh-keyscan prints)"
}

# A fresh GNUPGHOME on every start, holding only the key given now (so a rotated or removed key
# is gone after a restart).
setup_gpg() {
	local key=${RAA_PASS_GPG_KEY_FILE:-/run/secrets/raa_pass_gpg_key}
	local passphrase=${RAA_PASS_GPG_PASSPHRASE_FILE:-}
	require_file "GPG key (RAA_PASS_GPG_KEY_FILE)" "$key"
	if [ -z "$passphrase" ] && [ -e /run/secrets/raa_pass_gpg_passphrase ]; then
		passphrase=/run/secrets/raa_pass_gpg_passphrase
	fi
	[ -z "$passphrase" ] || require_file "GPG passphrase (RAA_PASS_GPG_PASSPHRASE_FILE)" "$passphrase"

	gpgconf --kill gpg-agent >/dev/null 2>&1 || true
	rm -rf "$GNUPGHOME"
	install -d -m 0700 "$GNUPGHOME"
	# trust-model always: the keys here are the ones the operator mounted; without it gpg --batch
	# refuses to encrypt to a key nobody certified. pinentry-mode error: never prompt, fail.
	printf '%s\n' 'trust-model always' 'pinentry-mode error' >"$GNUPGHOME/gpg.conf"
	# A preset passphrase must outlive the default maximum cache time (2 hours).
	printf '%s\n' 'allow-preset-passphrase' 'default-cache-ttl 999999999' 'max-cache-ttl 999999999' \
		>"$GNUPGHOME/gpg-agent.conf"

	gpg --batch --quiet --import "$key" >/dev/null 2>&1 \
		|| die "GPG key: $key is not an OpenPGP key gpg can import"
	local secret
	secret=$(gpg --batch --with-colons --list-secret-keys 2>/dev/null | grep -cE '^(sec|ssb):' || true)
	[ "$secret" -gt 0 ] || die "GPG key: $key holds no secret key (export it with gpg --export-secret-subkeys)"
	log "GPG: imported $(gpg --batch --with-colons --list-keys 2>/dev/null | grep -c '^pub:') key(s) into $GNUPGHOME"

	if [ -n "$passphrase" ]; then
		gpgconf --launch gpg-agent || die "GPG: cannot start gpg-agent"
		local grip preset=0
		for grip in $(gpg --batch --with-colons --with-keygrip --list-secret-keys 2>/dev/null | awk -F: '$1 == "grp" { print $10 }'); do
			# The passphrase goes to gpg-agent on stdin: never in an argument or the environment.
			/usr/lib/gnupg/gpg-preset-passphrase --preset "$grip" <"$passphrase" \
				|| die "GPG: cannot preset the passphrase in gpg-agent"
			preset=$((preset + 1))
		done
		log "GPG: passphrase preset in gpg-agent for $preset key(s)"
	fi
}

# Clone on the first start, pull on later ones. pull.rebase=false with -X theirs (branch
# mergeOptions): when this clone and another one changed the same passkey file, the merge keeps
# the remote's version instead of stopping (docs/raa/security.md, "pass backend").
setup_store() {
	local url=$1 store=$2
	if [ ! -d "$store/.git" ]; then
		if [ -e "$store" ] && [ -n "$(ls -A "$store")" ]; then
			die "$store exists and is not a git clone: move it away"
		fi
		log "cloning the password store into $store"
		git clone --quiet -- "$url" "$store" || die "cannot clone RAA_PASS_GIT_URL $url (URL, deploy key access, known_hosts?)"
	fi

	local branch
	branch=$(git -C "$store" symbolic-ref --quiet --short HEAD) \
		|| die "$store: HEAD is not on a branch; repair the clone or remove $store to clone again"
	git -C "$store" config user.name "${RAA_PASS_GIT_USER_NAME:-passless RAA}"
	git -C "$store" config user.email "${RAA_PASS_GIT_USER_EMAIL:-passless-raa@localhost}"
	git -C "$store" config pull.rebase false
	git -C "$store" config "branch.$branch.mergeOptions" "-X theirs"
	git -C "$store" config remote.origin.url "$url"

	local gitdir
	gitdir=$(git -C "$store" rev-parse --absolute-git-dir)
	if [ -e "$gitdir/MERGE_HEAD" ] || [ -d "$gitdir/rebase-merge" ] || [ -d "$gitdir/rebase-apply" ]; then
		die "$store has an unfinished merge or rebase: resolve it (docker exec ... git -C $store status) or remove $store to clone again"
	fi
	if git -C "$store" rev-parse --verify --quiet HEAD >/dev/null; then
		git -C "$store" pull --quiet || die "cannot pull from RAA_PASS_GIT_URL $url (network, deploy key, known_hosts, or a conflict: see the output above)"
		local ahead
		ahead=$(git -C "$store" rev-list --count "@{upstream}..HEAD" 2>/dev/null || echo 0)
		if [ "$ahead" != 0 ]; then
			git -C "$store" push --quiet || log "warning: cannot push $ahead local commit(s); passless retries on its next write"
		fi
	fi
	log "password store at $(git -C "$store" log -1 --format='%h %cd' --date=iso 2>/dev/null || echo 'an empty repository')"
}

# The key must decrypt what the store's .gpg-id (the one that applies to the passkeys) encrypts
# to, and the passkeys already in the store.
check_store_key() {
	local store=$1 scope=$2 dir
	dir=$scope
	while [ ! -f "$dir/.gpg-id" ]; do
		[ "$dir" != "$store" ] || die "the password store has no .gpg-id for $scope: initialize it on your host (pass init, or the first passless start) and push"
		dir=$(dirname "$dir")
	done
	local -a recipients=()
	local r
	while IFS= read -r r; do
		r=${r%%#*}
		r=${r%"${r##*[![:space:]]}"}
		[ -z "$r" ] || recipients+=(--recipient "$r")
	done <"$dir/.gpg-id"
	[ ${#recipients[@]} -gt 0 ] || die "$dir/.gpg-id lists no recipient"

	local probe=raa-probe-$$ out
	out=$(printf '%s' "$probe" | gpg --batch --quiet --no-encrypt-to "${recipients[@]}" --encrypt 2>/dev/null \
		| gpg --batch --quiet --decrypt 2>/dev/null) || true
	[ "$out" = "$probe" ] || die "GPG: cannot encrypt to and decrypt for the recipients of $dir/.gpg-id ($(sed 's/#.*//' "$dir/.gpg-id" | xargs)): the key file lacks their public keys, holds no matching secret (sub)key, or needs a passphrase (RAA_PASS_GPG_PASSPHRASE_FILE)"

	local total=0 failed=0 first="" f
	while IFS= read -r -d '' f; do
		total=$((total + 1))
		if ! gpg --batch --quiet --decrypt "$f" >/dev/null 2>&1; then
			failed=$((failed + 1))
			[ -n "$first" ] || first=${f#"$store"/}
		fi
	done < <(find "$scope" -mindepth 2 -maxdepth 2 -type f -name '*.gpg' -print0 2>/dev/null)
	if [ "$total" -gt 0 ] && [ "$failed" = "$total" ]; then
		die "GPG: none of the $total passkeys under $scope can be decrypted with this key (e.g. $first): were they encrypted to another (sub)key? Re-encrypt them on the host (pass init -p ${scope#"$store"/} ...)"
	elif [ "$failed" -gt 0 ]; then
		log "warning: $failed of $total passkeys cannot be decrypted with this key (e.g. $first); they cannot be used"
	fi
	log "pass backend: $total passkeys under $scope, recipients from ${dir#"$store"/}/.gpg-id"
}

setup_pass() {
	local url=${RAA_PASS_GIT_URL:-}
	local store=/data/password-store
	local path=${PASSLESS_PASS_PATH:-fido2}
	[ -n "$url" ] || die "RAA_BACKEND=pass needs RAA_PASS_GIT_URL (the git URL of your password store)"
	case $path in
	/* | *..* | '') die "PASSLESS_PASS_PATH must be a relative path inside the store, not '$path'" ;;
	esac
	case $url in
	file://* | /*) ;; # a mounted repository: no SSH
	http://* | https://*) die "RAA_PASS_GIT_URL: use an SSH URL (git@host:path or ssh://...); HTTP credentials are not supported" ;;
	*) setup_ssh ;;
	esac
	setup_gpg
	setup_store "$url" "$store"
	check_store_key "$store" "$store/$path"
	export PASSLESS_BACKEND_TYPE=pass PASSLESS_PASS_STORE_PATH=$store PASSLESS_PASS_PATH=$path
}

# The daemon refuses a runtime directory, and files on /data, that others can access. In Kubernetes an
# emptyDir belongs to root (so XDG_RUNTIME_DIR is a directory in it, created here), and fsGroup opens
# the volume's files to the group.
[ -d "$XDG_RUNTIME_DIR" ] || mkdir -p "$XDG_RUNTIME_DIR" # 0700, by the umask
find /data -mindepth 1 -user "$(id -u)" -perm /077 ! -type l -exec chmod go= {} +

# Fail before the daemon starts on a missing or invalid gateway configuration.
(export "${gateway_keys[@]}" && exec raa-gateway serve --print-config) >/dev/null \
	|| die "invalid raa-gateway configuration (RAA_GATEWAY_CONFIG=${RAA_GATEWAY_CONFIG:-unset}, RAA_GATEWAY_* variables): see the message above"

mkdir -p /data/agent-audit /data/agent-state
case ${RAA_BACKEND:-} in
pass) setup_pass ;;
local)
	mkdir -p /data/fido2
	export PASSLESS_BACKEND_TYPE=local
	;;
'') mkdir -p /data/fido2 ;;
*) die "RAA_BACKEND must be 'local' or 'pass', not '$RAA_BACKEND'" ;;
esac

if [ "${RAA_BACKEND:-}" != pass ] && [ -z "${PASSLESS_ENCRYPTION_KEY:-}" ]; then
	die "PASSLESS_ENCRYPTION_KEY is not set: passkeys are stored encrypted with it. Create one with 'openssl rand -base64 32' and keep a copy: without it they are lost"
fi

# Compose sets it blank when .env does not, which the daemon refuses. Only for `pass`: elsewhere a
# blank key is a missing one, not a choice to store passkeys unencrypted.
if [ "${RAA_BACKEND:-}" = pass ] && [ -z "${PASSLESS_ENCRYPTION_KEY:-}" ]; then
	unset PASSLESS_ENCRYPTION_KEY
fi

(export "${daemon_keys[@]}" && exec passless --agents-only) &
daemon=$!
unset "${daemon_keys[@]}"

# The gateway needs the daemon from its first session on, so it only listens once the daemon answers. That
# takes long if it has many audit records to verify, or to delete because of a new limit.
trap 'kill -TERM "$daemon"; wait "$daemon"; exit 143' TERM INT
looks=0
until passless agent-admin profile list >/dev/null 2>&1; do
	kill -0 "$daemon" 2>/dev/null || die "the passless daemon did not start: see the messages above"
	looks=$((looks + 1))
	[ "$looks" != 100 ] || echo "raa: still waiting for the passless daemon, which may be reading its audit" >&2
	sleep 0.1
done

(export "${gateway_keys[@]}" && exec raa-gateway serve --passless /usr/local/bin/passless) &
gateway=$!
unset "${gateway_keys[@]}"

stopping=0
stop() {
	stopping=1
	kill "-$1" "$gateway" 2>/dev/null || true
}
trap 'stop TERM' TERM
trap 'stop INT' INT

status=0
wait -n "$daemon" "$gateway" || status=$?
if [ "$stopping" = 0 ]; then
	echo "raa-entrypoint: a service exited (status $status); stopping the container" >&2
	[ "$status" = 0 ] && status=1
else
	status=0
fi
# The gateway first, so its sessions end before the daemon goes. It may drain for minutes, but not
# without the daemon. A signal ends a `wait`, so this looks again.
while kill -0 "$gateway" 2>/dev/null; do
	if kill -0 "$daemon" 2>/dev/null; then
		wait -n "$daemon" "$gateway" 2>/dev/null || true
	else
		[ "$status" != 0 ] || log "the daemon exited; stopping the gateway at once"
		status=1
		stop INT
		wait "$gateway" 2>/dev/null || true
	fi
done
# The daemon ends the browsers that are left, and its last audit record is the stop.
kill -INT "$daemon" 2>/dev/null || true
wait "$daemon" 2>/dev/null || true
exit "$status"
