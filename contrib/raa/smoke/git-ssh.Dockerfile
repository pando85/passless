# syntax=docker/dockerfile:1
# Git remote for contrib/raa/smoke-pass.sh: an SSH server whose only account, `git`, runs
# git-shell. At start it copies the bare repository mounted at /seed to /srv/store.git, and takes
# its host key from /keys/host_ed25519 and the one authorized key from /keys/authorized_keys.
# No build context:
#   docker build -t passless-raa-smoke-git - < contrib/raa/smoke/git-ssh.Dockerfile
FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends git openssh-server \
    && rm -rf /var/lib/apt/lists/* /etc/ssh/ssh_host_* \
    && useradd --create-home --shell /usr/bin/git-shell git \
    && mkdir -p /run/sshd /srv \
    && printf '%s\n' 'PasswordAuthentication no' 'KbdInteractiveAuthentication no' \
        'PermitRootLogin no' 'AllowUsers git' 'HostKey /etc/ssh/host_ed25519' \
        >/etc/ssh/sshd_config.d/smoke.conf
COPY --chmod=0755 <<'SH' /usr/local/bin/git-ssh-start
#!/bin/sh
set -eu
install -m 0600 /keys/host_ed25519 /etc/ssh/host_ed25519
install -d -o git -g git -m 0700 /home/git/.ssh
install -o git -g git -m 0600 /keys/authorized_keys /home/git/.ssh/authorized_keys
cp -a /seed /srv/store.git
chown -R git:git /srv/store.git
exec /usr/sbin/sshd -D -e
SH
EXPOSE 22
ENTRYPOINT ["/usr/local/bin/git-ssh-start"]
