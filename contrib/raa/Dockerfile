# syntax=docker/dockerfile:1
#
# Remote Agent Authentication (RAA) proof of concept: `passless --agents-only`, `raa-gateway`,
# Playwright's Chromium and a pinned `@playwright/mcp` in one image, with the `local` or the `pass`
# (password store over git) backend. See README.md.
#
# Build from the repository root:
#   docker build -f contrib/raa/Dockerfile -t passless-raa .

ARG RUST_IMAGE=rust:1-bookworm
ARG NODE_IMAGE=node:24-bookworm-slim

# --- Rust: passless (with agent support), sign-proxy and raa-gateway --------------------------
FROM ${RUST_IMAGE} AS build
RUN apt-get update \
    && apt-get install -y --no-install-recommends libudev-dev pkg-config \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked \
        -p passless-rs --features passless-rs/agent --bin passless --bin sign-proxy \
        -p raa-gateway --bin raa-gateway \
    && mkdir -p /out \
    && cp target/release/passless target/release/sign-proxy target/release/raa-gateway /out/

# --- Node: the pinned @playwright/mcp ---------------------------------------------------------
FROM ${NODE_IMAGE} AS node-deps
WORKDIR /opt/raa
COPY contrib/raa/package.json contrib/raa/package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts --no-audit --no-fund

# --- Runtime ----------------------------------------------------------------------------------
FROM ${NODE_IMAGE}

ENV PLAYWRIGHT_BROWSERS_PATH=/opt/ms-playwright
COPY --from=node-deps /opt/raa/node_modules /opt/raa/node_modules

# Playwright's Chromium (Chrome for Testing) and its system libraries, not chrome-headless-shell
# (it loads no extensions). gpg, gpg-agent, git and ssh serve the `pass` backend (RAA_BACKEND=pass).
# Then npm, npx and corepack go: the only `npx` left is the shim, which runs the preinstalled
# @playwright/mcp and nothing else.
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates libudev1 tini \
        gpg gpg-agent git openssh-client \
    && node /opt/raa/node_modules/playwright/cli.js install --with-deps --no-shell chromium \
    && ln -s "$(ls -d /opt/ms-playwright/chromium-*/chrome-linux*/chrome)" /usr/local/bin/chromium \
    && rm -rf /var/lib/apt/lists/* /root/.npm /tmp/* \
    && rm -rf /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/corepack \
        /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack \
    && chromium --version \
    && install -d -m 0755 /etc/passless

COPY --from=build /out/passless /out/sign-proxy /out/raa-gateway /usr/local/bin/
COPY --chmod=0755 contrib/raa/npx /usr/local/bin/npx
COPY --chmod=0755 contrib/raa/entrypoint.sh /usr/local/bin/raa-entrypoint
COPY --chmod=0644 contrib/raa/config.toml /etc/passless/

# The node image's `node` user (UID 1000) is removed so the unprivileged user has a fixed, unused
# UID. XDG_RUNTIME_DIR holds the daemon's sockets and the browser runtime root.
RUN userdel -r node \
    && useradd --uid 10001 --user-group --home-dir /data --no-create-home --shell /usr/sbin/nologin passless \
    && install -d -o passless -g passless -m 0700 /data /run/passless

ENV PASSLESS_CONFIG=/etc/passless/config.toml \
    XDG_RUNTIME_DIR=/run/passless \
    XDG_STATE_HOME=/data/state \
    HOME=/data \
    RAA_GATEWAY_TOKENS=/data/tokens.toml \
    RAA_GATEWAY_LISTEN=0.0.0.0:8080 \
    RAA_GATEWAY_AUDIT_LOG=/data/gateway-audit.jsonl \
    GNUPGHOME=/data/gnupg \
    GIT_TERMINAL_PROMPT=0 \
    GIT_SSH_COMMAND="ssh -F /dev/null -i /data/ssh/id -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile=/data/ssh/known_hosts -o GlobalKnownHostsFile=/dev/null -o ConnectTimeout=10"

USER passless
WORKDIR /data
VOLUME ["/data"]
EXPOSE 8080
ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/raa-entrypoint"]
