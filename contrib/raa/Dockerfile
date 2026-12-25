# syntax=docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183
#
# Remote Agent Authentication (RAA): `passless --agents-only`, `raa-gateway`, Playwright's Chromium
# and the pinned browser MCP servers (`@playwright/mcp`, `chrome-devtools-mcp`) in one image, with
# the `local` or the `pass` (password store over git) backend. See README.md and docs/raa/.
#
# Build from the repository root:
#   docker build -f contrib/raa/Dockerfile -t passless-raa .
#
# Base images and the Node packages (package.json, package-lock.json) are kept up to date by
# Renovate. The Chromium revision is the one the locked `playwright-core` (a dependency of
# `@playwright/mcp`) pins: bumping `@playwright/mcp` updates the browser too.

ARG RUST_IMAGE=rust:1-bookworm@sha256:348bbd81d9ca743b08e1093f830fb4c0460cedbf34e99689bb8f68872a33efd8
ARG NODE_IMAGE=node:26-bookworm-slim@sha256:7aca44a7e957ff8170d0ea1fcfdc4c5828cd31927abd829007d4e5b668ad207e
# The Debian release of NODE_IMAGE: the runtime takes only the `node` binary from NODE_IMAGE.
ARG RUNTIME_IMAGE=debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e

# --- Rust: passless (with agent support), sign-proxy, raa-gateway and raa-browser --------------
FROM ${RUST_IMAGE} AS build
RUN apt-get update \
    && apt-get install -y --no-install-recommends libudev-dev pkg-config \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . .
# The release profile strips symbols already.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked \
        -p passless-rs --features passless-rs/agent --bin passless --bin sign-proxy \
        -p raa-gateway --bin raa-gateway \
        -p raa-browser --bin raa-browser \
    && mkdir -p /out \
    && cp target/release/passless target/release/sign-proxy target/release/raa-gateway \
        target/release/raa-browser /out/

# --- Node: the pinned MCP servers -------------------------------------------------------------
FROM ${NODE_IMAGE} AS node-deps
WORKDIR /opt/raa
COPY contrib/raa/package.json contrib/raa/package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts --no-audit --no-fund

# --- Chromium: Playwright's build for the locked playwright-core, without system packages -----
# Chrome for Testing, not chrome-headless-shell: the shell loads no extensions.
# Only the en-US UI locale is kept (Chromium falls back to it); page languages (navigator.language,
# Accept-Language) do not depend on these files.
FROM node-deps AS chromium
ENV PLAYWRIGHT_BROWSERS_PATH=/opt/ms-playwright
RUN node node_modules/playwright/cli.js install --no-shell chromium \
    && find /opt/ms-playwright/chromium-*/chrome-linux*/locales -type f ! -name en-US.pak -delete \
    && rm -rf /opt/ms-playwright/.links /tmp/*

# --- Runtime ----------------------------------------------------------------------------------
# Debian with the `node` binary of NODE_IMAGE, and no npm, npx, corepack or yarn: the only `npx`
# is the shim, which runs the preinstalled MCP servers and nothing else.
FROM ${RUNTIME_IMAGE}

# Chromium's shared libraries (what `ldd` reports for chrome and its bundled libraries; the check
# below fails the build when one is missing) and one font family, instead of Playwright's
# `--with-deps`, which also installs Xvfb, Mesa with LLVM and CJK fonts. Headless Chromium renders
# with its bundled SwiftShader. Pages in scripts without a font here (CJK, emoji) still work, and
# their text is in snapshots, but screenshots show boxes for it: add fonts in a derived image if
# you need them. gpg, gpg-agent, git and ssh serve the `pass` backend (RAA_BACKEND=pass).
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates libudev1 tini \
        gpg gpg-agent git openssh-client \
        fonts-liberation \
        libasound2 libatomic1 libatk-bridge2.0-0 libatk1.0-0 libatspi2.0-0 libcairo2 libcups2 libdbus-1-3 \
        libexpat1 libgbm1 libglib2.0-0 libnspr4 libnss3 libpango-1.0-0 libx11-6 libxcb1 \
        libxcomposite1 libxdamage1 libxext6 libxfixes3 libxkbcommon0 libxrandr2 \
    && rm -rf /var/lib/apt/lists/* /var/cache/debconf/*-old /var/log/apt /var/log/dpkg.log \
    && useradd --uid 10001 --user-group --home-dir /data --no-create-home --shell /usr/sbin/nologin passless \
    && install -d -o passless -g passless -m 0700 /data /run/passless \
    && install -d -m 0755 /etc/passless /etc/raa-gateway

ENV PLAYWRIGHT_BROWSERS_PATH=/opt/ms-playwright \
    CHROME_DEVTOOLS_MCP_NO_UPDATE_CHECKS=1 \
    CHROME_DEVTOOLS_MCP_NO_USAGE_STATISTICS=1
COPY --from=chromium /opt/ms-playwright /opt/ms-playwright
COPY --from=node-deps /usr/local/bin/node /usr/local/bin/node
COPY --from=node-deps /opt/raa/node_modules /opt/raa/node_modules

RUN ln -s "$(ls -d /opt/ms-playwright/chromium-*/chrome-linux*/chrome)" /usr/local/bin/chromium \
    && install -d -m 0755 /etc/opt/chrome_for_testing/policies/managed /etc/chromium/policies/managed \
    && missing=$(for f in /usr/local/bin/node /opt/ms-playwright/chromium-*/chrome-linux*/chrome \
            /opt/ms-playwright/chromium-*/chrome-linux*/chrome_crashpad_handler \
            /opt/ms-playwright/chromium-*/chrome-linux*/*.so*; do ldd "$f"; done | grep 'not found' | sort -u) \
    && if [ -n "$missing" ]; then echo "missing shared libraries:" >&2; echo "$missing" >&2; exit 1; fi \
    && node --version \
    && chromium --version

COPY --chmod=0755 contrib/raa/npx /usr/local/bin/npx
COPY --chmod=0755 contrib/raa/entrypoint.sh /usr/local/bin/raa-entrypoint
COPY --chmod=0644 contrib/raa/config.toml /etc/passless/
COPY --chmod=0644 contrib/raa/gateway.toml /etc/raa-gateway/config.toml
# Managed Chromium policy: the agent's browser cannot open its own DevTools endpoint on loopback,
# local files, chrome:// or devtools:// pages, or download (docs/raa/security.md). Chrome for
# Testing reads /etc/opt/chrome_for_testing. /etc/chromium is for a plain Chromium, which Playwright
# shipped for arm64 before. Root-owned; the directories are created above (COPY would make them 0700,
# and Chromium would skip them).
COPY --chmod=0644 contrib/raa/chromium-policy.json /etc/opt/chrome_for_testing/policies/managed/passless-raa.json
COPY --chmod=0644 contrib/raa/chromium-policy.json /etc/chromium/policies/managed/passless-raa.json
# raa-browser runs in the containers of browser slots, which are in development (docs/raa/slots.md).
COPY --from=build /out/passless /out/sign-proxy /out/raa-gateway /out/raa-browser /usr/local/bin/

# XDG_RUNTIME_DIR holds the daemon's sockets and the browser runtime root. The gateway's settings
# are in RAA_GATEWAY_CONFIG (gateway.toml), except the token file: `raa-gateway token` reads only
# RAA_GATEWAY_TOKENS, so the server takes it from there too.
ENV PASSLESS_CONFIG=/etc/passless/config.toml \
    XDG_RUNTIME_DIR=/run/passless \
    XDG_STATE_HOME=/data/state \
    HOME=/data \
    RAA_GATEWAY_CONFIG=/etc/raa-gateway/config.toml \
    RAA_GATEWAY_TOKENS=/data/tokens.toml \
    GNUPGHOME=/data/gnupg \
    GIT_TERMINAL_PROMPT=0 \
    GIT_SSH_COMMAND="ssh -F /dev/null -i /data/ssh/id -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile=/data/ssh/known_hosts -o GlobalKnownHostsFile=/dev/null -o ConnectTimeout=10"

USER passless
WORKDIR /data
VOLUME ["/data"]
EXPOSE 8080
ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/raa-entrypoint"]

# Last, so that a new version or revision does not invalidate the layers above. The release
# workflow sets both (and adds `created`).
ARG VERSION=dev
ARG REVISION=unknown
LABEL org.opencontainers.image.title="passless-raa" \
      org.opencontainers.image.description="Remote Agent Authentication: passkeys for remote AI agents through an authenticated MCP gateway (passless, raa-gateway, Chromium)" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.source="https://github.com/pando85/passless" \
      org.opencontainers.image.url="https://github.com/pando85/passless/tree/master/contrib/raa" \
      org.opencontainers.image.documentation="https://github.com/pando85/passless/blob/master/docs/raa/README.md" \
      org.opencontainers.image.licenses="GPL-3.0" \
      org.opencontainers.image.vendor="passless"
