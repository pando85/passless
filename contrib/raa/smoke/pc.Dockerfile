# syntax=docker/dockerfile:1
# A user's computer for contrib/raa/smoke-sync.sh, without a desktop and without a device: passless with
# the sync, and what stands in for the user, their browser and the kernel (pc.py, uhid.c). Its Chromium
# is the one of the RAA image. Build from the repository root:
#   docker build -f contrib/raa/smoke/pc.Dockerfile --build-arg RAA_IMAGE=passless-raa:smoke .
ARG RAA_IMAGE=passless-raa:smoke
ARG RUST_IMAGE=rust:1-bookworm
FROM ${RUST_IMAGE} AS build
RUN apt-get update && apt-get install -y --no-install-recommends libudev-dev pkg-config
WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked -p passless-rs --features passless-rs/agent,passless-rs/sync --bin passless \
    && install -D target/release/passless /out/passless \
    && cc -shared -fPIC -O2 -Wall -o /out/uhid.so contrib/raa/smoke/uhid.c

FROM ${RAA_IMAGE}
USER root
RUN apt-get update \
    && apt-get install -y --no-install-recommends dbus pass pinentry-curses procps python3-dbus python3-fido2 python3-gi \
    && rm -rf /var/lib/apt/lists/* \
    && install -d -o passless -g passless -m 0700 /run/pc \
    # The policy for the agents' browser closes 127.0.0.1, where a login ends.
    && rm -r /etc/opt/chrome_for_testing /etc/chromium
COPY --from=build /out/passless /usr/local/bin/passless
COPY --from=build /out/uhid.so /usr/local/lib/
COPY --chmod=0755 contrib/raa/smoke/pc.py /usr/local/bin/pc
# The user sits at an unlocked desktop.
COPY --chmod=0755 <<'SH' /usr/local/bin/loginctl
#!/bin/sh
[ "$1" = show-user ] && echo 1 || printf 'Type=wayland\nActive=yes\nLockedHint=no\n'
SH
# How passless opens a page: systemd-run --user ... -- xdg-open URL
COPY --chmod=0755 <<'SH' /usr/local/bin/systemd-run
#!/bin/sh
while [ "$1" != xdg-open ]; do shift || exit 1; done
printf '{"page": "%s"}\n' "$2" >>/run/pc/desktop.log
SH
USER passless
ENV DBUS_SESSION_BUS_ADDRESS=unix:path=/run/pc/bus XDG_RUNTIME_DIR=/run/pc PASSLESS_INTERACTION_MODE=automatic
ENTRYPOINT ["/usr/bin/tini", "--", "pc", "serve"]
