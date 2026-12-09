# syntax=docker/dockerfile:1
# Test relying party for contrib/raa/smoke.sh: the agent E2E harness RP (tests/agent-e2e) in a
# container. Build from the repository root:
#   docker build -f contrib/raa/smoke/rp.Dockerfile -t passless-raa-smoke-rp .
ARG NODE_IMAGE=node:24-bookworm-slim
FROM ${NODE_IMAGE}
WORKDIR /rp
COPY tests/agent-e2e/package.json tests/agent-e2e/package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts --no-audit --no-fund
COPY tests/agent-e2e/lib/rp-server.js lib/
COPY tests/agent-e2e/pages pages/
COPY contrib/raa/smoke/rp.js ./
EXPOSE 443
ENTRYPOINT ["node", "/rp/rp.js"]
