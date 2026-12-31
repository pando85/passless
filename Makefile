CARGO_TARGET_DIR ?= target
CARGO_TARGET ?= x86_64-unknown-linux-gnu
PKG_BASE_NAME ?= passless-${CARGO_TARGET}
PROJECT_VERSION := $(shell sed -n 's/^version = "\(.*\)"/\1/p' ./Cargo.toml | head -n1)
AGENT_FUZZ_SMOKE_SECS ?= 10

.DEFAULT: help
.PHONY: help
help:	## Show this help menu.
	@echo "Usage: make [TARGET ...]"
	@echo ""
	@grep -Eh "#[#]" $(MAKEFILE_LIST) | sed -e 's/\\$$//' | awk 'BEGIN {FS = "[:=].*?#[#] "}; {printf "\033[36m%-20s\033[0m %s\n", $$1, $$2}'
	@echo ""

.PHONY: build
build:	## compile passless
build:
	cargo build --release

# Pre-commit targets
.PHONY: pre-commit-install
pre-commit-install: ## install pre-commit hooks
	pre-commit install
	pre-commit install --hook-type commit-msg

.PHONY: pre-commit
pre-commit: ## run pre-commit on all files
	pre-commit run --all-files

# Rust formatting and linting targets
.PHONY: fmt
fmt: ## format Rust code using cargo fmt
	cargo fmt

.PHONY: fmt-check
fmt-check: ## check Rust code formatting
	cargo fmt -- --check

.PHONY: clippy
clippy: ## run clippy linter on Rust code
	cargo clippy --all-targets --all-features -- -D warnings

.PHONY: clippy-fix
clippy-fix: ## run clippy with automatic fixes
	cargo clippy --all-targets --all-features --fix --allow-dirty -- -D warnings

.PHONY: lint
lint: fmt-check clippy ## run all linting checks (fmt + clippy)

.PHONY: lint-fix
lint-fix: fmt clippy-fix ## run all linting with automatic fixes

.PHONY: test
test:	## run tests
test: lint
	cargo test --all-features

.PHONY: test-e2e
test-e2e:	## run E2E tests (automatically manages authenticator)
	cargo test --all-features -- --test-threads=1 --ignored

.PHONY: test-e2e-local
test-e2e-local:	## run E2E tests for local backend only
	cargo test --all-features --test e2e_webauthn test_local_ -- --test-threads=1 --ignored

.PHONY: test-e2e-pass
test-e2e-pass:	## run E2E tests for password-store backend only
	cargo test --all-features --test e2e_webauthn test_pass_ -- --test-threads=1 --ignored
.PHONY: test-e2e-tpm
test-e2e-tpm:	## run E2E tests for TPM backend only (requires swtpm)
	cargo test --all-features --test e2e_webauthn test_tpm_ -- --test-threads=1 --ignored

.PHONY: test-agent-validation
test-agent-validation:	## run deterministic agent validation (no privileged or live browser changes)
	tools/agent-validation/test-deterministic.sh

.PHONY: test-agent-e2e
test-agent-e2e:	## run the CI subset of the real-browser agent E2E scenarios (hermetic; Chromium, dbus, /dev/uhid)
	tests/agent-e2e/run.sh

.PHONY: test-agent-e2e-pipe
test-agent-e2e-pipe:	## run a selection of the agent E2E scenarios in pipe mode, most with an MCP server on the CDP relay
	AGENT_E2E_EXPOSE=pipe tests/agent-e2e/run.sh 09 34 43 53 70 81 91

.PHONY: test-agent-e2e-full
test-agent-e2e-full:	## run the full agent E2E matrix (all scenarios, all browsers, headed and headless)
	AGENT_E2E_MATRIX=full tests/agent-e2e/run.sh

.PHONY: test-agent-fuzz-smoke
test-agent-fuzz-smoke:	## run bounded agent protocol fuzz smoke tests (requires cargo-fuzz + nightly)
	cargo +nightly fuzz run agent_protocol_decode -- -max_total_time=$(AGENT_FUZZ_SMOKE_SECS) -max_len=20000
	cargo +nightly fuzz run agent_request_validation -- -max_total_time=$(AGENT_FUZZ_SMOKE_SECS) -max_len=20000
	cargo +nightly fuzz run raa_gateway_jsonrpc -- -max_total_time=$(AGENT_FUZZ_SMOKE_SECS) -max_len=20000
	cargo +nightly fuzz run raa_gateway_handle -- -max_total_time=$(AGENT_FUZZ_SMOKE_SECS) -max_len=256
	cargo +nightly fuzz run sync_record -- -max_total_time=$(AGENT_FUZZ_SMOKE_SECS) -max_len=4096

.PHONY: chart-lint
chart-lint:	## lint and unit test the Helm chart (requires helm with the unittest plugin)
	helm lint charts/passless-raa -f charts/passless-raa/tests/values/all.yaml
	diff contrib/raa/seccomp.json charts/passless-raa/files/seccomp.json
	helm unittest charts/passless-raa
	charts/passless-raa/tests/restarts.sh

.PHONY: chart-alerts
chart-alerts:	## test the alerts and the dashboard of the Helm chart (requires helm, jq and docker)
	charts/passless-raa/tests/alerts.sh

.PHONY: chart-e2e
chart-e2e:	## install the Helm chart in throwaway kind clusters and sign in through it, with one user, several, workloads, and several pods
	charts/passless-raa/tests/e2e.sh
	charts/passless-raa/tests/e2e-multi-user.sh
	charts/passless-raa/tests/e2e-workload.sh
	charts/passless-raa/tests/e2e-ha.sh
	charts/passless-raa/tests/ha-gate.sh sharing

.PHONY: chart-ha-gate
chart-ha-gate:	## before a release: lose nodes, Vault and the network under several pods at work, and change versions and keys
	charts/passless-raa/tests/ha-gate.sh

.PHONY: update-changelog
update-changelog:	## automatically update changelog based on commits
	git cliff -t v$(PROJECT_VERSION) -u -p CHANGELOG.md

.PHONY: release
release:	## generate vendor.tar.gz, $(PKG_BASE_NAME).tar.gz, and completions
	cargo vendor
	tar -czf vendor.tar.gz vendor
	cargo build --frozen --release --all-features --target ${CARGO_TARGET}
	tar -czf $(PKG_BASE_NAME).tar.gz -C $(CARGO_TARGET_DIR)/$(CARGO_TARGET)/release passless passless-git-sync sign-proxy agent-prompt-probe raa-gateway
	@# Create completions tarball. Cargo >= 1.100 places build script output in build/<pkg>/<hash>/out,
	@# older versions in build/<pkg>-<hash>/out, so match both and pick the newest. Fail if missing.
	@COMPLETION_DIR=$$(find $(CARGO_TARGET_DIR)/$(CARGO_TARGET)/release/build -type d -path '*/passless-rs*/out/completions' -printf '%T@ %p\n' 2>/dev/null | sort -rn | head -n1 | cut -d' ' -f2-); \
	if [ -z "$$COMPLETION_DIR" ]; then \
		echo "Error: completions directory not found under $(CARGO_TARGET_DIR)/$(CARGO_TARGET)/release/build" >&2; \
		exit 1; \
	fi; \
	for f in passless.bash _passless passless.fish passless.elv; do \
		if [ ! -f "$$COMPLETION_DIR/$$f" ]; then \
			echo "Error: $$f missing in $$COMPLETION_DIR" >&2; \
			exit 1; \
		fi; \
	done; \
	rm -rf completions-tmp; \
	mkdir completions-tmp; \
	cp "$$COMPLETION_DIR"/* completions-tmp/; \
	tar -czf passless-completions-$(PROJECT_VERSION).tar.gz -C completions-tmp .; \
	rm -rf completions-tmp; \
	echo "Created completions tarball from $$COMPLETION_DIR: passless-completions-$(PROJECT_VERSION).tar.gz"
	@echo Released binaries in $(CARGO_TARGET_DIR)/$(CARGO_TARGET)/release/: passless, passless-git-sync, sign-proxy, agent-prompt-probe, raa-gateway

.PHONY: update-version
update-version: ## update version from Cargo.toml in all manifests and the README
update-version: */Cargo.toml
	@VERSION=$$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -n1); \
	sed -i -E "s/(passless-[a-z0-9-]+ = \{ path = \"[^\"]+\", version = )\"[^\"]+\"/\1\"$$VERSION\"/g" Cargo.toml && \
	cargo update --workspace ; \
	sed -i -E "s/^((version|appVersion): ).*/\1\"$$VERSION\"/; s|(image: ghcr.io/pando85/passless-raa:).*|\1$$VERSION|" charts/passless-raa/Chart.yaml ; \
	sed -i -E "s/^(version=)[0-9]+\.[0-9]+\.[0-9]+( *# the latest release)/\1$$VERSION\2/" README.md ; \
	echo updated to version "$$VERSION" cargo files, chart and README ; \

.PHONY: publish
publish:	## publish the crates that crates.io does not have at this version yet
	.ci/publish-crates.sh

# Installation targets
.PHONY: install-binary
install-binary:	## install passless binary to ~/.cargo/bin
	cargo install --locked --path cmd/passless --features agent,sync

.PHONY: install
install: install-binary install-sysusers install-udev install-systemd install-modules	## install everything (binary, sysusers, udev, systemd)
	@bash -c '. .ci/passless.install && post_install'

.PHONY: install-systemd
install-systemd:	## install systemd user service
	@mkdir -p ~/.config/systemd/user
	@cp contrib/systemd/passless.service ~/.config/systemd/user/
	@systemctl --user daemon-reload
	@echo "Systemd service installed."

.PHONY: uninstall-systemd
uninstall-systemd:	## uninstall systemd user service
	@systemctl --user stop passless.service 2>/dev/null || true
	@systemctl --user disable passless.service 2>/dev/null || true
	@rm -f ~/.config/systemd/user/passless.service
	@systemctl --user daemon-reload
	@echo "Systemd service uninstalled."

.PHONY: install-udev
install-udev:	## install udev rules (requires sudo)
	@echo "Installing udev rules (requires sudo)..."
	@sudo cp contrib/udev/90-passless.rules /etc/udev/rules.d/
	@sudo udevadm control --reload-rules
	@sudo udevadm trigger
	@echo "Udev rules installed."

.PHONY: uninstall-udev
uninstall-udev:	## uninstall udev rules (requires sudo)
	@echo "Removing udev rules (requires sudo)..."
	@sudo rm -f /etc/udev/rules.d/90-passless.rules
	@sudo udevadm control --reload-rules
	@sudo udevadm trigger
	@echo "Udev rules removed."

.PHONY: install-sysusers
install-sysusers:	## install sysusers configuration (requires sudo)
	@echo "Installing sysusers configuration (requires sudo)..."
	@sudo cp contrib/sysusers.d/passless.conf /usr/lib/sysusers.d/
	@sudo systemd-sysusers
	@echo "Sysusers configuration installed. The 'fido' group has been created."

.PHONY: uninstall-sysusers
uninstall-sysusers:	## uninstall sysusers configuration (requires sudo)
	@echo "Removing sysusers configuration (requires sudo)..."
	@sudo rm -f /usr/lib/sysusers.d/passless.conf
	@echo "Sysusers configuration removed."
	@echo "Note: The 'fido' group still exists and must be removed manually if desired."

.PHONY: install-modules
install-modules:	## install modules-load configuration (requires sudo)
	@echo "Installing modules-load configuration (requires sudo)..."
	@sudo cp contrib/modules-load.d/fido.conf /etc/modules-load.d/
	@echo "Modules-load configuration installed."

.PHONY: uninstall-modules
uninstall-modules:	## uninstall modules-load configuration (requires sudo)
	@echo "Removing modules-load configuration (requires sudo)..."
	@sudo rm -f /etc/modules-load.d/fido.conf
	@echo "Modules-load configuration removed."

.PHONY: uninstall-binary
uninstall-binary:	## uninstall passless binary (requires cargo)
	cargo uninstall passless

.PHONY: uninstall
uninstall: uninstall-systemd uninstall-udev uninstall-sysusers uninstall-binary uninstall-modules	## uninstall everything (systemd, udev, sysusers, binary)
	@bash -c '. .ci/passless.install && post_remove'
	@echo "    Note: The 'fido' group still exists. To remove it:"
	@echo "      sudo groupdel fido"
	@echo ""

.PHONY: check-doc-links
check-doc-links: ## check internal markdown links in docs/
	@tools/check-doc-links.sh

.PHONY: check-version
check-version: ## verify that the version in README.md matches Cargo.toml
	@CARGO_VERSION=$$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -n1); \
	README_VERSION=$$(sed -n 's/^version=\([0-9]\+\.[0-9]\+\.[0-9]\+\) *# the latest release/\1/p' README.md); \
	if [ "$$CARGO_VERSION" != "$$README_VERSION" ]; then \
		echo "Version mismatch: Cargo.toml has $$CARGO_VERSION but README.md has $$README_VERSION" >&2; \
		echo "Run 'make update-version' to synchronize." >&2; \
		exit 1; \
	fi; \
	echo "Version check passed: $$CARGO_VERSION"

.PHONY: diagrams
diagrams: ## draw the pictures of docs/ and assets/ from their sources
	@tools/diagrams/build.py

.PHONY: check-diagrams
check-diagrams: ## check that the pictures of docs/ and assets/ match their sources
	@tools/diagrams/build.py --check
