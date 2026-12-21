.PHONY: fmt fmt-check clippy test test-postgres test-backup audit deny docker-config docker-build preflight check

fmt:
	cargo fmt

fmt-check:
	cargo fmt --check

clippy:
	CARGO_TARGET_DIR=$${CARGO_TARGET_DIR:-/tmp/recon-cargo-target} cargo clippy --locked --all-targets -- -D warnings

test:
	CARGO_TARGET_DIR=$${CARGO_TARGET_DIR:-/tmp/recon-cargo-target} cargo test --locked

test-postgres:
	bash scripts/test-postgres.sh

test-backup:
	bash tests/test-offsite-backup.sh

audit:
	cargo audit

deny:
	cargo deny check

docker-config:
	docker compose --env-file .env.example config >/dev/null

docker-build:
	docker build .

preflight:
	./scripts/preflight.sh

check:
	./scripts/check.sh
