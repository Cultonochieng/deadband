CARGO_FLAGS ?=

.PHONY: test build-wasm build-rust test-otp test-contracts test-web audit start-daemon

build-wasm:
	RUSTFLAGS="--remap-path-prefix=$(HOME)=/workspace" cargo build --release --target wasm32-unknown-unknown -p deadband-wasm $(CARGO_FLAGS)
	mkdir -p web/public
	cp target/wasm32-unknown-unknown/release/deadband_wasm.wasm web/public/deadband_crypto.wasm

build-rust: build-wasm
	cargo build --release -p deadband-nym-port $(CARGO_FLAGS)

test-rust:
	cargo test --workspace $(CARGO_FLAGS)

test-otp:
	cd otp && rebar3 eunit

test-contracts:
	cd contracts && npx hardhat test

test-web:
	cd web && npm test

audit:
	python3 scripts/audit_repo_hygiene.py

test: test-rust test-otp test-contracts test-web audit

start-daemon:
	cd otp && rebar3 compile && erl -pa _build/default/lib/deadband_beam/ebin -noshell -eval 'application:ensure_all_started(deadband_beam), io:format("deadband_beam listening on 127.0.0.1:8787~n").'
