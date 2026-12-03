# Task runner for simple_socks5.

# Check, build, and test everything
default: check build test

# Check all targets
check:
    cargo check --locked --all-targets

# Build all targets
build:
    cargo build --locked --all-targets

# Run every test except the doctests
test:
    cargo test --locked --all-targets

# Run the doctests
doc:
    cargo test --locked --doc

# Build the documentation with warnings denied
test-docs:
    RUSTDOCFLAGS="-Dwarnings" cargo doc --locked --no-deps

# Run clippy on all targets and sources
clippy:
    cargo clippy --locked --all-targets -- -D warnings

# Check the format of all the Rust code with rustfmt
fmt:
    cargo fmt --check

# Audit all dependencies for known vulnerabilities
audit: init-audit
    cargo audit --deny warnings

# Generate a Codecov-compatible coverage report under coverage/
coverage: init-llvm-cov
    #!/usr/bin/env bash
    set -euxo pipefail

    cargo +nightly llvm-cov clean --workspace
    mkdir -p coverage

    cargo +nightly llvm-cov test --locked --all-targets --no-report
    cargo +nightly llvm-cov test --locked --doc --doctests --no-report
    cargo +nightly llvm-cov report --doctests --codecov --output-path coverage/coverage.json

# Install cargo-audit when missing
init-audit:
    @cargo audit --version || cargo install cargo-audit

# Install the LLVM code coverage tooling when missing
init-llvm-cov:
    @cargo llvm-cov --version || cargo install cargo-llvm-cov
    @rustup component add llvm-tools-preview

# Remove all built artifacts
clean:
    rm -rf target
