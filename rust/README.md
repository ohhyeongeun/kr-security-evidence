# kr-security-evidence (Rust CLI)

High-performance Rust port of [`evidence.py`](../evidence.py) with full CLI parity, strict JSON validation, and parallel SHA-256 verification powered by `rayon`.

## Features

- **Full CLI parity** with `evidence.py` (`catalog` and `check` subcommands, identical exit codes `0` / `1` / `2`, and identical JSON output schema).
- **Embedded catalog + custom override**: Embeds `controls.json` at compile time and supports `--controls <PATH>` for custom catalogs.
- **Parallel SHA-256 verification**: Verifies evidence files across controls concurrently with `rayon` while preserving deterministic catalog order.
- **Strict security checks**: Rejects duplicate JSON keys, non-finite numbers, symlinks, path traversal, files over 32 MiB, and never echoes file paths, hashes, or exclusion reason codes in output or stderr.

## Build & Test

```sh
cd rust
cargo test
cargo build --release
```

## Usage

```sh
# Print embedded control catalog
./target/release/kr-security-evidence catalog

# Verify example manifest
./target/release/kr-security-evidence check ../examples/manifest.json \
  --evidence-root ../examples \
  --as-of 2026-12-16

# Use a custom controls.json
./target/release/kr-security-evidence --controls ../controls.json check ../examples/manifest.json \
  --evidence-root ../examples \
  --as-of 2026-12-16
```
