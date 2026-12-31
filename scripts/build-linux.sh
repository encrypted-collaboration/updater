#!/bin/sh
set -eu
export LC_ALL=C TZ=UTC CARGO_INCREMENTAL=0 SOURCE_DATE_EPOCH=315532800
export CARGO_PROFILE_RELEASE_STRIP=symbols
export RUSTFLAGS="-C target-feature=+crt-static --remap-path-prefix=/src=/source --remap-path-prefix=/usr/local/cargo=/cargo"
cargo build --release --locked --target x86_64-unknown-linux-musl --bins
