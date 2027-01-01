# Rebuilding the updater

Use a clean checkout of the release commit. Verify [public.hex](public.hex) through an independent trusted channel. The updater embeds that exact public key. No signing state or secrets are required. Keep private keys outside the checkout.

Run one command from the repository root on the matching host.

- Linux x86_64 with Docker and Bash — `bash scripts/reproduce linux`
- Apple Silicon Mac with Xcode command line tools and Rustup — install Rust with `rustup toolchain install 1.101.0 --profile minimal` and run `bash scripts/reproduce macos`. Compare hashes with `shasum -a 256 dist/*`. Match the runner’s SDK and linker. The build targets macOS 11+, disables linker UUIDs and checks the ad hoc code signatures.
- Windows x64 with Git Bash, Visual Studio 2022 C++ tools, Windows SDK and Rustup — install Rust with `rustup toolchain install 1.101.0 --profile minimal` and run `bash scripts/reproduce windows`.

GitHub Actions runs all three on push and manual dispatch. Each command builds twice using separate, empty target directories and compares all three binaries and the public key. Successful outputs go into `dist/`. Inspect the retained `target-rebuild.*` directory to diagnose a mismatch. Compare the raw files to the downloaded release using `sha256sum dist/*` or `Get-FileHash`. GitHub's outer artifact ZIP can have different metadata.

Linux uses an amd64 Rust 1.101.0 Alpine image by digest with its bundled GCC and musl. A fixed mount point and path remapping remove host paths. Windows uses the MSVC linker with /Brepro. Match the Visual Studio and SDK versions from the release runner when verifying independently. Hosted runner labels can change. All builds use Cargo.lock and disable incremental compilation. Each runner checks repeatability on its own toolchain. A match across independent machines requires comparing their hashes.

Run `updater --verify up` to verify an envelope offline with the embedded key. This checks the signature, sequence binding and top-level schema without updating local state. Use `updater --check CONFIG` for installation-specific artifact validation against the live manifest. Signing consumes one LMS leaf per manifest and is deliberately separate from binary reproduction.
