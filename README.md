# Encollab updates

Three Rust programs share a versioned manifest format. `release` prepares an unsigned draft online, `signer` signs it offline, and `updater` checks https://encollab.cc/up once per invocation. There is no daemon or manifest expiration.

## Signing and trust anchor

Use Rust and Cargo 1.101.0. Run `cargo test --release --locked` and `cargo build --release --locked --bin signer --bin release`. Transfer the signer executable to the offline machine. Use a private directory on durable local storage outside any checkout.

```sh
./signer keygen /secure/release.state > new-key.hex
./signer info /secure/release.state
```

**Keep exactly one authoritative state file. Never copy it, restore a previous version, truncate it or revert the machine to a snapshot.** The file contains an unencrypted secret and the history of leaf reservations. Protect it with filesystem permissions or Windows ACLs. The signer locks the file and appends and syncs a reservation before using each leaf. An interrupted attempt can consume a leaf. The checksum detects damage to the key but cannot detect removal of complete reservations.

The pinned RustCrypto lms-signature release candidate implements RFC 8554. This tool uses LMS_SHA256_M32_H10 with LMOTS_SHA256_N32_W4. Each key signs up to 1,024 complete manifests. It rebuilds the authentication tree when loading the key. Use optimized builds. Plan a new trusted installer and state migration well before exhaustion. Key loss or compromise requires independent redistribution. There is no automatic key rotation.

The production updater embeds [public.hex](public.hex) at compile time. There is no environment override. Verify that the offline signer's `info` output matches this file before publishing. The keygen command above is for a fresh deployment or an isolated test key. Run it outside the checkout and never overwrite the production public key. A different key requires an explicit source change and a trusted rollout.

## Publish the tools

The [release workflow](.github/workflows/release.yml) runs tests, [builds twice](REPRODUCIBLE.md) on Linux, Windows and macOS, and checks all three sets of binaries against their digests and the committed public key. Inspect the `release-assets` artifact on any branch push or manual run. Neither publishes a release.

When bumping the package version in `Cargo.toml`, run `cargo check` to synchronize `Cargo.lock`. Review the diff, commit both files together and run `cargo test --release --locked` before tagging.

To publish, tag the reviewed commit and push that tag. For example, for version 0.1.0 run `git tag -a v0.1.0 -m "Updater 0.1.0"` followed by `git push origin v0.1.0`. Use a new version for every release. Tags such as `v0.1.0-rc.1` create prereleases excluded from GitHub's latest stable download.

Each release contains nine raw executables, `public.hex` and `SHA256SUMS.txt`. On Linux and macOS use `chmod +x` on downloaded executables. Distribute the updater hashes through a trusted channel for the [site installers](https://github.com/encrypted-collaboration/encollab.cc). The workflow never needs signing state. To offer the release to existing installations, add its updater assets to the manifest and sign offline as described below.

## Apple Silicon macOS

**Rollout order matters.** Updater v0.1.1 rejects a manifest containing any Mac entry, even on other channels. First publish a signed Linux/Windows-only update to upgrade those updaters. Replace the pinned bootstrap verifiers in the site installers as well. Older installations that miss this transition will need a manual updater upgrade once Mac entries appear in `/up`.

Use `encollab-updater-aarch64-apple-darwin` on Apple Silicon. Verify its hash before running it. The binaries have ad hoc signatures, without Apple notarization. Intel Macs have no matching Encollab release.

For a client already managed by launchd, run as the logged-in user with absolute paths, for example

```sh
./encollab-updater-aarch64-apple-darwin init client.toml client "$HOME/.local/bin/encollab-client"
./encollab-updater-aarch64-apple-darwin --check client.toml
```

The generated config expects a LaunchAgent named `cc.encollab.client` at `~/Library/LaunchAgents/cc.encollab.client.plist`. For a server, run as root with a LaunchDaemon named `cc.encollab.server` at `/Library/LaunchDaemons/cc.encollab.server.plist`. Keep a separate updater binary and config for each privilege level. The commands unload the job, reload its plist and wait for a running process. Adjust them for your actual service manager before the first update. The site installer’s shell and cron startup options do not create those plists. Schedule the updater separately with an absolute config path and a launchd `StartInterval` of 86400 seconds. Omit `--check` for scheduled updates.

## Build the complete release draft

Run from target/release. Arguments are repository, tag, increasing integer revision, channel, previous unsigned draft (a dash starts a new manifest), and one or more explicit mappings. Use a different output file each time.

```sh
./release encrypted-collaboration/encollab v0.2.3 1 stable - \
  client:aarch64-apple-darwin=encollab-client-v0.2.3-aarch64-apple-darwin.tar.gz \
  server:aarch64-apple-darwin=encollab-server-v0.2.3-aarch64-apple-darwin.tar.gz \
  client:x86_64-linux-musl=encollab-client-v0.2.3-x86_64-linux-musl.tar.gz \
  client:x86_64-windows=encollab-client-v0.2.3-x86_64-windows.zip \
  server:x86_64-linux-musl=encollab-server-v0.2.3-x86_64-linux-musl.tar.gz \
  server:x86_64-windows=encollab-server-v0.2.3-x86_64-windows.zip > apps.json

# Substitute the published updater tag and revision
./release encrypted-collaboration/updater "$UPDATER_TAG" 1 stable apps.json \
  updater:aarch64-apple-darwin=encollab-updater-aarch64-apple-darwin \
  updater:x86_64-linux-musl=encollab-updater-x86_64-linux-musl \
  updater:x86_64-windows=encollab-updater-x86_64-windows.exe > draft.json
```

The tool downloads public assets, checks length and any GitHub SHA-256 digest, and records the SHA-256 of the file and, for archives, the executable. Only the expected root-level binary is extracted. The limit is 1 GiB per asset and per executable. HTTPS redirects are allowed. For a private CA, set SSL_CERT_FILE to a trusted PEM bundle.

Keep the full previous draft for subsequent releases. Change only selected entries. Increment revisions per channel, product and architecture. Version strings are display labels. Publish an older binary under a higher revision for an intentional rollback.

**Review the entire draft offline.** Compare hashes to independently trusted build outputs. A compromised release account can supply both malicious bytes and their digest. Check that any updater release embeds the right public key.

```sh
./signer sign /secure/release.state draft.json up
./signer verify public.hex up
# On the connected host, check the delivered file against the compiled production key
./updater --verify up
```

Use a fresh output path. Transfer the signed result back and publish it as the static file `up` at the root of encollab.cc. The envelope contains base64 strings `payload` and `signature`. A single signature covers the exact decoded JSON bytes. The payload has schema 1, sequence (reserved leaf index plus one), and channels → product → architecture → {version, revision, url, size, sha256, optional binary_sha256}. The signer replaces the draft sequence. Existing installs reject lower sequences and revisions. A stale server can withhold updates indefinitely. Fresh machines without state cannot detect older valid releases.

## Configure and operate

The website installers can generate a managed config and a daily schedule. For custom setups adapt [updater.toml](updater.toml) or generate a new file for an existing service and the running updater.

```sh
/usr/local/bin/updater init /etc/encollab/updater.toml server /usr/local/bin/encollab-server
/usr/local/bin/updater --check /etc/encollab/updater.toml
/usr/local/bin/updater /etc/encollab/updater.toml
```

Use absolute paths and stable unique installation IDs. Omit arch for host detection on x86_64 Linux, x86_64 Windows or Apple Silicon macOS. The global channel defaults to stable. Individual entries can override it. Use paired stop/start argument arrays and an optional healthcheck. Each command has a timeout in seconds (default 60). Make commands idempotent and wait for readiness. Omit commands only for executables safe to replace without coordination. Scheduled updater entries run last and use no service commands.

Protect the configuration, adjacent .state and .lock files, scheduler, command search path and target directories against less trusted users. Never share targets between configs or use aliases. Preserve the config path and state across runs. Provision binaries before running. Use local filesystems supporting hard links and atomic rename. Reserve the .encollab-old suffix for backups.

The signature covers the entire manifest. The updater checks the schema and sequence globally, then validates only the exact channel, product and architecture configured for each installation. Unrelated entries can use new names or different artifact formats. A malformed matching entry fails that installation while the others continue. The offline signer checks every draft artifact before signing. Updaters through v0.1.2 reject unfamiliar products and architectures, so upgrade them before publishing new targets.

The updater checks the signature before parsing the payload, verifies downloads before stopping services, replaces each binary separately and rolls back failed starts or health checks. It recovers pending swaps before contacting the server. Missing entries are logged and skipped. Other installation errors result in a nonzero exit after independent updates. Linux and macOS preserve owner and permission bits. Check any custom ACLs, security labels and file capabilities separately.

Windows updater entries use a PowerShell command that waits for the parent, checks the staged hash again and calls File.Replace. Completion is asynchronous. The next run checks the actual hash and retries a mismatch. A broken updater may need manual repair. Test the target service manager before production rollout.
