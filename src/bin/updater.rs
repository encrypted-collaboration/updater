use anyhow::{Context, Result, bail, ensure};
use encollab_update::*;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashSet},
    env,
    fs::{self, File},
    io::{Read, Seek, Write},
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};
use tempfile::NamedTempFile;
use wait_timeout::ChildExt;
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    channel: Option<String>,
    installations: Vec<Install>,
}
#[derive(Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Install {
    id: String,
    product: String,
    path: PathBuf,
    arch: Option<String>,
    channel: Option<String>,
    stop: Vec<String>,
    start: Vec<String>,
    healthcheck: Vec<String>,
    timeout: Option<u64>,
}
#[derive(Default, Serialize, Deserialize)]
struct State {
    sequence: u32,
    installed: BTreeMap<String, (u64, String)>,
    pending: BTreeMap<String, PathBuf>,
}
fn parent(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}
fn sync(path: &Path) -> Result<()> {
    #[cfg(unix)]
    File::open(parent(path))?.sync_all()?;
    #[cfg(windows)]
    let _ = path;
    Ok(())
}
fn save(path: &Path, state: &State) -> Result<()> {
    let mut f = NamedTempFile::new_in(parent(path))?;
    serde_json::to_writer(&mut f, state)?;
    f.as_file().sync_all()?;
    f.persist(path)?;
    sync(path)
}
fn suffix(path: &Path, s: &str) -> PathBuf {
    let mut p = path.as_os_str().to_owned();
    p.push(s);
    p.into()
}
fn key() -> Result<Vec<u8>> {
    let bytes = hex::decode(include_str!("../../public.hex").trim())?;
    ensure!(
        lms_signature::lms::VerifyingKey::<Mode>::try_from(bytes.as_slice()).is_ok(),
        "invalid embedded key"
    );
    Ok(bytes)
}
// Use the same launchd domain for unload, reload and the readiness check.
fn launchd_command(product: &str, verb: &str) -> Vec<String> {
    let (domain, directory) = if product == "client" {
        ("gui/$(/usr/bin/id -u)", "$HOME/Library/LaunchAgents")
    } else {
        ("system", "/Library/LaunchDaemons")
    };
    let label = format!("cc.encollab.{product}");
    let script = format!(
        r#"set -eu
job="{domain}/{label}"
loaded() {{ /bin/launchctl print "$job" >/dev/null 2>&1; }}
running() {{ /bin/launchctl print "$job" | /usr/bin/grep -q 'state = running'; }}
case "$1" in
  stop) if loaded; then /bin/launchctl bootout "$job"; fi ;;
  start) if ! loaded; then /bin/launchctl bootstrap "{domain}" "{directory}/{label}.plist"; fi
         if ! running; then /bin/launchctl kickstart "$job"; fi ;;
  is-active) until running; do /bin/sleep 1; done ;;
esac"#
    );
    vec![
        "/bin/sh".into(),
        "-c".into(),
        script,
        "launchd".into(),
        verb.into(),
    ]
}

fn init(config: &Path, product: &str, path: &Path) -> Result<()> {
    ensure!(
        matches!(product, "client" | "server") && path.is_absolute(),
        "invalid managed installation"
    );
    let cmd = |verb: &str| -> Vec<String> {
        if cfg!(windows) {
            let action = if verb == "stop" { "Stop" } else { "Start" };
            let expected = if verb == "stop" { "Ready" } else { "Running" };
            vec![
                "powershell.exe".into(),
                "-NoProfile".into(),
                "-NonInteractive".into(),
                "-Command".into(),
                format!(
                    "$ErrorActionPreference='Stop'; {action}-ScheduledTask -TaskName encollab-{product}; do {{ Start-Sleep -Milliseconds 500 }} until ((Get-ScheduledTask -TaskName encollab-{product}).State -eq '{expected}')"
                ),
            ]
        } else if cfg!(target_os = "macos") {
            launchd_command(product, verb)
        } else {
            let mut args = vec!["systemctl".into()];
            if product == "client" {
                args.push("--user".into())
            }
            args.extend([verb.into(), format!("encollab-{product}.service")]);
            args
        }
    };
    let c = Config {
        channel: Some("stable".into()),
        installations: vec![
            Install {
                id: product.into(),
                product: product.into(),
                path: path.into(),
                stop: cmd("stop"),
                start: cmd("start"),
                healthcheck: if cfg!(windows) {
                    vec![]
                } else {
                    cmd("is-active")
                },
                ..Default::default()
            },
            Install {
                id: "self".into(),
                product: "updater".into(),
                path: env::current_exe()?,
                ..Default::default()
            },
        ],
    };
    let mut f = File::create_new(config)?;
    f.write_all(toml::to_string_pretty(&c)?.as_bytes())?;
    f.sync_all()?;
    Ok(())
}
impl Install {
    fn run(&self, cmd: &[String]) -> Result<()> {
        if let Some((program, args)) = cmd.split_first() {
            let mut child = Command::new(program).args(args).spawn()?;
            match child.wait_timeout(Duration::from_secs(self.timeout.unwrap_or(60)))? {
                Some(status) => ensure!(status.success(), "{program} failed: {status}"),
                None => {
                    let _ = child.kill();
                    child.wait()?;
                    bail!("{program} timed out")
                }
            }
        }
        Ok(())
    }
    fn start(&self) -> Result<()> {
        self.run(&self.start)?;
        self.run(&self.healthcheck)
    }
    fn backup(&self) -> PathBuf {
        suffix(&self.path, ".encollab-old")
    }
    fn recover(&self, state: &mut State, db: &Path) -> Result<()> {
        ensure!(
            state.pending.get(&self.id) == Some(&self.path),
            "pending path changed"
        );
        let backup = self.backup();
        if backup.try_exists()? {
            self.run(&self.stop)?;
            fs::rename(&backup, &self.path)?;
            sync(&self.path)?;
        }
        self.start()?;
        state.pending.remove(&self.id);
        save(db, state)
    }
    fn swap(&self, stage: NamedTempFile, state: &mut State, db: &Path) -> Result<()> {
        let backup = self.backup();
        if backup.try_exists()? {
            fs::remove_file(&backup)?
        }
        state.pending.insert(self.id.clone(), self.path.clone());
        save(db, state)?;
        let result = (|| -> Result<()> {
            self.run(&self.stop)?;
            fs::hard_link(&self.path, &backup)?;
            sync(&backup)?;
            stage.persist(&self.path)?;
            sync(&self.path)?;
            self.start()
        })();
        if let Err(e) = result {
            self.recover(state, db)
                .context(format!("update failed ({e}), rollback failed"))?;
            return Err(e);
        }
        state.pending.remove(&self.id);
        Ok(())
    }
    fn apply(
        &self,
        v: &Artifact,
        channel: &str,
        arch: &str,
        state: &mut State,
        db: &Path,
        check: bool,
    ) -> Result<()> {
        let id = serde_json::to_string(&(&self.id, channel, &self.product, arch))?;
        if let Some((rev, h)) = state.installed.get(&id) {
            ensure!(
                v.revision > *rev || v.revision == *rev && h == v.hash(),
                "rollback or conflicting revision"
            )
        }
        let meta = self.path.symlink_metadata()?;
        ensure!(meta.is_file(), "expected regular executable");
        let current = hash(File::open(&self.path)?)?;
        let next = (v.revision, v.hash().to_owned());
        if current == v.hash() {
            if !check && state.installed.get(&id) != Some(&next) {
                state.installed.insert(id, next);
                save(db, state)?
            }
            return Ok(());
        }
        println!("{} -> {} revision {}", self.id, v.version, v.revision);
        if check {
            return Ok(());
        }
        let dir = parent(&self.path);
        let mut stage = NamedTempFile::new_in(dir)?;
        ensure!(
            download(&v.url, v.size, stage.as_file_mut())? == v.sha256,
            "artifact digest mismatch"
        );
        if v.binary_sha256.is_some() {
            let mut binary = NamedTempFile::new_in(dir)?;
            unpack(stage.as_file_mut(), &self.product, arch, &mut binary)?;
            binary.rewind()?;
            ensure!(
                hash(binary.as_file_mut())? == v.hash(),
                "binary digest mismatch"
            );
            stage = binary;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt, chown};
            chown(stage.path(), Some(meta.uid()), Some(meta.gid()))?;
            stage
                .as_file()
                .set_permissions(fs::Permissions::from_mode(meta.mode() & 0o777))?;
        }
        stage.as_file().sync_all()?;
        #[cfg(windows)]
        if self.product == "updater" {
            state.installed.insert(id, next);
            save(db, state)?;
            return handoff(stage, &self.path, v.hash());
        }
        self.swap(stage, state, db)?;
        state.installed.insert(id, next);
        save(db, state)?;
        fs::remove_file(self.backup())?;
        Ok(())
    }
}
#[cfg(windows)]
fn handoff(stage: NamedTempFile, path: &Path, hash: &str) -> Result<()> {
    let ps = PathBuf::from(env::var_os("SystemRoot").context("SystemRoot missing")?)
        .join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
    let script = r#"$ErrorActionPreference='Stop'
$p=Get-Process -Id $env:EC_PID -ErrorAction SilentlyContinue
if ($p) { $p.WaitForExit() }
if ((Get-FileHash -LiteralPath $env:EC_STAGE -Algorithm SHA256).Hash -ne $env:EC_HASH) { throw 'bad staged hash' }
[IO.File]::Replace($env:EC_STAGE,$env:EC_TARGET,[System.Management.Automation.Language.NullString]::Value)"#;
    let tmp = stage.into_temp_path();
    Command::new(ps)
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .env("EC_PID", std::process::id().to_string())
        .env("EC_TARGET", path)
        .env("EC_HASH", hash)
        .env("EC_STAGE", tmp.as_os_str())
        .spawn()?;
    tmp.keep()?;
    Ok(())
}
fn lock_config(config: &Path) -> Result<File> {
    let path = suffix(config, ".lock");
    // Windows cannot lock an append-only handle.
    let file = File::options()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&path)
        .with_context(|| format!("cannot open {}", path.display()))?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(fs::TryLockError::WouldBlock) => bail!("another updater holds {}", path.display()),
        Err(fs::TryLockError::Error(err)) => {
            Err(err).with_context(|| format!("cannot lock {}", path.display()))
        }
    }
}

#[test]
fn config_lock_is_exclusive_and_reusable() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let config = dir.path().join("deleteme_config.toml");
    let first = lock_config(&config)?;
    let error = lock_config(&config).unwrap_err();
    assert!(error.to_string().contains("another updater holds"));
    assert!(error.to_string().contains("deleteme_config.toml.lock"));
    drop(first);
    let _second = lock_config(&config)?;
    Ok(())
}

fn main() -> Result<()> {
    let public = key()?;
    let args: Vec<_> = env::args().skip(1).collect();
    let args: Vec<_> = args.iter().map(String::as_str).collect();
    let (path, check) = match args.as_slice() {
        ["--verify", file] => {
            let mut data = Vec::new();
            File::open(file)?.take(MAX + 1).read_to_end(&mut data)?;
            let manifest = verify(&data, &public)?;
            println!("verified sequence {}", manifest.sequence);
            return Ok(());
        }
        ["init", cfg, p, path] => return init(Path::new(cfg), p, Path::new(path)),
        [path] => (*path, false),
        ["--check", path] => (*path, true),
        _ => bail!("updater [--check] CONFIG | init CONFIG PRODUCT PATH | --verify FILE"),
    };
    let path = Path::new(path);
    let _lock = lock_config(path)?;
    let db = suffix(path, ".state");
    let mut state: State = if db.try_exists()? {
        serde_json::from_reader(File::open(&db)?)?
    } else {
        State::default()
    };
    let mut cfg: Config = toml::from_str(&fs::read_to_string(path)?)?;
    let mut ids = HashSet::new();
    let mut paths = HashSet::new();
    ensure!(!cfg.installations.is_empty(), "empty config");
    for i in &cfg.installations {
        ensure!(
            !i.id.is_empty()
                && ids.insert(&i.id)
                && valid(&i.product, i.arch.as_deref().unwrap_or(HOST))
                && i.path.is_absolute()
                && i.stop.is_empty() == i.start.is_empty()
                && (1..=3600).contains(&i.timeout.unwrap_or(60)),
            "invalid installation {}",
            i.id
        );
        ensure!(
            i.product != "updater" || (i.start.is_empty() && i.healthcheck.is_empty()),
            "scheduled updater needs no commands"
        );
        for p in [&i.path, &i.backup()] {
            ensure!(
                paths.insert(p.to_string_lossy().to_lowercase()),
                "duplicate path"
            )
        }
    }
    cfg.installations.sort_by_key(|i| i.product == "updater");
    for i in &cfg.installations {
        if state.pending.contains_key(&i.id) && !check {
            i.recover(&mut state, &db)?
        }
    }
    ensure!(
        state.pending.is_empty(),
        "pending transaction requires recovery"
    );
    let mut data = vec![];
    get("https://encollab.cc/up")?
        .take(MAX + 1)
        .read_to_end(&mut data)?;
    let m = verify(&data, &public)?;
    ensure!(m.sequence >= state.sequence, "replayed manifest");
    if !check && m.sequence > state.sequence {
        state.sequence = m.sequence;
        save(&db, &state)?
    }
    let mut failed = false;
    for i in &cfg.installations {
        let channel = i
            .channel
            .as_ref()
            .or(cfg.channel.as_ref())
            .map(String::as_str)
            .unwrap_or("stable");
        let arch = i.arch.as_deref().unwrap_or(HOST);
        let result = m.artifact(channel, &i.product, arch).and_then(|entry| {
            if let Some(v) = entry {
                i.apply(&v, channel, arch, &mut state, &db, check)
            } else {
                eprintln!("{}: no matching release", i.id);
                Ok(())
            }
        });
        if let Err(e) = result {
            failed = true;
            eprintln!("{}: {e:#}", i.id)
        }
    }
    ensure!(!failed, "one or more updates failed");
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    #[test]
    fn failed_healthcheck_restores_binary() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("bin");
        let db = dir.path().join("state");
        fs::write(&path, "old")?;
        let i = Install {
            id: "one".into(),
            path: path.clone(),
            healthcheck: vec![
                "grep".into(),
                "-q".into(),
                "old".into(),
                path.display().to_string(),
            ],
            ..Default::default()
        };
        let mut state = State::default();
        let mut f = NamedTempFile::new_in(dir.path())?;
        f.write_all(b"new")?;
        assert!(i.swap(f, &mut state, &db).is_err());
        assert_eq!(fs::read(&path)?, b"old");
        assert!(state.pending.is_empty());
        let stored: State = serde_json::from_reader(File::open(db)?)?;
        assert!(stored.pending.is_empty());
        Ok(())
    }
    #[test]
    fn managed_config_and_rollback_floor() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("config");
        let exe = dir.path().join("app");
        fs::write(&exe, "x")?;
        init(&path, "client", &exe)?;
        let cfg: Config = toml::from_str(&fs::read_to_string(&path)?)?;
        assert_eq!(cfg.installations.len(), 2);
        #[cfg(target_os = "macos")]
        {
            assert_eq!(HOST, MACOS);
            assert_eq!(cfg.installations[0].stop, launchd_command("client", "stop"));
            assert_eq!(
                cfg.installations[0].start,
                launchd_command("client", "start")
            );
            assert_eq!(
                cfg.installations[0].healthcheck,
                launchd_command("client", "is-active")
            );
        }
        let mut state = State::default();
        let db = dir.path().join("state");
        let mut v = Artifact {
            revision: 2,
            version: "2".into(),
            size: 1,
            sha256: hash(&b"x"[..])?,
            url: "https://example.org/a".into(),
            binary_sha256: None,
        };
        let i = &cfg.installations[0];
        i.apply(&v, "stable", HOST, &mut state, &db, false)?;
        v.revision = 1;
        assert!(i.apply(&v, "stable", HOST, &mut state, &db, false).is_err());
        Ok(())
    }
}
