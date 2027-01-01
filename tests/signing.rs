use anyhow::Result;
use encollab_update::*;
use std::{fs, process::Command};

#[test]
fn successive_signatures_and_tampering() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_signer"))
            .current_dir(dir.path())
            .args(args)
            .output()
            .unwrap()
    };
    let generated = run(&["keygen", "state"]);
    assert!(generated.status.success());
    let pk = hex::decode(String::from_utf8(generated.stdout)?.trim())?;
    let mut draft = serde_json::json!({"schema":1,"channels":{"stable":{"client":{"x86_64-linux-musl":{"version":"v1","revision":1,"url":"https://example.org/a","size":1,"sha256":hash(&b"a"[..])?}}}}});
    let client = &mut draft["channels"]["stable"]["client"];
    client[MACOS] = client[LINUX].clone();
    client["future-arch"] = client[LINUX].clone();
    draft["channels"]["stable"]["future-product"] = draft["channels"]["stable"]["client"].clone();
    draft["channels"]["future-channel"] = draft["channels"]["stable"].clone();
    fs::write(dir.path().join("draft"), draft.to_string())?;
    for seq in 1..=2 {
        let out = seq.to_string();
        let result = run(&["sign", "state", "draft", &out]);
        assert!(
            result.status.success(),
            "{:?}",
            String::from_utf8_lossy(&result.stderr)
        );
        let rejected = Command::new(env!("CARGO_BIN_EXE_updater"))
            .current_dir(dir.path())
            .args(["--verify", &out])
            .output()?;
        assert!(!rejected.status.success());
        assert!(String::from_utf8_lossy(&rejected.stderr).contains("bad LMS signature"));
        let bytes = fs::read(dir.path().join(out))?;
        let verified = verify(&bytes, &pk)?;
        assert_eq!(verified.sequence, seq);
        assert_eq!(
            verified
                .artifact("stable", "client", LINUX)?
                .unwrap()
                .version,
            "v1"
        );
        assert!(verified.artifact("stable", "server", LINUX)?.is_none());
        let mut e: Envelope = serde_json::from_slice(&bytes)?;
        e.payload.replace_range(0..1, "A");
        assert!(verify(&serde_json::to_vec(&e)?, &pk).is_err());
    }
    Ok(())
}
