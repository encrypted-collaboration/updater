use anyhow::{Context, Result, ensure};
use encollab_update::*;
use serde::Deserialize;
use std::{env, fs, io::Read};
#[derive(Deserialize)]
struct Release {
    assets: Vec<Asset>,
}
#[derive(Deserialize)]
struct Asset {
    name: String,
    size: u64,
    browser_download_url: String,
    digest: Option<String>,
}

fn main() -> Result<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    ensure!(
        args.len() >= 6,
        "release OWNER/REPO TAG REVISION CHANNEL BASE_OR_DASH PRODUCT:ARCH=FILENAME ..."
    );
    let [repo, tag, rev, channel, base] = args.first_chunk::<5>().unwrap();
    ensure!(
        repo.split('/').count() == 2
            && repo
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "-_./".contains(c))
            && tag
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "-_.+".contains(c)),
        "invalid repo or tag"
    );
    let revision = rev.parse::<u64>()?;
    let mut m = if base == "-" {
        Manifest {
            schema: 1,
            sequence: 0,
            channels: Default::default(),
        }
    } else {
        serde_json::from_slice(&fs::read(base)?)?
    };
    m.sequence = 0;
    let release: Release = serde_json::from_reader(
        get(&format!(
            "https://api.github.com/repos/{repo}/releases/tags/{tag}"
        ))?
        .take(MAX),
    )?;
    for mapping in &args[5..] {
        let (pair, name) = mapping.split_once('=').context("missing filename")?;
        let (p, a) = pair.split_once(':').context("missing arch")?;
        ensure!(valid(p, a), "unsupported target");
        let builds = m
            .channels
            .entry(channel.clone())
            .or_default()
            .entry(p.into())
            .or_default();
        ensure!(
            builds.get(a).is_none_or(|old| old.revision < revision),
            "increase revision"
        );
        let asset = release
            .assets
            .iter()
            .find(|x| x.name == name)
            .context("asset missing")?;
        let mut file = tempfile::tempfile()?;
        let url = asset.browser_download_url.clone();
        let sha256 = download(&url, asset.size, &mut file)?;
        if let Some(d) = &asset.digest {
            ensure!(*d == format!("sha256:{sha256}"), "GitHub digest mismatch")
        }
        let binary_sha256 = if name.ends_with(".zip") || name.ends_with(".tar.gz") {
            let mut h = tempfile::tempfile()?;
            unpack(&mut file, p, a, &mut h)?;
            std::io::Seek::rewind(&mut h)?;
            Some(hash(h)?)
        } else {
            None
        };
        builds.insert(
            a.into(),
            Artifact {
                version: tag.clone(),
                revision,
                size: asset.size,
                url,
                sha256,
                binary_sha256,
            },
        );
    }
    m.validate()?;
    println!("{}", serde_json::to_string_pretty(&m)?);
    Ok(())
}
