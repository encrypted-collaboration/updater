use anyhow::{Result, anyhow, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use lms_signature::{lms, ots};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use signature::Verifier;
use std::{
    collections::BTreeMap,
    fs::File,
    io::{self, Read, Seek, Write},
    time::Duration,
};
pub type Mode = lms::LmsSha256M32H10<ots::LmsOtsSha256N32W4>;
pub const LIMIT: u64 = 1024 * 1024 * 1024;
pub const MAX: u64 = 4 * 1024 * 1024;
pub const LINUX: &str = "x86_64-linux-musl";
pub const WINDOWS: &str = "x86_64-windows";
pub const MACOS: &str = "aarch64-apple-darwin";
pub const HOST: &str = if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
    MACOS
} else if cfg!(all(windows, target_arch = "x86_64")) {
    WINDOWS
} else if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
    LINUX
} else {
    "unsupported"
};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    pub payload: String,
    pub signature: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Artifact {
    pub version: String,
    pub revision: u64,
    pub size: u64,
    pub sha256: String,
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary_sha256: Option<String>,
}
impl Artifact {
    pub fn hash(&self) -> &str {
        self.binary_sha256.as_deref().unwrap_or(&self.sha256)
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub schema: u32,
    #[serde(default)]
    pub sequence: u32,
    pub channels: BTreeMap<String, BTreeMap<String, BTreeMap<String, Artifact>>>,
}
pub fn valid(p: &str, a: &str) -> bool {
    matches!(p, "client" | "server" | "updater") && matches!(a, LINUX | WINDOWS | MACOS)
}
impl Manifest {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.schema == 1 && !self.channels.is_empty(),
            "invalid manifest"
        );
        for (name, products) in &self.channels {
            ensure!(!name.is_empty() && !products.is_empty(), "empty channel");
            for (p, builds) in products {
                ensure!(!builds.is_empty(), "no builds for {p}");
                for (a, v) in builds {
                    ensure!(
                        valid(p, a)
                            && !v.version.is_empty()
                            && v.revision > 0
                            && (1..=LIMIT).contains(&v.size)
                            && v.url.starts_with("https://"),
                        "invalid entry {p}/{a}"
                    );
                    for hash in [&v.sha256, v.hash()] {
                        ensure!(
                            hash.len() == 64 && hex::encode(hex::decode(hash)?) == hash,
                            "invalid digest"
                        )
                    }
                }
            }
        }
        Ok(())
    }
}
pub fn verify(data: &[u8], public: &[u8]) -> Result<Manifest> {
    ensure!(data.len() <= MAX as usize, "oversize envelope");
    let e: Envelope = serde_json::from_slice(data)?;
    let msg = STANDARD.decode(e.payload)?;
    let bytes = STANDARD.decode(e.signature)?;
    let key =
        lms::VerifyingKey::<Mode>::try_from(public).map_err(|_| anyhow!("invalid public key"))?;
    let sig = lms::Signature::<Mode>::try_from(bytes.as_slice())
        .map_err(|_| anyhow!("invalid signature encoding"))?;
    key.verify(&msg, &sig)
        .map_err(|_| anyhow!("bad LMS signature"))?;
    let m: Manifest = serde_json::from_slice(&msg)?;
    ensure!(
        m.sequence == u32::from_be_bytes(bytes[..4].try_into()?) + 1,
        "wrong sequence"
    );
    m.validate()?;
    Ok(m)
}
pub fn get(url: &str) -> Result<impl Read> {
    // ring supports static musl, macOS and Windows builds.
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let mut builder = ureq::Agent::config_builder();
    if let Some(path) = std::env::var_os("SSL_CERT_FILE") {
        use ureq::tls::{PemItem, TlsConfig, parse_pem};
        let pem = std::fs::read(path)?;
        let mut certs = Vec::new();
        for item in parse_pem(&pem) {
            if let PemItem::Certificate(cert) = item? {
                certs.push(cert)
            }
        }
        ensure!(!certs.is_empty(), "empty CA bundle");
        builder = builder.tls_config(TlsConfig::builder().root_certs(certs.into()).build());
    }
    let agent = builder
        .https_only(true)
        .max_redirects(10)
        .timeout_global(Some(Duration::from_secs(600)))
        .build()
        .new_agent();
    let res = agent
        .get(url)
        .header("User-Agent", "encollab-updater")
        .call()?;
    ensure!(res.status() == 200, "unexpected HTTP response");
    Ok(res.into_body().into_reader())
}
pub fn hash(mut r: impl Read) -> Result<String> {
    let mut h = Sha256::new();
    let mut buf = [0; 65536];
    loop {
        let n = r.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex::encode(h.finalize()))
}
pub fn download(url: &str, size: u64, out: &mut File) -> Result<String> {
    ensure!((1..=LIMIT).contains(&size), "invalid asset size");
    ensure!(
        io::copy(&mut get(url)?.take(size + 1), out)? == size,
        "wrong download length"
    );
    out.rewind()?;
    let h = hash(&mut *out)?;
    out.rewind()?;
    Ok(h)
}
fn extract(mut r: impl Read, w: &mut impl Write) -> Result<()> {
    ensure!(
        (1..=LIMIT).contains(&io::copy(&mut r.by_ref().take(LIMIT + 1), w)?),
        "bad executable length"
    );
    Ok(())
}
// Never unpack paths, links or installer files to disk.
pub fn unpack(file: &mut File, p: &str, a: &str, out: &mut impl Write) -> Result<()> {
    let name = format!("encollab-{p}");
    if a == WINDOWS {
        let mut z = zip::ZipArchive::new(file)?;
        let entry = z.by_name(&format!("{name}.exe"))?;
        ensure!(entry.is_file(), "missing executable");
        return extract(entry, out);
    }
    let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(file).take(2 * LIMIT));
    for entry in archive.entries()? {
        let entry = entry?;
        let path = entry.path()?;
        if entry.header().entry_type().is_file()
            && path.strip_prefix(".").unwrap_or(&path) == std::path::Path::new(&name)
        {
            return extract(entry, out);
        }
    }
    bail!("missing {name}")
}
