use anyhow::{Result, anyhow, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use encollab_update::*;
use getrandom::{SysRng, rand_core::UnwrapErr};
use hybrid_array::Array;
use lms_signature::lms::SigningKey;
use signature::{RandomizedSignerMut, SignatureEncoding};
use std::{
    env,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
};

fn create(path: &str) -> Result<File> {
    let mut o = OpenOptions::new();
    o.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    Ok(o.open(path)?)
}
fn public(k: &SigningKey<Mode>) -> Vec<u8> {
    let raw: Array<_, _> = k.public().into();
    raw.to_vec()
}
fn run() -> Result<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    let args: Vec<_> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        ["keygen", path] => {
            let mut f = create(path)?;
            let sk = SigningKey::<Mode>::new(&mut UnwrapErr(SysRng));
            let pk = public(&sk);
            let raw: Array<_, _> = sk.into();
            f.write_all(&raw)?;
            f.write_all(hash(&raw[..])?.as_bytes())?;
            f.sync_all()?;
            println!("{}", hex::encode(pk));
        }
        ["verify", pk, path] => {
            let m = verify(
                &fs::read(path)?,
                &hex::decode(fs::read_to_string(pk)?.trim())?,
            )?;
            println!("verified sequence {}", m.sequence)
        }
        ["info", path] | ["sign", path, _, _] => {
            let mut f = OpenOptions::new().read(true).append(true).open(path)?;
            f.try_lock()?;
            let mut state = Vec::new();
            f.read_to_end(&mut state)?;
            ensure!(
                state.len() >= 124
                    && hash(&state[..60])?.as_bytes() == &state[60..124]
                    && state[124..].iter().all(|x| *x == 1),
                "corrupt state"
            );
            let q = state.len() - 124;
            ensure!(q <= 1024, "invalid counter");
            eprintln!("{} leaves remaining", 1024 - q);
            state[8..12].copy_from_slice(&(q as u32).to_be_bytes());
            let mut sk =
                SigningKey::<Mode>::try_from(&state[..60]).map_err(|_| anyhow!("invalid key"))?;
            let pk = public(&sk);
            if let ["sign", _, input, out] = args.as_slice() {
                ensure!(q < 1024, "exhausted");
                let mut m: Manifest = serde_json::from_slice(&fs::read(input)?)?;
                m.validate()?;
                m.sequence = q as u32 + 1;
                let msg = serde_json::to_vec(&m)?;
                ensure!(msg.len() < 3_000_000, "manifest too large");
                let mut output = create(out)?;
                // Reserve the leaf durably before invoking the signing library.
                f.write_all(&[1])?;
                f.sync_all()?;
                let sig = sk
                    .try_sign_with_rng(&mut SysRng, &msg)
                    .map_err(|_| anyhow!("signing failed"))?;
                let data = serde_json::to_vec(&Envelope {
                    payload: STANDARD.encode(msg),
                    signature: STANDARD.encode(sig.to_bytes()),
                })?;
                verify(&data, &pk)?;
                output.write_all(&data)?;
                output.sync_all()?;
            } else {
                println!("{}", hex::encode(pk))
            }
        }
        _ => bail!("keygen STATE | info STATE | sign STATE DRAFT OUT | verify PUBLIC OUT"),
    }
    Ok(())
}
fn main() -> Result<()> {
    // RustCrypto stores the full LMS authentication tree on the stack.
    std::thread::Builder::new()
        .stack_size(16 << 20)
        .spawn(run)?
        .join()
        .map_err(|_| anyhow!("signer failed"))?
}
