use anyhow::Result;
use encollab_update::{MACOS, unpack, valid};
use flate2::{Compression, write::GzEncoder};
use std::io::Seek;

#[test]
fn apple_silicon_release_layout() -> Result<()> {
    assert!(valid("updater", MACOS));
    for product in ["client", "server"] {
        assert!(valid(product, MACOS));
        let mut archive =
            tar::Builder::new(GzEncoder::new(tempfile::tempfile()?, Compression::fast()));
        for name in ["README.md".to_owned(), format!("encollab-{product}")] {
            let mut header = tar::Header::new_ustar();
            header.set_size(name.len() as u64);
            header.set_mode(0o755);
            header.set_cksum();
            archive.append_data(&mut header, &name, name.as_bytes())?;
        }
        let mut file = archive.into_inner()?.finish()?;
        file.rewind()?;
        let mut binary = Vec::new();
        unpack(&mut file, product, MACOS, &mut binary)?;
        assert_eq!(binary, format!("encollab-{product}").as_bytes());
    }
    Ok(())
}
