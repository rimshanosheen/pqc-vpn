//! The client's long-term WireGuard identity (Week 9, Member 1).
//!
//! Until Week 8 the desktop made a fresh X25519 key pair for every session.
//! That broke three things: the server saw one laptop as many peers (Member
//! 2's Week 8/9 notes: peers piling up, `session-report` unable to group a
//! client's sessions), `wg` needs the private half to configure the local
//! interface, and a rekey has to come from the same peer identity.
//!
//! So the key pair is created once and kept in the app's local data
//! directory as base64, the same encoding `wg genkey` uses.
//!
//! This is the WireGuard *static* key. It plays the same role as the
//! `PrivateKey` line in any WireGuard config, and the WireGuard app keeps
//! it on disk too. The PQC session secrets (`core::crypto::key_store`, the
//! derived PSK) are a different thing and are still never written down,
//! except transiently by `wg_tunnel` (see there).

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use rand::rngs::OsRng;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

/// File name of the private key inside the data directory.
pub const KEY_FILE: &str = "wg-private.key";

/// The client's WireGuard key pair.
pub struct WgIdentity {
    secret: StaticSecret,
}

impl WgIdentity {
    /// Loads the key from `dir`, or creates (and saves) one if there is
    /// none. A file that exists but is not a valid key is an error, never
    /// silently replaced: replacing it would change the peer identity the
    /// server knows this machine by.
    pub fn load_or_create(dir: &Path) -> io::Result<Self> {
        let path = dir.join(KEY_FILE);
        match fs::read_to_string(&path) {
            Ok(text) => Self::parse(text.trim()).map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("{} is not a WireGuard private key ({e}); move it away to create a new identity", path.display()),
                )
            }),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let id = Self { secret: StaticSecret::random_from_rng(OsRng) };
                fs::create_dir_all(dir)?;
                write_private(&path, id.private_base64().as_bytes())?;
                Ok(id)
            }
            Err(e) => Err(e),
        }
    }

    fn parse(text: &str) -> Result<Self, String> {
        let bytes = Zeroizing::new(B64.decode(text).map_err(|e| e.to_string())?);
        let raw: [u8; 32] = bytes.as_slice().try_into().map_err(|_| format!("{} bytes, expected 32", bytes.len()))?;
        Ok(Self { secret: StaticSecret::from(raw) })
    }

    /// Raw public key, as the handshake sends it.
    pub fn public_key(&self) -> [u8; 32] {
        PublicKey::from(&self.secret).to_bytes()
    }

    /// Base64 private key, for a WireGuard config's `PrivateKey` line.
    pub fn private_base64(&self) -> Zeroizing<String> {
        Zeroizing::new(B64.encode(self.secret.to_bytes()))
    }
}

/// Where the app keeps its files when Tauri has not given it a directory
/// (the headless example): `%LOCALAPPDATA%\QryptVPN` on Windows,
/// `$XDG_DATA_HOME/qryptvpn` or `~/.local/share/qryptvpn` elsewhere.
pub fn default_data_dir() -> PathBuf {
    let env = |k: &str| std::env::var_os(k).filter(|v| !v.is_empty()).map(PathBuf::from);
    if cfg!(windows) {
        env("LOCALAPPDATA").unwrap_or_else(|| PathBuf::from(".")).join("QryptVPN")
    } else if let Some(xdg) = env("XDG_DATA_HOME") {
        xdg.join("qryptvpn")
    } else {
        env("HOME").unwrap_or_else(|| PathBuf::from(".")).join(".local/share/qryptvpn")
    }
}

/// Writes a file only the current user can read. On Unix the mode is set
/// at creation (0600). On Windows the files live under the user's profile
/// (`%LOCALAPPDATA%`), whose ACL already limits them to that user, SYSTEM
/// and administrators.
pub fn write_private(path: &Path, contents: &[u8]) -> io::Result<()> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    io::Write::write_all(&mut opts.open(path)?, contents)
}

/// Overwrites a secret file with zeros before deleting it, so the bytes
/// don't linger in the freed blocks. Best effort: a missing file is fine.
pub fn shred(path: &Path) {
    if let Ok(meta) = fs::metadata(path) {
        let _ = fs::write(path, vec![0u8; meta.len() as usize]);
    }
    let _ = fs::remove_file(path);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("qrypt-test-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn the_identity_survives_a_restart() {
        let dir = temp_dir("identity");
        let first = WgIdentity::load_or_create(&dir).unwrap();
        let again = WgIdentity::load_or_create(&dir).unwrap();
        assert_eq!(first.public_key(), again.public_key());
        // Same encoding as `wg genkey`: 44 chars of base64.
        assert_eq!(fs::read_to_string(dir.join(KEY_FILE)).unwrap().len(), 44);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_corrupt_key_file_is_an_error_not_a_new_identity() {
        let dir = temp_dir("corrupt");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join(KEY_FILE), "not a key").unwrap();
        assert!(WgIdentity::load_or_create(&dir).is_err());
        assert_eq!(fs::read_to_string(dir.join(KEY_FILE)).unwrap(), "not a key", "left untouched");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn shred_removes_the_file() {
        let dir = temp_dir("shred");
        fs::create_dir_all(&dir).unwrap();
        let p = dir.join("secret");
        write_private(&p, b"psk").unwrap();
        shred(&p);
        assert!(!p.exists());
        fs::remove_dir_all(&dir).unwrap();
    }
}
