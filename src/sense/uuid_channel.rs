//! Sense Remote: hbbs → hbbr word on allowed relay uuids (K6). hbbs and hbbr run on the same
//! machine under the same service user; the channel is a Unix datagram socket in their data
//! directory (mode 0600). One datagram = `u1 <uuid>`.

use std::{io, path::Path};

const PREFIX: &[u8] = b"u1 ";

pub fn encode(uuid: &str) -> Vec<u8> {
    let mut v = PREFIX.to_vec();
    v.extend_from_slice(uuid.as_bytes());
    v
}

/// The uuid in a datagram, if well formed.
pub fn decode(msg: &[u8]) -> Option<&str> {
    let rest = msg.strip_prefix(PREFIX)?;
    let uuid = std::str::from_utf8(rest).ok()?;
    super::limits::is_relay_uuid(uuid).then_some(uuid)
}

#[cfg(unix)]
mod imp {
    use super::*;
    use hbb_common::{log, tokio};
    use std::{os::unix::net::UnixDatagram, path::PathBuf};

    pub struct Sender {
        socket: UnixDatagram,
        path: PathBuf,
    }

    impl Sender {
        pub fn new(path: PathBuf) -> io::Result<Self> {
            let socket = UnixDatagram::unbound()?;
            // Never block hbbs: a full or missing receiver is an error, not a wait.
            socket.set_nonblocking(true)?;
            Ok(Self { socket, path })
        }

        pub fn send(&self, uuid: &str) -> io::Result<()> {
            self.socket.send_to(&encode(uuid), &self.path).map(|_| ())
        }
    }

    pub fn bind(path: &Path) -> io::Result<tokio::net::UnixDatagram> {
        match std::fs::remove_file(path) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        let socket = tokio::net::UnixDatagram::bind(path)?;
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        Ok(socket)
    }

    pub async fn receive(socket: tokio::net::UnixDatagram, on_uuid: impl Fn(&str) + Send + 'static) {
        let mut buf = [0u8; 128];
        loop {
            match socket.recv(&mut buf).await {
                Ok(n) => {
                    if let Some(uuid) = decode(&buf[..n]) {
                        on_uuid(uuid);
                    }
                }
                Err(e) => {
                    log::error!("Sense aktarma kapisi: kanal okunamadi: {}", e);
                    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                }
            }
        }
    }
}

#[cfg(not(unix))]
mod imp {
    use super::*;
    use std::path::PathBuf;

    fn unsupported() -> io::Error {
        io::Error::new(io::ErrorKind::Unsupported, "Unix socket only")
    }

    pub struct Sender;

    impl Sender {
        pub fn new(_path: PathBuf) -> io::Result<Self> {
            Err(unsupported())
        }

        pub fn send(&self, _uuid: &str) -> io::Result<()> {
            Err(unsupported())
        }
    }

    pub struct Never;

    pub fn bind(_path: &Path) -> io::Result<Never> {
        Err(unsupported())
    }

    pub async fn receive(_socket: Never, _on_uuid: impl Fn(&str) + Send + 'static) {}
}

pub use imp::*;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_rejects() {
        let u = "0b5b8b4e-6f0e-4c39-9a35-5d8f5c0e2a11";
        assert_eq!(decode(&encode(u)), Some(u));
        assert_eq!(decode(b"u2 0b5b8b4e-6f0e"), None);
        assert_eq!(decode(b"u1 a b c d e f g"), None);
        assert_eq!(decode(b"u1 "), None);
    }

    #[cfg(unix)]
    #[test]
    fn datagram_reaches_receiver() {
        let dir = std::env::temp_dir().join(format!("sense-uuid-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("s.sock");
        let rt = hbb_common::tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let socket = bind(&path).unwrap();
            let sender = Sender::new(path.clone()).unwrap();
            sender.send("0b5b8b4e-6f0e-4c39-9a35-5d8f5c0e2a11").unwrap();
            let mut buf = [0u8; 128];
            let n = socket.recv(&mut buf).await.unwrap();
            assert_eq!(decode(&buf[..n]), Some("0b5b8b4e-6f0e-4c39-9a35-5d8f5c0e2a11"));
        });
        std::fs::remove_dir_all(&dir).ok();
    }
}
