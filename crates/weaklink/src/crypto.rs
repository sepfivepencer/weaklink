//! Encryption: the Noise protocol framework, via the `snow` crate.
//!
//! We do **not** invent crypto. Noise (noiseprotocol.org, used by WireGuard
//! and WhatsApp) is a published, analysed framework for building handshakes
//! out of Diffie-Hellman, a hash and an AEAD cipher. We pick the pattern
//!
//! ```text
//! Noise_NK_25519_ChaChaPoly_BLAKE2s
//!   NK:  client (initiator) has No static key; it already Knows the
//!        server's static public key (pinned, like an SSH known_hosts entry)
//!   -> e, es          client sends an ephemeral key; DH(e, server static)
//!   <- e, ee          server answers with its ephemeral key; DH(e, e)
//! ```
//!
//! One round trip, and afterwards both sides share two keys (one per
//! direction) that only the real server could have derived. Each WeakLink
//! packet is then sealed with ChaCha20-Poly1305:
//!
//! * nonce = packet number (unique per direction, never reused, exactly
//!   what an AEAD needs; this is another reason packet numbers never repeat),
//! * associated data = the packet header, so the header cannot be changed
//!   without the packet failing to decrypt.
//!
//! "Stateless" transport mode takes the nonce explicitly, which UDP needs:
//! packets arrive out of order and some never arrive.

use snow::{Builder, HandshakeState, StatelessTransportState};

pub const NOISE_PARAMS: &str = "Noise_NK_25519_ChaChaPoly_BLAKE2s";
/// Bytes the AEAD adds to every sealed packet (Poly1305 tag).
pub const TAG_LEN: usize = 16;

/// A fresh server key pair: (private, public).
pub fn generate_keypair() -> ([u8; 32], [u8; 32]) {
    let kp = Builder::new(NOISE_PARAMS.parse().unwrap())
        .generate_keypair()
        .expect("keypair");
    (
        kp.private.try_into().expect("32-byte key"),
        kp.public.try_into().expect("32-byte key"),
    )
}

/// Public key for a private key (X25519 base-point multiplication).
pub fn public_from_private(private: &[u8; 32]) -> [u8; 32] {
    // snow has no direct API; derive via a throwaway DH: x25519(priv, 9).
    use snow::resolvers::{CryptoResolver, DefaultResolver};
    let mut dh = DefaultResolver
        .resolve_dh(&snow::params::DHChoice::Curve25519)
        .expect("x25519");
    dh.set(private);
    dh.pubkey().try_into().expect("32-byte key")
}

pub enum CryptoState {
    /// Only while switching from handshake to transport.
    Empty,
    Handshake(Box<HandshakeState>),
    Transport(Box<StatelessTransportState>),
}

pub fn client(server_public: &[u8; 32]) -> CryptoState {
    let hs = Builder::new(NOISE_PARAMS.parse().unwrap())
        .remote_public_key(server_public)
        .expect("key")
        .build_initiator()
        .expect("noise initiator");
    CryptoState::Handshake(Box::new(hs))
}

pub fn server(private: &[u8; 32]) -> CryptoState {
    let hs = Builder::new(NOISE_PARAMS.parse().unwrap())
        .local_private_key(private)
        .expect("key")
        .build_responder()
        .expect("noise responder");
    CryptoState::Handshake(Box::new(hs))
}

impl CryptoState {
    /// Write the next handshake message carrying `payload`.
    pub fn write_handshake(&mut self, payload: &[u8]) -> Option<Vec<u8>> {
        let CryptoState::Handshake(hs) = self else {
            return None;
        };
        let mut out = vec![0u8; payload.len() + 128];
        let n = hs.write_message(payload, &mut out).ok()?;
        out.truncate(n);
        Some(out)
    }

    /// Read a handshake message, returning its payload.
    pub fn read_handshake(&mut self, msg: &[u8]) -> Option<Vec<u8>> {
        let CryptoState::Handshake(hs) = self else {
            return None;
        };
        let mut out = vec![0u8; msg.len()];
        let n = hs.read_message(msg, &mut out).ok()?;
        out.truncate(n);
        Some(out)
    }

    /// After the last handshake message: switch to transport keys.
    pub fn finish(&mut self) -> bool {
        let CryptoState::Handshake(hs) = self else {
            return true;
        };
        if !hs.is_handshake_finished() {
            return false;
        }
        let CryptoState::Handshake(hs) = std::mem::replace(self, CryptoState::Empty) else {
            unreachable!()
        };
        match hs.into_stateless_transport_mode() {
            Ok(t) => {
                *self = CryptoState::Transport(Box::new(t));
                true
            }
            Err(_) => false,
        }
    }

    pub fn is_transport(&self) -> bool {
        matches!(self, CryptoState::Transport(_))
    }

    /// Encrypt `plain` with nonce `pn` and the header as associated data;
    /// appends the ciphertext + tag to `out`.
    pub fn seal(&self, pn: u64, header: &[u8], plain: &[u8], out: &mut Vec<u8>) -> bool {
        let CryptoState::Transport(t) = self else {
            return false;
        };
        let start = out.len();
        out.resize(start + plain.len() + TAG_LEN, 0);
        match t.write_message_with_additional_data(pn, header, plain, &mut out[start..]) {
            Ok(n) => {
                out.truncate(start + n);
                true
            }
            Err(_) => false,
        }
    }

    pub fn open(&self, pn: u64, header: &[u8], sealed: &[u8]) -> Option<Vec<u8>> {
        let CryptoState::Transport(t) = self else {
            return None;
        };
        let mut out = vec![0u8; sealed.len()];
        let n = t
            .read_message_with_additional_data(pn, header, sealed, &mut out)
            .ok()?;
        out.truncate(n);
        Some(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handshake_and_seal() {
        let (sk, pk) = generate_keypair();
        assert_eq!(public_from_private(&sk), pk);
        let mut c = client(&pk);
        let mut s = server(&sk);
        let m1 = c.write_handshake(b"hello from client").unwrap();
        assert_eq!(s.read_handshake(&m1).unwrap(), b"hello from client");
        let m2 = s.write_handshake(b"hello from server").unwrap();
        assert!(s.finish());
        assert_eq!(c.read_handshake(&m2).unwrap(), b"hello from server");
        assert!(c.finish());

        let hdr = b"header";
        let mut sealed = Vec::new();
        assert!(c.seal(7, hdr, b"secret frames", &mut sealed));
        assert_eq!(s.open(7, hdr, &sealed).unwrap(), b"secret frames");
        // Wrong nonce, tampered header or ciphertext: rejected.
        assert!(s.open(8, hdr, &sealed).is_none());
        assert!(s.open(7, b"HEADER", &sealed).is_none());
        sealed[3] ^= 1;
        assert!(s.open(7, hdr, &sealed).is_none());
    }

    #[test]
    fn wrong_server_key_fails() {
        let (_, pk) = generate_keypair();
        let (other_sk, _) = generate_keypair();
        let mut c = client(&pk);
        let mut s = server(&other_sk);
        let m1 = c.write_handshake(b"x").unwrap();
        assert!(s.read_handshake(&m1).is_none());
    }
}
