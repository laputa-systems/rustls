use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use pki_types::FipsStatus;
use zeroize::Zeroizing;

use crate::common_state::{Protocol, Side};
use crate::conn::{ConnectionRandoms, Exporter};
use crate::crypto::cipher::{AeadKey, RecordDecrypter, RecordEncrypter, Tls12AeadAlgorithm, UnsupportedOperationError};
use crate::crypto::kx::{ActiveKeyExchange, KeyExchangeAlgorithm};
use crate::crypto::tls12::PrfSecret;
use crate::crypto::{self, CipherSuite, SignatureAlgorithm, SignatureScheme, hash};
use crate::enums::ProtocolVersion;
use crate::error::{ApiMisuse, Error, InvalidMessage};
use crate::msgs::{Codec, HandshakeAlignedProof, KxDecode, Reader};
use crate::suites::{CipherSuiteCommon, PartiallyExtractedSecrets, Suite, SupportedCipherSuite};
use crate::version::Tls12Version;

/// A TLS 1.2 cipher suite supported by rustls.
#[expect(clippy::exhaustive_structs)]
pub struct Tls12CipherSuite {
    /// Common cipher suite fields.
    pub common: CipherSuiteCommon,

    /// The associated protocol version.
    ///
    /// This field should have the value [`rustls::version::TLS12_VERSION`].
    ///
    /// This value contains references to the TLS1.2 protocol handling code.
    /// This means that a program that does not contain any `Tls12CipherSuite`
    /// values also does not contain any reference to the TLS1.2 protocol handling
    /// code, and the linker can remove it.
    ///
    /// [`rustls::version::TLS12_VERSION`]: crate::version::TLS12_VERSION
    pub protocol_version: &'static Tls12Version,

    /// How to compute the TLS1.2 PRF for the suite's hash function.
    ///
    /// If you have a TLS1.2 PRF implementation, you should directly implement the [`crypto::tls12::Prf`] trait.
    ///
    /// If not, you can implement the [`crypto::hmac::Hmac`] trait (and associated), and then use
    /// [`crypto::tls12::PrfUsingHmac`].
    pub prf_provider: &'static dyn crypto::tls12::Prf,

    /// How to exchange/agree keys.
    ///
    /// In TLS1.2, the key exchange method (eg, Elliptic Curve Diffie-Hellman with Ephemeral keys -- ECDHE)
    /// is baked into the cipher suite, but the details to achieve it are negotiated separately.
    ///
    /// This controls how protocol messages (like the `ClientKeyExchange` message) are interpreted
    /// once this cipher suite has been negotiated.
    pub kx: KeyExchangeAlgorithm,

    /// How to sign messages for authentication.
    ///
    /// This is a set of [`SignatureScheme`]s that are usable once this cipher suite has been
    /// negotiated.
    ///
    /// The precise scheme used is then chosen from this set by the selected authentication key.
    pub sign: &'static [SignatureScheme],

    /// How to produce a [`RecordDecrypter`] or [`RecordEncrypter`] from raw key material.
    pub aead_alg: &'static dyn Tls12AeadAlgorithm,
}

impl Tls12CipherSuite {
    /// Resolve the set of supported [`SignatureScheme`]s from the
    /// offered signature schemes.  If we return an empty
    /// set, the handshake terminates.
    pub fn resolve_sig_schemes(&self, offered: &[SignatureScheme]) -> Vec<SignatureScheme> {
        self.sign
            .iter()
            .filter(|pref| offered.contains(pref))
            .copied()
            .collect()
    }

    /// Return the FIPS validation status of this implementation.
    ///
    /// This is the combination of the constituent parts of the cipher suite.
    pub fn fips(&self) -> FipsStatus {
        let status = Ord::min(self.common.fips(), self.prf_provider.fips());
        Ord::min(status, self.aead_alg.fips())
    }
}

impl Suite for Tls12CipherSuite {
    fn client_handler(&self) -> &'static dyn crate::client::ClientHandler<Self> {
        self.protocol_version.client
    }

    fn server_handler(&self) -> &'static dyn crate::server::ServerHandler<Self> {
        self.protocol_version.server
    }

    /// Does this suite support the `proto` protocol?
    ///
    /// All TLS1.2 suites support TCP-TLS. No TLS1.2 suites support QUIC.
    fn usable_for_protocol(&self, proto: Protocol) -> bool {
        matches!(proto, Protocol::Tcp)
    }

    /// Say if the given `KeyExchangeAlgorithm` is supported by this cipher suite.
    fn usable_for_kx_algorithm(&self, kxa: KeyExchangeAlgorithm) -> bool {
        self.kx == kxa
    }

    fn filter_signature_schemes(
        schemes: &mut Vec<SignatureScheme>,
        client: &[CipherSuite],
        server: &[&'static Self],
    ) {
        let mut algorithms = SignatureAlgorithmSet::default();
        for &suite in server {
            if !client.contains(&suite.suite()) {
                continue;
            }

            for &scheme in suite.sign {
                let Some(alg) = scheme.algorithm() else {
                    continue;
                };

                algorithms.insert(alg);
            }
        }

        schemes.retain(|scheme| {
            scheme
                .algorithm()
                .is_some_and(|alg| algorithms.contains(alg))
        });
    }

    /// Return true if this suite is usable for a key only offering `scheme` signatures.
    fn usable_for_signature_scheme(&self, scheme: SignatureScheme) -> bool {
        let Some(alg) = scheme.algorithm() else {
            return false;
        };

        self.sign
            .iter()
            .any(|s| s.algorithm() == Some(alg))
    }

    fn common(&self) -> &CipherSuiteCommon {
        &self.common
    }

    const VERSION: ProtocolVersion = ProtocolVersion::TLSv1_2;
}

impl From<&'static Tls12CipherSuite> for SupportedCipherSuite {
    fn from(s: &'static Tls12CipherSuite) -> Self {
        Self::Tls12(s)
    }
}

impl PartialEq for Tls12CipherSuite {
    fn eq(&self, other: &Self) -> bool {
        self.common.suite == other.common.suite
    }
}

impl fmt::Debug for Tls12CipherSuite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tls12CipherSuite")
            .field("suite", &self.common.suite)
            .finish_non_exhaustive()
    }
}

/// TLS1.2 per-connection keying material
pub(crate) struct ConnectionSecrets {
    pub(crate) randoms: ConnectionRandoms,
    suite: &'static Tls12CipherSuite,
    master_secret: Zeroizing<[u8; 48]>,

    /// `master_secret` ready to be used as a TLS1.2 PRF secret.
    ///
    /// Zeroizing this on drop is left to the implementer of the trait.
    master_secret_prf: Box<dyn PrfSecret>,
}

impl ConnectionSecrets {
    pub(crate) fn from_key_exchange(
        kx: Box<dyn ActiveKeyExchange>,
        peer_pub_key: &[u8],
        ems_seed: Option<hash::Output>,
        randoms: ConnectionRandoms,
        suite: &'static Tls12CipherSuite,
    ) -> Result<Self, Error> {
        let (label, seed) = match ems_seed {
            Some(seed) => ("extended master secret", Seed::Ems(seed)),
            None => (
                "master secret",
                Seed::Randoms(join_randoms(&randoms.client, &randoms.server)),
            ),
        };

        // The API contract for for_key_exchange is that the caller guarantees `label` and `seed`
        // slice parameters are non-empty.
        // `label` is guaranteed non-empty because it's assigned from a `&str` above.
        // `seed.as_ref()` is guaranteed non-empty by documentation on the AsRef impl.
        let mut master_secret = [0u8; 48];
        suite.prf_provider.for_key_exchange(
            &mut master_secret,
            kx,
            peer_pub_key,
            label.as_bytes(),
            seed.as_ref(),
        )?;
        let master_secret = Zeroizing::new(master_secret);

        let master_secret_prf = suite
            .prf_provider
            .new_secret(&master_secret);

        Ok(Self {
            randoms,
            suite,
            master_secret,
            master_secret_prf,
        })
    }

    /// Derive the master secret from an already-agreed premaster secret,
    /// as TLS1.2 RSA key transport provides.
    pub(crate) fn from_premaster_secret(
        premaster: &[u8; 48],
        ems_seed: Option<hash::Output>,
        randoms: ConnectionRandoms,
        suite: &'static Tls12CipherSuite,
    ) -> Self {
        let (label, seed) = match ems_seed {
            Some(seed) => ("extended master secret", Seed::Ems(seed)),
            None => (
                "master secret",
                Seed::Randoms(join_randoms(&randoms.client, &randoms.server)),
            ),
        };

        let mut master_secret = [0u8; 48];
        suite
            .prf_provider
            .new_secret(premaster)
            .prf(&mut master_secret, label.as_bytes(), seed.as_ref());
        let master_secret = Zeroizing::new(master_secret);

        let master_secret_prf = suite
            .prf_provider
            .new_secret(&master_secret);

        Self {
            randoms,
            suite,
            master_secret,
            master_secret_prf,
        }
    }

    pub(crate) fn new_resume(
        randoms: ConnectionRandoms,
        suite: &'static Tls12CipherSuite,
        master_secret: &[u8; 48],
    ) -> Self {
        Self {
            randoms,
            suite,
            master_secret: Zeroizing::new(*master_secret),
            master_secret_prf: suite
                .prf_provider
                .new_secret(master_secret),
        }
    }

    /// Make a `RecordCipherPair` based on the given supported ciphersuite `self.suite`,
    /// and the session's `secrets`.
    pub(crate) fn make_cipher_pair(&self, side: Side) -> RecordCipherPair {
        let key_block = self.make_key_block();
        let shape = self.suite.aead_alg.key_block_shape();

        let (client_mac_key, key_block) = key_block.split_at(self.suite.aead_alg.mac_key_len());
        let (server_mac_key, key_block) = key_block.split_at(self.suite.aead_alg.mac_key_len());
        let (client_write_key, key_block) = key_block.split_at(shape.enc_key_len);
        let (server_write_key, key_block) = key_block.split_at(shape.enc_key_len);
        let (client_write_iv, key_block) = key_block.split_at(shape.fixed_iv_len);
        let (server_write_iv, extra) = key_block.split_at(shape.fixed_iv_len);

        let (write_mac, write_key, write_iv, read_mac, read_key, read_iv) = match side {
            Side::Client => (
                client_mac_key,
                client_write_key,
                client_write_iv,
                server_mac_key,
                server_write_key,
                server_write_iv,
            ),
            Side::Server => (
                server_mac_key,
                server_write_key,
                server_write_iv,
                client_mac_key,
                client_write_key,
                client_write_iv,
            ),
        };

        (
            self.suite
                .aead_alg
                .decrypter_with_mac(read_mac, AeadKey::new(read_key), read_iv),
            self.suite
                .aead_alg
                .encrypter_with_mac(write_mac, AeadKey::new(write_key), write_iv, extra),
        )
    }

    fn make_key_block(&self) -> Zeroizing<Vec<u8>> {
        let shape = self.suite.aead_alg.key_block_shape();

        let len = (self.suite.aead_alg.mac_key_len() + shape.enc_key_len + shape.fixed_iv_len) * 2 + shape.explicit_nonce_len;

        let mut out = Zeroizing::new(vec![0u8; len]);

        // NOTE: opposite order to above for no good reason.
        // Don't design security protocols on drugs, kids.
        let randoms = join_randoms(&self.randoms.server, &self.randoms.client);
        self.master_secret_prf
            .prf(&mut out, b"key expansion", &randoms);

        out
    }

    pub(crate) fn suite(&self) -> &'static Tls12CipherSuite {
        self.suite
    }

    pub(crate) fn master_secret(&self) -> &[u8; 48] {
        &self.master_secret
    }

    fn make_verify_data(
        &self,
        handshake_hash: &hash::Output,
        label: &[u8],
        _proof: &HandshakeAlignedProof,
    ) -> [u8; 12] {
        let mut out = [0u8; 12];
        self.master_secret_prf
            .prf(&mut out, label, handshake_hash.as_ref());
        out
    }

    pub(crate) fn client_verify_data(
        &self,
        handshake_hash: &hash::Output,
        proof: &HandshakeAlignedProof,
    ) -> [u8; 12] {
        self.make_verify_data(handshake_hash, b"client finished", proof)
    }

    pub(crate) fn server_verify_data(
        &self,
        handshake_hash: &hash::Output,
        proof: &HandshakeAlignedProof,
    ) -> [u8; 12] {
        self.make_verify_data(handshake_hash, b"server finished", proof)
    }

    pub(crate) fn into_exporter(self) -> Box<dyn Exporter> {
        let Self {
            randoms,
            master_secret_prf,
            master_secret: _,
            suite: _,
        } = self;
        Box::new(Tls12Exporter {
            randoms,
            master_secret_prf,
        })
    }

    pub(crate) fn extract_secrets(&self, side: Side) -> Result<PartiallyExtractedSecrets, Error> {
        if self.suite.aead_alg.mac_key_len() != 0 {
            return Err(UnsupportedOperationError.into());
        }
        // Make a key block, and chop it up
        let key_block = self.make_key_block();
        let shape = self.suite.aead_alg.key_block_shape();

        let (client_key, key_block) = key_block.split_at(shape.enc_key_len);
        let (server_key, key_block) = key_block.split_at(shape.enc_key_len);
        let (client_iv, key_block) = key_block.split_at(shape.fixed_iv_len);
        let (server_iv, explicit_nonce) = key_block.split_at(shape.fixed_iv_len);

        let client_secrets = self.suite.aead_alg.extract_keys(
            AeadKey::new(client_key),
            client_iv,
            explicit_nonce,
        )?;
        let server_secrets = self.suite.aead_alg.extract_keys(
            AeadKey::new(server_key),
            server_iv,
            explicit_nonce,
        )?;

        let (tx, rx) = match side {
            Side::Client => (client_secrets, server_secrets),
            Side::Server => (server_secrets, client_secrets),
        };
        Ok(PartiallyExtractedSecrets { tx, rx })
    }
}

pub(crate) struct Tls12Exporter {
    randoms: ConnectionRandoms,
    master_secret_prf: Box<dyn PrfSecret>,
}

impl Exporter for Tls12Exporter {
    fn derive(&self, label: &[u8], context: Option<&[u8]>, output: &mut [u8]) -> Result<(), Error> {
        let mut randoms = Vec::with_capacity(
            32 + 32
                + context
                    .as_ref()
                    .map(|c| 2 + c.len())
                    .unwrap_or_default(),
        );
        randoms.extend_from_slice(&self.randoms.client);
        randoms.extend_from_slice(&self.randoms.server);
        if let Some(context) = context {
            let Ok(len) = u16::try_from(context.len()) else {
                return Err(ApiMisuse::ExporterContextTooLong.into());
            };
            len.encode(&mut randoms);
            randoms.extend_from_slice(context);
        }

        self.master_secret_prf
            .prf(output, label, &randoms);
        Ok(())
    }
}

enum Seed {
    Ems(hash::Output),
    Randoms([u8; 64]),
}

impl AsRef<[u8]> for Seed {
    /// This is guaranteed to return a non-empty slice.
    fn as_ref(&self) -> &[u8] {
        match self {
            // seed is a hash::Output, which is a fixed, non-zero length array.
            Self::Ems(seed) => seed.as_ref(),
            // randoms is a fixed, non-zero length array.
            Self::Randoms(randoms) => randoms.as_ref(),
        }
    }
}

fn join_randoms(first: &[u8; 32], second: &[u8; 32]) -> [u8; 64] {
    let mut randoms = [0u8; 64];
    randoms[..32].copy_from_slice(first);
    randoms[32..].copy_from_slice(second);
    randoms
}

type RecordCipherPair = (Box<dyn RecordDecrypter>, Box<dyn RecordEncrypter>);

/// A compact set of [`SignatureAlgorithm`]s.
///
/// `SignatureScheme::algorithm()` only ever yields the handful of algorithms
/// defined in [`SignatureAlgorithm`] (all with discriminants below 16), so a
/// single word bitset suffices.
#[derive(Clone, Copy, Default)]
struct SignatureAlgorithmSet(u16);

impl SignatureAlgorithmSet {
    fn insert(&mut self, alg: SignatureAlgorithm) {
        self.0 |= Self::bit(alg);
    }

    fn contains(&self, alg: SignatureAlgorithm) -> bool {
        self.0 & Self::bit(alg) != 0
    }

    fn bit(alg: SignatureAlgorithm) -> u16 {
        1 << (u8::from(alg) & 0xf)
    }
}

pub(crate) fn decode_kx_params<'a, T: KxDecode<'a>>(
    kx_algorithm: KeyExchangeAlgorithm,
    kx_params: &'a [u8],
) -> Result<T, Error> {
    let mut rd = Reader::new(kx_params);
    let kx_params = T::decode(&mut rd, kx_algorithm)?;
    match rd.any_left() {
        false => Ok(kx_params),
        true => Err(InvalidMessage::InvalidDhParams.into()),
    }
}

pub(crate) const DOWNGRADE_SENTINEL: [u8; 8] = [0x44, 0x4f, 0x57, 0x4e, 0x47, 0x52, 0x44, 0x01];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::cipher::{InboundOpaque, KeyBlockShape, OutboundPlain, Record};
    use crate::crypto::test_provider::KEY_EXCHANGE_GROUP;
    use crate::msgs::{ServerEcdhParams, ServerKeyExchangeParams};
    use crate::suites::ConnectionTrafficSecrets;

    struct MacAlgorithm;
    struct TestCipher;

    type CapturedKeys = (Vec<u8>, Vec<u8>, Vec<u8>);
    static CAPTURE: std::sync::Mutex<Vec<CapturedKeys>> = std::sync::Mutex::new(Vec::new());

    impl Tls12AeadAlgorithm for MacAlgorithm {
        fn mac_key_len(&self) -> usize { 20 }
        fn key_block_shape(&self) -> KeyBlockShape {
            KeyBlockShape { enc_key_len: 16, fixed_iv_len: 16, explicit_nonce_len: 0 }
        }
        fn encrypter(&self, _: AeadKey, _: &[u8], _: &[u8]) -> Box<dyn RecordEncrypter> { unreachable!() }
        fn decrypter(&self, _: AeadKey, _: &[u8]) -> Box<dyn RecordDecrypter> { unreachable!() }
        fn encrypter_with_mac(&self, mac: &[u8], key: AeadKey, iv: &[u8], extra: &[u8]) -> Box<dyn RecordEncrypter> {
            assert!(extra.is_empty());
            CAPTURE.lock().unwrap().push((mac.to_vec(), key.as_ref().to_vec(), iv.to_vec()));
            Box::new(TestCipher)
        }
        fn decrypter_with_mac(&self, mac: &[u8], key: AeadKey, iv: &[u8]) -> Box<dyn RecordDecrypter> {
            CAPTURE.lock().unwrap().push((mac.to_vec(), key.as_ref().to_vec(), iv.to_vec()));
            Box::new(TestCipher)
        }
        fn extract_keys(&self, _: AeadKey, _: &[u8], _: &[u8]) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> { unreachable!() }
    }

    impl RecordEncrypter for TestCipher {
        fn encrypt(&mut self, _: Record<OutboundPlain<'_>>, _: u64, _: &mut Vec<u8>) -> Result<(), Error> { unreachable!() }
        fn encrypted_payload_len(&self, _: usize) -> usize { unreachable!() }
    }
    impl RecordDecrypter for TestCipher {
        fn decrypt<'a>(&mut self, _: Record<InboundOpaque<'a>>, _: u64) -> Result<Record<&'a [u8]>, Error> { unreachable!() }
    }

    #[test]
    fn mac_key_block_direction_and_extraction() {
        let suite = Box::leak(Box::new(Tls12CipherSuite {
            common: CipherSuiteCommon {
                suite: CipherSuite(0xff12),
                hash_provider: crypto::test_provider::SHA256,
                confidentiality_limit: u64::MAX,
            },
            protocol_version: crate::version::TLS12_VERSION,
            prf_provider: &crypto::tls12::PrfUsingHmac(crypto::test_provider::HMAC_SHA256),
            kx: KeyExchangeAlgorithm::ECDHE,
            sign: &[],
            aead_alg: &MacAlgorithm,
        }));
        let secrets = ConnectionSecrets::new_resume(ConnectionRandoms { client: [2; 32], server: [3; 32] }, suite, &[1; 48]);
        let expected = [
            0x3b,0x6f,0x0c,0x6b,0xe1,0x1a,0xac,0x59,0xfd,0xbc,0xad,0xee,0x4a,0xca,0x5f,0x48,0x7c,0x97,0xe6,0xb7,
            0x8a,0xc3,0x8d,0x43,0x95,0x7f,0x6c,0x08,0x4b,0x2c,0x94,0x4f,0x4d,0x9f,0x14,0x3c,0xe2,0x6e,0xfe,0x79,
            0xe6,0xef,0x7d,0x3a,0x5b,0x7c,0x4a,0x6e,0xd2,0xcf,0x0f,0x61,0x3b,0x16,0x1a,0xe5,
            0xdb,0xde,0x90,0x18,0x60,0x0e,0xfe,0x98,0x08,0x45,0xa7,0xd4,0x11,0x9e,0x52,0x5b,
            0x44,0x99,0x07,0xfb,0xca,0x72,0x74,0xa2,0x98,0x55,0x66,0xe5,0xaf,0xbc,0xa4,0x4b,
            0x6c,0x23,0xd2,0x64,0xa7,0x21,0x8b,0xa1,0x30,0x2c,0x02,0x3d,0x88,0xe8,0x0c,0x1b,
        ];
        assert_eq!(secrets.make_key_block().as_slice(), expected);
        let _ = secrets.make_cipher_pair(Side::Client);
        let _ = secrets.make_cipher_pair(Side::Server);
        let captured = CAPTURE.lock().unwrap();
        let client = (expected[0..20].to_vec(), expected[40..56].to_vec(), expected[72..88].to_vec());
        let server = (expected[20..40].to_vec(), expected[56..72].to_vec(), expected[88..104].to_vec());
        assert_eq!(*captured, [server.clone(), client.clone(), client, server]);
        assert!(secrets.extract_secrets(Side::Client).is_err());
        assert!(secrets.extract_secrets(Side::Server).is_err());
    }

    #[test]
    fn server_ecdhe_remaining_bytes() {
        let key = KEY_EXCHANGE_GROUP.start().unwrap();
        let server_params = ServerEcdhParams::new(&*key);
        let mut server_buf = Vec::new();
        server_params.encode(&mut server_buf);
        server_buf.push(34);

        assert!(
            decode_kx_params::<ServerKeyExchangeParams>(KeyExchangeAlgorithm::ECDHE, &server_buf)
                .is_err()
        );
    }

    #[test]
    fn client_ecdhe_invalid() {
        assert!(
            decode_kx_params::<ServerKeyExchangeParams>(KeyExchangeAlgorithm::ECDHE, &[34],)
                .is_err()
        );
    }
}
