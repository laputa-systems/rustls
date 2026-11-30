use alloc::vec::Vec;

use crate::crypto::CipherSuite;
use crate::crypto::hpke::HpkeSymmetricCipherSuite;
use crate::crypto::kx::NamedGroup;
use crate::crypto::{GetRandomFailed, SecureRandom, SignatureScheme};
use crate::enums::ProtocolVersion;
use crate::error::{ApiMisuse, Error};
use crate::msgs::ExtensionType;

/// Lays out a client's `ClientHello` the way BoringSSL does.
///
/// With a profile set on [`ClientConfig::client_hello_profile`], the client
/// advertises exactly [`Self::cipher_suites`], sends an independent key share
/// for each of [`Self::key_share_groups`], signals secure renegotiation with an
/// empty `renegotiation_info` extension rather than the SCSV, and optionally
/// adds BoringSSL's GREASE values (RFC 8701), its extension permutation and its
/// ECH GREASE extension.
///
/// Advertising a cipher suite the [`CryptoProvider`] does not implement is
/// allowed; a server that selects one fails the handshake with
/// [`PeerIncompatible::ServerSelectedUnimplementedCipherSuite`].
///
/// [`ClientConfig::client_hello_profile`]: crate::client::ClientConfig::client_hello_profile
/// [`CryptoProvider`]: crate::crypto::CryptoProvider
/// [`PeerIncompatible::ServerSelectedUnimplementedCipherSuite`]: crate::error::PeerIncompatible::ServerSelectedUnimplementedCipherSuite
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct ClientHelloProfile {
    /// Cipher suites to advertise, in wire order.
    ///
    /// Provider cipher suites missing from this list are not offered.
    pub cipher_suites: Vec<CipherSuite>,

    /// Groups to send TLS 1.3 key shares for, in wire order.
    ///
    /// Each share uses a fresh key, and a hybrid group never contributes its
    /// classical component as a second share. Every group must be a TLS 1.3
    /// key exchange group of the provider. An empty list keeps the default
    /// single share.
    pub key_share_groups: Vec<NamedGroup>,

    /// Add GREASE values to the cipher suites, supported groups, key shares and
    /// supported versions, and two GREASE extensions, as BoringSSL's
    /// `SSL_CTX_set_grease_enabled` does.
    pub grease: bool,

    /// Add a GREASE signature algorithm, as BoringSSL's
    /// `SSL_CTX_set_grease_sigalgs_enabled` does.
    pub grease_signature_algorithms: bool,

    /// Send extensions in a random order chosen once per handshake, as
    /// BoringSSL's `SSL_set_permute_extensions` does.
    pub permute_extensions: bool,

    /// Send a GREASE `encrypted_client_hello` extension shaped like BoringSSL's,
    /// naming this HPKE suite, when no ECH mode is configured.
    pub ech_grease: Option<HpkeSymmetricCipherSuite>,
}

impl ClientHelloProfile {
    /// Advertise `cipher_suites` with every other layout option off.
    pub fn new(cipher_suites: Vec<CipherSuite>) -> Self {
        Self {
            cipher_suites,
            key_share_groups: Vec::new(),
            grease: false,
            grease_signature_algorithms: false,
            permute_extensions: false,
            ech_grease: None,
        }
    }
}

/// The host name sent in the `server_name` extension, byte for byte.
///
/// See [`ClientConnectionBuilder::with_server_name_indication`].
///
/// [`ClientConnectionBuilder::with_server_name_indication`]: crate::client::ClientConnectionBuilder::with_server_name_indication
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SniHostName(Vec<u8>);

impl SniHostName {
    /// The longest host name a `server_name` extension can carry.
    pub const MAX_LEN: usize = u16::MAX as usize - 5;

    /// The host name bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl TryFrom<Vec<u8>> for SniHostName {
    type Error = Error;

    fn try_from(value: Vec<u8>) -> Result<Self, Self::Error> {
        match value.len() {
            1..=Self::MAX_LEN => Ok(Self(value)),
            _ => Err(ApiMisuse::InvalidServerNameIndication.into()),
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct HelloLayoutSeed {
    grease: [u8; 8],
    permutation: u64,
}

impl HelloLayoutSeed {
    pub(crate) fn new(rng: &dyn SecureRandom) -> Result<Self, GetRandomFailed> {
        let mut bytes = [0u8; 16];
        rng.fill(&mut bytes)?;
        let (grease, permutation) = bytes.split_at(8);
        Ok(Self {
            grease: grease.try_into().unwrap(),
            permutation: u64::from_be_bytes(permutation.try_into().unwrap()),
        })
    }

    fn grease_value(&self, index: GreaseIndex) -> u16 {
        let value = u16::from((self.grease[index as usize] & 0xf0) | 0x0a) * 0x0101;
        match index {
            GreaseIndex::Extension2 if value == self.grease_value(GreaseIndex::Extension1) => {
                value ^ 0x1010
            }
            _ => value,
        }
    }

    pub(crate) fn cipher_suite(&self) -> CipherSuite {
        CipherSuite(self.grease_value(GreaseIndex::Cipher))
    }

    pub(crate) fn group(&self) -> NamedGroup {
        NamedGroup(self.grease_value(GreaseIndex::Group))
    }

    pub(crate) fn version(&self) -> ProtocolVersion {
        ProtocolVersion(self.grease_value(GreaseIndex::Version))
    }

    pub(crate) fn signature_scheme(&self) -> SignatureScheme {
        SignatureScheme(self.grease_value(GreaseIndex::SignatureAlgorithm))
    }

    pub(crate) fn extensions(&self) -> (ExtensionType, ExtensionType) {
        (
            ExtensionType(self.grease_value(GreaseIndex::Extension1)),
            ExtensionType(self.grease_value(GreaseIndex::Extension2)),
        )
    }

    pub(crate) fn ech_config_id(&self) -> u8 {
        self.grease[GreaseIndex::EchConfigId as usize]
    }

    pub(crate) fn permutation(&self) -> u64 {
        self.permutation
    }
}

/// BoringSSL's `ssl_grease_index_t`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum GreaseIndex {
    Cipher = 0,
    Group = 1,
    Extension1 = 2,
    Extension2 = 3,
    Version = 4,
    EchConfigId = 6,
    SignatureAlgorithm = 7,
}

pub(crate) fn permutation_key(seed: u64, ext: ExtensionType) -> u64 {
    let mut z = seed ^ (u64::from(u16::from(ext)) << 32) ^ 0x9e37_79b9_7f4a_7c15;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

pub(crate) fn is_grease(value: u16) -> bool {
    value & 0x0f0f == 0x0a0a && value >> 8 == value & 0xff
}
