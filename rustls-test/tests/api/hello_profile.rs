//! Tests for the BoringSSL-shaped `ClientHello` profile.

#![allow(clippy::disallowed_types, clippy::duplicate_mod)]

use std::collections::HashSet;
use std::sync::Arc;

use rustls::client::{ClientHelloProfile, SniHostName};
use rustls::crypto::CipherSuite;
use rustls::crypto::hpke::{HpkeAead, HpkeKdf, HpkeSymmetricCipherSuite};
use rustls::crypto::kx::NamedGroup;
use rustls::enums::ProtocolVersion;
use rustls::{ClientConfig, Connection, HandshakeKind, ServerConfig};
use rustls_test::{
    HandshakeBuffers, KeyType, make_client_config, make_server_config,
    make_server_config_with_kx_groups, server_name,
};

use super::provider;

const UNIMPLEMENTED_SUITE: CipherSuite = CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA;

const ADVERTISED_SUITES: [CipherSuite; 6] = [
    CipherSuite::TLS13_AES_128_GCM_SHA256,
    CipherSuite::TLS13_AES_256_GCM_SHA384,
    CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
    CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
    CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
    UNIMPLEMENTED_SUITE,
];

fn profile() -> ClientHelloProfile {
    let mut profile = ClientHelloProfile::new(ADVERTISED_SUITES.to_vec());
    profile.key_share_groups = vec![NamedGroup::secp256r1, NamedGroup::X25519];
    profile.grease = true;
    profile.grease_signature_algorithms = true;
    profile.permute_extensions = true;
    profile.ech_grease = Some(HpkeSymmetricCipherSuite {
        kdf_id: HpkeKdf::HKDF_SHA256,
        aead_id: HpkeAead::AES_128_GCM,
    });
    profile
}

fn profile_config() -> Arc<ClientConfig> {
    let mut config = make_client_config(KeyType::Rsa2048, &provider::DEFAULT_PROVIDER);
    config.client_hello_profile = Some(profile());
    Arc::new(config)
}

struct Hello {
    cipher_suites: Vec<u16>,
    extensions: Vec<(u16, Vec<u8>)>,
}

impl Hello {
    fn extension(&self, kind: u16) -> &[u8] {
        let mut found = self
            .extensions
            .iter()
            .filter(|(typ, _)| *typ == kind);
        let (_, body) = found
            .next()
            .unwrap_or_else(|| panic!("extension {kind:#06x} is missing"));
        assert!(found.next().is_none(), "extension {kind:#06x} repeats");
        body
    }
}

fn u16_at(data: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([data[at], data[at + 1]])
}

fn parse_client_hello(tls: &[u8]) -> Hello {
    assert_eq!(tls[0], 0x16, "a handshake record");
    let record = &tls[5..5 + usize::from(u16_at(tls, 3))];
    assert_eq!(record[0], 0x01, "a ClientHello");
    let body = &record[4..];
    let mut at = 2 + 32;
    at += 1 + usize::from(body[at]);
    let suites_len = usize::from(u16_at(body, at));
    let cipher_suites = body[at + 2..at + 2 + suites_len]
        .chunks(2)
        .map(|pair| u16_at(pair, 0))
        .collect();
    at += 2 + suites_len;
    at += 1 + usize::from(body[at]);
    let end = at + 2 + usize::from(u16_at(body, at));
    assert_eq!(end, body.len(), "extensions end the ClientHello");
    at += 2;
    let mut extensions = Vec::new();
    while at < end {
        let len = usize::from(u16_at(body, at + 2));
        extensions.push((u16_at(body, at), body[at + 4..at + 4 + len].to_vec()));
        at += 4 + len;
    }
    Hello {
        cipher_suites,
        extensions,
    }
}

fn client_hello(config: &Arc<ClientConfig>) -> Hello {
    let mut tls = Vec::new();
    config
        .connect(server_name("localhost"))
        .build(&mut tls)
        .unwrap();
    parse_client_hello(&tls)
}

fn is_grease(value: u16) -> bool {
    value & 0x0f0f == 0x0a0a && value >> 8 == value & 0xff
}

fn key_share_entries(body: &[u8]) -> Vec<(u16, Vec<u8>)> {
    assert_eq!(usize::from(u16_at(body, 0)), body.len() - 2);
    let mut entries = Vec::new();
    let mut at = 2;
    while at < body.len() {
        let len = usize::from(u16_at(body, at + 2));
        entries.push((u16_at(body, at), body[at + 4..at + 4 + len].to_vec()));
        at += 4 + len;
    }
    entries
}

#[test]
fn profile_advertises_its_suites_after_a_grease_suite() {
    let hello = client_hello(&profile_config());
    assert!(is_grease(hello.cipher_suites[0]));
    let advertised: Vec<u16> = ADVERTISED_SUITES
        .iter()
        .map(|suite| u16::from(*suite))
        .collect();
    assert_eq!(hello.cipher_suites[1..], advertised[..]);
}

#[test]
fn profile_signals_renegotiation_with_the_extension() {
    let hello = client_hello(&profile_config());
    assert!(!hello.cipher_suites.contains(&0x00ff));
    assert_eq!(hello.extension(0xff01), [0]);
}

#[test]
fn profile_places_grease_extensions_first_and_last() {
    let hello = client_hello(&profile_config());
    let (first, first_body) = hello.extensions.first().unwrap();
    let (last, last_body) = hello.extensions.last().unwrap();
    assert!(is_grease(*first));
    assert!(first_body.is_empty());
    assert!(is_grease(*last));
    assert_eq!(last_body, &[0]);
    assert_ne!(first, last);
    assert_eq!(
        hello
            .extensions
            .iter()
            .filter(|(typ, _)| is_grease(*typ))
            .count(),
        2
    );
}

#[test]
fn profile_greases_groups_versions_and_signature_algorithms() {
    let hello = client_hello(&profile_config());
    assert!(is_grease(u16_at(hello.extension(0x000a), 2)));
    let versions = hello.extension(0x002b);
    assert_eq!(usize::from(versions[0]), versions.len() - 1);
    assert!(is_grease(u16_at(versions, 1)));
    assert_eq!(versions[3..], [0x03, 0x04, 0x03, 0x03]);
    assert!(is_grease(u16_at(hello.extension(0x000d), 2)));
}

#[test]
fn profile_sends_a_grease_share_then_independent_shares() {
    let hello = client_hello(&profile_config());
    let entries = key_share_entries(hello.extension(0x0033));
    let groups: Vec<u16> = entries
        .iter()
        .map(|(group, _)| *group)
        .collect();
    assert!(is_grease(groups[0]));
    assert_eq!(entries[0].1, [0]);
    assert_eq!(
        groups[1..],
        [
            u16::from(NamedGroup::secp256r1),
            u16::from(NamedGroup::X25519)
        ]
    );
    assert_eq!(entries[1].1.len(), 65);
    assert_eq!(entries[2].1.len(), 32);
    assert_eq!(groups[0], u16_at(hello.extension(0x000a), 2));
}

#[test]
fn profile_sends_boringssl_shaped_ech_grease() {
    let hello = client_hello(&profile_config());
    let ech = hello.extension(0xfe0d);
    assert_eq!(ech[0], 0, "an outer ECHClientHello");
    assert_eq!(u16_at(ech, 1), 0x0001);
    assert_eq!(u16_at(ech, 3), 0x0001);
    assert_eq!(u16_at(ech, 6), 32);
    let payload_at = 8 + 32;
    let payload_len = usize::from(u16_at(ech, payload_at));
    assert_eq!(payload_at + 2 + payload_len, ech.len());
    assert!([144, 176, 208, 240].contains(&payload_len));
}

#[test]
fn profile_permutes_extensions_per_connection() {
    let config = profile_config();
    let mut orders = HashSet::new();
    for _ in 0..16 {
        let hello = client_hello(&config);
        let inner: Vec<u16> = hello.extensions[1..hello.extensions.len() - 1]
            .iter()
            .map(|(typ, _)| *typ)
            .collect();
        assert!(!inner.iter().any(|typ| is_grease(*typ)));
        orders.insert(inner);
    }
    assert!(orders.len() > 1, "every ClientHello used one extension order");
}

#[test]
fn server_name_indication_is_sent_byte_for_byte() {
    let host = b"Mixed.Case..-host.".to_vec();
    let mut tls = Vec::new();
    profile_config()
        .connect(server_name("localhost"))
        .with_server_name_indication(SniHostName::try_from(host.clone()).unwrap())
        .build(&mut tls)
        .unwrap();
    let hello = parse_client_hello(&tls);
    let mut expected = Vec::new();
    expected.extend_from_slice(&u16::try_from(host.len() + 3).unwrap().to_be_bytes());
    expected.push(0);
    expected.extend_from_slice(&u16::try_from(host.len()).unwrap().to_be_bytes());
    expected.extend_from_slice(&host);
    assert_eq!(hello.extension(0x0000), expected);
}

#[test]
fn empty_server_name_indication_is_rejected() {
    assert!(SniHostName::try_from(Vec::new()).is_err());
}

fn handshake(
    client_config: &Arc<ClientConfig>,
    server_config: &Arc<ServerConfig>,
    sni: Option<&[u8]>,
) -> Connection<rustls::ClientSide, rustls::Tcp> {
    let mut buf = HandshakeBuffers::default();
    let mut builder = client_config.connect(server_name("localhost"));
    if let Some(sni) = sni {
        builder = builder.with_server_name_indication(SniHostName::try_from(sni.to_vec()).unwrap());
    }
    let mut client = builder
        .build(&mut buf.client_output)
        .unwrap();
    let mut server = Connection::new(server_config.clone()).unwrap();
    buf.handshake_until_error(&mut client, &mut server)
        .unwrap();
    client
}

#[test]
fn server_may_select_any_independent_share() {
    for group in [provider::kx_group::X25519, provider::kx_group::SECP256R1] {
        let server_config = Arc::new(make_server_config_with_kx_groups(
            KeyType::Rsa2048,
            vec![group],
            &provider::DEFAULT_PROVIDER,
        ));
        let client = handshake(&profile_config(), &server_config, None);
        assert_eq!(
            client
                .negotiated_key_exchange_group()
                .unwrap()
                .name(),
            group.name()
        );
        assert_eq!(client.handshake_kind(), Some(HandshakeKind::Full));
    }
}

#[test]
fn profile_handshake_completes_after_hello_retry_request() {
    let server_config = Arc::new(make_server_config_with_kx_groups(
        KeyType::Rsa2048,
        vec![provider::kx_group::SECP384R1],
        &provider::DEFAULT_PROVIDER,
    ));
    let client = handshake(&profile_config(), &server_config, None);
    assert_eq!(
        client.handshake_kind(),
        Some(HandshakeKind::FullWithHelloRetryRequest)
    );
    assert_eq!(
        client
            .negotiated_key_exchange_group()
            .unwrap()
            .name(),
        NamedGroup::secp384r1
    );
}

#[test]
fn profile_handshake_completes_over_tls12() {
    let server_config = Arc::new(make_server_config(
        KeyType::Rsa2048,
        &provider::DEFAULT_TLS12_PROVIDER,
    ));
    let client = handshake(&profile_config(), &server_config, None);
    assert_eq!(client.protocol_version(), Some(ProtocolVersion::TLSv1_2));
}

#[test]
fn server_name_indication_partitions_the_session_cache() {
    let client_config = profile_config();
    let server_config = Arc::new(make_server_config_with_kx_groups(
        KeyType::Rsa2048,
        vec![provider::kx_group::X25519],
        &provider::DEFAULT_PROVIDER,
    ));
    let first = handshake(&client_config, &server_config, Some(b"first.test"));
    assert_eq!(first.handshake_kind(), Some(HandshakeKind::Full));
    let other = handshake(&client_config, &server_config, Some(b"other.test"));
    assert_eq!(other.handshake_kind(), Some(HandshakeKind::Full));
    let again = handshake(&client_config, &server_config, Some(b"first.test"));
    assert_eq!(again.handshake_kind(), Some(HandshakeKind::Resumed));
}
