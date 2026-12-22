//! Tests of the provider, without any PUT: every primitive of the list is computed (known-answer
//! vectors when an RFC gives one, a round trip otherwise), is deterministic, and fails without
//! panicking on malformed input.

use pkcs8::DecodePrivateKey as _;
use signature::hazmat::PrehashVerifier;
use signature::{Keypair, Verifier};

use super::aead::AeadAlg;
use super::block::BlockCipherAlg;
use super::hash::HashAlg;
use super::kx::{
    self, dh_custom, dh_custom_public, Classical, Curve, FfdheGroup, Hybrid, KxAlg, MlKemLevel,
};
use super::sign::{self, rsa_pkcs1_encrypt, sign, MlDsaLevel, SigAlg, SlhDsaParam};
use super::DetRng;

fn h(s: &str) -> Vec<u8> {
    hex::decode(s).expect("test vector")
}

const ALICE_KEY: &[u8] = include_bytes!("../../tlspuffin/assets/alice-key.der");
const RSA_PKCS8: &[u8] =
    include_bytes!("../../tlspuffin/src/tls/rustls/testdata/rsa2048key.pkcs8.der");
const P256_SEC1: &[u8] = include_bytes!("../../tlspuffin/src/tls/rustls/testdata/nistp256key.der");
const P256_PKCS8: &[u8] =
    include_bytes!("../../tlspuffin/src/tls/rustls/testdata/nistp256key.pkcs8.der");
const P384_SEC1: &[u8] = include_bytes!("../../tlspuffin/src/tls/rustls/testdata/nistp384key.der");
const P384_PKCS8: &[u8] =
    include_bytes!("../../tlspuffin/src/tls/rustls/testdata/nistp384key.pkcs8.der");
const ED25519_PKCS8: &[u8] = include_bytes!("../../tlspuffin/src/tls/rustls/testdata/eddsakey.der");

// ---------------------------------------------------------------- hashes, HMAC, HKDF, PRF

#[test]
fn hash_lengths() {
    for alg in HashAlg::ALL {
        assert_eq!(alg.digest(b"abc").len(), alg.output_len(), "{alg:?}");
        assert_eq!(alg.hmac(b"k", &[b"abc"]).len(), alg.output_len(), "{alg:?}");
    }
    // FIPS 180-2 / GB/T 32905 "abc" digests
    assert_eq!(
        HashAlg::Sha256.digest(b"abc"),
        h("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    );
    assert_eq!(
        HashAlg::Sm3.digest(b"abc"),
        h("66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0")
    );
    assert_eq!(
        HashAlg::digest_parts(HashAlg::Sha384, &[b"a", b"bc"]),
        HashAlg::Sha384.digest(b"abc")
    );
}

#[test]
fn hkdf_rfc5869_case1() {
    // RFC 5869 §A.1
    let prk = HashAlg::Sha256.hkdf_extract(&h("000102030405060708090a0b0c"), &[0x0b; 22]);
    assert_eq!(
        prk,
        h("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5")
    );
    let okm = HashAlg::Sha256
        .hkdf_expand(&prk, &h("f0f1f2f3f4f5f6f7f8f9"), 42)
        .unwrap();
    assert_eq!(
        okm,
        h("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")
    );
    // more than 255 * HashLen bytes is an error, not a panic
    assert!(HashAlg::Sha256
        .hkdf_expand(&prk, b"", 255 * 32 + 1)
        .is_err());
    assert!(HashAlg::Sm3
        .hkdf_expand_label(&prk, &[0; 250], b"", 16)
        .is_err());
    assert!(HashAlg::Sm3
        .hkdf_expand_label(&prk, b"key", &[0; 256], 16)
        .is_err());
    assert_eq!(
        HashAlg::Sm3
            .hkdf_expand_label(&prk, b"key", b"", 16)
            .unwrap()
            .len(),
        16
    );
}

#[test]
fn tls12_prf_vectors() {
    // the vectors of the fork's former PRF tests (tls12/prf.rs)
    let out = HashAlg::Sha256.tls12_prf(
        b"\x9b\xbe\x43\x6b\xa9\x40\xf0\x17\xb1\x76\x52\x84\x9a\x71\xdb\x35",
        b"test label",
        b"\xa0\xba\x9f\x93\x6c\xda\x31\x18\x27\xa6\xf7\x96\xff\xd5\x19\x8c",
        100,
    );
    assert_eq!(
        out,
        include_bytes!("../../tlspuffin/src/tls/rustls/testdata/prf-result.1.bin").to_vec()
    );
    let out = HashAlg::Sha512.tls12_prf(
        b"\xb0\x32\x35\x23\xc1\x85\x35\x99\x58\x4d\x88\x56\x8b\xbb\x05\xeb",
        b"test label",
        b"\xd4\x64\x0e\x12\xe4\xbc\xdb\xfb\x43\x7f\x03\xe6\xae\x41\x8e\xe5",
        196,
    );
    assert_eq!(
        out,
        include_bytes!("../../tlspuffin/src/tls/rustls/testdata/prf-result.2.bin").to_vec()
    );
}

// ---------------------------------------------------------------- AEADs and CBC

#[test]
fn chacha20_poly1305_rfc8439() {
    // RFC 8439 §2.8.2
    let pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    let key = h("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
    let nonce = h("070000004041424344454647");
    let aad = h("50515253c0c1c2c3c4c5c6c7");
    let sealed = AeadAlg::ChaCha20Poly1305
        .seal(&key, &nonce, &aad, pt)
        .unwrap();
    assert_eq!(
        sealed,
        h(concat!(
            "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b6116",
            "1ae10b594f09e26a7e902ecbd0600691"
        ))
    );
    assert_eq!(
        AeadAlg::ChaCha20Poly1305
            .open(&key, &nonce, &aad, &sealed)
            .unwrap(),
        pt
    );
}

#[test]
fn sm4_gcm_ccm_rfc8998() {
    // RFC 8998 §A.1 and §A.2
    let iv = h("00001234567800000000abcd");
    let key = h("0123456789abcdeffedcba9876543210");
    let pt = h("aaaaaaaaaaaaaaaabbbbbbbbbbbbbbbbccccccccccccccccddddddddddddddddeeeeeeeeeeeeeeeeffffffffffffffffeeeeeeeeeeeeeeeeaaaaaaaaaaaaaaaa");
    let aad = h("feedfacedeadbeeffeedfacedeadbeefabaddad2");
    let gcm = AeadAlg::Sm4Gcm.seal(&key, &iv, &aad, &pt).unwrap();
    assert_eq!(
        gcm,
        h("17f399f08c67d5ee19d0dc9969c4bb7d5fd46fd3756489069157b282bb200735d82710ca5c22f0ccfa7cbf93d496ac15a56834cbcf98c397b4024a2691233b8d83de3541e4c2b58177e065a9bf7b62ec")
    );
    let ccm = AeadAlg::Sm4Ccm.seal(&key, &iv, &aad, &pt).unwrap();
    assert_eq!(
        ccm,
        h("48af93501fa62adbcd414cce6034d895dda1bf8f132f042098661572e7483094fd12e518ce062c98acee28d95df4416bed31a2f04476c18bb40c84a74b97dc5b16842d4fa186f56ab33256971fa110f4")
    );
}

#[test]
fn integrity_only_rfc9150() {
    // RFC 9150 §5: encrypted_record = TLSInnerPlaintext || HMAC(write_key, nonce ||
    // additional_data || TLSInnerPlaintext); §6: key and IV of the hash's length
    for (hash, len) in [(HashAlg::Sha256, 32), (HashAlg::Sha384, 48)] {
        let alg = AeadAlg::IntegrityOnly(hash);
        assert_eq!(
            (alg.key_len(), alg.nonce_len(), alg.tag_len()),
            (len, len, len)
        );
        let key = vec![0x0b; len];
        let nonce = vec![0x0c; len];
        let aad = h("1703030015");
        let inner = b"\x14\x00\x00\x00\x16";
        let sealed = alg.seal(&key, &nonce, &aad, inner).unwrap();
        // the plaintext is not encrypted: the record carries it, then the tag
        assert_eq!(&sealed[..inner.len()], inner);
        let mut expected = Vec::new();
        expected.extend_from_slice(&nonce);
        expected.extend_from_slice(&aad);
        expected.extend_from_slice(inner);
        let tag = match hash {
            HashAlg::Sha256 => {
                use hmac::{KeyInit, Mac};
                let mut mac = hmac::Hmac::<sha2::Sha256>::new_from_slice(&key).unwrap();
                mac.update(&expected);
                mac.finalize().into_bytes().to_vec()
            }
            _ => {
                use hmac::{KeyInit, Mac};
                let mut mac = hmac::Hmac::<sha2::Sha384>::new_from_slice(&key).unwrap();
                mac.update(&expected);
                mac.finalize().into_bytes().to_vec()
            }
        };
        assert_eq!(&sealed[inner.len()..], &tag[..]);
        assert_eq!(alg.open(&key, &nonce, &aad, &sealed).unwrap(), inner);
        // the nonce, the additional data, the plaintext and the tag are all authenticated
        let mut other_nonce = nonce.clone();
        other_nonce[len - 1] ^= 1;
        assert!(alg.open(&key, &other_nonce, &aad, &sealed).is_err());
        assert!(alg.open(&key, &nonce, &h("1703030016"), &sealed).is_err());
        for i in [0, inner.len(), sealed.len() - 1] {
            let mut flipped = sealed.clone();
            flipped[i] ^= 0x80;
            assert!(alg.open(&key, &nonce, &aad, &flipped).is_err(), "byte {i}");
        }
        // a 12-byte nonce, the nonce of the AEADs, is refused
        assert!(alg.seal(&key, &nonce[..12], &aad, inner).is_err());
        assert!(alg.open(&key, &nonce[..12], &aad, &sealed).is_err());
    }
}

#[test]
fn aead_round_trips_and_failures() {
    for alg in AeadAlg::ALL {
        let key = vec![7; alg.key_len()];
        let nonce = vec![9; alg.nonce_len()];
        let sealed = alg.seal(&key, &nonce, b"aad", b"plaintext").unwrap();
        assert_eq!(sealed.len(), 9 + alg.tag_len(), "{alg:?}");
        assert_eq!(
            alg.open(&key, &nonce, b"aad", &sealed).unwrap(),
            b"plaintext",
            "{alg:?}"
        );
        let mut flipped = sealed.clone();
        flipped[0] ^= 1;
        assert!(alg.open(&key, &nonce, b"aad", &flipped).is_err(), "{alg:?}");
        assert!(alg.open(&key, &nonce, b"bad", &sealed).is_err(), "{alg:?}");
        assert!(
            alg.open(&key, &nonce, b"aad", &sealed[..3]).is_err(),
            "{alg:?}"
        );
        assert!(alg.open(&key, &nonce, b"aad", &[]).is_err(), "{alg:?}");
        assert!(alg.seal(&key[1..], &nonce, b"", b"").is_err(), "{alg:?}");
        assert!(alg.seal(&key, &nonce[1..], b"", b"").is_err(), "{alg:?}");
    }
}

#[test]
fn cbc_round_trips_and_failures() {
    for alg in BlockCipherAlg::ALL {
        let key = vec![3; alg.key_len()];
        let iv = vec![4u8; alg.block_len()];
        let ct = alg.cbc_encrypt(&key, &iv, &[5; 48]).unwrap();
        assert_eq!(ct.len(), 48);
        assert_eq!(alg.cbc_decrypt(&key, &iv, &ct).unwrap(), vec![5; 48]);
        assert!(alg.cbc_decrypt(&key, &iv, &ct[..5]).is_err());
        assert!(alg.cbc_encrypt(&key, &iv[..4], &[5; 16]).is_err());
        assert!(alg.cbc_encrypt(&key[1..], &iv, &[5; 16]).is_err());
    }
    // the HMAC of a CBC record: the primitives the TLS 1.2 CBC suites are built on
    assert_eq!(HashAlg::Sha1.hmac(&[1; 20], &[b"record"]).len(), 20);
}

/// Known answers: AES-128-CBC of NIST SP 800-38A §F.2.1 (first block), Triple DES of NIST SP 800-67
/// (Rev. 2, the example of its appendix: three keys; its first block is the ECB block of the
/// example, the next two are CBC, checked against `openssl enc -des-ede3-cbc -nopad`).
#[test]
fn cbc_known_answers() {
    let ct = BlockCipherAlg::Aes128
        .cbc_encrypt(
            &h("2b7e151628aed2a6abf7158809cf4f3c"),
            &h("000102030405060708090a0b0c0d0e0f"),
            &h("6bc1bee22e409f96e93d7e117393172a"),
        )
        .unwrap();
    assert_eq!(ct, h("7649abac8119b246cee98e9b12e9197d"));
    let key = h("0123456789abcdef23456789abcdef01456789abcdef0123");
    let ct = BlockCipherAlg::Des3
        .cbc_encrypt(&key, &[0; 8], b"The qufck brown fox jump")
        .unwrap();
    assert_eq!(ct, h("a826fd8ce53b855f854b649a0a3903c970d563820afe8b35"));
    assert_eq!(
        BlockCipherAlg::Des3
            .cbc_decrypt(&key, &[0; 8], &ct)
            .unwrap(),
        b"The qufck brown fox jump"
    );
}

// ---------------------------------------------------------------- key exchanges

#[test]
fn x25519_x448_rfc7748() {
    // RFC 7748 §5.2, first X25519 vector and second X448 vector
    let out = KxAlg::X25519
        .dh_agree_of(
            &h("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4"),
            &h("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c"),
        )
        .unwrap();
    assert_eq!(
        out,
        h("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552")
    );
    let out = KxAlg::X448
        .dh_agree_of(
            &h("203d494428b8399352665ddca42f9de8fef600908e0d461cb021f8c538345dd77c3e4806e25f46d3315c44e0a5b4371282dd2c8d5be3095f"),
            &h("0fbcc2f993cd56d3305b0b7d9e55d4c1a8fb5dbb52f8e9a1e9b6201b165d015894e56c4d3570bee52fe205e28a78b91cdfbde71ce8d157db"),
        )
        .unwrap();
    assert_eq!(
        out,
        h("884a02576239ff7a2f2f63b2db6a9ff37047ac13568e1e30fe63c4a7ad1b3ee3a5700df34321d62077e63633c575c1c954514e99da7c179d")
    );
}

#[test]
fn brainpool_rfc7027() {
    let vectors: [(Curve, &str, &str, &str, &str, &str); 3] = [
    // RFC 7027 §A.1
    (
        Curve::BrainpoolP256r1,
        "81db1ee100150ff2ea338d708271be38300cb54241d79950f77b063039804f1d",
        "0444106e913f92bc02a1705d9953a8414db95e1aaa49e81d9e85f929a8e3100be58ab4846f11caccb73ce49cbdd120f5a900a69fd32c272223f789ef10eb089bdc",
        "55e40bc41e37e3e2ad25c3c6654511ffa8474a91a0032087593852d3e7d76bd3",
        "048d2d688c6cf93e1160ad04cc4429117dc2c41825e1e9fca0addd34e6f1b39f7b990c57520812be512641e47034832106bc7d3e8dd0e4c7f1136d7006547cec6a",
        "89afc39d41d3b327814b80940b042590f96556ec91e6ae7939bce31f3a18bf2b",
    ),
    // RFC 7027 §A.2
    (
        Curve::BrainpoolP384r1,
        "1e20f5e048a5886f1f157c74e91bde2b98c8b52d58e5003d57053fc4b0bd65d6f15eb5d1ee1610df870795143627d042",
        "0468b665dd91c195800650cdd363c625f4e742e8134667b767b1b476793588f885ab698c852d4a6e77a252d6380fcaf06855bc91a39c9ec01dee36017b7d673a931236d2f1f5c83942d049e3fa20607493e0d038ff2fd30c2ab67d15c85f7faa59",
        "032640bc6003c59260f7250c3db58ce647f98e1260acce4acda3dd869f74e01f8ba5e0324309db6a9831497abac96670",
        "044d44326f269a597a5b58bba565da5556ed7fd9a8a9eb76c25f46db69d19dc8ce6ad18e404b15738b2086df37e71d1eb462d692136de56cbe93bf5fa3188ef58bc8a3a0ec6c1e151a21038a42e9185329b5b275903d192f8d4e1f32fe9cc78c48",
        "0bd9d3a7ea0b3d519d09d8e48d0785fb744a6b355e6304bc51c229fbbce239bbadf6403715c35d4fb2a5444f575d4f42",
    ),
    // RFC 7027 §A.3
    (
        Curve::BrainpoolP512r1,
        "16302ff0dbbb5a8d733dab7141c1b45acbc8715939677f6a56850a38bd87bd59b09e80279609ff333eb9d4c061231fb26f92eeb04982a5f1d1764cad57665422",
        "040a420517e406aac0acdce90fcd71487718d3b953efd7fbec5f7f27e28c6149999397e91e029e06457db2d3e640668b392c2a7e737a7f0bf04436d11640fd09fd72e6882e8db28aad36237cd25d580db23783961c8dc52dfa2ec138ad472a0fcef3887cf62b623b2a87de5c588301ea3e5fc269b373b60724f5e82a6ad147fde7",
        "230e18e1bcc88a362fa54e4ea3902009292f7f8033624fd471b5d8ace49d12cfabbc19963dab8e2f1eba00bffb29e4d72d13f2224562f405cb80503666b25429",
        "049d45f66de5d67e2e6db6e93a59ce0bb48106097ff78a081de781cdb31fce8ccbaaea8dd4320c4119f1e9cd437a2eab3731fa9668ab268d871deda55a5473199f2fdc313095bcdd5fb3a91636f07a959c8e86b5636a1e930e8396049cb481961d365cc11453a06c719835475b12cb52fc3c383bce35e27ef194512b71876285fa",
        "a7927098655f1f9976fa50a9d566865dc530331846381c87256baf3226244b76d36403c024d7bbf0aa0803eaff405d3d24f11a9b5c0bef679fe1454b21c4cd1f",
    ),
    ];
    for (curve, da, qa, db, qb, z) in vectors {
        assert_eq!(
            KxAlg::Ecdh(curve).dh_public_of(&h(da)).unwrap(),
            h(qa),
            "{curve:?} qA"
        );
        assert_eq!(
            KxAlg::Ecdh(curve).dh_public_of(&h(db)).unwrap(),
            h(qb),
            "{curve:?} qB"
        );
        assert_eq!(
            KxAlg::Ecdh(curve).dh_agree_of(&h(da), &h(qb)).unwrap(),
            h(z),
            "{curve:?} A"
        );
        assert_eq!(
            KxAlg::Ecdh(curve).dh_agree_of(&h(db), &h(qa)).unwrap(),
            h(z),
            "{curve:?} B"
        );
    }
}

#[test]
fn ffdhe_primes() {
    for group in FfdheGroup::ALL {
        let p = group.prime();
        assert_eq!(p.len() * 8, group.bits(), "{group:?}");
        assert_eq!(&p[..8], &[0xff; 8], "{group:?}");
        assert_eq!(&p[p.len() - 8..], &[0xff; 8], "{group:?}");
    }
}

/// Every key exchange: the client and the server agree, deterministically, and a different seed
/// gives a different share.
#[test]
fn key_exchanges_agree() {
    for alg in KxAlg::all() {
        let client = alg.client_share(b"client").unwrap();
        assert_eq!(client, alg.client_share(b"client").unwrap(), "{alg:?}");
        assert_ne!(client, alg.client_share(b"other").unwrap(), "{alg:?}");
        let (server, server_secret) = alg.server_share(b"server", &client).unwrap();
        assert_eq!(
            (server.clone(), server_secret.clone()),
            alg.server_share(b"server", &client).unwrap(),
            "{alg:?}"
        );
        let client_secret = alg.client_secret(b"client", &server).unwrap();
        assert_eq!(client_secret, server_secret, "{alg:?}");
        assert!(!client_secret.is_empty(), "{alg:?}");
        if !alg.is_kem() {
            assert_eq!(alg.dh_public(b"server").unwrap(), server, "{alg:?}");
            let private = alg.dh_private(b"server").unwrap();
            assert_eq!(alg.dh_public_of(&private).unwrap(), server, "{alg:?}");
            assert_eq!(
                alg.dh_agree_of(&private, &client).unwrap(),
                server_secret,
                "{alg:?}"
            );
        }
    }
}

#[test]
fn key_exchange_shares_have_the_tls_lengths() {
    let len = |alg: KxAlg| alg.client_share(b"s").unwrap().len();
    assert_eq!(len(KxAlg::X25519), 32);
    assert_eq!(len(KxAlg::X448), 56);
    assert_eq!(len(KxAlg::Ecdh(Curve::P256)), 65);
    assert_eq!(len(KxAlg::Ecdh(Curve::P384)), 97);
    assert_eq!(len(KxAlg::Ecdh(Curve::P521)), 133);
    assert_eq!(len(KxAlg::Ecdh(Curve::Sm2)), 65);
    assert_eq!(len(KxAlg::Ffdhe(FfdheGroup::Ffdhe2048)), 256);
    assert_eq!(len(KxAlg::MlKem(MlKemLevel::MlKem768)), 1184);
    let (ct, _) = KxAlg::MlKem(MlKemLevel::MlKem768)
        .server_share(
            b"s",
            &KxAlg::MlKem(MlKemLevel::MlKem768)
                .client_share(b"c")
                .unwrap(),
        )
        .unwrap();
    assert_eq!(ct.len(), 1088);
}

/// The hybrids of RFC 10024 §4.1-4.3 and draft-yang-tls-hybrid-sm2-mlkem-03 §2.3: the lengths of
/// the shares and the secret, and the order of the parts: each part equals the share or the secret
/// of its algorithm alone, with the same seed.
#[test]
fn hybrids_have_the_rfc_layout() {
    // hybrid, client share, server share, secret (bytes)
    let expected = [
        (Hybrid::X25519_MLKEM768, 1216, 1120, 64),
        (Hybrid::SECP256R1_MLKEM768, 1249, 1153, 64),
        (Hybrid::SECP384R1_MLKEM1024, 1665, 1665, 80),
        (Hybrid::CURVESM2_MLKEM768, 1249, 1153, 64),
    ];
    for (h, client_len, server_len, secret_len) in expected {
        let alg = KxAlg::Hybrid(h);
        let kem = KxAlg::MlKem(h.kem);
        let classical = h.classical.alg();
        assert_eq!(
            alg.kem_share_lens(),
            Some((client_len, server_len)),
            "{h:?}"
        );
        let client = alg.client_share(b"c").unwrap();
        assert_eq!(client.len(), client_len, "{h:?}");
        let ek = kem.client_share(b"c").unwrap();
        let public = classical.dh_public(b"c").unwrap();
        let ordered = |a: &[u8], b: &[u8]| -> Vec<u8> {
            if h.kem_first {
                [a, b].concat()
            } else {
                [b, a].concat()
            }
        };
        assert_eq!(client, ordered(&ek, &public), "{h:?}");
        let (server, secret) = alg.server_share(b"s", &client).unwrap();
        assert_eq!(server.len(), server_len, "{h:?}");
        assert_eq!(secret.len(), secret_len, "{h:?}");
        let (ct, kem_secret) = kem.server_share(b"s", &ek).unwrap();
        let (server_public, classical_secret) = classical.server_share(b"s", &public).unwrap();
        assert_eq!(server, ordered(&ct, &server_public), "{h:?}");
        assert_eq!(secret, ordered(&kem_secret, &classical_secret), "{h:?}");
        assert_eq!(alg.client_secret(b"c", &server).unwrap(), secret, "{h:?}");
    }
    // X25519MLKEM768 begins with the encapsulation key, the others with a point (0x04)
    let x = KxAlg::Hybrid(Hybrid::X25519_MLKEM768)
        .client_share(b"c")
        .unwrap();
    assert_eq!(
        x[..1184],
        KxAlg::MlKem(MlKemLevel::MlKem768)
            .client_share(b"c")
            .unwrap()[..]
    );
    for h in [
        Hybrid::SECP256R1_MLKEM768,
        Hybrid::SECP384R1_MLKEM1024,
        Hybrid::CURVESM2_MLKEM768,
    ] {
        assert_eq!(KxAlg::Hybrid(h).client_share(b"c").unwrap()[0], 4, "{h:?}");
    }
    assert_eq!(Classical::X25519.public_len(), 32);
}

/// The encapsulation key check (FIPS 203 §7.2) tells a client's share from a server's: true for
/// an encapsulation key, false for a ciphertext (of the same length for ML-KEM-1024), for a key
/// one of whose coefficients is q = 3329, for another length, and for Diffie-Hellman.
#[test]
fn encapsulation_keys_are_told_from_ciphertexts() {
    for alg in KxAlg::all().into_iter().filter(|a| a.is_kem()) {
        let client = alg.client_share(b"c").unwrap();
        let (server, _) = alg.server_share(b"s", &client).unwrap();
        assert!(alg.is_encapsulation_key(&client), "{alg:?}");
        assert!(!alg.is_encapsulation_key(&server), "{alg:?}");
        assert!(!alg.is_encapsulation_key(&client[1..]), "{alg:?}");
        // the first coefficient of the ML-KEM part set to q (12 bits, little-endian)
        let offset = match alg {
            KxAlg::Hybrid(h) => h.ranges(h.kem.encapsulation_key_len()).0.start,
            _ => 0,
        };
        let mut bad = client.clone();
        bad[offset] = 0x01;
        bad[offset + 1] = (bad[offset + 1] & 0xf0) | 0x0d;
        assert!(!alg.is_encapsulation_key(&bad), "{alg:?}");
        assert!(alg.server_share(b"s", &bad).is_err(), "{alg:?}");
    }
    assert_eq!(
        KxAlg::MlKem(MlKemLevel::MlKem1024).kem_share_lens(),
        Some((1568, 1568))
    );
    let x25519 = KxAlg::X25519.client_share(b"c").unwrap();
    assert!(!KxAlg::X25519.is_encapsulation_key(&x25519));
}

#[test]
fn dh_custom_parameters() {
    let p = FfdheGroup::Ffdhe2048.prime();
    let peer = dh_custom_public(&p, &[2], b"peer").unwrap();
    let (ours, shared) = dh_custom(&p, &[2], b"us", &peer).unwrap();
    let (_, shared_peer) = dh_custom(&p, &[2], b"peer", &ours).unwrap();
    assert_eq!(shared, shared_peer);
    assert_eq!(shared.len(), p.len());
    // invalid parameters and peer values (RFC 7919 §5.1)
    assert!(dh_custom(&[4], &[2], b"us", &[3]).is_err());
    assert!(dh_custom(&[], &[2], b"us", &[3]).is_err());
    assert!(dh_custom(&p, &[1], b"us", &peer).is_err());
    assert!(dh_custom(&p, &[2], b"us", &[1]).is_err());
    assert!(dh_custom(&p, &[2], b"us", &[0]).is_err());
    let mut p_minus_one = p.clone();
    *p_minus_one.last_mut().unwrap() -= 1;
    assert!(dh_custom(&p, &[2], b"us", &p_minus_one).is_err());
    assert!(dh_custom(&p, &[2], b"us", &p).is_err());
    let too_big = vec![0xffu8; kx::MAX_DH_PRIME_BITS / 8 + 1];
    assert!(dh_custom(&too_big, &[2], b"us", &[3]).is_err());
}

// ---------------------------------------------------------------- signatures

fn ecdsa_verify<C>(curve: Curve, hash: HashAlg, key: &[u8], data: &[u8], der: &[u8])
where
    C: ecdsa::EcdsaCurve + elliptic_curve::CurveArithmetic + pkcs8::AssociatedOid,
    ecdsa::VerifyingKey<C>: PrehashVerifier<ecdsa::Signature<C>>,
    elliptic_curve::FieldBytesSize<C>: elliptic_curve::sec1::ModulusSize,
    elliptic_curve::AffinePoint<C>:
        elliptic_curve::sec1::FromSec1Point<C> + elliptic_curve::sec1::ToSec1Point<C>,
    ecdsa::der::MaxSize<C>: elliptic_curve::array::ArraySize,
    <elliptic_curve::FieldBytesSize<C> as core::ops::Add>::Output:
        core::ops::Add<ecdsa::der::MaxOverhead> + elliptic_curve::array::ArraySize,
{
    let secret = elliptic_curve::SecretKey::<C>::from_slice(key).unwrap();
    let vk = ecdsa::VerifyingKey::<C>::from(&secret.public_key());
    let sig = ecdsa::Signature::<C>::from_der(der).unwrap();
    vk.verify_prehash(&hash.digest(data), &sig)
        .unwrap_or_else(|_| panic!("ECDSA over {curve:?} with {hash:?} does not verify"));
}

#[test]
fn ecdsa_rfc6979_p256_sha256() {
    // RFC 6979 §A.2.5, message "sample" with SHA-256: the nonce is the deterministic one
    let x = h("c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721");
    let der = sign(SigAlg::Ecdsa(Curve::P256, HashAlg::Sha256), &x, b"sample").unwrap();
    let sig = p256::ecdsa::Signature::from_der(&der).unwrap();
    assert_eq!(
        sig.to_bytes().to_vec(),
        h(concat!(
            "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716",
            "f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8"
        ))
    );
}

#[test]
fn ecdsa_all_curves_and_hashes() {
    let data = b"tlspuffin";
    for curve in Curve::ALL.into_iter().filter(|c| *c != Curve::Sm2) {
        let mut key = vec![0x42; curve.field_len()];
        key[0] = 0x01; // below the order of every curve
        for hash in [
            HashAlg::Sha1,
            HashAlg::Sha256,
            HashAlg::Sha384,
            HashAlg::Sha512,
        ] {
            let alg = SigAlg::Ecdsa(curve, hash);
            let der = sign(alg, &key, data).unwrap();
            assert_eq!(der, sign(alg, &key, data).unwrap(), "{alg:?} deterministic");
            match curve {
                Curve::P256 => ecdsa_verify::<p256::NistP256>(curve, hash, &key, data, &der),
                Curve::P384 => ecdsa_verify::<p384::NistP384>(curve, hash, &key, data, &der),
                Curve::P521 => ecdsa_verify::<p521::NistP521>(curve, hash, &key, data, &der),
                Curve::BrainpoolP256r1 => {
                    ecdsa_verify::<bp256::BrainpoolP256r1>(curve, hash, &key, data, &der)
                }
                Curve::BrainpoolP384r1 => {
                    ecdsa_verify::<bp384::BrainpoolP384r1>(curve, hash, &key, data, &der)
                }
                Curve::BrainpoolP512r1 => {
                    ecdsa_verify::<super::bp512::BrainpoolP512r1>(curve, hash, &key, data, &der)
                }
                Curve::Sm2 => unreachable!(),
            }
        }
    }
}

#[test]
fn ecdsa_key_formats() {
    // SEC1 and PKCS#8 encodings of the same keys (the fork's test data)
    for (sec1, pkcs8, curve) in [
        (P256_SEC1, P256_PKCS8, Curve::P256),
        (P384_SEC1, P384_PKCS8, Curve::P384),
    ] {
        let alg = SigAlg::Ecdsa(curve, HashAlg::Sha256);
        assert_eq!(
            sign(alg, sec1, b"m").unwrap(),
            sign(alg, pkcs8, b"m").unwrap(),
            "{curve:?}"
        );
    }
    // a key of the wrong curve
    assert!(sign(
        SigAlg::Ecdsa(Curve::P384, HashAlg::Sha384),
        P256_PKCS8,
        b"m"
    )
    .is_err());
}

#[test]
fn eddsa_rfc8032() {
    // RFC 8032 §7.1 TEST 1
    let sig = sign(
        SigAlg::Ed25519,
        &h("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"),
        b"",
    )
    .unwrap();
    assert_eq!(
        sig,
        h("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
    );
    // RFC 8032 §7.4 "Blank"
    let sig = sign(
        SigAlg::Ed448,
        &h("6c82a562cb808d10d632be89c8513ebf6c929f34ddfa8c9f63c9960ef6e348a3528c8a3fcc2f044e39a3fc5b94492f8f032e7549a20098f95b"),
        b"",
    )
    .unwrap();
    assert_eq!(
        sig,
        h("533a37f6bbe457251f023c0d88f976ae2dfb504a843e34d2074fd823d41a591f2b233f034f628281f2fd7a22ddd47d7828c59bd0a21bfd3980ff0d2028d4b18a9df63e006c5d1c2d345b925d8dc00b4104852db99ac5c7cdda8530a113a0f4dbb61149f05a7363268c71d95808ff2e652600")
    );
    // PKCS#8 Ed25519 key of the fork's test data
    assert_eq!(
        sign(SigAlg::Ed25519, ED25519_PKCS8, b"m").unwrap().len(),
        64
    );
}

#[test]
fn sm2_sm3() {
    let key = [0x42u8; 32];
    let sig = sign(SigAlg::Sm2Sm3, &key, b"tlspuffin").unwrap();
    assert_eq!(sig, sign(SigAlg::Sm2Sm3, &key, b"tlspuffin").unwrap());
    let secret = sm2::SecretKey::from_slice(&key).unwrap();
    let vk = sm2::dsa::VerifyingKey::new(sign::SM2_TLS13_DISTID, secret.public_key()).unwrap();
    vk.verify(b"tlspuffin", &sm2::dsa::Signature::from_der(&sig).unwrap())
        .unwrap();
}

#[test]
fn rsa_pkcs1_and_pss() {
    use rsa::pkcs1::DecodeRsaPrivateKey;
    let key = rsa::PrivateKey::from_pkcs1_der(ALICE_KEY).unwrap();
    let public = key.to_public_key();
    for hash in [
        HashAlg::Sha1,
        HashAlg::Sha224,
        HashAlg::Sha256,
        HashAlg::Sha384,
        HashAlg::Sha512,
    ] {
        let pkcs1 = sign(SigAlg::RsaPkcs1(hash), ALICE_KEY, b"m").unwrap();
        let pss = sign(SigAlg::RsaPss(hash), ALICE_KEY, b"m").unwrap();
        assert_eq!(
            pss,
            sign(SigAlg::RsaPss(hash), ALICE_KEY, b"m").unwrap(),
            "{hash:?}"
        );
        assert_ne!(
            pss,
            sign(SigAlg::RsaPss(hash), ALICE_KEY, b"n").unwrap(),
            "{hash:?}"
        );
        macro_rules! verify {
            ($d:ty) => {{
                rsa::pkcs1v15::VerifyingKey::<$d>::new(public.clone())
                    .verify(
                        b"m",
                        &rsa::pkcs1v15::Signature::try_from(&pkcs1[..]).unwrap(),
                    )
                    .unwrap();
                rsa::pss::VerifyingKey::<$d>::new(public.clone())
                    .verify(b"m", &rsa::pss::Signature::try_from(&pss[..]).unwrap())
                    .unwrap();
            }};
        }
        match hash {
            HashAlg::Sha1 => verify!(sha1::Sha1),
            HashAlg::Sha224 => verify!(sha2::Sha224),
            HashAlg::Sha256 => verify!(sha2::Sha256),
            HashAlg::Sha384 => verify!(sha2::Sha384),
            HashAlg::Sha512 => verify!(sha2::Sha512),
            HashAlg::Sm3 => unreachable!(),
        }
    }
    // PKCS#1 and PKCS#8 encodings of the same key sign alike
    let alg = SigAlg::RsaPkcs1(HashAlg::Sha256);
    assert_eq!(
        sign(alg, RSA_PKCS8, b"m").unwrap(),
        sign(
            alg,
            include_bytes!("../../tlspuffin/src/tls/rustls/testdata/rsa2048key.pkcs1.der"),
            b"m"
        )
        .unwrap()
    );
    assert!(sign(SigAlg::RsaPkcs1(HashAlg::Sm3), ALICE_KEY, b"m").is_err());
}

#[test]
fn rsa_encryption_static_rsa() {
    use rsa::pkcs1::DecodeRsaPrivateKey;
    use rsa::pkcs8::EncodePublicKey;
    let key = rsa::PrivateKey::from_pkcs1_der(ALICE_KEY).unwrap();
    let spki = key.to_public_key().to_public_key_der().unwrap();
    let premaster = [3u8; 48];
    let ct = rsa_pkcs1_encrypt(spki.as_bytes(), &premaster, b"seed").unwrap();
    assert_eq!(
        ct,
        rsa_pkcs1_encrypt(spki.as_bytes(), &premaster, b"seed").unwrap()
    );
    assert_eq!(key.decrypt(rsa::Pkcs1v15Encrypt, &ct).unwrap(), premaster);
    assert!(rsa_pkcs1_encrypt(&[1, 2, 3], &premaster, b"seed").is_err());
}

/// Decryption reads what encryption writes; the raw RSAEP of the block that PKCS#1 v1.5 encodes
/// gives the same ciphertext; a malformed block (RFC 8017 §7.2.2 step 3) does not give its message
/// back: the decryption rejects it implicitly, deterministically.
#[test]
fn rsa_decryption_and_raw_blocks() {
    use rsa::pkcs1::DecodeRsaPrivateKey;
    use rsa::pkcs8::EncodePublicKey;
    let key = rsa::PrivateKey::from_pkcs1_der(ALICE_KEY).unwrap();
    let spki = key.to_public_key().to_public_key_der().unwrap();
    let spki = spki.as_bytes();
    let premaster = [3u8; 48];
    let ct = rsa_pkcs1_encrypt(spki, &premaster, b"seed").unwrap();
    assert_eq!(sign::rsa_pkcs1_decrypt(ALICE_KEY, &ct).unwrap(), premaster);
    let k = sign::rsa_modulus_len(spki).unwrap();
    assert_eq!(k, 256);
    // 00 02 PS 00 M, PS non-zero: the raw encryption decrypts like a padded one
    let block = |first: u8, typ: u8, ps: usize, sep: Option<u8>, msg: &[u8]| {
        let mut b = vec![first, typ];
        b.extend(std::iter::repeat_n(0x55, ps));
        b.extend(sep);
        b.extend_from_slice(msg);
        b
    };
    let good = block(0, 2, k - 3 - 48, Some(0), &premaster);
    let ct = sign::rsa_raw_encrypt(spki, &good).unwrap();
    assert_eq!(ct.len(), k);
    assert_eq!(sign::rsa_pkcs1_decrypt(ALICE_KEY, &ct).unwrap(), premaster);
    for bad in [
        block(1, 2, k - 3 - 48, Some(0), &premaster),
        block(0, 1, k - 3 - 48, Some(0), &premaster),
        block(0, 2, k - 2, None, &[]),
        // a padding string shorter than 8 bytes
        block(0, 2, 7, Some(0), &vec![9; k - 10]),
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(bad.1.len(), k);
        let ct = sign::rsa_raw_encrypt(spki, &bad.1).unwrap();
        // implicit rejection: a message drawn from the key and the ciphertext, not the block's
        let out = sign::rsa_pkcs1_decrypt(ALICE_KEY, &ct).unwrap();
        assert_ne!(out, premaster, "block {}", bad.0);
        assert_eq!(out, sign::rsa_pkcs1_decrypt(ALICE_KEY, &ct).unwrap());
    }
    // a block that is not below the modulus, or longer than it: an error
    assert!(sign::rsa_raw_encrypt(spki, &vec![0xff; k]).is_err());
    assert!(sign::rsa_raw_encrypt(spki, &vec![0; k + 1]).is_err());
    // a ciphertext of the wrong length, a wrong key: an error, never a panic
    assert!(sign::rsa_pkcs1_decrypt(ALICE_KEY, &ct[1..]).is_err());
    assert!(sign::rsa_pkcs1_decrypt(&[1, 2, 3], &ct).is_err());
    for input in adversarial_inputs(&[16, 128, 256, 270]) {
        let _ = sign::rsa_pkcs1_decrypt(ALICE_KEY, &input);
        let _ = sign::rsa_raw_encrypt(spki, &input);
        let _ = sign::rsa_raw_encrypt(&input, &premaster);
        let _ = sign::rsa_modulus_len(&input);
    }
}

#[test]
fn ml_dsa() {
    for level in [
        MlDsaLevel::MlDsa44,
        MlDsaLevel::MlDsa65,
        MlDsaLevel::MlDsa87,
    ] {
        let seed = [0x42u8; 32];
        let sig = sign(SigAlg::MlDsa(level), &seed, b"tlspuffin").unwrap();
        assert_eq!(
            sig,
            sign(SigAlg::MlDsa(level), &seed, b"tlspuffin").unwrap(),
            "{level:?}"
        );
        macro_rules! verify {
            ($p:ty) => {{
                let sk = ml_dsa::SigningKey::<$p>::from_seed(&seed.into());
                let sig = ml_dsa::Signature::<$p>::try_from(&sig[..]).unwrap();
                sk.verifying_key().verify(b"tlspuffin", &sig).unwrap();
            }};
        }
        match level {
            MlDsaLevel::MlDsa44 => verify!(ml_dsa::MlDsa44),
            MlDsaLevel::MlDsa65 => verify!(ml_dsa::MlDsa65),
            MlDsaLevel::MlDsa87 => verify!(ml_dsa::MlDsa87),
        }
    }
}

/// The fast parameter sets of both hash families at every security level, and one small
/// ("s") set: an "s" signature takes seconds in a debug build (8 s for SHA2-128s).
#[test]
fn slh_dsa() {
    for param in [
        SlhDsaParam::Sha2_128f,
        SlhDsaParam::Sha2_192f,
        SlhDsaParam::Sha2_256f,
        SlhDsaParam::Shake128f,
        SlhDsaParam::Shake192f,
        SlhDsaParam::Shake256f,
        SlhDsaParam::Sha2_128s,
    ] {
        let key = sign::slhdsa_key_from_seeds(param, b"seed");
        assert_eq!(key.len(), 4 * param.n(), "{param:?}");
        let sig = sign(SigAlg::SlhDsa(param), &key, b"tlspuffin").unwrap();
        assert_eq!(
            sig,
            sign(SigAlg::SlhDsa(param), &key, b"tlspuffin").unwrap(),
            "{param:?}"
        );
        macro_rules! verify {
            ($p:ty) => {{
                let sk = slh_dsa::SigningKey::<$p>::try_from(&key[..]).unwrap();
                let vk: &slh_dsa::VerifyingKey<$p> = sk.as_ref();
                let sig = slh_dsa::Signature::<$p>::try_from(&sig[..]).unwrap();
                vk.verify(b"tlspuffin", &sig).unwrap();
            }};
        }
        match param {
            SlhDsaParam::Sha2_128f => verify!(slh_dsa::Sha2_128f),
            SlhDsaParam::Sha2_192f => verify!(slh_dsa::Sha2_192f),
            SlhDsaParam::Sha2_256f => verify!(slh_dsa::Sha2_256f),
            SlhDsaParam::Shake128f => verify!(slh_dsa::Shake128f),
            SlhDsaParam::Shake192f => verify!(slh_dsa::Shake192f),
            SlhDsaParam::Shake256f => verify!(slh_dsa::Shake256f),
            SlhDsaParam::Sha2_128s => verify!(slh_dsa::Sha2_128s),
            _ => unreachable!(),
        }
    }
}

// ---------------------------------------------------------------- no panic on adversarial input

/// Inputs an attacker term can give: empty, short, long, and the right length filled with noise.
fn adversarial_inputs(lengths: &[usize]) -> Vec<Vec<u8>> {
    let mut rng = DetRng::new(b"adversarial", &[]);
    let mut inputs = vec![vec![], vec![0], vec![0xff; 3], vec![0; 64], vec![0xff; 600]];
    for len in lengths {
        inputs.push(rng.bytes(*len));
        inputs.push(vec![0; *len]);
        inputs.push(vec![0xff; *len]);
        if *len > 0 {
            inputs.push(rng.bytes(len - 1));
            inputs.push(rng.bytes(len + 1));
        }
    }
    inputs
}

#[test]
fn no_panic_on_adversarial_input() {
    // key exchanges: peer shares of every interesting length
    let share_lengths = [
        32, 56, 65, 97, 133, 129, 256, 384, 512, 768, 1024, 800, 1088, 1184, 1568, 1120, 1153,
        1216, 1249, 1665,
    ];
    for alg in KxAlg::all() {
        let alg_cheap = !matches!(alg, KxAlg::Ffdhe(g) if g.bits() > 3072);
        let inputs = if alg_cheap {
            adversarial_inputs(&share_lengths)
        } else {
            adversarial_inputs(&[alg.client_share(b"x").unwrap().len()])
        };
        for input in inputs {
            let _ = alg.dh_public_of(&input);
            let _ = alg.dh_agree_of(&input, &input);
            let _ = alg.server_share(b"seed", &input);
            let _ = alg.client_secret(b"seed", &input);
            let _ = alg.dh_agree(b"seed", &input);
            let _ = alg.is_encapsulation_key(&input);
        }
    }
    for p in adversarial_inputs(&[1, 2, 8, 255, 256]) {
        let _ = dh_custom(&p, &[2], b"seed", &[5]);
        let _ = dh_custom(&FfdheGroup::Ffdhe2048.prime(), &p, b"seed", &[5]);
    }
    // AEADs and CBC
    for input in adversarial_inputs(&[1, 8, 12, 15, 16, 17, 32, 33]) {
        for alg in AeadAlg::ALL {
            let _ = alg.open(&input, &input, &input, &input);
            let _ = alg.open(&[1; 48][..alg.key_len()], &[1; 12], b"", &input);
            let _ = alg.open(
                &[1; 48][..alg.key_len()],
                &[1; 48][..alg.nonce_len()],
                b"",
                &input,
            );
            let _ = alg.seal(&input, &[1; 12], b"", b"x");
            let _ = alg.seal(&input, &input, &input, &input);
        }
        for alg in BlockCipherAlg::ALL {
            let _ = alg.cbc_decrypt(&input, &input, &input);
            let _ = alg.cbc_decrypt(
                &[1; 32][..alg.key_len()],
                &[1; 16][..alg.block_len()],
                &input,
            );
        }
    }
    // signatures: malformed keys of every family (data is anything: it is hashed)
    let mut algs = vec![
        SigAlg::Ed25519,
        SigAlg::Ed448,
        SigAlg::Sm2Sm3,
        SigAlg::MlDsa(MlDsaLevel::MlDsa44),
        SigAlg::SlhDsa(SlhDsaParam::Sha2_128f),
    ];
    for hash in HashAlg::ALL {
        algs.push(SigAlg::RsaPkcs1(hash));
        algs.push(SigAlg::RsaPss(hash));
        algs.extend(Curve::ALL.into_iter().map(|c| SigAlg::Ecdsa(c, hash)));
    }
    let mut truncated_keys = vec![
        ALICE_KEY[..ALICE_KEY.len() / 2].to_vec(),
        P256_PKCS8[..P256_PKCS8.len() - 1].to_vec(),
        ED25519_PKCS8[..10].to_vec(),
    ];
    truncated_keys.extend(adversarial_inputs(&[16, 24, 32, 48, 57, 64, 66, 96, 128]));
    for alg in algs {
        for key in &truncated_keys {
            let _ = sign(alg, key, b"data");
        }
    }
    // a 1024-bit key cannot carry a SHA-512 PSS signature (2 + 64 + 64 > 128 bytes): an error,
    // not a panic
    let small = {
        use rsa::pkcs1::EncodeRsaPrivateKey;
        let mut rng = DetRng::new(b"small rsa", &[]);
        rsa::PrivateKey::new(&mut rng, 1024)
            .unwrap()
            .to_pkcs1_der()
            .unwrap()
            .as_bytes()
            .to_vec()
    };
    assert!(sign(SigAlg::RsaPss(HashAlg::Sha512), &small, b"data").is_err());
    for input in adversarial_inputs(&[16, 128, 256, 270]) {
        let _ = rsa_pkcs1_encrypt(&input, b"premaster", b"seed");
    }
}

#[test]
fn det_rng_streams() {
    let a = DetRng::new(b"label", &[b"x", b"y"]).bytes(100);
    assert_eq!(a, DetRng::new(b"label", &[b"x", b"y"]).bytes(100));
    assert_ne!(a, DetRng::new(b"label", &[b"xy"]).bytes(100));
    assert_ne!(a, DetRng::new(b"other", &[b"x", b"y"]).bytes(100));
}

/// The modulus of each curve is its field's: `p - 1` is a field element, `p` is not (the
/// arithmetic of the RustCrypto crates and of bp512 checks the constants); X25519 and X448 are
/// those of RFC 7748 §4.1-4.2.
#[test]
fn moduli_of_the_fields() {
    use elliptic_curve::ff::PrimeField;

    fn check<C>(curve: Curve)
    where
        C: primeorder::PrimeCurveParams,
    {
        let p = curve.modulus();
        assert_eq!(p.len(), curve.field_len(), "{curve:?}");
        let mut p_minus_one = p.clone();
        *p_minus_one.last_mut().unwrap() -= 1; // p is odd
        let repr = |bytes: &[u8]| {
            let mut repr = <C::FieldElement as PrimeField>::Repr::default();
            AsMut::<[u8]>::as_mut(&mut repr).copy_from_slice(bytes);
            repr
        };
        assert!(
            bool::from(C::FieldElement::from_repr(repr(&p_minus_one)).is_some()),
            "{curve:?}: p - 1"
        );
        assert!(
            bool::from(C::FieldElement::from_repr(repr(&p)).is_none()),
            "{curve:?}: p"
        );
    }
    check::<p256::NistP256>(Curve::P256);
    check::<p384::NistP384>(Curve::P384);
    check::<p521::NistP521>(Curve::P521);
    check::<bp256::BrainpoolP256r1>(Curve::BrainpoolP256r1);
    check::<bp384::BrainpoolP384r1>(Curve::BrainpoolP384r1);
    check::<super::bp512::BrainpoolP512r1>(Curve::BrainpoolP512r1);
    check::<sm2::Sm2>(Curve::Sm2);

    assert_eq!(
        KxAlg::X25519.modulus().unwrap(),
        h("7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed")
    );
    assert_eq!(
        KxAlg::X448.modulus().unwrap(),
        h(concat!(
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffe",
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        ))
    );
    assert_eq!(
        KxAlg::Ffdhe(FfdheGroup::Ffdhe2048).modulus().unwrap(),
        FfdheGroup::Ffdhe2048.prime()
    );
}

/// RFC 7748 §5-6: a peer key of X25519 or X448 whose u is p (not canonical, reduced to 0), 0 or 1
/// gives an all-zero secret, which both refuse.
#[test]
fn x25519_x448_refuse_non_canonical_low_order_keys() {
    for alg in [KxAlg::X25519, KxAlg::X448] {
        let mut p = alg.modulus().unwrap();
        p.reverse(); // little-endian
        let private = alg.dh_private(b"a key").unwrap();
        let mut one = vec![0; p.len()];
        one[0] = 1;
        for peer in [p, vec![0; one.len()], one] {
            assert!(
                alg.dh_agree_of(&private, &peer).is_err(),
                "{alg:?} {peer:02x?}"
            );
        }
    }
}

const IDENTITY: &[(&str, &[u8])] = &[
    (
        "ecdsa-p384",
        include_bytes!("../../tlspuffin/assets/ecdsa-p384-key.der"),
    ),
    (
        "ecdsa-p521",
        include_bytes!("../../tlspuffin/assets/ecdsa-p521-key.der"),
    ),
    (
        "brainpool-p256",
        include_bytes!("../../tlspuffin/assets/brainpool-p256-key.der"),
    ),
    (
        "brainpool-p384",
        include_bytes!("../../tlspuffin/assets/brainpool-p384-key.der"),
    ),
    (
        "brainpool-p512",
        include_bytes!("../../tlspuffin/assets/brainpool-p512-key.der"),
    ),
    ("sm2", include_bytes!("../../tlspuffin/assets/sm2-key.der")),
    (
        "rsa-pss",
        include_bytes!("../../tlspuffin/assets/rsa-pss-key.der"),
    ),
    (
        "ed25519",
        include_bytes!("../../tlspuffin/assets/ed25519-key.der"),
    ),
    (
        "ed448",
        include_bytes!("../../tlspuffin/assets/ed448-key.der"),
    ),
];

fn identity_key(name: &str) -> &'static [u8] {
    IDENTITY.iter().find(|(n, _)| *n == name).unwrap().1
}

#[test]
fn ec_curve_of_key_reads_the_curve() {
    use sign::ec_curve_of_key;
    assert_eq!(ec_curve_of_key(P256_SEC1), Some(Curve::P256));
    assert_eq!(ec_curve_of_key(P256_PKCS8), Some(Curve::P256));
    assert_eq!(ec_curve_of_key(P384_SEC1), Some(Curve::P384));
    assert_eq!(ec_curve_of_key(P384_PKCS8), Some(Curve::P384));
    for (name, curve) in [
        ("ecdsa-p384", Curve::P384),
        ("ecdsa-p521", Curve::P521),
        ("brainpool-p256", Curve::BrainpoolP256r1),
        ("brainpool-p384", Curve::BrainpoolP384r1),
        ("brainpool-p512", Curve::BrainpoolP512r1),
        ("sm2", Curve::Sm2),
    ] {
        assert_eq!(ec_curve_of_key(identity_key(name)), Some(curve), "{name}");
    }
    // not an EC key, or a raw scalar: no curve
    for key in [
        ALICE_KEY,
        RSA_PKCS8,
        ED25519_PKCS8,
        identity_key("rsa-pss"),
        &[0x42; 32][..],
    ] {
        assert_eq!(ec_curve_of_key(key), None);
    }
}

/// SM2 signs a key of PKCS#8 (`id-ecPublicKey` with the curve sm2) with the identifier of
/// RFC 8998 §3.2.1, and the signature verifies with it only.
#[test]
fn sm2_identity_and_rfc8998_identifier() {
    assert_eq!(sign::SM2_TLS13_DISTID, "TLSv1.3+GM+Cipher+Suite");
    let key = identity_key("sm2");
    let sig = sign(SigAlg::Sm2Sm3, key, b"tlspuffin").unwrap();
    let secret = sm2::SecretKey::from_pkcs8_der(key).unwrap();
    let sig = sm2::dsa::Signature::from_der(&sig).unwrap();
    let vk = sm2::dsa::VerifyingKey::new(sign::SM2_TLS13_DISTID, secret.public_key()).unwrap();
    vk.verify(b"tlspuffin", &sig).unwrap();
    let other = sm2::dsa::VerifyingKey::new("1234567812345678", secret.public_key()).unwrap();
    assert!(other.verify(b"tlspuffin", &sig).is_err());
}

/// The identities of the other schemes sign: an RSASSA-PSS key (PKCS#8 of OID `id-RSASSA-PSS`)
/// with PSS, the EdDSA keys, ECDSA over the curve of each key.
#[test]
fn identity_keys_sign() {
    let data = b"tlspuffin";
    for hash in [HashAlg::Sha256, HashAlg::Sha384, HashAlg::Sha512] {
        sign(SigAlg::RsaPss(hash), identity_key("rsa-pss"), data).unwrap();
    }
    assert_eq!(
        sign(SigAlg::Ed25519, identity_key("ed25519"), data)
            .unwrap()
            .len(),
        64
    );
    assert_eq!(
        sign(SigAlg::Ed448, identity_key("ed448"), data)
            .unwrap()
            .len(),
        114
    );
    for (name, curve, hash) in [
        ("ecdsa-p384", Curve::P384, HashAlg::Sha384),
        ("ecdsa-p521", Curve::P521, HashAlg::Sha512),
        ("brainpool-p256", Curve::BrainpoolP256r1, HashAlg::Sha256),
        ("brainpool-p384", Curve::BrainpoolP384r1, HashAlg::Sha384),
        ("brainpool-p512", Curve::BrainpoolP512r1, HashAlg::Sha512),
    ] {
        sign(SigAlg::Ecdsa(curve, hash), identity_key(name), data)
            .unwrap_or_else(|e| panic!("{name}: {e}"));
    }
}

/// `verify` accepts what `sign` produces, with the public key in a SubjectPublicKeyInfo of the
/// identities (`tlspuffin/assets`) or bare, and refuses an altered signature or other data; an
/// SM2 signature verifies under its own identifier only.
#[test]
fn verify_what_sign_produces() {
    const ALICE_SPKI: &[u8] = include_bytes!("../../tlspuffin/assets/alice-spki.der");
    const P384_KEY: &[u8] = include_bytes!("../../tlspuffin/assets/ecdsa-p384-key.der");
    const P384_SPKI: &[u8] = include_bytes!("../../tlspuffin/assets/ecdsa-p384-spki.der");
    const ED25519_KEY: &[u8] = include_bytes!("../../tlspuffin/assets/ed25519-key.der");
    const ED25519_SPKI: &[u8] = include_bytes!("../../tlspuffin/assets/ed25519-spki.der");
    const ED448_KEY: &[u8] = include_bytes!("../../tlspuffin/assets/ed448-key.der");
    const ED448_SPKI: &[u8] = include_bytes!("../../tlspuffin/assets/ed448-spki.der");
    const SM2_KEY: &[u8] = include_bytes!("../../tlspuffin/assets/sm2-key.der");
    const SM2_SPKI: &[u8] = include_bytes!("../../tlspuffin/assets/sm2-spki.der");
    const PSS_KEY: &[u8] = include_bytes!("../../tlspuffin/assets/rsa-pss-key.der");
    const PSS_SPKI: &[u8] = include_bytes!("../../tlspuffin/assets/rsa-pss-spki.der");
    const P256_KEY: &[u8] = include_bytes!("../../tlspuffin/assets/random-ec-key.pkcs8.der");
    const P256_SPKI: &[u8] = include_bytes!("../../tlspuffin/assets/random-ec-spki.der");
    const P521_KEY: &[u8] = include_bytes!("../../tlspuffin/assets/ecdsa-p521-key.der");
    const P521_SPKI: &[u8] = include_bytes!("../../tlspuffin/assets/ecdsa-p521-spki.der");
    const BP256_KEY: &[u8] = include_bytes!("../../tlspuffin/assets/brainpool-p256-key.der");
    const BP256_SPKI: &[u8] = include_bytes!("../../tlspuffin/assets/brainpool-p256-spki.der");
    const BP384_KEY: &[u8] = include_bytes!("../../tlspuffin/assets/brainpool-p384-key.der");
    const BP384_SPKI: &[u8] = include_bytes!("../../tlspuffin/assets/brainpool-p384-spki.der");
    const BP512_KEY: &[u8] = include_bytes!("../../tlspuffin/assets/brainpool-p512-key.der");
    const BP512_SPKI: &[u8] = include_bytes!("../../tlspuffin/assets/brainpool-p512-spki.der");
    let cases: &[(SigAlg, &[u8], &[u8])] = &[
        (SigAlg::RsaPkcs1(HashAlg::Sha256), ALICE_KEY, ALICE_SPKI),
        (SigAlg::RsaPkcs1(HashAlg::Sha1), ALICE_KEY, ALICE_SPKI),
        (SigAlg::RsaPkcs1(HashAlg::Sha384), ALICE_KEY, ALICE_SPKI),
        (SigAlg::RsaPkcs1(HashAlg::Sha512), ALICE_KEY, ALICE_SPKI),
        (SigAlg::RsaPkcs1Md5, ALICE_KEY, ALICE_SPKI),
        (SigAlg::RsaPss(HashAlg::Sha256), ALICE_KEY, ALICE_SPKI),
        (SigAlg::RsaPss(HashAlg::Sha384), PSS_KEY, PSS_SPKI),
        (SigAlg::RsaPss(HashAlg::Sha512), ALICE_KEY, ALICE_SPKI),
        (
            SigAlg::Ecdsa(Curve::P256, HashAlg::Sha256),
            P256_KEY,
            P256_SPKI,
        ),
        (
            SigAlg::Ecdsa(Curve::P384, HashAlg::Sha384),
            P384_KEY,
            P384_SPKI,
        ),
        (
            SigAlg::Ecdsa(Curve::P521, HashAlg::Sha512),
            P521_KEY,
            P521_SPKI,
        ),
        (
            SigAlg::Ecdsa(Curve::BrainpoolP256r1, HashAlg::Sha256),
            BP256_KEY,
            BP256_SPKI,
        ),
        (
            SigAlg::Ecdsa(Curve::BrainpoolP384r1, HashAlg::Sha384),
            BP384_KEY,
            BP384_SPKI,
        ),
        (
            SigAlg::Ecdsa(Curve::BrainpoolP512r1, HashAlg::Sha512),
            BP512_KEY,
            BP512_SPKI,
        ),
        (SigAlg::Ed25519, ED25519_KEY, ED25519_SPKI),
        (SigAlg::Ed448, ED448_KEY, ED448_SPKI),
        (SigAlg::Sm2Sm3, SM2_KEY, SM2_SPKI),
        (SigAlg::Sm2Sm3Certificate, SM2_KEY, SM2_SPKI),
    ];
    for (alg, key, spki) in cases {
        let sig = sign(*alg, key, b"tlspuffin").unwrap();
        assert!(
            sign::verify(*alg, spki, b"tlspuffin", &sig).unwrap(),
            "{alg:?}"
        );
        assert!(
            !sign::verify(*alg, spki, b"tlspuffim", &sig).unwrap(),
            "{alg:?}"
        );
        let mut altered = sig.clone();
        *altered.last_mut().unwrap() ^= 1;
        assert!(
            !sign::verify(*alg, spki, b"tlspuffin", &altered).unwrap(),
            "{alg:?}"
        );
        assert!(
            !sign::verify(*alg, spki, b"tlspuffin", &[]).unwrap(),
            "{alg:?}"
        );
    }
    // ML-DSA and SLH-DSA: no verification yet, an error (not a refusal)
    for alg in [
        SigAlg::MlDsa(MlDsaLevel::MlDsa44),
        SigAlg::SlhDsa(SlhDsaParam::Sha2_128s),
    ] {
        assert!(
            sign::verify(alg, ALICE_SPKI, b"m", b"s").is_err(),
            "{alg:?}"
        );
    }
    // a bare EdDSA key, a bare RSA key (PKCS#1)
    let sig = sign(SigAlg::Ed25519, ED25519_KEY, b"m").unwrap();
    assert!(sign::verify(
        SigAlg::Ed25519,
        &ED25519_SPKI[ED25519_SPKI.len() - 32..],
        b"m",
        &sig
    )
    .unwrap());
    // the two SM2 identifiers differ
    let sig = sign(SigAlg::Sm2Sm3Certificate, SM2_KEY, b"m").unwrap();
    assert!(!sign::verify(SigAlg::Sm2Sm3, SM2_SPKI, b"m", &sig).unwrap());
    // MD5 and SHA-256 PKCS#1 differ (the DigestInfo names the hash)
    let sig = sign(SigAlg::RsaPkcs1Md5, ALICE_KEY, b"m").unwrap();
    assert!(!sign::verify(SigAlg::RsaPkcs1(HashAlg::Sha256), ALICE_SPKI, b"m", &sig).unwrap());
    // a key that does not suit the algorithm
    assert!(sign::verify(SigAlg::Ed25519, ALICE_SPKI, b"m", &sig).is_err());
    assert!(sign::verify(SigAlg::MlDsa(MlDsaLevel::MlDsa44), ALICE_SPKI, b"m", &sig).is_err());
}
