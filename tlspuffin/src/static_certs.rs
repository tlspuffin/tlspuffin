//!
//! ```bash
//! openssl req -x509 -newkey rsa:2048 -keyout bob-key.pem -out bob.pem -days 365 -nodes
//! openssl req -x509 -newkey rsa:2048 -keyout alice-key.pem -out alice.pem -days 365 -nodes
//! openssl x509 -outform der -in bob.pem -out bob.der
//! openssl x509 -outform der -in alice.pem -out alice.der
//! openssl rsa -outform der -in bob-key.pem -out bob-key.der
//! openssl rsa -outform der -in alice-key.pem -out alice-key.der
//!
//! openssl ecparam -genkey -name prime256v1 -noout -out random-key.pem
//! openssl req -new -key random_ec_key.pem -x509 -nodes -days 365 -out random.pem
//! openssl pkcs8 -topk8 -in random-key.pem -out random-key.pkcs8 -nocrypt
//! ```

pub type PEMDER = (&'static str, &'static [u8]);

/// Private key usually used for the server
pub const ALICE_PRIVATE_KEY: PEMDER = (
    include_str!("../assets/alice-key.pem"),
    include_bytes!("../assets/alice-key.der"),
);

/// Certificate for [`ALICE_PRIVATE_KEY`]
pub const ALICE_CERT: PEMDER = (
    include_str!("../assets/alice.pem"),
    include_bytes!("../assets/alice.der"),
);

/// Private key usually used for the client
pub const BOB_PRIVATE_KEY: PEMDER = (
    include_str!("../assets/bob-key.pem"),
    include_bytes!("../assets/bob-key.der"),
);

/// Certificate for [`BOB_PRIVATE_KEY`]
pub const BOB_CERT: PEMDER = (
    include_str!("../assets/bob.pem"),
    include_bytes!("../assets/bob.der"),
);

/// Private key usually which identifies the attacker. This should not be accessible by the attacker
/// though! Else the security violation gives false-positives!
pub const EVE_PRIVATE_KEY: (&str, Option<&'static [u8]>) = (
    include_str!("../assets/eve-key.pem"),
    Some(include_bytes!("../assets/eve-key.der")),
);

/// Certificate for [`EVE_PRIVATE_KEY`]
pub const EVE_CERT: PEMDER = (
    include_str!("../assets/eve.pem"),
    include_bytes!("../assets/eve.der"),
);

/// Random EC (prime256v1) key with no specific use. Encoded using PKCS8.
pub const RANDOM_EC_PRIVATE_KEY_PKCS8: PEMDER = (
    include_str!("../assets/random-ec-key.pem"),
    include_bytes!("../assets/random-ec-key.pkcs8.der"),
);

/// Certificate for [`RANDOM_EC_PRIVATE_KEY_PKCS8`]
pub const RANDOM_EC_CERT: PEMDER = (
    include_str!("../assets/random-ec.pem"),
    include_bytes!("../assets/random-ec.der"),
);

/// The identity `$name` of `assets/generate-identities.sh`: its certificate, its private key
/// (PKCS#8) and its public key (SubjectPublicKeyInfo, DER).
macro_rules! identity_files {
    ($cert:ident, $key:ident, $spki:ident, $name:literal) => {
        #[doc = concat!("Certificate of the identity ", $name, " (self-signed)")]
        pub const $cert: PEMDER = (
            include_str!(concat!("../assets/", $name, ".pem")),
            include_bytes!(concat!("../assets/", $name, ".der")),
        );
        #[doc = concat!("Private key of the identity ", $name, " (PKCS#8)")]
        pub const $key: PEMDER = (
            include_str!(concat!("../assets/", $name, "-key.pem")),
            include_bytes!(concat!("../assets/", $name, "-key.der")),
        );
        #[doc = concat!("Public key of the identity ", $name, " (SubjectPublicKeyInfo)")]
        pub const $spki: &[u8] = include_bytes!(concat!("../assets/", $name, "-spki.der"));
    };
}

identity_files!(RSA_PSS_CERT, RSA_PSS_PRIVATE_KEY, RSA_PSS_SPKI, "rsa-pss");
identity_files!(
    ECDSA_P384_CERT,
    ECDSA_P384_PRIVATE_KEY,
    ECDSA_P384_SPKI,
    "ecdsa-p384"
);
identity_files!(
    ECDSA_P521_CERT,
    ECDSA_P521_PRIVATE_KEY,
    ECDSA_P521_SPKI,
    "ecdsa-p521"
);
identity_files!(ED25519_CERT, ED25519_PRIVATE_KEY, ED25519_SPKI, "ed25519");
identity_files!(ED448_CERT, ED448_PRIVATE_KEY, ED448_SPKI, "ed448");
identity_files!(
    BRAINPOOL_P256_CERT,
    BRAINPOOL_P256_PRIVATE_KEY,
    BRAINPOOL_P256_SPKI,
    "brainpool-p256"
);
identity_files!(
    BRAINPOOL_P384_CERT,
    BRAINPOOL_P384_PRIVATE_KEY,
    BRAINPOOL_P384_SPKI,
    "brainpool-p384"
);
identity_files!(
    BRAINPOOL_P512_CERT,
    BRAINPOOL_P512_PRIVATE_KEY,
    BRAINPOOL_P512_SPKI,
    "brainpool-p512"
);
identity_files!(SM2_CERT, SM2_PRIVATE_KEY, SM2_SPKI, "sm2");

/// Public keys of the identities of `assets/generate.sh` (SubjectPublicKeyInfo, DER), read from
/// their certificates.
pub const ALICE_SPKI: &[u8] = include_bytes!("../assets/alice-spki.der");
pub const BOB_SPKI: &[u8] = include_bytes!("../assets/bob-spki.der");
pub const EVE_SPKI: &[u8] = include_bytes!("../assets/eve-spki.der");
pub const RANDOM_EC_SPKI: &[u8] = include_bytes!("../assets/random-ec-spki.der");

/// The identity `$name` of `assets/pki/generate.sh`, issued by another one: its certificate, its
/// private key (PKCS#8) and its public key (SubjectPublicKeyInfo, DER).
macro_rules! pki_files {
    ($cert:ident, $key:ident, $spki:ident, $name:literal) => {
        #[doc = concat!("Certificate of the identity ", $name, " of the PKI")]
        pub const $cert: PEMDER = (
            include_str!(concat!("../assets/pki/", $name, ".pem")),
            include_bytes!(concat!("../assets/pki/", $name, ".der")),
        );
        #[doc = concat!("Private key of the identity ", $name, " of the PKI (PKCS#8)")]
        pub const $key: PEMDER = (
            include_str!(concat!("../assets/pki/", $name, "-key.pem")),
            include_bytes!(concat!("../assets/pki/", $name, "-key.der")),
        );
        #[doc = concat!("Public key of the identity ", $name, " of the PKI (SubjectPublicKeyInfo)")]
        pub const $spki: &[u8] = include_bytes!(concat!("../assets/pki/", $name, "-spki.der"));
    };
}
pki_files!(ROOT_A_CERT, ROOT_A_PRIVATE_KEY, ROOT_A_SPKI, "root-a");
pki_files!(
    INTERMEDIATE_A_CERT,
    INTERMEDIATE_A_PRIVATE_KEY,
    INTERMEDIATE_A_SPKI,
    "intermediate-a"
);
pki_files!(
    SERVER_A_CERT,
    SERVER_A_PRIVATE_KEY,
    SERVER_A_SPKI,
    "server-a"
);
pki_files!(
    CLIENT_A_CERT,
    CLIENT_A_PRIVATE_KEY,
    CLIENT_A_SPKI,
    "client-a"
);
pki_files!(
    SERVER_CN_ONLY_CERT,
    SERVER_CN_ONLY_PRIVATE_KEY,
    SERVER_CN_ONLY_SPKI,
    "server-cn-only"
);
pki_files!(
    SERVER_EXPIRED_CERT,
    SERVER_EXPIRED_PRIVATE_KEY,
    SERVER_EXPIRED_SPKI,
    "server-expired"
);
pki_files!(
    INTERMEDIATE_UNDER_A_CERT,
    INTERMEDIATE_UNDER_A_PRIVATE_KEY,
    INTERMEDIATE_UNDER_A_SPKI,
    "intermediate-under-a"
);
pki_files!(
    SERVER_UNDER_PATH_LEN_CERT,
    SERVER_UNDER_PATH_LEN_PRIVATE_KEY,
    SERVER_UNDER_PATH_LEN_SPKI,
    "server-under-path-len"
);
pki_files!(
    INTERMEDIATE_B_CERT,
    INTERMEDIATE_B_PRIVATE_KEY,
    INTERMEDIATE_B_SPKI,
    "intermediate-b"
);
pki_files!(
    INTERMEDIATE_C_CERT,
    INTERMEDIATE_C_PRIVATE_KEY,
    INTERMEDIATE_C_SPKI,
    "intermediate-c"
);
pki_files!(
    SERVER_DEEP_CERT,
    SERVER_DEEP_PRIVATE_KEY,
    SERVER_DEEP_SPKI,
    "server-deep"
);
pki_files!(
    INTERMEDIATE_NOT_CA_CERT,
    INTERMEDIATE_NOT_CA_PRIVATE_KEY,
    INTERMEDIATE_NOT_CA_SPKI,
    "intermediate-not-ca"
);
pki_files!(
    SERVER_UNDER_NOT_CA_CERT,
    SERVER_UNDER_NOT_CA_PRIVATE_KEY,
    SERVER_UNDER_NOT_CA_SPKI,
    "server-under-not-ca"
);
pki_files!(
    INTERMEDIATE_NO_CERT_SIGN_CERT,
    INTERMEDIATE_NO_CERT_SIGN_PRIVATE_KEY,
    INTERMEDIATE_NO_CERT_SIGN_SPKI,
    "intermediate-no-cert-sign"
);
pki_files!(
    SERVER_UNDER_NO_CERT_SIGN_CERT,
    SERVER_UNDER_NO_CERT_SIGN_PRIVATE_KEY,
    SERVER_UNDER_NO_CERT_SIGN_SPKI,
    "server-under-no-cert-sign"
);
pki_files!(ROOT_B_CERT, ROOT_B_PRIVATE_KEY, ROOT_B_SPKI, "root-b");
pki_files!(
    SERVER_B_CERT,
    SERVER_B_PRIVATE_KEY,
    SERVER_B_SPKI,
    "server-b"
);
pki_files!(
    SERVER_EC_CERT,
    SERVER_EC_PRIVATE_KEY,
    SERVER_EC_SPKI,
    "server-ec"
);
pki_files!(
    INTERMEDIATE_SELF_ISSUED_CERT,
    INTERMEDIATE_SELF_ISSUED_PRIVATE_KEY,
    INTERMEDIATE_SELF_ISSUED_SPKI,
    "intermediate-self-issued"
);
