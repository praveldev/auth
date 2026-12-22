//! The options of the JWT module: keys, lifetime and claims, and the error for options that cannot be used.

use std::{error::Error, fmt, time::Duration};

/// How long a token lives when the options do not say (15 minutes).
const DEFAULT_LIFETIME: Duration = Duration::from_secs(15 * 60);

/// Algorithms with a shared secret.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretAlgorithm {
    /// HMAC with SHA-256. The secret has at least 32 bytes.
    Hs256,
    /// HMAC with SHA-384. The secret has at least 48 bytes.
    Hs384,
    /// HMAC with SHA-512. The secret has at least 64 bytes.
    Hs512,
}

impl SecretAlgorithm {
    /// Returns the name in the header of a token.
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Hs256 => "HS256",
            Self::Hs384 => "HS384",
            Self::Hs512 => "HS512",
        }
    }

    /// Returns the least number of bytes of a secret, the length of the hash (RFC 7518, 3.2).
    pub(crate) fn minimum_secret(self) -> usize {
        match self {
            Self::Hs256 => 32,
            Self::Hs384 => 48,
            Self::Hs512 => 64,
        }
    }
}

/// Algorithms with a key pair. The keys are PKCS#8 PEM; RSA keys may be PKCS#1.
#[cfg(feature = "pem")]
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyAlgorithm {
    /// RSASSA-PKCS1-v1_5 with SHA-256.
    Rs256,
    /// RSASSA-PKCS1-v1_5 with SHA-384.
    Rs384,
    /// RSASSA-PKCS1-v1_5 with SHA-512.
    Rs512,
    /// RSASSA-PSS with SHA-256.
    Ps256,
    /// RSASSA-PSS with SHA-384.
    Ps384,
    /// RSASSA-PSS with SHA-512.
    Ps512,
    /// ECDSA on P-256 with SHA-256.
    Es256,
    /// ECDSA on P-384 with SHA-384.
    Es384,
    /// Ed25519.
    EdDsa,
}

#[cfg(feature = "pem")]
impl KeyAlgorithm {
    /// Returns the name in the header of a token.
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Rs256 => "RS256",
            Self::Rs384 => "RS384",
            Self::Rs512 => "RS512",
            Self::Ps256 => "PS256",
            Self::Ps384 => "PS384",
            Self::Ps512 => "PS512",
            Self::Es256 => "ES256",
            Self::Es384 => "ES384",
            Self::EdDsa => "EdDSA",
        }
    }
}

/// The keys of a service, as the application gave them.
pub(crate) enum KeySource {
    /// A shared secret.
    Secret {
        /// The algorithm of the secret.
        algorithm: SecretAlgorithm,
        /// The secret itself.
        secret: Vec<u8>,
    },
    /// A private key that signs and the public key that verifies, both PEM.
    #[cfg(feature = "pem")]
    Pair {
        /// The algorithm of the keys.
        algorithm: KeyAlgorithm,
        /// The private key.
        private: Vec<u8>,
        /// The public key.
        public: Vec<u8>,
    },
    /// A public key that only verifies, PEM.
    #[cfg(feature = "pem")]
    Public {
        /// The algorithm of the key.
        algorithm: KeyAlgorithm,
        /// The public key.
        public: Vec<u8>,
    },
}

impl KeySource {
    /// Returns the name of the algorithm, which is no secret.
    fn algorithm_name(&self) -> &'static str {
        match self {
            Self::Secret { algorithm, .. } => algorithm.name(),
            #[cfg(feature = "pem")]
            Self::Pair { algorithm, .. } | Self::Public { algorithm, .. } => algorithm.name(),
        }
    }
}

/// Keys and claims of the tokens (`JwtModuleOptions`). `Debug` never shows a key.
pub struct JwtOptions {
    /// The keys.
    pub(crate) keys: KeySource,
    /// How long a token lives.
    pub(crate) lifetime: Duration,
    /// The `iss` claim.
    pub(crate) issuer: Option<String>,
    /// The `aud` claim.
    pub(crate) audience: Option<String>,
    /// How far the clock may differ.
    pub(crate) leeway: Duration,
}

impl JwtOptions {
    /// Creates options around some keys, with a lifetime of 15 minutes and no leeway.
    fn with_keys(keys: KeySource) -> Self {
        Self {
            keys,
            lifetime: DEFAULT_LIFETIME,
            issuer: None,
            audience: None,
            leeway: Duration::ZERO,
        }
    }

    /// Signs and verifies with HS256 and this secret of at least 32 bytes (`secret`). The length is checked when the
    /// module is created.
    pub fn secret(secret: impl Into<Vec<u8>>) -> Self {
        Self::secret_with(SecretAlgorithm::Hs256, secret)
    }

    /// Same with another HMAC algorithm. The secret has at least the length of its hash: 32, 48 or 64 bytes.
    pub fn secret_with(algorithm: SecretAlgorithm, secret: impl Into<Vec<u8>>) -> Self {
        Self::with_keys(KeySource::Secret {
            algorithm,
            secret: secret.into(),
        })
    }

    /// Signs with a private key and verifies with its public key, both PEM (`privateKey`, `publicKey`).
    #[cfg(feature = "pem")]
    pub fn key_pair(
        algorithm: KeyAlgorithm,
        private_pem: impl Into<Vec<u8>>,
        public_pem: impl Into<Vec<u8>>,
    ) -> Self {
        Self::with_keys(KeySource::Pair {
            algorithm,
            private: private_pem.into(),
            public: public_pem.into(),
        })
    }

    /// Only verifies, for tokens that another service signs. `sign` fails.
    #[cfg(feature = "pem")]
    pub fn public_key(algorithm: KeyAlgorithm, public_pem: impl Into<Vec<u8>>) -> Self {
        Self::with_keys(KeySource::Public {
            algorithm,
            public: public_pem.into(),
        })
    }

    /// Sets how long a token lives (`signOptions.expiresIn`). 15 minutes by default. At least one second.
    pub fn expires_in(self, lifetime: Duration) -> Self {
        Self { lifetime, ..self }
    }

    /// Writes `iss` into tokens and requires it when verifying.
    pub fn issuer(self, issuer: impl Into<String>) -> Self {
        Self {
            issuer: Some(issuer.into()),
            ..self
        }
    }

    /// Writes `aud` into tokens and requires it when verifying.
    pub fn audience(self, audience: impl Into<String>) -> Self {
        Self {
            audience: Some(audience.into()),
            ..self
        }
    }

    /// Accepts a token this long after its expiry and before its start (`clockTolerance`). Zero by default, at most
    /// five minutes.
    pub fn leeway(self, leeway: Duration) -> Self {
        Self { leeway, ..self }
    }
}

impl fmt::Debug for JwtOptions {
    /// Writes the algorithm and the claims, never a key.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JwtOptions")
            .field("algorithm", &self.keys.algorithm_name())
            .field("keys", &"[redacted]")
            .field("lifetime", &self.lifetime)
            .field("issuer", &self.issuer)
            .field("audience", &self.audience)
            .field("leeway", &self.leeway)
            .finish()
    }
}

/// Options that cannot be used. Never contains a key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JwtConfigError {
    /// What is wrong, in a sentence.
    message: String,
}

impl JwtConfigError {
    /// Creates the error from a sentence that names no key.
    pub(crate) fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for JwtConfigError {
    /// Writes the sentence.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl Error for JwtConfigError {}
