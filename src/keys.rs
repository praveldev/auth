//! Turns the keys of the options into keys of `jsonwebtoken`, and refuses the ones that cannot be used (AU-1, AU-5,
//! AU-6).

use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, crypto::CryptoProvider};

#[cfg(feature = "pem")]
use crate::KeyAlgorithm;
use crate::{
    SecretAlgorithm,
    options::{JwtConfigError, KeySource},
};

/// The bytes that a key pair signs and verifies at startup.
#[cfg(feature = "pem")]
const PROBE: &[u8] = b"pravel-auth key probe";

/// The smallest RSA modulus that is accepted, in bits.
#[cfg(feature = "pem")]
const MINIMUM_RSA_BITS: usize = 2048;

/// Keys ready for use. The one algorithm is the only one that verification accepts.
pub(crate) struct Keys {
    /// The single algorithm of the service.
    pub(crate) algorithm: Algorithm,
    /// The key that signs, absent for a public key alone.
    pub(crate) encoding: Option<EncodingKey>,
    /// The key that verifies.
    pub(crate) decoding: DecodingKey,
}

/// Checks the keys and prepares them. Fails with the sentence of AU-X1 to AU-X4 and AU-X6.
pub(crate) fn prepare(source: &KeySource) -> Result<Keys, JwtConfigError> {
    require_provider(CryptoProvider::try_get_default().is_some())?;
    match source {
        KeySource::Secret { algorithm, secret } => secret_keys(*algorithm, secret),
        #[cfg(feature = "pem")]
        KeySource::Pair {
            algorithm,
            private,
            public,
        } => pem_keys(*algorithm, Some(private), public),
        #[cfg(feature = "pem")]
        KeySource::Public { algorithm, public } => pem_keys(*algorithm, None, public),
    }
}

/// Fails with the sentence of AU-X6 when `jsonwebtoken` has no cryptography provider: it would panic at the first
/// token otherwise (AU-6).
pub(crate) fn require_provider(present: bool) -> Result<(), JwtConfigError> {
    if present {
        return Ok(());
    }
    Err(JwtConfigError::new(
        "`jsonwebtoken` has no single cryptography provider. Remove its feature `aws_lc_rs`, \
         or call `CryptoProvider::install_default` first",
    ))
}

/// Prepares a shared secret after checking its length (AU-X1).
fn secret_keys(algorithm: SecretAlgorithm, secret: &[u8]) -> Result<Keys, JwtConfigError> {
    let name = algorithm.name();
    let minimum = algorithm.minimum_secret();
    if secret.len() < minimum {
        return Err(JwtConfigError::new(format!(
            "the JWT secret has {} bytes, but {name} needs at least {minimum}. \
             Create one with `openssl rand -base64 48`",
            secret.len()
        )));
    }
    let unusable = |_| JwtConfigError::new("the JWT secret cannot be used as a key");
    Ok(Keys {
        algorithm: match algorithm {
            SecretAlgorithm::Hs256 => Algorithm::HS256,
            SecretAlgorithm::Hs384 => Algorithm::HS384,
            SecretAlgorithm::Hs512 => Algorithm::HS512,
        },
        encoding: Some(EncodingKey::from_secret(secret).map_err(unusable)?),
        decoding: DecodingKey::from_secret(secret).map_err(unusable)?,
    })
}

/// The kind of key behind an algorithm.
#[cfg(feature = "pem")]
#[derive(Clone, Copy, PartialEq, Eq)]
enum Family {
    /// RSA, for RS* and PS*.
    Rsa,
    /// Elliptic curves, for ES*.
    Ec,
    /// Edwards curves, for EdDSA.
    Ed,
}

/// Returns the algorithm of `jsonwebtoken` and the kind of key it needs.
#[cfg(feature = "pem")]
fn describe(algorithm: KeyAlgorithm) -> (Algorithm, Family) {
    match algorithm {
        KeyAlgorithm::Rs256 => (Algorithm::RS256, Family::Rsa),
        KeyAlgorithm::Rs384 => (Algorithm::RS384, Family::Rsa),
        KeyAlgorithm::Rs512 => (Algorithm::RS512, Family::Rsa),
        KeyAlgorithm::Ps256 => (Algorithm::PS256, Family::Rsa),
        KeyAlgorithm::Ps384 => (Algorithm::PS384, Family::Rsa),
        KeyAlgorithm::Ps512 => (Algorithm::PS512, Family::Rsa),
        KeyAlgorithm::Es256 => (Algorithm::ES256, Family::Ec),
        KeyAlgorithm::Es384 => (Algorithm::ES384, Family::Ec),
        KeyAlgorithm::EdDsa => (Algorithm::EdDSA, Family::Ed),
    }
}

/// Prepares PEM keys: parses them, checks the size of the public one, and makes the pair sign and verify a probe.
/// Fails with the sentence of AU-X2 to AU-X4.
#[cfg(feature = "pem")]
fn pem_keys(
    algorithm: KeyAlgorithm,
    private: Option<&[u8]>,
    public: &[u8],
) -> Result<Keys, JwtConfigError> {
    let name = algorithm.name();
    let (alg, family) = describe(algorithm);
    let bad_public = || JwtConfigError::new(format!("the public key is not a PEM key for {name}"));
    let bad_private =
        || JwtConfigError::new(format!("the private key is not a PEM key for {name}"));

    let decoding = match family {
        Family::Rsa => DecodingKey::from_rsa_pem(public),
        Family::Ec => DecodingKey::from_ec_pem(public),
        Family::Ed => DecodingKey::from_ed_pem(public),
    }
    .map_err(|_| bad_public())?;
    let bytes = decoding.try_get_as_bytes().map_err(|_| bad_public())?;
    match family {
        Family::Rsa => {
            let bits = public_modulus_bits(bytes).ok_or_else(bad_public)?;
            require_rsa_size(bits)?;
        }
        // An uncompressed point: 0x04, then x and y.
        Family::Ec => {
            let expected = if alg == Algorithm::ES256 { 65 } else { 97 };
            if bytes.len() != expected {
                return Err(bad_public());
            }
        }
        Family::Ed => {
            if bytes.len() != 32 {
                return Err(bad_public());
            }
        }
    }

    // The verifier reads the key when it is created: this finds a point that is not on its curve. The signature is
    // empty, so the answer itself does not count.
    jsonwebtoken::crypto::verify("", PROBE, &decoding, alg).map_err(|_| bad_public())?;

    let Some(private) = private else {
        return Ok(Keys {
            algorithm: alg,
            encoding: None,
            decoding,
        });
    };
    let encoding = match family {
        Family::Rsa => EncodingKey::from_rsa_pem(private),
        Family::Ec => EncodingKey::from_ec_pem(private),
        Family::Ed => EncodingKey::from_ed_pem(private),
    }
    .map_err(|_| bad_private())?;
    // The library panics when a short key signs with PSS, so its size is checked before the probe.
    if family == Family::Rsa {
        require_rsa_size(private_modulus_bits(encoding.as_bytes()).ok_or_else(bad_private)?)?;
    }
    let signature = jsonwebtoken::crypto::sign(PROBE, &encoding, alg).map_err(|_| bad_private())?;
    match jsonwebtoken::crypto::verify(&signature, PROBE, &decoding, alg) {
        Ok(true) => Ok(Keys {
            algorithm: alg,
            encoding: Some(encoding),
            decoding,
        }),
        _ => Err(JwtConfigError::new(
            "the private and the public key do not belong together",
        )),
    }
}

/// Reads one DER element: its tag, its content and what follows it. `None` for a length that does not fit.
#[cfg(feature = "pem")]
fn read_element(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (length, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let count = usize::from(first & 0x7f);
        if count == 0 || count > 4 {
            return None;
        }
        let (bytes, rest) = rest.split_at_checked(count)?;
        let length = bytes
            .iter()
            .fold(0_usize, |length, &byte| (length << 8) | usize::from(byte));
        (length, rest)
    };
    let (content, tail) = rest.split_at_checked(length)?;
    Some((tag, content, tail))
}

/// Fails with the sentence of AU-X2 for an RSA modulus under 2,048 bits.
#[cfg(feature = "pem")]
fn require_rsa_size(bits: usize) -> Result<(), JwtConfigError> {
    if bits < MINIMUM_RSA_BITS {
        return Err(JwtConfigError::new(
            "the RSA key is too short: at least 2,048 bits are needed",
        ));
    }
    Ok(())
}

/// Returns the number of bits of the modulus of a PKCS#1 `RSAPublicKey`, or `None` when it is not one.
#[cfg(feature = "pem")]
fn public_modulus_bits(der: &[u8]) -> Option<usize> {
    let (0x30, body, _) = read_element(der)? else {
        return None;
    };
    integer_bits(body)
}

/// Returns the number of bits of the modulus of a PKCS#1 `RSAPrivateKey`, which has a version before it, or `None`
/// when it is not one.
#[cfg(feature = "pem")]
fn private_modulus_bits(der: &[u8]) -> Option<usize> {
    let (0x30, body, _) = read_element(der)? else {
        return None;
    };
    let (0x02, _, rest) = read_element(body)? else {
        return None;
    };
    integer_bits(rest)
}

/// Returns the number of bits of the integer that a list of DER elements starts with, or `None` for another element
/// or for zero.
#[cfg(feature = "pem")]
fn integer_bits(input: &[u8]) -> Option<usize> {
    let (0x02, integer, _) = read_element(input)? else {
        return None;
    };
    let zeros = integer.iter().take_while(|&&byte| byte == 0).count();
    let digits = integer.get(zeros..)?;
    let unused = usize::try_from(digits.first()?.leading_zeros()).ok()?;
    digits.len().checked_mul(8)?.checked_sub(unused)
}
