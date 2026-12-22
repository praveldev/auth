//! Tests of the tokens, the options and the passwords, named after the rules of the design notes.

use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use argon2::{
    Algorithm as ArgonAlgorithm, Argon2, Params, Version,
    password_hash::{Error as HashError, PasswordHasher},
};
use jsonwebtoken::{Algorithm, EncodingKey};
use pravel::{HeaderMap, HeaderValue, ModuleOptions, Result};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

#[cfg(feature = "pem")]
use crate::KeyAlgorithm;
use crate::{
    JwtConfigError, JwtError, JwtErrorKind, JwtOptions, JwtService, PasswordService,
    SecretAlgorithm, bearer_token, keys::require_provider,
};

/// A secret of 40 bytes with a marker, so that a test can look for it in a text.
pub(crate) const SECRET: &str = "KNOWN-SECRET-MARKER-0123456789-abcdefghi";

/// A header of the algorithm HS256.
fn hs256_header() -> Value {
    json!({ "alg": "HS256", "typ": "JWT" })
}

/// The marker of the services that these tests create directly.
pub struct Direct;

impl ModuleOptions for Direct {
    type Options = JwtOptions;
    type Imports = ();

    /// Returns options with [`SECRET`].
    async fn create((): ()) -> Result<JwtOptions> {
        Ok(JwtOptions::secret(SECRET))
    }
}

/// Creates a service from options that are valid.
fn service(options: JwtOptions) -> JwtService<Direct> {
    JwtService::<Direct>::new(Arc::new(options)).unwrap()
}

/// Returns the text of the error that creating a service with these options gives.
fn config_error(options: JwtOptions) -> String {
    let error = JwtService::<Direct>::new(Arc::new(options)).unwrap_err();
    assert!(error.downcast_ref::<JwtConfigError>().is_some(), "{error}");
    error.to_string()
}

/// Returns the seconds since 1970.
pub(crate) fn now() -> i64 {
    let elapsed = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    i64::try_from(elapsed.as_secs()).unwrap()
}

/// Encodes bytes as base64 without padding, with the alphabet of URLs.
fn b64url(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut text = String::new();
    for chunk in bytes.chunks(3) {
        let mut number = 0_u32;
        for (position, byte) in chunk.iter().enumerate() {
            number |= u32::from(*byte) << (16 - 8 * position);
        }
        for position in 0..=chunk.len() {
            let index = (number >> (18 - 6 * position)) & 63;
            text.push(char::from(TABLE[usize::try_from(index).unwrap()]));
        }
    }
    text
}

/// Writes a token by hand: any header, any claims, and an HMAC signature with the key, or none.
fn forge(header: &Value, claims: &Value, key: Option<&[u8]>, algorithm: Algorithm) -> String {
    let message = format!(
        "{}.{}",
        b64url(header.to_string().as_bytes()),
        b64url(claims.to_string().as_bytes())
    );
    let signature = match key {
        Some(key) => jsonwebtoken::crypto::sign(
            message.as_bytes(),
            &EncodingKey::from_secret(key).unwrap(),
            algorithm,
        )
        .unwrap(),
        None => String::new(),
    };
    format!("{message}.{signature}")
}

/// Writes a token with the header HS256, signed with [`SECRET`].
pub(crate) fn hs256_token(claims: &Value) -> String {
    forge(
        &hs256_header(),
        claims,
        Some(SECRET.as_bytes()),
        Algorithm::HS256,
    )
}

/// Claims that are valid for five minutes.
fn live() -> Value {
    json!({ "sub": "1", "exp": now() + 300 })
}

/// Returns claims with the fields of `extra` set, a field with `null` removed.
fn with(mut claims: Value, extra: &Value) -> Value {
    for (name, value) in extra.as_object().unwrap() {
        if value.is_null() {
            claims.as_object_mut().unwrap().remove(name);
        } else {
            claims[name.as_str()] = value.clone();
        }
    }
    claims
}

/// Returns the reason that a token was refused, and fails when it was not.
fn refused(result: Result<Value, JwtError>) -> JwtErrorKind {
    result.unwrap_err().kind()
}

/// Claims of a login, to sign and to verify.
#[derive(Debug, Serialize, Deserialize, PartialEq)]
struct Login {
    /// The user.
    sub: String,
    /// A claim that a struct with `Option` fields may leave out (AU-4).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    iss: Option<String>,
    /// Same.
    #[serde(default)]
    exp: Option<u64>,
}

/// AU-1: a token that says `none`, however it is written, is refused before its content is read.
#[test]
fn au1_none_is_refused() {
    let service = service(JwtOptions::secret(SECRET));
    for name in ["none", "None", "NONE", "nOnE", ""] {
        let header = json!({ "alg": name, "typ": "JWT" });
        let token = forge(&header, &live(), None, Algorithm::HS256);
        assert_eq!(
            refused(service.verify(&token)),
            JwtErrorKind::Invalid,
            "{name}"
        );
        // Even with a signature that someone made up.
        let token = format!("{token}c2lnbmF0dXJl");
        assert_eq!(
            refused(service.verify(&token)),
            JwtErrorKind::Invalid,
            "{name}"
        );
    }
}

/// AU-1: another algorithm in the header is refused, though the key would fit and the signature is right.
#[test]
fn au1_other_algorithm_is_refused() {
    let hs256 = service(JwtOptions::secret(SECRET));
    let header = json!({ "alg": "HS384", "typ": "JWT" });
    let token = forge(&header, &live(), Some(SECRET.as_bytes()), Algorithm::HS384);
    assert_eq!(refused(hs256.verify(&token)), JwtErrorKind::Invalid);

    let hs512 = service(JwtOptions::secret_with(SecretAlgorithm::Hs512, [b'k'; 64]));
    let token = hs256_token(&live());
    assert_eq!(refused(hs512.verify(&token)), JwtErrorKind::Invalid);
    // The control: the same service accepts a token of its own algorithm.
    let own = forge(
        &json!({ "alg": "HS512", "typ": "JWT" }),
        &live(),
        Some(&[b'k'; 64]),
        Algorithm::HS512,
    );
    assert!(hs512.verify::<Value>(&own).is_ok());

    // A header that is no algorithm at all.
    let header = json!({ "alg": "RS256", "typ": "JWT" });
    let token = forge(&header, &live(), Some(SECRET.as_bytes()), Algorithm::HS256);
    assert_eq!(refused(hs256.verify(&token)), JwtErrorKind::Invalid);
}

/// AU-1: a header with an extension that must be understood is refused, since none is.
#[test]
fn au1_critical_extensions_are_refused() {
    let service = service(JwtOptions::secret(SECRET));
    let header = json!({ "alg": "HS256", "crit": ["exp"], "exp": 1 });
    let token = forge(&header, &live(), Some(SECRET.as_bytes()), Algorithm::HS256);
    assert_eq!(refused(service.verify(&token)), JwtErrorKind::Invalid);
}

/// AU-1: a token whose signature or content was changed, and text that is no token, are refused.
#[test]
fn au1_damaged_tokens_are_refused() {
    let service = service(JwtOptions::secret(SECRET));
    let token = service.sign(&json!({ "sub": "1" })).unwrap();
    assert!(service.verify::<Value>(&token).is_ok());

    let mut parts: Vec<&str> = token.split('.').collect();
    let other = b64url(
        json!({ "sub": "2", "exp": now() + 300 })
            .to_string()
            .as_bytes(),
    );
    parts[1] = &other;
    assert_eq!(
        refused(service.verify(&parts.join("."))),
        JwtErrorKind::Invalid
    );

    let (signed, signature) = token.rsplit_once('.').unwrap();
    let first = if signature.starts_with('A') { 'B' } else { 'A' };
    let flipped = format!("{signed}.{first}{}", &signature[1..]);
    assert_eq!(refused(service.verify(&flipped)), JwtErrorKind::Invalid);

    let another = self::service(JwtOptions::secret("another secret of at least 32 bytes!!!"));
    assert_eq!(
        refused(another.verify(&token)),
        JwtErrorKind::Invalid,
        "a token of another secret"
    );
    for text in [
        "",
        ".",
        "..",
        "a.b",
        "a.b.c",
        "a.b.c.d",
        &token[..token.len() / 2],
    ] {
        assert_eq!(
            refused(service.verify(text)),
            JwtErrorKind::Invalid,
            "{text}"
        );
    }
}

/// AU-2: `exp` is required, and a value that is not a number counts as missing.
#[test]
fn au2_exp_is_required_and_numeric() {
    let service = service(JwtOptions::secret(SECRET));
    let bad = [
        json!({ "sub": "1" }),
        json!({ "sub": "1", "exp": null }),
        json!({ "sub": "1", "exp": "9999999999" }),
        json!({ "sub": "1", "exp": true }),
        json!({ "sub": "1", "exp": [9_999_999_999_u64] }),
        json!({ "sub": "1", "exp": -5 }),
        json!({ "sub": "1", "exp": 0 }),
    ];
    for claims in bad {
        let token = hs256_token(&claims);
        assert_eq!(
            refused(service.verify(&token)),
            JwtErrorKind::Invalid,
            "{claims}"
        );
    }
}

/// AU-2: a token is refused from the second of its `exp` on, with no leeway by default.
#[test]
fn au2_expiry_boundaries() {
    let service = service(JwtOptions::secret(SECRET));
    let at = |exp: i64| service.verify::<Value>(&hs256_token(&json!({ "sub": "1", "exp": exp })));
    assert_eq!(refused(at(now() - 100)), JwtErrorKind::Expired);
    assert_eq!(refused(at(now() - 1)), JwtErrorKind::Expired);
    assert_eq!(refused(at(now())), JwtErrorKind::Expired);
    // One second ahead may tick over to `exp` while the test runs, so the first sure case is two ahead.
    assert!(at(now() + 3).is_ok());
}

/// AU-2: a leeway accepts a token after its expiry, and only that long.
#[test]
fn au2_leeway() {
    let service = service(JwtOptions::secret(SECRET).leeway(Duration::from_secs(5)));
    let at = |exp: i64| service.verify::<Value>(&hs256_token(&json!({ "sub": "1", "exp": exp })));
    assert!(at(now() - 2).is_ok());
    assert_eq!(refused(at(now() - 10)), JwtErrorKind::Expired);

    let strict = service_without_leeway();
    assert_eq!(
        refused(strict.verify(&hs256_token(&json!({ "sub": "1", "exp": now() - 2 })))),
        JwtErrorKind::Expired
    );
}

/// Creates a service with the default leeway.
fn service_without_leeway() -> JwtService<Direct> {
    service(JwtOptions::secret(SECRET))
}

/// AU-2: `nbf` is checked when present, and a value that is not a number is refused.
#[test]
fn au2_not_before() {
    let service = service(JwtOptions::secret(SECRET));
    let with_nbf =
        |nbf: Value| service.verify::<Value>(&hs256_token(&with(live(), &json!({ "nbf": nbf }))));
    assert_eq!(
        refused(with_nbf(json!(now() + 60))),
        JwtErrorKind::NotActive
    );
    assert!(with_nbf(json!(now() - 5)).is_ok());
    assert_eq!(refused(with_nbf(json!("soon"))), JwtErrorKind::Invalid);

    let patient = self::service(JwtOptions::secret(SECRET).leeway(Duration::from_secs(30)));
    let token = hs256_token(&with(live(), &json!({ "nbf": now() + 10 })));
    assert!(patient.verify::<Value>(&token).is_ok());
}

/// AU-3: a configured issuer is required, and a token with another one, or none, is refused.
#[test]
fn au3_issuer() {
    let service = service(JwtOptions::secret(SECRET).issuer("shop"));
    let with_iss =
        |iss: Value| service.verify::<Value>(&hs256_token(&with(live(), &json!({ "iss": iss }))));
    assert!(with_iss(json!("shop")).is_ok());
    assert_eq!(refused(with_iss(json!("other"))), JwtErrorKind::Invalid);
    assert_eq!(
        refused(with_iss(Value::Null)),
        JwtErrorKind::Invalid,
        "missing"
    );
    assert_eq!(refused(with_iss(json!(7))), JwtErrorKind::Invalid);
    assert!(
        with_iss(json!(["x", "shop"])).is_ok(),
        "a list with the issuer"
    );
    assert_eq!(refused(with_iss(json!(["x", "y"]))), JwtErrorKind::Invalid);
}

/// AU-3: a configured audience is required, and a token with an audience is refused when none is configured.
#[test]
fn au3_audience() {
    let service = service(JwtOptions::secret(SECRET).audience("web"));
    let with_aud =
        |aud: Value| service.verify::<Value>(&hs256_token(&with(live(), &json!({ "aud": aud }))));
    assert!(with_aud(json!("web")).is_ok());
    assert_eq!(refused(with_aud(json!("app"))), JwtErrorKind::Invalid);
    assert_eq!(
        refused(with_aud(Value::Null)),
        JwtErrorKind::Invalid,
        "missing"
    );
    assert_eq!(refused(with_aud(json!(7))), JwtErrorKind::Invalid);
    assert!(with_aud(json!(["app", "web"])).is_ok());
    assert_eq!(refused(with_aud(json!(["app"]))), JwtErrorKind::Invalid);

    let open = self::service(JwtOptions::secret(SECRET));
    let token = hs256_token(&with(live(), &json!({ "aud": "web" })));
    assert_eq!(
        refused(open.verify(&token)),
        JwtErrorKind::Invalid,
        "no audience configured"
    );
    let token = hs256_token(&with(live(), &json!({ "aud": [] })));
    assert_eq!(
        refused(open.verify(&token)),
        JwtErrorKind::Invalid,
        "empty list"
    );
    assert!(open.verify::<Value>(&hs256_token(&live())).is_ok());
}

/// AU-3, AU-4: `sign` writes `iss` and `aud` when configured, and `iat` and `exp` always.
#[test]
fn au4_sign_writes_the_claims() {
    let service = service(
        JwtOptions::secret(SECRET)
            .issuer("shop")
            .audience("web")
            .expires_in(Duration::from_secs(120)),
    );
    let token = service.sign(&json!({ "sub": "9" })).unwrap();
    let claims: Value = service.verify(&token).unwrap();
    assert_eq!(claims["sub"], "9");
    assert_eq!(claims["iss"], "shop");
    assert_eq!(claims["aud"], "web");
    let exp = claims["exp"].as_i64().unwrap();
    let iat = claims["iat"].as_i64().unwrap();
    assert_eq!(exp - iat, 120);
    assert!((now() - iat).abs() <= 2);
    assert_eq!(service.lifetime(), Duration::from_secs(120));

    let token = service
        .sign_for(&json!({ "sub": "9" }), Duration::from_secs(10))
        .unwrap();
    let claims: Value = service.verify(&token).unwrap();
    assert_eq!(
        claims["exp"].as_i64().unwrap() - claims["iat"].as_i64().unwrap(),
        10
    );
}

/// AU-4: `sign` refuses claims that already have one of the claims it writes, and claims that are no object.
#[test]
fn au4_sign_refuses_reserved_and_non_objects() {
    let service = service(JwtOptions::secret(SECRET));
    for name in ["iat", "exp", "iss", "aud"] {
        let claims = json!({ "sub": "1", name: 5 });
        let error = service.sign(&claims).unwrap_err().to_string();
        assert!(error.contains(name), "{error}");
    }
    // `null` counts as absent.
    let claims = json!({ "sub": "1", "exp": null, "iss": null });
    assert!(service.sign(&claims).is_ok());
    for claims in [json!("text"), json!([1, 2]), json!(5), Value::Null] {
        let error = service.sign(&claims).unwrap_err().to_string();
        assert!(error.contains("JSON object"), "{error}");
    }
    let error = service
        .sign_for(&json!({}), Duration::from_millis(900))
        .unwrap_err();
    assert!(error.to_string().contains("at least one second"), "{error}");
}

/// AU-4: one struct with `Option` fields signs and verifies.
#[test]
fn au4_one_struct_signs_and_verifies() {
    let service = service(JwtOptions::secret(SECRET));
    let claims = Login {
        sub: "7".to_owned(),
        iss: None,
        exp: None,
    };
    let token = service.sign(&claims).unwrap();
    let back: Login = service.verify(&token).unwrap();
    assert_eq!(back.sub, "7");
    assert!(back.exp.is_some());
}

/// AU-8: an error of `verify` that a handler passes on with `?` is a 401 with no reason.
#[test]
fn au8_verify_error_extends_unauthorized() {
    let service = service(JwtOptions::secret(SECRET));
    let error = service.verify::<Value>("garbage").unwrap_err();
    let exception = pravel::Exception::from(error);
    let http = exception.as_http().unwrap();
    assert_eq!(http.get_status(), pravel::StatusCode::UNAUTHORIZED);
    assert_eq!(
        http.get_response(),
        &pravel::ExceptionBody::Json(json!({ "message": "Unauthorized", "statusCode": 401 }))
    );
    assert!(
        exception
            .downcast_ref::<pravel::UnauthorizedException>()
            .is_some()
    );
    assert!(exception.downcast_ref::<JwtError>().is_some());
}

/// AU-5: the secret needs the length of its hash, and the text says how much and how to make one.
#[test]
fn au5_secret_lengths() {
    let short = config_error(JwtOptions::secret("twelve bytes"));
    assert_eq!(
        short,
        "the JWT secret has 12 bytes, but HS256 needs at least 32. Create one with `openssl rand -base64 48`"
    );
    let table = [
        (SecretAlgorithm::Hs256, 32),
        (SecretAlgorithm::Hs384, 48),
        (SecretAlgorithm::Hs512, 64),
    ];
    for (algorithm, minimum) in table {
        let options = |length: usize| JwtOptions::secret_with(algorithm, vec![b'x'; length]);
        let error = config_error(options(minimum - 1));
        assert!(
            error.contains(&format!("has {} bytes", minimum - 1)),
            "{error}"
        );
        assert!(error.contains(&format!("at least {minimum}")), "{error}");
        assert!(JwtService::<Direct>::new(Arc::new(options(minimum))).is_ok());
    }
    assert!(config_error(JwtOptions::secret("")).contains("has 0 bytes"));
}

/// AU-5: the lifetime is at least a second and the leeway at most five minutes.
#[test]
fn au5_lifetime_and_leeway() {
    let options = || JwtOptions::secret(SECRET);
    assert_eq!(
        config_error(options().expires_in(Duration::from_millis(999))),
        "the lifetime of a token must be at least one second"
    );
    assert_eq!(
        config_error(options().expires_in(Duration::ZERO)),
        "the lifetime of a token must be at least one second"
    );
    assert!(
        JwtService::<Direct>::new(Arc::new(options().expires_in(Duration::from_secs(1)))).is_ok()
    );
    assert_eq!(
        config_error(options().leeway(Duration::from_secs(301))),
        "the leeway must be at most five minutes"
    );
    assert!(
        JwtService::<Direct>::new(Arc::new(options().leeway(Duration::from_secs(300)))).is_ok()
    );
    let defaults = service(options());
    assert_eq!(defaults.lifetime(), Duration::from_secs(15 * 60));
}

/// AU-6: without a cryptography provider the service fails to start, with the text of AU-X6.
#[test]
fn au6_no_provider() {
    assert!(require_provider(true).is_ok());
    let error = require_provider(false).unwrap_err().to_string();
    assert_eq!(
        error,
        "`jsonwebtoken` has no single cryptography provider. Remove its feature `aws_lc_rs`, \
         or call `CryptoProvider::install_default` first"
    );
    // The provider of this build is there, so that the service starts.
    assert!(jsonwebtoken::crypto::CryptoProvider::try_get_default().is_some());
}

/// AU-7: no type shows the secret, in `Debug` or `Display`, and none of the errors does.
#[test]
fn au7_no_secret_in_debug_or_display() {
    let options = JwtOptions::secret(SECRET).issuer("shop");
    let shown = format!("{options:?} {options:#?}");
    assert!(shown.contains("HS256") && shown.contains("shop"), "{shown}");
    assert!(!shown.contains("KNOWN-SECRET"), "{shown}");
    let service = service(options);
    let shown = format!("{service:?} {service:#?}");
    assert!(!shown.contains("KNOWN-SECRET"), "{shown}");

    let token = service
        .sign(&json!({ "sub": "TOKEN-CLAIM-MARKER" }))
        .unwrap();
    let error = service.verify::<Value>(&format!("{token}x")).unwrap_err();
    for text in [format!("{error:?}"), error.to_string()] {
        assert!(!text.contains("KNOWN-SECRET"), "{text}");
        assert!(!text.contains(&token[..20]), "{text}");
    }
    let wrong = JwtOptions::secret(format!("{SECRET}-and-a-short-one").as_bytes()[..31].to_vec());
    let error = JwtService::<Direct>::new(Arc::new(wrong)).unwrap_err();
    for text in [format!("{error:?}"), error.to_string()] {
        assert!(!text.contains("KNOWN-SECRET"), "{text}");
    }
    assert!(!format!("{:?}", SecretAlgorithm::Hs256).contains("KNOWN"));
}

/// `bearer_token`: the scheme is case-insensitive, and anything that is not one clear token gives `None`.
#[test]
fn bearer_token_reads_one_token() {
    let read = |values: &[&str]| {
        let mut headers = HeaderMap::new();
        for value in values {
            headers.append("authorization", HeaderValue::from_str(value).unwrap());
        }
        bearer_token(&headers).map(str::to_owned)
    };
    assert_eq!(
        read(&["Bearer abc.def.ghi"]).as_deref(),
        Some("abc.def.ghi")
    );
    assert_eq!(read(&["bearer abc"]).as_deref(), Some("abc"));
    assert_eq!(read(&["BEARER  abc"]).as_deref(), Some("abc"));
    for bad in [
        "Basic abc",
        "Bearer",
        "Bearer ",
        "Bearerabc",
        "abc",
        "Bearer a b",
        "Bearer a\tb",
        "",
    ] {
        assert_eq!(read(&[bad]), None, "{bad:?}");
    }
    assert_eq!(read(&["Bearer a", "Bearer b"]), None, "two headers");
    assert_eq!(read(&[]), None);
}

/// The PEM fixtures: key pairs for every family, and keys that do not fit.
#[cfg(feature = "pem")]
mod pem {
    use super::*;

    /// A private RSA key, PKCS#8.
    const RSA_A: &str = include_str!("../tests/keys/rsa_a.pem");
    /// Its public key, SPKI.
    const RSA_A_PUB: &str = include_str!("../tests/keys/rsa_a_pub.pem");
    /// Its public key, PKCS#1.
    const RSA_A_PUB_PKCS1: &str = include_str!("../tests/keys/rsa_a_pub_pkcs1.pem");
    /// Another RSA pair.
    const RSA_B_PUB: &str = include_str!("../tests/keys/rsa_b_pub.pem");
    /// An RSA pair of 1,024 bits.
    const RSA_SMALL: &str = include_str!("../tests/keys/rsa_small.pem");
    /// Its public key.
    const RSA_SMALL_PUB: &str = include_str!("../tests/keys/rsa_small_pub.pem");
    /// A private key of P-256.
    const EC: &str = include_str!("../tests/keys/ec.pem");
    /// Its public key.
    const EC_PUB: &str = include_str!("../tests/keys/ec_pub.pem");
    /// A public key of P-256 with a point that is not on the curve.
    const EC_OFF_CURVE_PUB: &str = include_str!("../tests/keys/ec_off_curve_pub.pem");
    /// A private key of P-384.
    const EC384: &str = include_str!("../tests/keys/ec384.pem");
    /// Its public key.
    const EC384_PUB: &str = include_str!("../tests/keys/ec384_pub.pem");
    /// A private Ed25519 key.
    const ED: &str = include_str!("../tests/keys/ed.pem");
    /// Its public key.
    const ED_PUB: &str = include_str!("../tests/keys/ed_pub.pem");

    /// Creates a service from a key pair.
    fn pair(algorithm: KeyAlgorithm, private: &str, public: &str) -> JwtService<Direct> {
        service(JwtOptions::key_pair(algorithm, private, public))
    }

    /// AU-1, AU-5: a key pair of every family signs and verifies.
    #[test]
    fn key_pairs_sign_and_verify() {
        for service in [
            pair(KeyAlgorithm::Es256, EC, EC_PUB),
            pair(KeyAlgorithm::Es384, EC384, EC384_PUB),
            pair(KeyAlgorithm::EdDsa, ED, ED_PUB),
        ] {
            let token = service.sign(&json!({ "sub": "1" })).unwrap();
            let claims: Value = service.verify(&token).unwrap();
            assert_eq!(claims["sub"], "1");
            assert_eq!(
                refused(service.verify(&format!("{token}x"))),
                JwtErrorKind::Invalid
            );
        }
    }

    /// AU-1, AU-5: RSA signs with PKCS#8 and verifies with a public key of either form, also in another service that
    /// only has the public key. A public key alone cannot sign.
    #[test]
    fn rsa_pair_and_public_key_only() {
        let signer = pair(KeyAlgorithm::Rs256, RSA_A, RSA_A_PUB);
        let token = signer.sign(&json!({ "sub": "1" })).unwrap();
        for public in [RSA_A_PUB, RSA_A_PUB_PKCS1] {
            let verifier = service(JwtOptions::public_key(KeyAlgorithm::Rs256, public));
            assert!(verifier.verify::<Value>(&token).is_ok());
            let error = verifier.sign(&json!({})).unwrap_err().to_string();
            assert!(error.contains("public key only"), "{error}");
        }
        let stranger = service(JwtOptions::public_key(KeyAlgorithm::Rs256, RSA_B_PUB));
        assert_eq!(refused(stranger.verify(&token)), JwtErrorKind::Invalid);
        // PSS is another algorithm with the same key: a token of RS256 is refused by a verifier of PS256.
        let pss = service(JwtOptions::public_key(KeyAlgorithm::Ps256, RSA_A_PUB));
        assert_eq!(refused(pss.verify(&token)), JwtErrorKind::Invalid);
    }

    /// AU-1: an HMAC token made with the public key as the secret, the attack on a service that lets the header
    /// choose, is refused; so is a token of a key pair for a service that has another family.
    #[test]
    fn hmac_with_the_public_key_is_refused() {
        let rsa = service(JwtOptions::public_key(KeyAlgorithm::Rs256, RSA_A_PUB));
        for (name, algorithm) in [
            ("HS256", Algorithm::HS256),
            ("HS384", Algorithm::HS384),
            ("HS512", Algorithm::HS512),
        ] {
            for key in [RSA_A_PUB.as_bytes(), RSA_A_PUB.trim().as_bytes()] {
                let header = json!({ "alg": name, "typ": "JWT" });
                let token = forge(&header, &live(), Some(key), algorithm);
                assert_eq!(refused(rsa.verify(&token)), JwtErrorKind::Invalid, "{name}");
            }
        }
        let ec = service(JwtOptions::public_key(KeyAlgorithm::Es256, EC_PUB));
        let token = forge(
            &hs256_header(),
            &live(),
            Some(EC_PUB.as_bytes()),
            Algorithm::HS256,
        );
        assert_eq!(refused(ec.verify(&token)), JwtErrorKind::Invalid);
        let rsa_token = pair(KeyAlgorithm::Rs256, RSA_A, RSA_A_PUB)
            .sign(&json!({}))
            .unwrap();
        assert_eq!(refused(ec.verify(&rsa_token)), JwtErrorKind::Invalid);
        let none = forge(&json!({ "alg": "none" }), &live(), None, Algorithm::HS256);
        assert_eq!(refused(rsa.verify(&none)), JwtErrorKind::Invalid);
    }

    /// AU-5, AU-X2: an RSA key under 2,048 bits is refused.
    #[test]
    fn short_rsa_key() {
        let options = JwtOptions::key_pair(KeyAlgorithm::Rs256, RSA_SMALL, RSA_SMALL_PUB);
        assert_eq!(
            config_error(options),
            "the RSA key is too short: at least 2,048 bits are needed"
        );
        let options = JwtOptions::public_key(KeyAlgorithm::Ps512, RSA_SMALL_PUB);
        assert!(config_error(options).contains("too short"));
        // The private key alone is short. The library panics when it signs PS512 with it.
        let options = JwtOptions::key_pair(KeyAlgorithm::Ps512, RSA_SMALL, RSA_A_PUB);
        assert!(config_error(options).contains("too short"));
    }

    /// AU-5, AU-X3: a private and a public key of two pairs are refused.
    #[test]
    fn keys_that_do_not_belong_together() {
        let options = JwtOptions::key_pair(KeyAlgorithm::Rs256, RSA_A, RSA_B_PUB);
        assert_eq!(
            config_error(options),
            "the private and the public key do not belong together"
        );
    }

    /// AU-5, AU-X4: a key that is not a PEM key for the algorithm is refused, and the text says which one.
    #[test]
    fn keys_of_the_wrong_kind() {
        let wrong_public = |algorithm, private: &str, public: &str| {
            config_error(JwtOptions::key_pair(algorithm, private, public))
        };
        assert_eq!(
            wrong_public(KeyAlgorithm::Es256, EC, "not a key"),
            "the public key is not a PEM key for ES256"
        );
        assert_eq!(
            wrong_public(KeyAlgorithm::Es256, EC, RSA_A_PUB),
            "the public key is not a PEM key for ES256"
        );
        assert_eq!(
            wrong_public(KeyAlgorithm::Es256, "not a key", EC_PUB),
            "the private key is not a PEM key for ES256"
        );
        assert_eq!(
            wrong_public(KeyAlgorithm::Es256, RSA_A, EC_PUB),
            "the private key is not a PEM key for ES256"
        );
        // A curve that is not the one of the algorithm.
        assert_eq!(
            wrong_public(KeyAlgorithm::Es384, EC, EC_PUB),
            "the public key is not a PEM key for ES384"
        );
        assert_eq!(
            wrong_public(KeyAlgorithm::Es256, EC384, EC384_PUB),
            "the public key is not a PEM key for ES256"
        );
        assert_eq!(
            wrong_public(KeyAlgorithm::EdDsa, ED, EC_PUB),
            "the public key is not a PEM key for EdDSA"
        );
        assert_eq!(
            wrong_public(KeyAlgorithm::Rs256, RSA_A, ED_PUB),
            "the public key is not a PEM key for RS256"
        );
        // A key of the right length that is not a point of the curve: only the verifier finds out.
        assert_eq!(
            config_error(JwtOptions::public_key(
                KeyAlgorithm::Es256,
                EC_OFF_CURVE_PUB
            )),
            "the public key is not a PEM key for ES256"
        );
        // The private key in the place of the public one.
        assert_eq!(
            config_error(JwtOptions::public_key(KeyAlgorithm::Rs256, RSA_A)),
            "the public key is not a PEM key for RS256"
        );
        assert_eq!(
            config_error(JwtOptions::public_key(KeyAlgorithm::Es256, "")),
            "the public key is not a PEM key for ES256"
        );
    }

    /// AU-7: the PEM text of a key is in no `Debug`, no error and no `Display`.
    #[test]
    fn no_key_in_debug_or_errors() {
        let options = JwtOptions::key_pair(KeyAlgorithm::Es256, EC, EC_PUB);
        let shown = format!("{options:?} {options:#?}");
        let body = EC.lines().nth(1).unwrap();
        assert!(
            !shown.contains(body) && !shown.contains("PRIVATE"),
            "{shown}"
        );
        assert!(shown.contains("ES256"), "{shown}");
        let service = service(options);
        let shown = format!("{service:?}");
        assert!(!shown.contains(body), "{shown}");
        for bad in [
            JwtOptions::key_pair(KeyAlgorithm::Es256, EC, RSA_A_PUB),
            JwtOptions::key_pair(KeyAlgorithm::Rs256, RSA_A, RSA_B_PUB),
        ] {
            let error = JwtService::<Direct>::new(Arc::new(bad)).unwrap_err();
            let text = format!("{error} {error:?}");
            assert!(!text.contains(body) && !text.contains("BEGIN"), "{text}");
        }
    }
}

/// AU-30: a hash is Argon2id in the PHC format, with a salt of its own each time.
#[tokio::test]
async fn au30_hash_and_verify() {
    let passwords = PasswordService::new().await.unwrap();
    let hash = passwords.hash("correct horse".to_owned()).await.unwrap();
    assert!(
        hash.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"),
        "{hash}"
    );
    assert!(!hash.contains("correct horse"));
    let again = passwords.hash("correct horse".to_owned()).await.unwrap();
    assert_ne!(hash, again, "a new salt for each hash");

    assert!(
        passwords
            .verify("correct horse".to_owned(), Some(hash.clone()))
            .await
            .unwrap()
    );
    assert!(
        !passwords
            .verify("wrong horse".to_owned(), Some(hash.clone()))
            .await
            .unwrap()
    );
    assert!(!passwords.verify(String::new(), Some(hash)).await.unwrap());
}

/// AU-30: `verify` uses the parameters that the stored hash has, not the ones of today.
#[tokio::test]
async fn au30_verify_reads_the_parameters_of_the_hash() {
    let passwords = PasswordService::new().await.unwrap();
    let params = Params::new(8 * 8, 1, 1, None).unwrap();
    let old = Argon2::new(ArgonAlgorithm::Argon2id, Version::V0x13, params);
    let hash = old.hash_password(b"old password").unwrap().to_string();
    assert!(hash.contains("m=64,t=1,p=1"), "{hash}");
    assert!(
        passwords
            .verify("old password".to_owned(), Some(hash.clone()))
            .await
            .unwrap()
    );
    assert!(
        !passwords
            .verify("new password".to_owned(), Some(hash))
            .await
            .unwrap()
    );
}

/// AU-32: an unknown account gives `false`, and a damaged stored hash is an error, not `false`.
#[tokio::test]
async fn au32_unknown_account_and_damaged_hash() {
    let passwords = PasswordService::new().await.unwrap();
    assert!(!passwords.verify("anything".to_owned(), None).await.unwrap());
    for damaged in [
        "",
        "plain text",
        "$argon2id$v=19$m=19456,t=2,p=1$",
        "$argon2id$v=19$m=19456,t=2,p=1",
        "$argon2id$v=19$m=19456,t=2,p=1$c29tZXNhbHQxMjM0NTY",
        "$argon2id$garbage",
        "$2b$12$abcdefghijklmnopqrstuu",
    ] {
        let result = passwords
            .verify("x".to_owned(), Some(damaged.to_owned()))
            .await;
        assert!(result.is_err(), "{damaged:?}");
    }
    let shown = format!("{passwords:?}");
    assert!(!shown.contains("$argon2"), "{shown}");
}

/// How many comparisons the hook of the next test saw, and with which hash.
static COMPARISONS: AtomicUsize = AtomicUsize::new(0);
/// The hashes the hook saw.
static SEEN: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// Counts a comparison and records the hash it was given. Never matches.
fn counting(_password: &str, hash: &str) -> Result<bool, HashError> {
    COMPARISONS.fetch_add(1, Ordering::SeqCst);
    SEEN.lock().unwrap().push(hash.to_owned());
    Ok(false)
}

/// AU-32: `verify(_, None)` does one full comparison, on the stand-in hash, as an account that exists does. Counted
/// through a hook and not timed.
#[tokio::test]
async fn au32_unknown_account_does_the_same_work() {
    let passwords = PasswordService::new().await.unwrap();
    let before = COMPARISONS.load(Ordering::SeqCst);
    assert!(
        !passwords
            .compare("p".to_owned(), None, counting)
            .await
            .unwrap()
    );
    assert_eq!(COMPARISONS.load(Ordering::SeqCst), before + 1);
    assert!(
        !passwords
            .compare("p".to_owned(), Some("$stored".to_owned()), counting)
            .await
            .unwrap()
    );
    assert_eq!(COMPARISONS.load(Ordering::SeqCst), before + 2);
    let seen = SEEN.lock().unwrap().clone();
    let (stand_in, stored) = (&seen[seen.len() - 2], &seen[seen.len() - 1]);
    assert!(stand_in.starts_with("$argon2id$"), "{stand_in}");
    assert_eq!(stored, "$stored");
}

/// AU-31: a `hash` that is dropped keeps its permit until its thread is done, so dropped requests cannot start more
/// threads than there are permits.
#[tokio::test]
async fn au31_a_dropped_request_keeps_its_permit() {
    let passwords = PasswordService::with_permits(1).await.unwrap();
    let (started_tx, started_rx) = std::sync::mpsc::channel::<()>();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let work = move || {
        started_tx.send(()).unwrap();
        release_rx.recv().unwrap();
        Ok(())
    };
    let running = passwords.run(work);
    // Poll until the thread has started, then drop the request.
    let wait = tokio::task::spawn_blocking(move || started_rx.recv().unwrap());
    tokio::select! {
        _ = running => unreachable!("the work waits for the release"),
        _ = wait => {}
    }
    assert_eq!(
        passwords.permits.available_permits(),
        0,
        "the thread still holds the permit"
    );
    let second = tokio::time::timeout(
        Duration::from_millis(100),
        passwords.hash("another".to_owned()),
    )
    .await;
    assert!(second.is_err(), "a second hash waits for the permit");
    release_tx.send(()).unwrap();
    // The permit comes back when the thread ends.
    drop(passwords.permits.acquire().await.unwrap());
    assert!(passwords.hash("again".to_owned()).await.is_ok());
}
