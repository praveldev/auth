//! Signs and verifies tokens (`@nestjs/jwt`).

use std::{
    error::Error,
    fmt,
    marker::PhantomData,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use jsonwebtoken::{Header, Validation, decode, encode, errors::ErrorKind};
use pravel::prelude::*;
use serde::{Serialize, de::DeserializeOwned};
use serde_json::Value;

use crate::{
    guard::{bearer_token, with_headers},
    keys::{self, Keys},
    options::{JwtConfigError, JwtOptions},
};

/// The claims that `sign` writes itself (AU-4).
const RESERVED_CLAIMS: [&str; 4] = ["iat", "exp", "iss", "aud"];

/// The shortest life of a token (AU-5).
const MINIMUM_LIFETIME: Duration = Duration::from_secs(1);

/// The longest clock difference that is accepted (AU-5).
const MAXIMUM_LEEWAY: Duration = Duration::from_secs(5 * 60);

/// Why a token was refused. It extends `UnauthorizedException`, whose body does not tell the reason.
#[derive(Debug)]
pub struct JwtError {
    /// The reason, for the application only.
    kind: JwtErrorKind,
    /// The 401 that a handler answers when it passes this error on with `?`.
    unauthorized: UnauthorizedException,
}

impl JwtError {
    /// Creates the error for a reason.
    fn new(kind: JwtErrorKind) -> Self {
        Self {
            kind,
            unauthorized: UnauthorizedException::new(""),
        }
    }

    /// Returns the reason, for the application only.
    pub fn kind(&self) -> JwtErrorKind {
        self.kind
    }
}

impl fmt::Display for JwtError {
    /// Writes the reason, never the token.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let reason = match self.kind {
            JwtErrorKind::Expired => "expired",
            JwtErrorKind::NotActive => "not active yet",
            JwtErrorKind::Invalid => "invalid",
        };
        write!(f, "token refused: {reason}")
    }
}

impl Error for JwtError {
    /// Returns the `UnauthorizedException` that this error extends.
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.unauthorized)
    }
}

/// The reason of a [`JwtError`].
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JwtErrorKind {
    /// Past its `exp`.
    Expired,
    /// Before its `nbf`.
    NotActive,
    /// Anything else.
    Invalid,
}

/// Why `sign` could not make a token. Not shown to the client: a 500 answers "Internal server error".
#[derive(Debug)]
enum SignError {
    /// The service only has a public key.
    VerifyOnly,
    /// The claims are no JSON object.
    NotAnObject,
    /// The claims have a value for a claim that `sign` writes.
    Reserved(&'static str),
    /// The lifetime is under a second, or ends after the last representable second.
    Lifetime,
    /// The library failed.
    Signing(String),
}

impl fmt::Display for SignError {
    /// Writes the reason, never a key or the claims.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::VerifyOnly => {
                f.write_str("this JwtService has a public key only and cannot sign")
            }
            Self::NotAnObject => f.write_str("the claims of a token must be a JSON object"),
            Self::Reserved(name) => write!(
                f,
                "the claims have a value for `{name}`, which `sign` writes itself"
            ),
            Self::Lifetime => f.write_str("the lifetime of a token must be at least one second"),
            Self::Signing(reason) => write!(f, "the token could not be signed: {reason}"),
        }
    }
}

impl Error for SignError {}

/// Signs and verifies tokens (`JwtService`). The marker `O` is the `JwtModule.register` of the application.
pub struct JwtService<O> {
    /// The keys and the one algorithm.
    keys: Keys,
    /// What verification demands.
    validation: Validation,
    /// How long a token lives by default.
    lifetime: Duration,
    /// The `iss` claim that `sign` writes.
    issuer: Option<String>,
    /// The `aud` claim that `sign` writes.
    audience: Option<String>,
    /// Ties the service to its options.
    marker: PhantomData<fn() -> O>,
}

#[injectable]
impl<O: ModuleOptions<Options = JwtOptions>> JwtService<O> {
    /// Checks the options and prepares the keys. Fails with a [`JwtConfigError`].
    pub fn new(options: Arc<JwtOptions>) -> Result<Self> {
        if options.lifetime < MINIMUM_LIFETIME {
            return Err(
                JwtConfigError::new("the lifetime of a token must be at least one second").into(),
            );
        }
        if options.leeway > MAXIMUM_LEEWAY {
            return Err(JwtConfigError::new("the leeway must be at most five minutes").into());
        }
        let keys = keys::prepare(&options.keys)?;
        Ok(Self {
            validation: validation(&keys, &options),
            keys,
            lifetime: options.lifetime,
            issuer: options.issuer.clone(),
            audience: options.audience.clone(),
            marker: PhantomData,
        })
    }
}

/// Builds the rules that verification applies (AU-1 to AU-3): one algorithm, `exp` required and refused from its
/// second on, `nbf` checked, and `iss` and `aud` required when configured.
fn validation(keys: &Keys, options: &JwtOptions) -> Validation {
    let mut validation = Validation::new(keys.algorithm);
    validation.leeway = options.leeway.as_secs();
    validation.reject_tokens_expiring_in_less_than = 1;
    validation.validate_exp = true;
    validation.validate_nbf = true;
    validation.validate_aud = true;
    if let Some(issuer) = &options.issuer {
        validation.set_issuer(&[issuer]);
        validation.required_spec_claims.insert("iss".to_owned());
    }
    if let Some(audience) = &options.audience {
        validation.set_audience(&[audience]);
        validation.required_spec_claims.insert("aud".to_owned());
    }
    validation
}

/// Returns the seconds since 1970. A clock before 1970 gives 0, so that tokens made then are refused.
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

impl<O> JwtService<O> {
    /// Signs claims, an object, and adds `iat`, `exp` and the configured `iss` and `aud`. Fails when the claims are
    /// no object or have one of these already, and with a public key only (`sign`).
    pub fn sign<T: Serialize>(&self, claims: &T) -> Result<String> {
        self.sign_for(claims, self.lifetime)
    }

    /// Same as `sign` with another lifetime of at least one second (`sign(payload, { expiresIn })`).
    pub fn sign_for<T: Serialize>(&self, claims: &T, lifetime: Duration) -> Result<String> {
        let encoding = self.keys.encoding.as_ref().ok_or(SignError::VerifyOnly)?;
        if lifetime < MINIMUM_LIFETIME {
            return Err(SignError::Lifetime.into());
        }
        let Value::Object(mut object) = serde_json::to_value(claims)? else {
            return Err(SignError::NotAnObject.into());
        };
        for name in RESERVED_CLAIMS {
            // `null` counts as absent, so that one struct with `Option` fields can sign and verify.
            if object.remove(name).is_some_and(|value| !value.is_null()) {
                return Err(SignError::Reserved(name).into());
            }
        }
        let issued = now();
        let expires = issued
            .checked_add(lifetime.as_secs())
            .ok_or(SignError::Lifetime)?;
        object.insert("iat".to_owned(), issued.into());
        object.insert("exp".to_owned(), expires.into());
        if let Some(issuer) = &self.issuer {
            object.insert("iss".to_owned(), issuer.as_str().into());
        }
        if let Some(audience) = &self.audience {
            object.insert("aud".to_owned(), audience.as_str().into());
        }
        let token = encode(&Header::new(self.keys.algorithm), &object, encoding)
            .map_err(|error| SignError::Signing(error.to_string()))?;
        Ok(token)
    }

    /// Returns the claims of a valid token (`verify`). Fails with a [`JwtError`] for any other text.
    pub fn verify<T: DeserializeOwned>(&self, token: &str) -> Result<T, JwtError> {
        match decode::<T>(token, &self.keys.decoding, &self.validation) {
            Ok(data) => Ok(data.claims),
            Err(error) => Err(JwtError::new(match error.kind() {
                ErrorKind::ExpiredSignature => JwtErrorKind::Expired,
                ErrorKind::ImmatureSignature => JwtErrorKind::NotActive,
                _ => JwtErrorKind::Invalid,
            })),
        }
    }

    /// Returns the claims of the bearer token of the request, or of the handshake for a WebSocket message. `None`
    /// without a valid one; the reason goes to the log at debug.
    pub fn verify_bearer<T: DeserializeOwned>(&self, ctx: &ExecutionContext) -> Option<T> {
        let verdict = with_headers(ctx, |headers| {
            bearer_token(headers).map(|token| self.verify::<T>(token))
        })??;
        match verdict {
            Ok(claims) => Some(claims),
            Err(error) => {
                // The kind only: neither the token nor its claims belong in a log (AU-7).
                tracing::debug!(reason = ?error.kind(), "token refused");
                None
            }
        }
    }

    /// Returns how long a token lives, for `expires_in` in the answer of a login.
    pub fn lifetime(&self) -> Duration {
        self.lifetime
    }
}

impl<O> fmt::Debug for JwtService<O> {
    /// Writes the lifetime and the claims, never a key.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JwtService")
            .field("algorithm", &self.keys.algorithm)
            .field("lifetime", &self.lifetime)
            .field("issuer", &self.issuer)
            .field("audience", &self.audience)
            .finish_non_exhaustive()
    }
}

/// Signs and verifies tokens with the options of `O` (`JwtModule.register`, `registerAsync`).
#[module(imports = [OptionsModule<O>], providers = [JwtService<O>], exports = [JwtService<O>])]
pub struct JwtModule<O: ModuleOptions<Options = JwtOptions>>;
