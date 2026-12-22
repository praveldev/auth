//! Authentication for pravel: the counterpart of `@nestjs/jwt` and the guards of `@nestjs/passport`.
//!
//! - [`JwtModule`] and [`JwtService`] sign and verify tokens; [`JwtOptions`] holds the keys.
//! - [`Strategy`] finds out who the caller is, [`AuthGuard`] runs it, [`public`] opens a route, and
//!   [`current_user`] hands the caller to a handler, [`optional_current_user`] when there may be none, as in a
//!   disconnect hook.
//! - [`roles`] allows callers by role.
//! - [`PasswordModule`] and [`PasswordService`] hash passwords with Argon2id.
//!
//! The global guard, `{ provide: APP_GUARD, use_class: AuthGuard<JwtStrategy> }`, protects gateways and connected
//! microservices **only** with `inherit_app_config(true)`.

mod guard;
#[cfg(test)]
mod guard_tests;
mod jwt;
mod keys;
mod options;
mod password;
mod roles;
#[cfg(test)]
mod socket_tests;
#[cfg(test)]
mod tests;

pub use guard::{
    AuthGuard, PUBLIC, Strategy, bearer_token, current_user, optional_current_user, public,
};
pub use jwt::{JwtError, JwtErrorKind, JwtModule, JwtService};
#[cfg(feature = "pem")]
pub use options::KeyAlgorithm;
pub use options::{JwtConfigError, JwtOptions, SecretAlgorithm};
pub use password::{PasswordModule, PasswordService};
pub use roles::{RolesGuard, UserRole, roles};

/// Compiles the Rust blocks of the README as doctests.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
pub struct ReadmeDoctests;

/// Compiles the Rust blocks of the agent skill as doctests.
#[cfg(doctest)]
#[doc = include_str!("../skills/pravel-auth/SKILL.md")]
pub struct SkillDoctests;
