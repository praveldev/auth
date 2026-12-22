//! Hashes and compares passwords with Argon2id.

use std::{fmt, sync::Arc, thread::available_parallelism};

use argon2::{
    Argon2,
    password_hash::{Error, PasswordHasher, PasswordVerifier, phc::PasswordHash},
};
use pravel::prelude::*;
use tokio::{sync::Semaphore, task::spawn_blocking};

/// The password of nobody, hashed once at startup to stand in for the hash of an unknown account.
const STAND_IN_PASSWORD: &str = "not the password of anyone";

/// Hashes and compares passwords with Argon2id, off the async threads.
pub struct PasswordService {
    /// How many hashes run at once.
    pub(crate) permits: Arc<Semaphore>,
    /// The hash that stands in for the one of an unknown account.
    stand_in: String,
}

#[injectable]
impl PasswordService {
    /// Prepares the hash that stands in for an unknown account. Fails when the system has no random numbers.
    pub async fn new() -> Result<Self> {
        let cores = available_parallelism().map_or(1, usize::from);
        Self::with_permits(cores).await
    }
}

impl PasswordService {
    /// Creates the service with this many hashes at once.
    pub(crate) async fn with_permits(permits: usize) -> Result<Self> {
        let stand_in = spawn_blocking(|| hash(STAND_IN_PASSWORD)).await??;
        Ok(Self {
            permits: Arc::new(Semaphore::new(permits)),
            stand_in,
        })
    }

    /// Hashes a password with a new salt, as a PHC string. Fails when hashing fails.
    pub async fn hash(&self, password: String) -> Result<String> {
        self.run(move || hash(&password)).await
    }

    /// Compares a password with a stored hash. Without a hash, for an unknown account, it does the same work and
    /// returns `false`. Fails when the stored hash is damaged.
    pub async fn verify(&self, password: String, hash: Option<String>) -> Result<bool> {
        self.compare(password, hash, matches).await
    }

    /// Does the work of `verify` with `compare` as the comparison, which a test replaces to count calls (AU-32).
    pub(crate) async fn compare(
        &self,
        password: String,
        hash: Option<String>,
        compare: fn(&str, &str) -> Result<bool, Error>,
    ) -> Result<bool> {
        let known = hash.is_some();
        let hash = hash.unwrap_or_else(|| self.stand_in.clone());
        let matches = self.run(move || compare(&password, &hash)).await?;
        Ok(known && matches)
    }

    /// Runs the work on a blocking thread. The permit moves along: when the request is dropped, the thread goes on,
    /// and so must its permit (AU-31). Fails when the work does.
    pub(crate) async fn run<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> Result<T, Error> + Send + 'static,
    ) -> Result<T> {
        let permit = self.permits.clone().acquire_owned().await?;
        let result = spawn_blocking(move || {
            let _permit = permit;
            work()
        });
        Ok(result.await??)
    }
}

impl fmt::Debug for PasswordService {
    /// Writes no hash.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasswordService").finish_non_exhaustive()
    }
}

/// Hashes a password with Argon2id, a new salt and the defaults of the crate (AU-30). Fails when the system has no
/// random numbers.
fn hash(password: &str) -> Result<String, Error> {
    Ok(Argon2::default()
        .hash_password(password.as_bytes())?
        .to_string())
}

/// Compares a password with a hash in constant time, using the parameters in the hash (AU-30, AU-32). Fails when the
/// hash is damaged.
fn matches(password: &str, hash: &str) -> Result<bool, Error> {
    let hash = PasswordHash::new(hash)?;
    // A hash that was cut off still parses, and the library calls it a wrong password.
    if hash.salt.is_none() {
        return Err(Error::SaltInvalid);
    }
    if hash.hash.is_none() {
        return Err(Error::OutputSize);
    }
    match Argon2::default().verify_password(password.as_bytes(), &hash) {
        Ok(()) => Ok(true),
        Err(Error::PasswordInvalid) => Ok(false),
        Err(error) => Err(error),
    }
}

/// Provides [`PasswordService`].
#[module(providers = [PasswordService], exports = [PasswordService])]
pub struct PasswordModule;
