//! AU-X10: the guard needs a strategy that its module does not see.

use pravel::prelude::*;
use pravel_auth::{AuthGuard, Strategy};

/// The strategy.
#[injectable]
pub struct JwtStrategy;

impl Strategy for JwtStrategy {
    type User = u8;

    /// Knows nobody.
    async fn authenticate(&self, _ctx: &ExecutionContext) -> Result<Option<u8>> {
        Ok(None)
    }
}

/// Forgets to import a module that exports the strategy.
#[module(providers = [{ provide: APP_GUARD, use_class: AuthGuard<JwtStrategy> }])]
struct AppModule;

/// Never runs.
fn main() {}
