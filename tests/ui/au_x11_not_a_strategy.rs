//! AU-X11: the guard is given a class that is no strategy.

use pravel::prelude::*;
use pravel_auth::AuthGuard;

/// Not a strategy.
#[injectable]
pub struct UsersService;

/// Uses it as one.
#[module(providers = [UsersService, { provide: APP_GUARD, use_class: AuthGuard<UsersService> }])]
struct AppModule;

/// Never runs.
fn main() {}
