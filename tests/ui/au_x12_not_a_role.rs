//! AU-X12: a text is no role.

use pravel::prelude::*;
use pravel_auth::roles;

#[controller("products")]
impl ProductsController {
    /// Names the role by a text, as in NestJS.
    #[post]
    #[apply(roles(&["admin"]))]
    fn create() {}
}

/// Never runs.
fn main() {}
