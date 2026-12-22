//! Roles: `roles(..)` and the guard that checks them (`@Roles()` with a `RolesGuard`).

use std::{fmt, marker::PhantomData};

use pravel::prelude::*;

use crate::guard::{has_left, is_public, unauthorized};

/// Marks that a target declares roles, whatever their type (AU-23).
pub(crate) static ROLES_DECLARED: MetadataKey<bool> =
    MetadataKey::new("pravel:auth:roles-declared");

/// A role of the application. It names the type of the user that holds it.
#[diagnostic::on_unimplemented(
    message = "`{Self}` is not a role",
    label = "not a `UserRole`",
    note = "implement `UserRole` for the role type of the application"
)]
pub trait UserRole: Clone + Send + Sync + 'static {
    /// The user of the [`Strategy`](crate::Strategy).
    type User: Clone + Send + Sync + 'static;

    /// Tells whether the user has this role.
    fn is_held_by(&self, user: &Self::User) -> bool;
}

/// Returns the key under which the roles of type `R` are stored. Keys compare by name and type, so it is built here
/// each time and no static is needed for a type that is generic (AU-23).
pub(crate) fn roles_key<R: UserRole>() -> MetadataKey<Vec<R>> {
    MetadataKey::new("pravel:auth:roles")
}

/// Allows callers with one of the roles (`@Roles(Role.Admin)`), and adds the guard that checks it. An empty list
/// allows nobody. Write it as `#[apply(roles(&[Role::Admin]))]`.
pub fn roles<R: UserRole>(allowed: &[R]) -> Decorators {
    Decorators::new()
        .set_metadata(&roles_key::<R>(), allowed.to_vec())
        .set_metadata(&ROLES_DECLARED, true)
        .use_guards(RolesGuard::<R>::new())
}

/// The guard of [`roles`]. Public for `override_guard`.
pub struct RolesGuard<R> {
    /// Reads the roles of the route.
    reflector: Reflector,
    /// Ties the guard to its type of role.
    marker: PhantomData<fn() -> R>,
}

impl<R> RolesGuard<R> {
    /// Creates the guard. [`roles`] does it; it is public for tests that replace the guard.
    pub fn new() -> Self {
        Self {
            reflector: Reflector,
            marker: PhantomData,
        }
    }
}

impl<R> Default for RolesGuard<R> {
    /// Creates the guard.
    fn default() -> Self {
        Self::new()
    }
}

impl<R> fmt::Debug for RolesGuard<R> {
    /// Writes the type of the role only.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RolesGuard")
            .field("role", &std::any::type_name::<R>())
            .finish()
    }
}

impl<R: UserRole> CanActivate for RolesGuard<R> {
    /// Checks the roles of the nearest declaration, the handler before the controller (AU-21), when they are of type
    /// `R`; a declaration of another type is checked by the guard of that type. A public route is allowed (AU-11).
    /// Without a user, fails with the "Unauthorized" of the context (AU-22); with one that has none of the roles,
    /// answers `Ok(false)`, a 403. After the end of a connection it allows everything (AU-13).
    async fn can_activate(&self, ctx: &ExecutionContext) -> Result<bool> {
        if is_public(&self.reflector, ctx) {
            return Ok(true);
        }
        let targets: [&dyn MetadataTarget; 2] = [ctx.get_handler(), ctx.get_class()];
        let nearest = targets
            .into_iter()
            .find(|target| self.reflector.get(&ROLES_DECLARED, *target).is_some());
        let Some(allowed) =
            nearest.and_then(|target| self.reflector.get(&roles_key::<R>(), target))
        else {
            return Ok(true);
        };
        if has_left(ctx) {
            return Ok(true);
        }
        let Some(user) = ctx.extension::<R::User>() else {
            return Err(unauthorized(ctx));
        };
        Ok(allowed.iter().any(|role| role.is_held_by(&user)))
    }
}
