//! Finds out who the caller is (`@nestjs/passport`): the strategy, the guard, `public()` and `current_user()`.

use std::{any::type_name, error::Error, fmt, future::Future, sync::Arc};

use pravel::prelude::*;
use pravel::{GuardRejection, Handshake, HeaderMap, HeaderName, RpcException, custom_typed};

use crate::roles::ROLES_DECLARED;

/// Finds out who the caller is (`PassportStrategy`). The application implements it, [`AuthGuard`] calls it.
#[diagnostic::on_unimplemented(
    message = "`{Self}` is not an authentication strategy",
    label = "not a `Strategy`",
    note = "implement `Strategy` for `{Self}`"
)]
pub trait Strategy: Send + Sync + 'static {
    /// The caller, as handlers get it from `#[current_user]` (`request.user`).
    type User: Clone + Send + Sync + 'static;

    /// Returns the caller, or `None` when there are no valid credentials (`validate`). An error with the status 401
    /// counts as `None`; any other error goes to the exception filters.
    fn authenticate(
        &self,
        ctx: &ExecutionContext,
    ) -> impl Future<Output = Result<Option<Self::User>>> + Send;

    /// Returns the `WWW-Authenticate` header of a 401. `Bearer` by default; `None` sends none.
    fn challenge(&self) -> Option<HeaderValue> {
        Some(HeaderValue::from_static("Bearer"))
    }
}

/// Key of [`public()`]. `#[set_metadata(PUBLIC, false)]` closes one method of a public controller.
pub static PUBLIC: MetadataKey<bool> = MetadataKey::new("pravel:auth:public");

/// Opens a route or a controller to everyone (`@Public()`). Write it as `#[apply(public())]`.
pub fn public() -> Decorators {
    Decorators::new().set_metadata(&PUBLIC, true)
}

/// Returns the token of `Authorization: Bearer <token>` (`ExtractJwt.fromAuthHeaderAsBearerToken`). The scheme is
/// case-insensitive. A second `Authorization` header, a header that is not text and a token that is empty or
/// contains a space give `None`.
pub fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    let mut values = headers.get_all("authorization").iter();
    let value = values.next()?;
    if values.next().is_some() {
        return None;
    }
    let (scheme, token) = value.to_str().ok()?.split_once(' ')?;
    let token = token.trim_start_matches(' ');
    let is_bearer = scheme.eq_ignore_ascii_case("bearer");
    (is_bearer && !token.is_empty() && !token.contains(char::is_whitespace)).then_some(token)
}

/// Reads the headers of the request, or of the handshake for a message of a connection that began as an HTTP upgrade
/// (AU-13). `None` in a context that has none, such as an RPC message.
pub(crate) fn with_headers<R>(
    ctx: &ExecutionContext,
    read: impl FnOnce(&HeaderMap) -> R,
) -> Option<R> {
    if let Ok(http) = ctx.switch_to_http() {
        return Some(read(http.get_request().headers()));
    }
    let handshake = ctx.extension::<Handshake>()?;
    Some(read(&handshake.head().headers))
}

/// Tells whether the connection that a message came over has ended: a guard that refuses then only prevents the
/// cleanup (AU-13).
pub(crate) fn has_left(ctx: &ExecutionContext) -> bool {
    ctx.extension::<Handshake>()
        .is_some_and(|handshake| handshake.has_left())
}

/// Tells that a route is open to everyone (AU-11). The handler counts before the controller, and the first of them
/// that has `roles` or `PUBLIC` decides: `roles` there means closed, also next to `public()`, else the value of
/// `PUBLIC`. A route with neither is closed.
pub(crate) fn is_public(reflector: &Reflector, ctx: &ExecutionContext) -> bool {
    let targets: [&dyn MetadataTarget; 2] = [ctx.get_handler(), ctx.get_class()];
    for target in targets {
        if reflector.get(&ROLES_DECLARED, target).is_some() {
            return false;
        }
        if let Some(public) = reflector.get(&PUBLIC, target) {
            return *public;
        }
    }
    false
}

/// Creates the error of a caller who is not known (AU-10): `UnauthorizedException` over HTTP, `RpcException` for an
/// RPC message, and what the transport asks for through `GuardRejection` otherwise, such as `WsException`.
pub(crate) fn unauthorized(ctx: &ExecutionContext) -> Exception {
    const MESSAGE: &str = "Unauthorized";
    match ctx.get_type() {
        ContextType::Rpc => RpcException::new(MESSAGE).into(),
        ContextType::Http => UnauthorizedException::new("").into(),
        _ => match ctx.extension::<GuardRejection>() {
            Some(GuardRejection(reject)) => reject(MESSAGE),
            None => UnauthorizedException::new("").into(),
        },
    }
}

/// Tells which type of user the guard has stored, so that `current_user` can tell a missing user from a user of
/// another type (AU-12). Only the name of the type.
#[derive(Clone)]
struct StoredUserType(&'static str);

/// Lets a caller in whom `S` knows, and routes marked `public()` (`AuthGuard('jwt')`).
#[injectable]
pub struct AuthGuard<S: Strategy> {
    /// Finds out who the caller is.
    strategy: Arc<S>,
    /// Reads `public()` and `roles(..)` of the route.
    reflector: Reflector,
}

impl<S: Strategy> AuthGuard<S> {
    /// Creates the guard around a strategy, for `module.app_guard(AuthGuard::new(strategy))`.
    pub fn new(strategy: Arc<S>) -> Self {
        Self {
            strategy,
            reflector: Reflector,
        }
    }
}

impl<S: Strategy> fmt::Debug for AuthGuard<S> {
    /// Writes the type of the strategy only.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthGuard")
            .field("strategy", &type_name::<S>())
            .finish()
    }
}

impl<S: Strategy> CanActivate for AuthGuard<S> {
    /// Runs the strategy once and stores the user (AU-10). Without a user, or with a 401 from the strategy, fails with
    /// the "Unauthorized" of the context, and over HTTP asks for the challenge header. Any other error of the strategy
    /// is passed on. A route that is public does not run the strategy. After the end of a connection it allows
    /// everything, and stores the user when there is one (AU-13).
    async fn can_activate(&self, ctx: &ExecutionContext) -> Result<bool> {
        if is_public(&self.reflector, ctx) {
            return Ok(true);
        }
        let outcome = self.strategy.authenticate(ctx).await;
        if has_left(ctx) {
            if let Ok(Some(user)) = outcome {
                self.store(ctx, user);
            }
            return Ok(true);
        }
        match outcome {
            Ok(Some(user)) => {
                self.store(ctx, user);
                Ok(true)
            }
            Ok(None) => Err(self.refuse(ctx)),
            Err(error) if is_unauthorized(&error) => Err(self.refuse(ctx)),
            Err(error) => Err(error),
        }
    }
}

impl<S: Strategy> AuthGuard<S> {
    /// Stores the user for the handler, and the name of its type.
    fn store(&self, ctx: &ExecutionContext, user: S::User) {
        ctx.set_extension(user);
        ctx.set_extension(StoredUserType(type_name::<S::User>()));
    }

    /// Asks for the `WWW-Authenticate` header and creates the error of an unknown caller.
    fn refuse(&self, ctx: &ExecutionContext) -> Exception {
        if let Some(challenge) = self.strategy.challenge() {
            ctx.set_response_header(HeaderName::from_static("www-authenticate"), challenge);
        }
        unauthorized(ctx)
    }
}

/// Tells whether an error has the status 401, which a strategy may return instead of `None` (`UnauthorizedException`).
fn is_unauthorized(error: &Exception) -> bool {
    error
        .as_http()
        .is_some_and(|http| http.get_status() == StatusCode::UNAUTHORIZED)
}

/// The guard stored a user of another type than the one a handler asked for. Nobody can repair it at run time.
#[derive(Debug)]
struct UserTypeMismatch {
    /// The type that the strategy returns.
    stored: &'static str,
    /// The type that the handler asked for.
    wanted: &'static str,
}

impl fmt::Display for UserTypeMismatch {
    /// Names both types.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "`current_user` asks for `{}`, but the strategy returns `{}`",
            self.wanted, self.stored
        )
    }
}

impl Error for UserTypeMismatch {}

/// Passes the caller to the handler, as `#[current_user] user: AuthUser` (`@CurrentUser()`). Fails with the
/// "Unauthorized" of the context on a public route or without the guard. When the guard stored a user of another type,
/// fails with a 500 and logs both types (AU-12).
///
/// In a disconnect hook it fails too once the token of the handshake has expired, and then the hook does not run.
/// A hook that cleans up takes [`optional_current_user`] instead.
pub fn current_user<U: Clone + Send + Sync + 'static>() -> impl ParamSource<Output = U> {
    custom_typed(|ctx: &ExecutionContext| stored_user::<U>(ctx)?.ok_or_else(|| unauthorized(ctx)))
}

/// Passes the caller to the handler when there is one, as `#[optional_current_user] user: Option<AuthUser>`
/// (`@CurrentUser()` in NestJS, where the value may be `undefined`). `None` on a public route or without the guard.
/// When the guard stored a user of another type, fails with a 500 and logs both types, as [`current_user`] does.
///
/// This is the source for a disconnect hook. The guard verifies the token of the handshake again there, so that the
/// user is `None` once it has expired, and the hook runs all the same (AU-13). Keep what the cleanup needs to know
/// about the caller when the client connects, for example by the id of the client.
pub fn optional_current_user<U: Clone + Send + Sync + 'static>()
-> impl ParamSource<Output = Option<U>> {
    custom_typed(stored_user::<U>)
}

/// Returns the user that the guard stored, or `None`. Fails when the stored user has another type than `U`.
fn stored_user<U: Clone + Send + Sync + 'static>(ctx: &ExecutionContext) -> Result<Option<U>> {
    if let Some(user) = ctx.extension::<U>() {
        return Ok(Some(user));
    }
    let Some(StoredUserType(stored)) = ctx.extension::<StoredUserType>() else {
        return Ok(None);
    };
    let mismatch = UserTypeMismatch {
        stored,
        wanted: type_name::<U>(),
    };
    tracing::error!(%mismatch, "the strategy and `current_user` disagree about the user");
    Err(mismatch.into())
}
