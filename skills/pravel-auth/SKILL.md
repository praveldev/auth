---
name: pravel-auth
description: "JWT, guards, roles and password hashing for pravel (Rust), the counterpart of @nestjs/jwt and @nestjs/passport. Use for login, sign or verify tokens, bearer auth, protected or public routes, @Roles, current user, hashing passwords."
---

# pravel-auth

## Install

```toml
pravel-auth = { git = "https://github.com/praveldev/auth" }
serde = { version = "1", features = ["derive"] }
```

Or `pravel add pravel-auth`. Testing also needs `pravel-testing`.

| Feature | Default | Adds |
|---|---|---|
| `pem` | yes | PEM key pairs: RS*, PS*, ES*, EdDSA. Without it only HMAC |

## Minimal example

```rust
use pravel::prelude::*;
use pravel_auth::{
    AuthGuard, JwtModule, JwtOptions, JwtService, Strategy, UserRole, current_user, public, roles,
};
use pravel_testing::{Test, request};
use serde::{Deserialize, Serialize};
pub struct Jwt;
impl ModuleOptions for Jwt {
    type Options = JwtOptions;
    type Imports = ();
    /// HS256 with a secret of at least 32 bytes. A real application reads it from its settings.
    async fn create((): ()) -> Result<JwtOptions> {
        Ok(JwtOptions::secret("an-example-secret-of-32-bytes-or-more"))
    }
}
#[derive(Clone, Copy, PartialEq, Serialize, Deserialize)]
pub enum Role {
    Admin,
    Member,
}
#[derive(Clone)]
pub struct AuthUser {
    pub id: String,
    pub role: Role,
}
impl UserRole for Role {
    type User = AuthUser;
    /// Compares with the role of the caller.
    fn is_held_by(&self, user: &AuthUser) -> bool {
        user.role == *self
    }
}
#[derive(Serialize, Deserialize)]
pub struct Claims {
    sub: String,
    role: Role,
}
#[injectable]
impl Strategy for JwtStrategy {
    /// Takes the token service.
    fn constructor(jwt: JwtService<Jwt>);
    type User = AuthUser;
    /// Returns the caller of the bearer token, or `None`, which is a 401.
    async fn authenticate(ctx: &ExecutionContext) -> Result<Option<AuthUser>> {
        let claims = self.jwt.verify_bearer::<Claims>(ctx);
        Ok(claims.map(|claims| AuthUser { id: claims.sub, role: claims.role }))
    }
}
#[controller("cats")]
impl CatsController {
    /// Needs a token.
    #[get("me")]
    pub async fn me(#[current_user] user: AuthUser) -> String {
        user.id
    }
    /// Needs the role `Admin`.
    #[post]
    #[apply(roles(&[Role::Admin]))]
    pub async fn create() {}
    /// Open to everyone.
    #[get]
    #[apply(public())]
    pub async fn find_all() -> Vec<String> {
        Vec::new()
    }
}
#[module(
    imports = [JwtModule<Jwt>],
    controllers = [CatsController],
    providers = [JwtStrategy, { provide: APP_GUARD, use_class: AuthGuard<JwtStrategy> }],
    exports = [JwtService<Jwt>],
)]
pub struct AppModule;
/// Signs a token and calls the routes with and without it.
#[pravel::main]
async fn main() -> Result<(), AppError> {
    let module = Test::create_testing_module::<AppModule>().compile().await?;
    let jwt = module.get::<JwtService<Jwt>>()?;
    let claims = Claims { sub: "ann".to_owned(), role: Role::Member };
    let bearer = format!("Bearer {}", jwt.sign(&claims).expect("signing works"));
    let mut app = module.create_application();
    app.init().await?;
    let agent = request(&app);
    assert_eq!(agent.get("/cats").send().await.unwrap().status, StatusCode::OK);
    assert_eq!(agent.get("/cats/me").send().await.unwrap().status, StatusCode::UNAUTHORIZED);
    let me = agent.get("/cats/me").header("authorization", &bearer).send().await.unwrap();
    assert_eq!(me.status, StatusCode::OK);
    let refused = agent.post("/cats").header("authorization", &bearer).send().await.unwrap();
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    app.close().await
}
```

## Common tasks

| Task | Code |
|---|---|
| Sign | `jwt.sign(&claims)?`, or `sign_for(&claims, lifetime)` |
| Verify | `jwt.verify::<Claims>(token)?`; the error `kind()` is `Expired`, `NotActive` or `Invalid` |
| Verify the request | `jwt.verify_bearer::<Claims>(ctx)` gives `Option<Claims>` |
| `expiresIn` for a login answer | `jwt.lifetime()` |
| Options | `JwtOptions::secret(..)`, `secret_with(SecretAlgorithm::Hs512, ..)`, `.expires_in(..)`, `.issuer(..)`, `.audience(..)`, `.leeway(..)` |
| Key pair | `JwtOptions::key_pair(KeyAlgorithm::Rs256, private_pem, public_pem)`; verify only: `public_key(..)` |
| Open route or controller | `#[apply(public())]`; close one method again: `#[set_metadata(PUBLIC, false)]` |
| Roles | `#[apply(roles(&[Role::Admin]))]` with `impl UserRole for Role` |
| Caller, maybe absent | `#[optional_current_user] user: Option<AuthUser>` |

Passwords (Argon2id): import `PasswordModule`, inject `PasswordService`, then `passwords.hash(password).await?` (gives a `String`) and `passwords.verify(password, stored_hash).await?` (`String`, `Option<String>`).

## Rules that are easy to get wrong

- `APP_GUARD` protects gateways and connected microservices only with `inherit_app_config(true)`. Without it a message reaches its handler with no guard.
- Login: for an unknown account still call `verify(password, None)`, so that response time does not reveal which accounts exist.
- Secrets: HS256 needs at least 32 bytes, HS384 48, HS512 64. A shorter one stops the start. Do not hard-code it.
- `exp` is required and one service accepts one algorithm. Default lifetime 15 minutes; leeway zero, at most 5 minutes.
- Claims must serialize to an object and must not set `iat`, `exp`, `iss` or `aud`: `sign` writes them.
- A route with `roles(..)` stays closed even next to `public()`. An empty role list allows nobody.
- `Strategy::authenticate`: `None` or a 401 error is a 401; other errors go to the exception filters.
- The type in `#[current_user]` must be `Strategy::User`, else the request is a 500.
- Browsers cannot set `Authorization` on a WebSocket: use a cookie, or a token your strategy reads from the message.
- In a `#[handle_disconnect]` hook use `#[optional_current_user]`; `#[current_user]` fails once the token has expired and the hook does not run.

## Testing

As in the example: take `JwtService<Jwt>` from the testing module, sign a token and send it with `request(&app)`. To replace parts, on the builder: `.override_guard::<AuthGuard<JwtStrategy>>().use_value(OtherGuard)` (also replaces `APP_GUARD`), or `.override_provider::<JwtStrategy>().use_value(Arc::new(strategy))`.

## Do not

| NestJS habit | Write instead |
|---|---|
| `PassportStrategy(Strategy).validate(payload)` | `impl Strategy` with `authenticate(ctx)`; verify the token yourself |
| `AuthGuard('jwt')` | `AuthGuard<JwtStrategy>` |
| `@Public()`, `@Roles()` | `#[apply(public())]`, `#[apply(roles(&[..]))]`; no `RolesGuard` to register |
| `JwtModule.register({ secret })` | a marker type `impl ModuleOptions` and `JwtModule<Marker>` |
| `throw new UnauthorizedException()` | `return Err(UnauthorizedException::new("").into())` |

Not supported: Passport strategies, sessions, OAuth, refresh tokens and revocation, JWKS, `secretOrKeyProvider`.
