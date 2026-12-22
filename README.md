![Pravel Auth: JWT, password hashing, guards and roles](assets/banner.png)

# Pravel Auth

[![CI](https://github.com/praveldev/auth/actions/workflows/ci.yml/badge.svg)](https://github.com/praveldev/auth/actions/workflows/ci.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)
[![Rust 1.100+](https://img.shields.io/badge/rust-1.100%2B-orange.svg)](Cargo.toml)

> **Status: in development and not ready for production.** `pravel-auth` is an extension of [Pravel](https://github.com/praveldev/pravel), a Rust framework with the structure of NestJS. It is not on crates.io, and its API may change before 1.0.

`pravel-auth` is the counterpart of `@nestjs/jwt` and of the guards of `@nestjs/passport`, with roles and password hashing. Every Rust block on this page is a doctest.

```toml
pravel-auth = { git = "https://github.com/praveldev/auth" }
```

**An `APP_GUARD` protects gateways and connected microservices only with `inherit_app_config(true)`.** Without it, a message reaches its handler with no guard. It is `MicroserviceOptions::inherit_app_config` for a microservice and the option of the same name of the WebSocket adapter for a [gateway](https://github.com/praveldev/websockets).

**A browser cannot set `Authorization` on a WebSocket.** A guard of a gateway reads the headers of the handshake, so a page needs a cookie, or a token that your own strategy reads from the message.

## A protected route

NestJS:

```ts
@Injectable()
export class JwtStrategy extends PassportStrategy(Strategy) {
  validate(payload) { return { id: payload.sub, role: payload.role }; }
}

@Controller('cats')
export class CatsController {
  @Get('me') me(@CurrentUser() user: AuthUser) { return user.id; }
  @Post() @Roles(Role.Admin) create() {}
  @Get() @Public() findAll() {}
}
// AppModule: { provide: APP_GUARD, useClass: AuthGuard('jwt') }, and a RolesGuard
```

pravel:

```rust
use pravel::prelude::*;
use pravel_auth::{
    AuthGuard, JwtModule, JwtOptions, JwtService, Strategy, UserRole, current_user, public, roles,
};
use pravel_testing::{Test, request};
use serde::{Deserialize, Serialize};

/// The keys of the tokens (`JwtModule.register`).
pub struct Jwt;

impl ModuleOptions for Jwt {
    type Options = JwtOptions;
    type Imports = ();

    /// HS256 with a secret of at least 32 bytes. A real application reads it from its settings.
    async fn create((): ()) -> Result<JwtOptions> {
        Ok(JwtOptions::secret("an-example-secret-of-32-bytes-or-more"))
    }
}

/// The roles.
#[derive(Clone, Copy, PartialEq, Serialize, Deserialize)]
pub enum Role {
    /// May add cats.
    Admin,
    /// May not.
    Member,
}

/// The caller.
#[derive(Clone)]
pub struct AuthUser {
    /// The `sub` of the token.
    pub id: String,
    /// The role in the token.
    pub role: Role,
}

impl UserRole for Role {
    type User = AuthUser;

    /// Compares with the role of the caller.
    fn is_held_by(&self, user: &AuthUser) -> bool {
        user.role == *self
    }
}

/// What a token holds. `JwtService` adds `iat` and `exp`.
#[derive(Serialize, Deserialize)]
pub struct Claims {
    sub: String,
    role: Role,
}

/// Finds out who the caller is (`PassportStrategy`).
#[injectable]
impl Strategy for JwtStrategy {
    fn constructor(jwt: JwtService<Jwt>);

    type User = AuthUser;

    /// Returns the caller of the bearer token, or `None`, which is a 401.
    async fn authenticate(ctx: &ExecutionContext) -> Result<Option<AuthUser>> {
        let claims = self.jwt.verify_bearer::<Claims>(ctx);
        Ok(claims.map(|claims| AuthUser { id: claims.sub, role: claims.role }))
    }
}

/// Serves `/cats`.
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

/// The application, with the guard for every route.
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

Without macros, the decorators are values, and the guard is registered in `configure`:

```rust
use std::sync::Arc;

use pravel::{RouteBuilder, prelude::*};
use pravel_auth::{AuthGuard, Strategy, current_user, public};

/// Knows nobody.
struct Nobody;

impl Strategy for Nobody {
    type User = String;

    /// Never finds a caller.
    async fn authenticate(&self, _ctx: &ExecutionContext) -> Result<Option<String>> {
        Ok(None)
    }
}

/// The application.
struct AppModule;

impl Module for AppModule {
    type Imports = ();

    /// Creates the module.
    async fn create((): ()) -> Result<Self> {
        Ok(Self)
    }

    /// Registers the global guard (`APP_GUARD`).
    fn configure(self: &Arc<Self>, module: &mut ModuleBuilder) {
        module.app_guard(AuthGuard::new(Arc::new(Nobody)));
    }
}

/// Builds routes by hand with the two decorators.
fn main() {
    let _open = RouteBuilder::get("").apply(public());
    let _mine = RouteBuilder::get("me").params((current_user::<String>(),));
}
```

## Gateways after the token has expired

The guard checks the token of the handshake again for every message, so a client whose token has expired gets an `exception` event. The guard also runs before a disconnect hook, where it never refuses. There the user is missing once the token has expired, and `#[current_user]` fails, so that the hook does not run. **Take `#[optional_current_user]` in a hook that cleans up:**

```rust
use pravel::prelude::*;
use pravel_auth::optional_current_user;
use pravel_websockets::{WsClient, gateway};

/// The caller, as the strategy returns it.
#[derive(Clone)]
pub struct AuthUser {
    /// Id of the account.
    pub id: i64,
}

/// A chat.
#[gateway]
impl ChatGateway {
    /// Runs for every client that leaves, also after its token has expired.
    #[handle_disconnect]
    fn on_leave(#[connected_socket] client: WsClient, #[optional_current_user] user: Option<AuthUser>) {
        println!("{} left, user {:?}", client.id(), user.map(|user| user.id));
    }
}

/// Compiles.
fn main() {}
```

What the cleanup must know about the caller, keep when the client connects, by the id of the client.

## Passwords

```rust
use pravel::prelude::*;
use pravel_auth::PasswordService;

/// Hashes with Argon2id on a blocking thread.
#[pravel::main]
async fn main() -> Result<()> {
    let passwords = PasswordService::new().await?;
    let hash = passwords.hash("correct horse".to_owned()).await?;
    assert!(passwords.verify("correct horse".to_owned(), Some(hash)).await?);
    // `None`, an unknown account, costs the same work, so the answer time does not tell which accounts exist.
    assert!(!passwords.verify("correct horse".to_owned(), None).await?);
    Ok(())
}
```

In an application, import `PasswordModule` and inject `PasswordService`.

## Options

| `JwtModuleOptions` | `JwtOptions` |
|---|---|
| `secret` | `secret(..)` (HS256), `secret_with(algorithm, ..)`; at least as long as the hash |
| `privateKey`, `publicKey` | `key_pair(..)` with PEM, or `public_key(..)` to verify only (feature `pem`, on by default) |
| `signOptions.expiresIn` | `expires_in(..)`, 15 minutes by default |
| `issuer`, `audience` | `issuer(..)`, `audience(..)`: written and required |
| `clockTolerance` | `leeway(..)`, zero by default, five minutes at most |

`JwtService` has `sign`, `sign_for`, `verify`, `verify_bearer` and `lifetime`. `#[set_metadata(PUBLIC, false)]` closes one method of a public controller.

## Differences from NestJS

- You write `Strategy::authenticate`: there is no Passport and none of its strategies. It returns `None` for a 401; any other error goes to the exception filters.
- One algorithm for each module, so a token cannot choose it. `exp` is required.
- `roles(..)` adds its own guard. A route with `roles` stays closed even next to `public()`.
- A second `Authorization` header gives no token.
- The answer to a bad token never says why; the reason is logged at debug.

## Not supported yet

Passport strategies, sessions, OAuth flows, refresh tokens and their revocation, keys from a JWKS address, and `secretOrKeyProvider`.

## For AI assistants

[skills/pravel-auth](skills/pravel-auth/SKILL.md) is an agent skill: one file with what an assistant needs to use this crate. Copy the folder to `.claude/skills/` of your project, or to the place where your tool looks for skills. Its Rust blocks run as tests. [AGENTS.md](AGENTS.md) is for assistants that work on this repository.

## Contributing

Issues and pull requests are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md) and the [code of conduct](CODE_OF_CONDUCT.md). Report a vulnerability in private, as [SECURITY.md](SECURITY.md) describes. What changed is in the [changelog](CHANGELOG.md).

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT) at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in `pravel-auth` by you, as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions.
