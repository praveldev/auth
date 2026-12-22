//! Tests of the guards, the roles and `current_user`, over HTTP and for messages, named after the rules of the design notes.

use std::{
    io::{self, Write},
    sync::{Mutex, atomic::AtomicUsize, atomic::Ordering},
};

use pravel::{InternalServerErrorException, prelude::*};
use pravel_testing::{Test, TestAgent, TestResponse, request};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tracing::{
    Dispatch,
    subscriber::{DefaultGuard, NoSubscriber},
};

use crate::{
    AuthGuard, JwtModule, JwtOptions, JwtService, PUBLIC, Strategy, UserRole, current_user,
    optional_current_user, public, roles,
    tests::{Direct, SECRET, hs256_token, now},
};

/// The log of a test, on the thread that asked for it.
struct Captured {
    /// Keeps the subscriber in place.
    _guard: DefaultGuard,
    /// A second subscriber that hears nothing. With only one in the process, `tracing` asks the thread that reaches a
    /// log line first whether anybody listens, and a test without a log would turn the line off for all.
    _second: Dispatch,
    /// What was written.
    log: Arc<Mutex<Vec<u8>>>,
}

/// Writes into a [`Captured`].
struct LogWriter(Arc<Mutex<Vec<u8>>>);

impl Write for LogWriter {
    /// Appends the bytes.
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().write(bytes)
    }

    /// Does nothing: nothing is held back.
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Captured {
    /// Captures everything that this thread logs until the value is dropped.
    fn start() -> Self {
        let log = Arc::new(Mutex::new(Vec::new()));
        let writer = log.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .with_writer(move || LogWriter(writer.clone()))
            .finish();
        Self {
            _second: Dispatch::new(NoSubscriber::default()),
            _guard: tracing::subscriber::set_default(subscriber),
            log,
        }
    }

    /// Returns what was logged.
    fn text(&self) -> String {
        String::from_utf8(self.log.lock().unwrap().clone()).unwrap()
    }
}

/// The roles of the tests.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub(crate) enum Role {
    /// May do everything.
    Admin,
    /// May not.
    Member,
}

/// The caller.
#[derive(Debug, Clone)]
pub(crate) struct AuthUser {
    /// The name in the token.
    pub(crate) id: String,
    /// The role in the token.
    role: Role,
}

impl UserRole for Role {
    type User = AuthUser;

    /// Compares with the role in the token.
    fn is_held_by(&self, user: &AuthUser) -> bool {
        user.role == *self
    }
}

/// A second type of role: the first letter of the name.
#[derive(Clone)]
struct Initial(char);

impl UserRole for Initial {
    type User = AuthUser;

    /// Compares with the name in the token.
    fn is_held_by(&self, user: &AuthUser) -> bool {
        user.id.starts_with(self.0)
    }
}

/// The claims of the tests.
#[derive(Serialize, Deserialize)]
pub(crate) struct Claims {
    /// The caller.
    sub: String,
    /// The role of the caller.
    role: Role,
}

impl Claims {
    /// Creates claims.
    pub(crate) fn new(sub: &str, role: Role) -> Self {
        Self {
            sub: sub.to_owned(),
            role,
        }
    }
}

/// The payload of a message.
#[derive(Serialize, Deserialize)]
struct Envelope {
    /// The token of the caller.
    token: String,
}

/// Reads the caller from the token, of the payload for an RPC message.
#[injectable]
pub(crate) struct JwtStrategy {
    /// Verifies the tokens.
    jwt: Arc<JwtService<Direct>>,
}

/// How often the strategy ran for a request with the header `x-count`.
static CALLS: AtomicUsize = AtomicUsize::new(0);

impl Strategy for JwtStrategy {
    type User = AuthUser;

    /// Reads the token. Fails with the status that the header `x-fail` asks for.
    async fn authenticate(&self, ctx: &ExecutionContext) -> Result<Option<AuthUser>> {
        let claims = if let Ok(rpc) = ctx.switch_to_rpc() {
            let envelope = rpc.get_data::<Envelope>().ok();
            envelope.and_then(|envelope| self.jwt.verify::<Claims>(&envelope.token).ok())
        } else {
            if let Ok(http) = ctx.switch_to_http() {
                let headers = http.get_request().headers();
                if headers.contains_key("x-count") {
                    CALLS.fetch_add(1, Ordering::SeqCst);
                }
                match headers.get("x-fail").map(HeaderValue::as_bytes) {
                    Some(b"401") => return Err(UnauthorizedException::new("the reason").into()),
                    Some(_) => return Err(InternalServerErrorException::new("the database").into()),
                    None => {}
                }
            }
            self.jwt.verify_bearer::<Claims>(ctx)
        };
        Ok(claims.map(|claims| AuthUser {
            id: claims.sub,
            role: claims.role,
        }))
    }
}

/// A controller that says nothing about access.
#[controller("closed")]
impl ClosedController {
    /// Says nothing either.
    #[get("none")]
    fn none() {}

    /// Is open.
    #[get("public")]
    #[apply(public())]
    fn public() {}

    /// Needs a role.
    #[get("roles")]
    #[apply(roles(&[Role::Admin]))]
    fn roles() {}

    /// Is both, which means closed.
    #[get("both")]
    #[apply(public())]
    #[apply(roles(&[Role::Admin]))]
    fn both() {}

    /// Returns the name of the caller.
    #[get("me")]
    fn me(#[current_user] user: AuthUser) -> String {
        user.id
    }

    /// Asks for the caller where there is none.
    #[get("nobody")]
    #[apply(public())]
    fn nobody(#[current_user] user: AuthUser) -> String {
        user.id
    }

    /// Returns the name of the caller when there is one.
    #[get("maybe")]
    fn maybe(#[optional_current_user] user: Option<AuthUser>) -> String {
        user.map_or_else(|| "nobody".to_owned(), |user| user.id)
    }

    /// The same where nobody is stored.
    #[get("maybe-public")]
    #[apply(public())]
    fn maybe_public(#[optional_current_user] user: Option<AuthUser>) -> String {
        user.map_or_else(|| "nobody".to_owned(), |user| user.id)
    }

    /// Asks for a type that is not stored, with the optional source.
    #[get("maybe-other-type")]
    fn maybe_other_type(#[optional_current_user] user: Option<String>) -> String {
        user.unwrap_or_default()
    }

    /// Asks for a type of user that the strategy does not return.
    #[get("other-type")]
    fn other_type(#[current_user] user: String) -> String {
        user
    }

    /// Allows nobody.
    #[get("no-role")]
    #[apply(roles::<Role>(&[]))]
    fn no_role() {}

    /// Allows either role.
    #[get("either")]
    #[apply(roles(&[Role::Admin, Role::Member]))]
    fn either() {}

    /// Verifies a token itself and passes the error on.
    #[get("verify")]
    #[apply(public())]
    fn verify() -> Result<()> {
        Ok(self.jwt.verify::<Claims>("not.a.token").map(drop)?)
    }

    fn constructor(jwt: JwtService<Direct>);
}

/// A controller that is open.
#[controller("open")]
#[apply(public())]
impl OpenController {
    /// Says nothing.
    #[get("none")]
    fn none() {}

    /// Is open too.
    #[get("public")]
    #[apply(public())]
    fn public() {}

    /// Needs a role.
    #[get("roles")]
    #[apply(roles(&[Role::Admin]))]
    fn roles() {}

    /// Is closed again.
    #[get("closed")]
    #[set_metadata(PUBLIC, false)]
    fn closed() {}
}

/// A controller that needs a role.
#[controller("admin")]
#[apply(roles(&[Role::Admin]))]
impl AdminController {
    /// Says nothing.
    #[get("none")]
    fn none() {}

    /// Is open.
    #[get("public")]
    #[apply(public())]
    fn public() {}

    /// Needs another role than the controller.
    #[get("roles")]
    #[apply(roles(&[Role::Member]))]
    fn roles() {}

    /// Needs a role of another type.
    #[get("initial")]
    #[apply(roles(&[Initial('a')]))]
    fn initial() {}

    /// Is not public, which says nothing about the role.
    #[get("closed")]
    #[set_metadata(PUBLIC, false)]
    fn closed() {}
}

/// Provides the strategy.
#[module(imports = [JwtModule<Direct>], providers = [JwtStrategy], exports = [JwtStrategy, JwtService<Direct>])]
pub(crate) struct AuthModule;

/// An application with the guard for every route.
#[module(
    imports = [AuthModule],
    controllers = [ClosedController, OpenController, AdminController],
    providers = [{ provide: APP_GUARD, use_class: AuthGuard<JwtStrategy> }],
)]
struct GuardedApp;

/// The same routes, and nobody provided the guard.
#[module(imports = [AuthModule], controllers = [ClosedController, OpenController, AdminController])]
struct UnguardedApp;

/// Creates an application and an agent for it.
async fn agent<M: Module>() -> TestAgent {
    let module = Test::create_testing_module::<M>().compile().await.unwrap();
    let mut app = module.create_application();
    app.init().await.unwrap();
    request(&app)
}

/// Creates a token that is valid.
fn token(sub: &str, role: Role) -> String {
    let claims = json!({ "sub": sub, "role": role, "exp": now() + 3600 });
    hs256_token(&claims)
}

/// Sends a GET request with this `Authorization` header, or without one.
async fn get(agent: &TestAgent, path: &str, authorization: Option<&str>) -> TestResponse {
    let mut request = agent.get(path);
    if let Some(value) = authorization {
        request = request.header("authorization", value);
    }
    request.send().await.unwrap()
}

/// Checks that an answer is the 401 of AU-10 with the challenge.
fn assert_unauthorized(answer: &TestResponse, name: &str) {
    assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "{name}");
    let body: Value = answer.json().unwrap();
    assert_eq!(
        body,
        json!({ "message": "Unauthorized", "statusCode": 401 }),
        "{name}"
    );
    assert_eq!(
        answer.headers.get("www-authenticate").unwrap(),
        "Bearer",
        "{name}"
    );
}

/// AU-10: without valid credentials the answer is a 401 with a challenge and no reason; with them, the handler runs
/// and there is no challenge.
#[tokio::test]
async fn au10_credentials() {
    let agent = agent::<GuardedApp>().await;
    let valid = token("ann", Role::Member);
    let damaged = format!("Bearer {}x", valid);
    let expired = hs256_token(&json!({ "sub": "ann", "role": "Member", "exp": now() - 10 }));
    let expired = format!("Bearer {expired}");
    for header in [
        None,
        Some("Basic YTpi"),
        Some("Bearer"),
        Some("Bearer a.b.c"),
        Some(valid.as_str()),
        Some(damaged.as_str()),
        Some(expired.as_str()),
    ] {
        let answer = get(&agent, "/closed/me", header).await;
        assert_unauthorized(&answer, header.unwrap_or("no header"));
    }
    for scheme in ["Bearer", "bearer"] {
        let answer = get(&agent, "/closed/me", Some(&format!("{scheme} {valid}"))).await;
        assert_eq!(answer.status, StatusCode::OK);
        assert_eq!(answer.text(), "ann");
        assert!(answer.headers.get("www-authenticate").is_none());
    }
}

/// AU-10: a 401 of the strategy is the same 401, without its message; every other error is passed on.
#[tokio::test]
async fn au10_errors_of_the_strategy() {
    let agent = agent::<GuardedApp>().await;
    let answer = agent
        .get("/closed/me")
        .header("x-fail", "401")
        .send()
        .await
        .unwrap();
    assert_unauthorized(&answer, "401");
    let answer = agent
        .get("/closed/me")
        .header("x-fail", "500")
        .send()
        .await
        .unwrap();
    assert_eq!(answer.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(answer.headers.get("www-authenticate").is_none());
}

/// AU-10, AU-11: the strategy runs once for a closed route and not at all for a public one.
#[tokio::test]
async fn au11_the_strategy_does_not_run_on_a_public_route() {
    let agent = agent::<GuardedApp>().await;
    let count = async |path: &str| {
        let before = CALLS.load(Ordering::SeqCst);
        let bearer = format!("Bearer {}", token("ann", Role::Admin));
        let request = agent
            .get(path)
            .header("x-count", "1")
            .header("authorization", &bearer);
        let status = request.send().await.unwrap().status;
        (status, CALLS.load(Ordering::SeqCst) - before)
    };
    assert_eq!(count("/closed/roles").await, (StatusCode::OK, 1));
    assert_eq!(count("/closed/public").await, (StatusCode::OK, 0));
    // Nothing is stored either, though the token is valid.
    assert_eq!(count("/closed/nobody").await, (StatusCode::UNAUTHORIZED, 0));
}

/// AU-11: the nine cases of nothing, `public()` and `roles(..)` on the method and on the controller, and the three of
/// both and of `PUBLIC` with `false`. The columns: nobody, a member, an administrator.
#[tokio::test]
async fn au11_public_and_roles() {
    let agent = agent::<GuardedApp>().await;
    let table = [
        ("/closed/none", [401, 200, 200]),
        ("/closed/public", [200, 200, 200]),
        ("/closed/roles", [401, 403, 200]),
        ("/open/none", [200, 200, 200]),
        ("/open/public", [200, 200, 200]),
        ("/open/roles", [401, 403, 200]),
        ("/admin/none", [401, 403, 200]),
        ("/admin/public", [200, 200, 200]),
        ("/admin/roles", [401, 200, 403]),
        ("/closed/both", [401, 403, 200]),
        ("/open/closed", [401, 200, 200]),
        ("/admin/closed", [401, 403, 200]),
    ];
    let member = format!("Bearer {}", token("mia", Role::Member));
    let admin = format!("Bearer {}", token("ann", Role::Admin));
    for (path, expected) in table {
        let callers = [None, Some(member.as_str()), Some(admin.as_str())];
        for (caller, expected) in callers.into_iter().zip(expected) {
            let answer = get(&agent, path, caller).await;
            assert_eq!(answer.status.as_u16(), expected, "{path} {caller:?}");
        }
    }
}

/// AU-12: without a stored user the answer is a 401; a user of another type is a 500 whose log names both types and
/// not the user. `optional_current_user` gives the user or `None`, and the same 500. One test, because the two log at
/// one place, and another thread without a log could turn that place off.
#[tokio::test]
async fn au12_current_user() {
    let log = Captured::start();
    let agent = agent::<GuardedApp>().await;
    let bearer = format!("Bearer {}", token("USER-MARKER", Role::Member));
    assert_eq!(
        get(&agent, "/closed/nobody", Some(&bearer)).await.status,
        401
    );
    let answer = get(&agent, "/closed/other-type", Some(&bearer)).await;
    assert_eq!(answer.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(!answer.text().contains("AuthUser"), "{}", answer.text());
    let optional = [
        ("/closed/maybe", "USER-MARKER"),
        ("/closed/maybe-public", "nobody"),
    ];
    for (path, expected) in optional {
        let answer = get(&agent, path, Some(&bearer)).await;
        assert_eq!(answer.status, StatusCode::OK, "{path}");
        assert_eq!(answer.text(), expected, "{path}");
    }
    let answer = get(&agent, "/closed/maybe-other-type", Some(&bearer)).await;
    assert_eq!(answer.status, StatusCode::INTERNAL_SERVER_ERROR);
    let log = log.text();
    assert!(
        log.contains("AuthUser") && log.contains("`alloc::string::String`"),
        "{log}"
    );
    assert!(!log.contains("USER-MARKER"), "{log}");
}

/// AU-7: a refused token reaches the log as its kind only, never the token, its claims or the secret.
#[tokio::test]
async fn au7_log_has_the_kind_only() {
    let log = Captured::start();
    let agent = agent::<GuardedApp>().await;
    let expired =
        hs256_token(&json!({ "sub": "CLAIM-MARKER", "role": "Admin", "exp": now() - 100 }));
    let garbage = "GARBAGE-MARKER.b.c";
    for token in [expired.as_str(), garbage] {
        let answer = get(&agent, "/closed/me", Some(&format!("Bearer {token}"))).await;
        assert_unauthorized(&answer, "refused");
    }
    let log = log.text();
    assert!(log.contains("Expired") && log.contains("Invalid"), "{log}");
    for secret in [SECRET, "CLAIM-MARKER", "GARBAGE-MARKER", expired.as_str()] {
        assert!(!log.contains(secret), "{log}");
    }
}

/// AU-8: `verify(..)?` in a handler is a 401 that does not tell the reason.
#[tokio::test]
async fn au8_verify_in_a_handler() {
    let agent = agent::<GuardedApp>().await;
    let answer = get(&agent, "/closed/verify", None).await;
    assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
    let body: Value = answer.json().unwrap();
    assert_eq!(
        body,
        json!({ "message": "Unauthorized", "statusCode": 401 })
    );
}

/// AU-20, AU-22: `roles` brings its guard along. Without an `AuthGuard` nobody is known, so that the route is closed.
#[tokio::test]
async fn au20_roles_without_the_auth_guard() {
    let agent = agent::<UnguardedApp>().await;
    let admin = format!("Bearer {}", token("ann", Role::Admin));
    for caller in [None, Some(admin.as_str())] {
        assert_eq!(get(&agent, "/closed/roles", caller).await.status, 401);
        assert_eq!(get(&agent, "/admin/none", caller).await.status, 401);
        // AU-12: `current_user` without the guard.
        assert_eq!(get(&agent, "/closed/me", caller).await.status, 401);
    }
    assert_eq!(get(&agent, "/closed/none", None).await.status, 200);
}

/// AU-21, AU-22, AU-23: the nearest declaration counts, also when its roles have another type; one role is enough, an
/// empty list allows nobody, and the refusal is a 403.
#[tokio::test]
async fn au21_nearest_roles() {
    let agent = agent::<GuardedApp>().await;
    let status = async |path: &str, name: &str, role: Role| {
        let bearer = format!("Bearer {}", token(name, role));
        get(&agent, path, Some(&bearer)).await
    };
    // The controller asks for `Role::Admin`, the method for a name with an "a".
    assert_eq!(
        status("/admin/initial", "ann", Role::Member).await.status,
        200
    );
    let refused = status("/admin/initial", "bob", Role::Admin).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    let body: Value = refused.json().unwrap();
    assert_eq!(body["message"], "Forbidden resource");
    assert!(refused.headers.get("www-authenticate").is_none());

    assert_eq!(
        status("/closed/either", "ann", Role::Member).await.status,
        200
    );
    assert_eq!(
        status("/closed/either", "ann", Role::Admin).await.status,
        200
    );
    assert_eq!(
        status("/closed/no-role", "ann", Role::Admin).await.status,
        403
    );
}

/// The handlers of a microservice.
#[controller]
impl MessagesController {
    /// Returns the name of the caller.
    #[message_pattern("me")]
    fn me(#[current_user] user: AuthUser) -> String {
        user.id
    }

    /// Needs a role.
    #[message_pattern("admin")]
    #[apply(roles(&[Role::Admin]))]
    fn admin() -> bool {
        true
    }

    /// Is open.
    #[message_pattern("open")]
    #[apply(public())]
    fn open(#[payload] data: Value) -> Value {
        data
    }
}

/// A microservice with the guard for every message.
#[module(
    imports = [AuthModule],
    controllers = [MessagesController],
    providers = [{ provide: APP_GUARD, use_class: AuthGuard<JwtStrategy> }],
)]
struct MessagesApp;

/// AU-10, AU-14d, AU-20: for RPC the refusal is an `RpcException`, the strategy reads the payload, and `roles` works on
/// a message handler.
#[tokio::test]
async fn au10_rpc_messages() {
    let module = Test::create_testing_module::<MessagesApp>()
        .compile()
        .await
        .unwrap();
    let service = module.start_microservice().await.unwrap();
    let client = service.client::<()>();
    let with = |name: &str, role: Role| Envelope {
        token: token(name, role),
    };

    let name: String = client.send("me", with("ann", Role::Member)).await.unwrap();
    assert_eq!(name, "ann");
    for pattern in ["me", "admin"] {
        let error = client.send::<Value>(pattern, json!({})).await.unwrap_err();
        assert!(format!("{error:?}").contains("Unauthorized"), "{error:?}");
    }
    let error = client
        .send::<Value>("admin", with("mia", Role::Member))
        .await
        .unwrap_err();
    assert!(
        format!("{error:?}").contains("Forbidden resource"),
        "{error:?}"
    );
    assert!(
        client
            .send::<bool>("admin", with("ann", Role::Admin))
            .await
            .unwrap()
    );
    assert_eq!(
        client.send::<Value>("open", json!(5)).await.unwrap(),
        json!(5)
    );
    service.close().await.unwrap();
}

/// A strategy whose challenge is not the default one.
struct Basic(Option<HeaderValue>);

impl Strategy for Basic {
    type User = AuthUser;

    /// Knows nobody.
    async fn authenticate(&self, _ctx: &ExecutionContext) -> Result<Option<AuthUser>> {
        Ok(None)
    }

    /// Returns the header that the test chose.
    fn challenge(&self) -> Option<HeaderValue> {
        self.0.clone()
    }
}

/// AU-10, and the form without macros: a guard made by hand, a strategy with its own challenge, and one with none.
#[tokio::test]
async fn au10_challenge_of_the_strategy() {
    for challenge in [Some(HeaderValue::from_static("Basic realm=\"shop\"")), None] {
        let module = Test::create_testing_module::<UnguardedApp>()
            .compile()
            .await
            .unwrap();
        let mut app = module.create_application();
        app.use_global_guards(AuthGuard::new(Arc::new(Basic(challenge.clone()))));
        app.init().await.unwrap();
        let answer = get(&request(&app), "/closed/none", None).await;
        assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
        assert_eq!(answer.headers.get("www-authenticate"), challenge.as_ref());
    }
}

/// Options with a secret that is too short.
struct Short;

impl ModuleOptions for Short {
    type Options = JwtOptions;
    type Imports = ();

    /// Returns the secret of the text of AU-X1.
    async fn create((): ()) -> Result<JwtOptions> {
        Ok(JwtOptions::secret("SHORT-MARKER"))
    }
}

/// AU-5, AU-X1: options that cannot be used stop the start of the application, which names the module and the reason and
/// not the secret.
#[tokio::test]
async fn au5_bad_options_stop_the_start() {
    let result = Factory::create::<JwtModule<Short>>().await;
    let error = result.err().unwrap();
    let text = error.to_string();
    assert!(
        text.contains("JwtModule<") && text.contains("could not be created"),
        "{text}"
    );
    assert!(
        text.contains("the JWT secret has 12 bytes, but HS256 needs at least 32"),
        "{text}"
    );
    assert!(
        !format!("{text} {error:?}").contains("SHORT-MARKER"),
        "{error:?}"
    );
}
