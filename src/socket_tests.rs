//! Tests of the guards on a gateway, over a real socket (AU-13, AU-14).

use std::{net::SocketAddr, sync::Mutex, time::Duration};

use futures_util::{SinkExt, StreamExt};
use pravel::{ShutdownHandle, prelude::*};
use pravel_websockets::{WebSocketModule, WsAdapter, WsServer, gateway};
use serde_json::json;
use tokio::{
    net::TcpStream,
    sync::mpsc,
    time::{sleep, timeout},
};
use tokio_tungstenite::{
    MaybeTlsStream, WebSocketStream, connect_async,
    tungstenite::{Message as Frame, client::IntoClientRequest},
};

use crate::{
    AuthGuard, JwtErrorKind, JwtService, current_user,
    guard_tests::{AuthModule, AuthUser, Claims, JwtStrategy, Role},
    optional_current_user, roles,
    tests::Direct,
};

/// How long a test waits for something that must come, so that a bug fails the test instead of hanging it.
const PATIENCE: Duration = Duration::from_secs(60);

/// Who left, as the disconnect hook saw it.
pub struct Departures {
    /// Where the hook of the gateway reports to.
    sender: Mutex<Option<mpsc::UnboundedSender<Option<String>>>>,
}

#[injectable]
impl Departures {
    /// Starts without a channel: the test sets it.
    fn new() -> Self {
        Self {
            sender: Mutex::new(None),
        }
    }
}

/// The gateway of the tests.
#[gateway]
impl Chat {
    fn constructor(departures: Departures);

    /// Has nothing to do: the guard decides.
    #[handle_connection]
    fn on_connect() {}

    /// Reports who left. The role must not stop the cleanup either.
    #[handle_disconnect]
    #[apply(roles(&[Role::Admin]))]
    fn on_leave(#[optional_current_user] user: Option<AuthUser>) {
        let name = user.map(|user| user.id);
        if let Some(sender) = &*self.departures.sender.lock().unwrap() {
            let _ = sender.send(name);
        }
    }

    /// Returns the name of the caller.
    #[subscribe_message("me")]
    fn me(#[current_user] user: AuthUser) -> String {
        user.id
    }

    /// Needs no caller.
    #[subscribe_message("ping")]
    fn ping() -> String {
        "pong".to_owned()
    }
}

/// An application with the guard for every route.
#[module(
    imports = [AuthModule, WebSocketModule],
    controllers = [Chat],
    providers = [Departures, { provide: APP_GUARD, use_class: AuthGuard<JwtStrategy> }],
    exports = [WsServer, Departures, JwtService<Direct>],
)]
struct SocketApp;

/// A running application.
struct Running {
    /// Where it listens.
    address: SocketAddr,
    /// Signs the tokens of the tests.
    jwt: Arc<JwtService<Direct>>,
    /// Who left.
    departures: mpsc::UnboundedReceiver<Option<String>>,
    /// Stops it.
    stop: ShutdownHandle,
}

impl Drop for Running {
    /// Stops the application.
    fn drop(&mut self) {
        self.stop.shutdown();
    }
}

/// The client side of a connection.
type Socket = WebSocketStream<MaybeTlsStream<TcpStream>>;

/// Starts the application on a free port.
async fn start(inherit: bool) -> Running {
    let mut app = Factory::create::<SocketApp>().await.unwrap();
    let server = app.get::<WsServer>();
    let adapter = WsAdapter::new("/ws").inherit_app_config(inherit);
    adapter.attach(&mut app, server).unwrap();
    let (sender, departures) = mpsc::unbounded_channel();
    *app.get::<Departures>().sender.lock().unwrap() = Some(sender);
    let jwt = app.get::<JwtService<Direct>>();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let stop = app.shutdown_handle();
    tokio::spawn(app.listen(listener));
    Running {
        address,
        jwt,
        departures,
        stop,
    }
}

/// Connects with this token, or without one.
async fn connect(address: SocketAddr, token: Option<&str>) -> Socket {
    let mut request = format!("ws://{address}/ws").into_client_request().unwrap();
    if let Some(token) = token {
        let value = format!("Bearer {token}").parse().unwrap();
        request.headers_mut().insert("authorization", value);
    }
    connect_async(request).await.unwrap().0
}

/// Sends an event and returns the next text frame, or the code with which the server closed the connection.
async fn ask(socket: &mut Socket, event: &str) -> Result<Value, u16> {
    // The server may have closed the connection already: the close frame is still read below.
    let _ = socket
        .send(Frame::text(json!({ "event": event }).to_string()))
        .await;
    answer(socket).await
}

/// Returns the next text frame, or the code with which the server closed the connection.
async fn answer(socket: &mut Socket) -> Result<Value, u16> {
    loop {
        match timeout(PATIENCE, socket.next()).await.unwrap() {
            Some(Ok(Frame::Text(text))) => return Ok(serde_json::from_str(text.as_str()).unwrap()),
            Some(Ok(Frame::Close(Some(frame)))) => return Err(frame.code.into()),
            Some(Ok(Frame::Ping(_) | Frame::Pong(_))) => {}
            other => panic!("expected a text or close frame, got {other:?}"),
        }
    }
}

/// Reads up to the close frame and returns its code.
async fn close_code(socket: &mut Socket) -> u16 {
    loop {
        if let Err(code) = answer(socket).await {
            return code;
        }
    }
}

/// AU-13: a connection without a valid token is closed with 1008 before a message of it is handled.
#[tokio::test]
async fn au13_refused_connection() {
    let running = start(true).await;
    for token in [None, Some("a.b.c")] {
        let mut socket = connect(running.address, token).await;
        assert_eq!(close_code(&mut socket).await, 1008);
    }
}

/// AU-13: the token of the handshake is verified for each message, so that it ends access on an open connection when it
/// expires. The disconnect hook runs all the same, without a user.
#[tokio::test]
async fn au13_token_expires_on_an_open_connection() {
    let mut running = start(true).await;
    let claims = Claims::new("ann", Role::Member);
    // A busy machine may need longer than the token lives to send the first message: then it gets more time.
    for seconds in [2, 10, 60] {
        let token = running
            .jwt
            .sign_for(&claims, Duration::from_secs(seconds))
            .unwrap();
        let mut socket = connect(running.address, Some(&token)).await;
        if ask(&mut socket, "me").await != Ok(json!("ann")) {
            continue;
        }
        let expired = |jwt: &JwtService<Direct>| {
            let result = jwt.verify::<Claims>(&token);
            result.is_err_and(|error| error.kind() == JwtErrorKind::Expired)
        };
        while !expired(&running.jwt) {
            sleep(Duration::from_millis(50)).await;
        }
        for event in ["me", "ping"] {
            let refused = ask(&mut socket, event).await.unwrap();
            assert_eq!(refused["event"], "exception", "{refused}");
            assert_eq!(refused["data"]["message"], "Unauthorized", "{refused}");
        }
        while running.departures.try_recv().is_ok() {}
        socket.close(None).await.unwrap();
        let left = timeout(PATIENCE, running.departures.recv()).await.unwrap();
        assert_eq!(
            left,
            Some(None),
            "the hook ran, and the guard stored nobody"
        );
        return;
    }
    panic!("the machine is too slow: a token of a minute expired before the first message");
}

/// AU-13: the disconnect hook gets the user while the token is valid, and a role that is missing does not stop it.
#[tokio::test]
async fn au13_disconnect_with_a_valid_token() {
    let mut running = start(true).await;
    let token = running.jwt.sign(&Claims::new("mia", Role::Member)).unwrap();
    let mut socket = connect(running.address, Some(&token)).await;
    assert_eq!(ask(&mut socket, "me").await, Ok(json!("mia")));
    socket.close(None).await.unwrap();
    let left = timeout(PATIENCE, running.departures.recv()).await.unwrap();
    assert_eq!(left, Some(Some("mia".to_owned())));
}

/// AU-14a: without `inherit_app_config(true)` the `APP_GUARD` does not protect a gateway. This test is here so that a
/// change shows. `current_user` still refuses, as nobody is stored (AU-12).
#[tokio::test]
async fn au14_a_gateway_that_does_not_inherit_is_open() {
    let running = start(false).await;
    let mut socket = connect(running.address, None).await;
    assert_eq!(ask(&mut socket, "ping").await, Ok(json!("pong")));
    let refused = ask(&mut socket, "me").await.unwrap();
    assert_eq!(refused["event"], "exception", "{refused}");
    assert_eq!(refused["data"]["message"], "Unauthorized", "{refused}");
}
