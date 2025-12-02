// https://github.com/tokio-rs/axum/blob/main/examples/jwt/src/main.rs

use axum::{
    extract::FromRef,
    routing::{get, post},
    Router,
};
use axum_extra::extract::cookie::Key;
use digime::{
    db,
    users::{auth_login, auth_refresh, create_user, Claims, COOKIE_SECRET},
};

#[tokio::main]
async fn main() {
    let state = AppState {
        key: Key::from(&COOKIE_SECRET),
        db_pool: db::create_pool(),
    };
    let app = Router::new()
        .route("/", get(root))
        .route("/users", post(create_user))
        .route("/auth/refresh", post(auth_refresh))
        .route("/auth/login", post(auth_login))
        .with_state(state);

    let listener = tokio::net::TcpListener::bind("0.0.0.0:3000").await.unwrap();
    axum::serve(listener, app).await.unwrap();
}

async fn root(_claims: Claims) -> &'static str {
    "Hello, World!"
}

#[derive(Clone)]
struct AppState {
    key: Key,
    db_pool: deadpool_diesel::sqlite::Pool,
}

impl FromRef<AppState> for Key {
    fn from_ref(state: &AppState) -> Self {
        state.key.clone()
    }
}

impl FromRef<AppState> for deadpool_diesel::sqlite::Pool {
    fn from_ref(state: &AppState) -> Self {
        state.db_pool.clone()
    }
}
