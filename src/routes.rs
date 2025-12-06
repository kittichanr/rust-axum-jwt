use crate::{auth, services};
use axum::{
    Router, middleware,
    routing::{get, post},
};

pub async fn app() -> Router {
    Router::new().route("/signin", post(auth::sign_in)).route(
        "/protected/",
        get(services::hello).layer(middleware::from_fn(auth::authorize)),
    )
}
