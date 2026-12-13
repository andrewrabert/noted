use noted_client::{Backend, BackendArgs, Transport};
use noted_core::Bearer;
use noted_core::TextNote;
use noted_core::error::NotedError;
use noted_core::tools::Tools as _;
use serde_json::json;

fn dialing(router: axum::Router, token: Option<&str>) -> Backend {
    Backend::new(BackendArgs::Remote {
        endpoint: "http://test".parse().unwrap(),
        bearer: token.map(Bearer::new),
        transport: Transport::Router(router),
    })
    .unwrap()
}

fn canned(status: u16, body: &'static str) -> axum::Router {
    use axum::http::StatusCode;
    use axum::routing::post;
    axum::Router::new().route(
        "/tool",
        post(move || async move { (StatusCode::from_u16(status).unwrap(), body) }),
    )
}

async fn invoke_canned(status: u16, body: &'static str) -> Result<TextNote, NotedError> {
    let backend = dialing(canned(status, body), None);
    backend
        .read_note(serde_json::from_value(json!({"path": "a.md"})).unwrap())
        .await
}

#[tokio::test]
async fn http_missing_ok_key_is_unavailable() {
    let err = invoke_canned(200, "{\"nope\": 1}").await.unwrap_err();
    let NotedError::Unavailable(msg) = &err else {
        panic!("expected Unavailable, got {err:?}");
    };
    assert!(msg.contains("malformed"));
}

#[tokio::test]
async fn http_non_json_body_is_json_error() {
    let err = invoke_canned(200, "not json").await.unwrap_err();
    let NotedError::Json { context, source } = &err else {
        panic!("expected Json, got {err:?}");
    };
    assert!(context.contains("malformed"));
    assert!(std::error::Error::source(&err).is_some());
    let _ = source;
}

#[tokio::test]
async fn http_4xx_without_detail_names_the_status_and_body() {
    let err = invoke_canned(400, "{\"other\": 1}").await.unwrap_err();
    let NotedError::InvalidInput(msg) = &err else {
        panic!("expected InvalidInput, got {err:?}");
    };
    assert!(msg.contains("HTTP 400"));
}

#[tokio::test]
async fn http_5xx_without_detail_names_the_status_and_body() {
    let err = invoke_canned(500, "{}").await.unwrap_err();
    let NotedError::Unavailable(msg) = &err else {
        panic!("expected Unavailable, got {err:?}");
    };
    assert!(msg.contains("HTTP 500"));
}

#[tokio::test]
async fn http_detail_is_surfaced() {
    let err = invoke_canned(400, "{\"detail\": \"boom detail\"}")
        .await
        .unwrap_err();
    assert!(err.message().contains("boom detail"));
}

#[tokio::test]
async fn local_backend_invokes_core_tools_and_enforces_policy() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("a.md"), "hello\n").unwrap();
    let local = |policy| {
        Backend::new(BackendArgs::Local {
            dir: noted_core::NotedDir::new(dir.path().to_path_buf()),
            source: None,
            policy,
        })
        .unwrap()
    };
    let backend = local(noted_core::PolicyArgs::default());
    let root =
        noted_core::NotedRoot::open(noted_core::NotedDir::new(dir.path().to_path_buf()), None)
            .unwrap();
    let args = || serde_json::from_value(json!({"path": "a.md"})).unwrap();
    assert_eq!(
        serde_json::to_value(backend.read_note(args()).await.unwrap()).unwrap(),
        serde_json::to_value(root.read_note(args()).await.unwrap()).unwrap(),
    );
    let confined = local(noted_core::PolicyArgs {
        policy: Some(r#"{"access":{"read":false,"write":false}}"#.to_string()),
        ..Default::default()
    });
    assert!(matches!(
        confined.read_note(args()).await,
        Err(NotedError::Forbidden)
    ));
    assert!(backend.submit_txn("txn", "user", "password").await.is_err());
}
