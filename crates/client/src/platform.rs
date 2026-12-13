use noted_core::HttpUrl;

#[cfg(not(target_arch = "wasm32"))]
pub(crate) type Router = axum::Router;
#[cfg(target_arch = "wasm32")]
pub(crate) type Router = std::convert::Infallible;

#[cfg(not(target_arch = "wasm32"))]
fn authority(target: &HttpUrl) -> String {
    let url = target.as_url();
    match (url.host_str(), url.port()) {
        (Some(host), Some(port)) => format!("{host}:{port}"),
        (Some(host), None) => host.to_string(),
        (None, _) => "localhost".to_string(),
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) async fn route(
    router: &Router,
    target: &HttpUrl,
    headers: &[(&str, &str)],
    body: Vec<u8>,
) -> std::result::Result<(u16, Option<String>, Vec<u8>), String> {
    use axum::http::Request;
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    // a real client names the authority it dialed; a routed request carries no
    // socket to infer one from, so the target url supplies it
    let mut builder = Request::builder()
        .method("POST")
        .uri(target.path_and_query())
        .header("host", authority(target));
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    let request = builder
        .body(axum::body::Body::from(body))
        .map_err(|e| e.to_string())?;
    let Ok(resp) = router.clone().oneshot(request).await;
    let status = resp.status().as_u16();
    let content_type = resp
        .headers()
        .get("content-type")
        .map(|v| v.to_str().map(str::to_string))
        .transpose()
        .map_err(|e| format!("invalid content type: {e}"))?;
    let bytes = resp
        .into_body()
        .collect()
        .await
        .map_err(|e| e.to_string())?
        .to_bytes();
    Ok((status, content_type, bytes.to_vec()))
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) async fn route_stream(
    router: &Router,
    target: &HttpUrl,
    headers: &[(&str, &str)],
    body: Vec<u8>,
) -> std::result::Result<crate::upstream::Streamed, String> {
    use axum::http::Request;
    use futures_util::TryStreamExt;
    use tower::ServiceExt;

    let mut builder = Request::builder()
        .method("POST")
        .uri(target.path_and_query())
        .header("host", authority(target));
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    let request = builder
        .body(axum::body::Body::from(body))
        .map_err(|e| e.to_string())?;
    let Ok(resp) = router.clone().oneshot(request).await;
    let status = resp.status().as_u16();
    let content_type = resp
        .headers()
        .get("content-type")
        .map(|v| v.to_str().map(str::to_string))
        .transpose()
        .map_err(|e| format!("invalid content type: {e}"))?;
    Ok(crate::upstream::Streamed {
        status,
        content_type,
        body: Box::pin(
            resp.into_body()
                .into_data_stream()
                .map_err(std::io::Error::other),
        ),
    })
}

#[cfg(target_arch = "wasm32")]
pub(crate) async fn route(
    router: &Router,
    _target: &HttpUrl,
    _headers: &[(&str, &str)],
    _body: Vec<u8>,
) -> std::result::Result<(u16, Option<String>, Vec<u8>), String> {
    match *router {}
}
