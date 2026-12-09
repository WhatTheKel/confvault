//! The web GUI, embedded in the binary from `web/dist` at build time
//! (read from disk in debug builds).

use axum::body::Body;
use axum::http::{HeaderValue, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};

#[derive(rust_embed::Embed)]
#[folder = "../../web/dist"]
#[allow_missing = true]
struct Assets;

/// Content Security Policy for the GUI: everything from our own origin,
/// no inline scripts, no framing.
pub const CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; \
    img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; \
    base-uri 'none'; frame-ancestors 'none'; form-action 'self'";

fn file(path: &str, immutable: bool) -> Option<Response> {
    let f = Assets::get(path)?;
    let mut res = Response::new(Body::from(f.data.into_owned()));
    let h = res.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_str(f.metadata.mimetype())
            .unwrap_or(HeaderValue::from_static("application/octet-stream")),
    );
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static(if immutable {
            "public, max-age=31536000, immutable"
        } else {
            "no-cache"
        }),
    );
    Some(res)
}

/// Serve a GUI file, or `index.html` for client-side routes.
pub async fn serve(uri: Uri) -> Response {
    let path = uri.path().trim_start_matches('/');
    if path.starts_with("api/") {
        return (StatusCode::NOT_FOUND, "not found").into_response();
    }
    // Vite puts content-hashed files under assets/.
    if !path.is_empty()
        && let Some(res) = file(path, path.starts_with("assets/"))
    {
        return res;
    }
    // Unknown file names (with an extension) are real 404s; anything else
    // is a client-side route.
    let last = path.rsplit('/').next().unwrap_or("");
    if last.contains('.') {
        return (StatusCode::NOT_FOUND, "not found").into_response();
    }
    file("index.html", false).unwrap_or_else(|| {
        (
            StatusCode::NOT_FOUND,
            "The web GUI is not included in this build (run `npm run build` in web/). The API is at /api/v1.",
        )
            .into_response()
    })
}
