pub mod body;
pub mod cache;
pub mod client;
pub mod headers;
pub mod middleware;
pub mod proxy;
pub mod server;
pub mod shed;

use axum::response::{IntoResponse, Redirect};
use http::{HeaderMap, Method, Request, StatusCode, Uri, Version, header::HOST, uri::PathAndQuery};
use url::Url;

#[cfg(feature = "clients-hyper")]
pub use client::clients_hyper::{HyperClient, HyperClientLeastLoaded};
pub use client::clients_reqwest::{
    ReqwestClient, ReqwestClientLeastLoaded, ReqwestClientRoundRobin,
};
pub use client::{Client, ClientHttp};
pub use server::{Server, ServerBuilder};

use crate::{http::headers::X_FORWARDED_HOST, network::AsyncReadWrite};

/// HTTP error
#[derive(thiserror::Error, Debug)]
pub enum Error {
    #[error("HTTP body reading timed out")]
    BodyTimedOut,
    #[error("HTTP request timed out")]
    RequestTimedOut,
    #[error("HTTP body is too big")]
    BodyTooBig,
    #[error("HTTP body reading failed: {0}")]
    BodyReadingFailed(String),
    #[error("HTTP request failed: {0}")]
    RequestFailed(#[from] reqwest::Error),
    #[error("No Proxy Protocol v2 detected")]
    NoProxyProtocolDetected,
    #[error("DNS resolving failed: {0}")]
    DnsError(String),
    #[error("Generic HTTP failure: {0}")]
    HttpError(#[from] http::Error),
    #[error("{0}")]
    HyperClientError(#[from] hyper_util::client::legacy::Error),
    #[error("{0}")]
    HyperError(#[from] hyper::Error),
    #[error(transparent)]
    Generic(#[from] anyhow::Error),
}

/// Calculate very approximate HTTP request/response headers size in bytes.
/// More or less accurate only for http/1.1 since in h2 headers are in HPACK-compressed.
/// But it seems there's no better way.
pub fn calc_headers_size(h: &HeaderMap) -> usize {
    h.iter().map(|(k, v)| k.as_str().len() + v.len() + 2).sum()
}

/// Get a static string representing given HTTP version
pub const fn http_version(v: Version) -> &'static str {
    match v {
        Version::HTTP_09 => "0.9",
        Version::HTTP_10 => "1.0",
        Version::HTTP_11 => "1.1",
        Version::HTTP_2 => "2.0",
        Version::HTTP_3 => "3.0",
        _ => "-",
    }
}

/// Get a static string representing given HTTP method
pub const fn http_method(v: &Method) -> &'static str {
    match *v {
        Method::OPTIONS => "OPTIONS",
        Method::GET => "GET",
        Method::POST => "POST",
        Method::PUT => "PUT",
        Method::DELETE => "DELETE",
        Method::HEAD => "HEAD",
        Method::TRACE => "TRACE",
        Method::CONNECT => "CONNECT",
        Method::PATCH => "PATCH",
        _ => "",
    }
}

/// Returns `true` if the routing & the middleware can handle the request target.
///
/// That's an absolute path (origin-form, or absolute-form that hyper splits into the authority
/// and the path), `*` with `OPTIONS` (asterisk-form), or only an authority with `CONNECT`
/// (authority-form). The others would be routed & matched as a path that a backend doesn't get:
/// e.g. `*` with any method, the authority-form with any method in HTTP/1, or an empty path in
/// HTTP/2 (a `:path` with only a fragment and no `:authority`, also with an extended `CONNECT`
/// that has a `:path`). Also any other `:path` in HTTP/2, like `http://other-host/admin`, that
/// a proxy would forward to an HTTP/1 backend as an absolute URI with another host & path:
/// `http` doesn't parse those since 1.4.1, so `h2` resets their streams, but that's not
/// something to rely on. Neither is a query-only target like `?x`: `http` reports its path
/// as `/`, but a proxy forwards it as is (`path_and_query`), e.g. as an HTTP/2 `:path`.
/// Except the HTTP/1 absolute-form without a path (`http://host?x`), which is valid: there the
/// path is empty, which is the same as `/`.
pub fn is_valid_request_target<T>(request: &Request<T>) -> bool {
    let uri = request.uri();

    match uri.path() {
        x if x.starts_with('/') => {
            uri.path_and_query()
                .is_none_or(|x| x.as_str().starts_with('/'))
                // HTTP/2 has a scheme & an authority with any `:path`
                || (matches!(
                    request.version(),
                    Version::HTTP_09 | Version::HTTP_10 | Version::HTTP_11
                ) && uri.scheme().is_some()
                    && uri.authority().is_some())
        }
        "*" => request.method() == Method::OPTIONS,
        "" => request.method() == Method::CONNECT && request.uri().authority().is_some(),
        _ => false,
    }
}

/// Attempts to extract "host" from "host:port" format.
/// Host can be either FQDN or IPv4/IPv6 address.
pub fn extract_host(host_port: &str) -> Option<&str> {
    if host_port.is_empty() {
        return None;
    }

    // Cover IPv6 case
    if host_port.as_bytes()[0] == b'[' {
        host_port.find(']').map(|i| &host_port[1..i])
    } else {
        host_port.split(':').next()
    }
    .filter(|x| !x.is_empty())
}

/// Attempts to extract host from `X-Forwarded-Host` header, HTTP2 "authority" pseudo-header or from HTTP/1.1 `Host` header
/// (in this order of preference)
pub fn extract_authority<T>(request: &Request<T>) -> Option<&str> {
    // Try `X-Forwarded-Host` header first
    request
        .headers()
        .get(X_FORWARDED_HOST)
        .and_then(|x| x.to_str().ok())
        // Then URI authority
        .or_else(|| request.uri().authority().map(|x| x.host()))
        // THen `Host` header
        .or_else(|| request.headers().get(HOST).and_then(|x| x.to_str().ok()))
        // Extract host w/o port
        .and_then(extract_host)
}

/// Error that might happen during Url to Uri conversion
#[derive(thiserror::Error, Debug)]
pub enum UrlToUriError {
    #[error("No Authority")]
    NoAuthority,
    #[error("No Host")]
    NoHost,
    #[error(transparent)]
    Http(#[from] http::Error),
}

/// Converts `Url` to `Uri`
pub fn url_to_uri(url: &Url) -> Result<Uri, UrlToUriError> {
    if !url.has_authority() {
        return Err(UrlToUriError::NoAuthority);
    }

    if !url.has_host() {
        return Err(UrlToUriError::NoHost);
    }

    let scheme = url.scheme();
    let authority = url.authority();

    let authority_end = scheme.len() + "://".len() + authority.len();
    let path_and_query = &url.as_str()[authority_end..];

    Uri::builder()
        .scheme(scheme)
        .authority(authority)
        .path_and_query(path_and_query)
        .build()
        .map_err(UrlToUriError::Http)
}

/// Redirects any request to an HTTPS scheme
pub async fn redirect_to_https(
    request: axum::extract::Request,
) -> Result<impl IntoResponse, impl IntoResponse> {
    let host = extract_authority(&request)
        .ok_or((StatusCode::BAD_REQUEST, "Unable to extract authority"))?;
    let uri = request.uri().clone();

    let fallback_path = PathAndQuery::from_static("/");
    let pq = uri.path_and_query().unwrap_or(&fallback_path).as_str();

    Ok::<_, (_, _)>(Redirect::permanent(
        &Uri::builder()
            .scheme("https")
            .authority(host)
            .path_and_query(pq)
            .build()
            .map_err(|_| (StatusCode::BAD_REQUEST, "Incorrect URL"))?
            .to_string(),
    ))
}

#[cfg(test)]
mod test {
    use axum::{Router, body::Body};
    use http::{
        Uri,
        header::{HOST, LOCATION},
    };
    use tower::ServiceExt;

    use crate::hval;

    use super::*;

    #[test]
    fn test_extract_host() {
        assert_eq!(extract_host("foo.bar"), Some("foo.bar"));
        assert_eq!(extract_host("foo.bar:443"), Some("foo.bar"));
        assert_eq!(extract_host("foo.bar:"), Some("foo.bar"));
        assert_eq!(extract_host("foo:443"), Some("foo"));

        assert_eq!(extract_host("127.0.0.1:443"), Some("127.0.0.1"));
        assert_eq!(extract_host("[::1]:443"), Some("::1"));

        assert_eq!(
            extract_host("[fe80::b696:91ff:fe84:3ae8]"),
            Some("fe80::b696:91ff:fe84:3ae8")
        );
        assert_eq!(
            extract_host("[fe80::b696:91ff:fe84:3ae8]:123"),
            Some("fe80::b696:91ff:fe84:3ae8")
        );

        // Unterminated bracket
        assert_eq!(extract_host("[fe80::b696:91ff:fe84:3ae8:123"), None);
        // Empty
        assert_eq!(extract_host(""), None);
        assert_eq!(extract_host("[]:443"), None);
    }

    #[test]
    fn test_extract_authority() {
        // No authority & no host header
        let mut req = Request::new(());
        *req.uri_mut() = Uri::builder()
            .path_and_query("/foo?bar=baz")
            .build()
            .unwrap();
        assert_eq!(extract_authority(&req), None);

        // Authority
        let mut req = Request::new(());
        *req.uri_mut() = Uri::builder()
            .scheme("http")
            .authority("foo.bar:443")
            .path_and_query("/foo?bar=baz")
            .build()
            .unwrap();
        assert_eq!(extract_authority(&req), Some("foo.bar"));

        let mut req = Request::new(());
        *req.uri_mut() = Uri::builder()
            .scheme("http")
            .authority("[::1]:443")
            .path_and_query("/foo?bar=baz")
            .build()
            .unwrap();
        assert_eq!(extract_authority(&req), Some("::1"));

        // Host header
        let mut req = Request::new(());
        *req.uri_mut() = Uri::builder()
            .path_and_query("/foo?bar=baz")
            .build()
            .unwrap();
        (*req.headers_mut()).insert(HOST, hval!("foo.baz:443"));
        assert_eq!(extract_authority(&req), Some("foo.baz"));

        // XFH header
        let mut req = Request::new(());
        *req.uri_mut() = Uri::builder()
            .path_and_query("/foo?bar=baz")
            .build()
            .unwrap();
        (*req.headers_mut()).insert(X_FORWARDED_HOST, hval!("foo.baz:443"));
        assert_eq!(extract_authority(&req), Some("foo.baz"));

        // Host+Authority: authority should take precedence
        let mut req = Request::new(());
        *req.uri_mut() = Uri::builder()
            .scheme("http")
            .authority("foo.bar:443")
            .path_and_query("/foo?bar=baz")
            .build()
            .unwrap();
        (*req.headers_mut()).insert(HOST, hval!("foo.baz:443"));
        assert_eq!(extract_authority(&req), Some("foo.bar"));

        // XFH+Host+Authority: XFH should take precedence
        let mut req = Request::new(());
        *req.uri_mut() = Uri::builder()
            .scheme("http")
            .authority("foo.bar:443")
            .path_and_query("/foo?bar=baz")
            .build()
            .unwrap();
        (*req.headers_mut()).insert(HOST, hval!("foo.baz:443"));
        (*req.headers_mut()).insert(X_FORWARDED_HOST, hval!("dead.beef:443"));
        assert_eq!(extract_authority(&req), Some("dead.beef"));
    }

    #[test]
    fn test_is_valid_request_target() {
        let req = |method: &Method, (uri, version): (Uri, Version)| {
            let mut req = Request::new(());
            *req.method_mut() = method.clone();
            *req.uri_mut() = uri;
            *req.version_mut() = version;
            req
        };

        let h1 = |uri: &'static str| (Uri::from_static(uri), Version::HTTP_11);

        // Like hyper builds it from an HTTP/2 `:path`: with the `:scheme` & the `:authority`,
        // or alone if there's no `:authority`
        let h2 = |path: &str, authority: bool| {
            let mut parts = http::uri::Parts::default();
            if authority {
                parts.scheme = Some(http::uri::Scheme::HTTPS);
                parts.authority = Some("foo.bar".parse().unwrap());
            }
            parts.path_and_query = Some(path.parse().unwrap());
            (Uri::from_parts(parts).unwrap(), Version::HTTP_2)
        };
        // Same URI in HTTP/1, like another server could build it
        let h1_parts = |path: &str, authority: bool| (h2(path, authority).0, Version::HTTP_11);

        let get = &Method::GET;
        for (method, target) in [
            (get, h1("/")),
            (get, h1("/foo?bar")),
            (get, h1("//foo")),
            // Absolute-form, hyper splits it into the authority and the path
            (get, h1("http://foo.bar/foo")),
            (get, h1("http://foo.bar")),
            // ... which can be empty with a query too
            (get, h1("http://foo.bar?x")),
            (get, h1_parts("?x", true)),
            (get, h2("/foo", true)),
            (get, h2("/foo", false)),
            (get, h2("/?x", true)),
            // The fragment isn't part of the path, so it's `/` everywhere
            (get, h2("#x", true)),
            (&Method::OPTIONS, h1("*")),
            (&Method::OPTIONS, h2("*", true)),
            (&Method::CONNECT, h1("foo.bar:443")),
            // Extended CONNECT (e.g. WebSockets over HTTP/2) has a path
            (&Method::CONNECT, h2("/chat", true)),
        ] {
            let req = req(method, target);
            assert!(
                is_valid_request_target(&req),
                "{method} {} {:?}",
                req.uri(),
                req.version()
            );
        }

        for (method, target) in [
            (get, h2("*", true)),
            (&Method::POST, h2("*", false)),
            // Empty path
            (get, h2("#x", false)),
            // Only a query: `http` reports the path as `/`, but it isn't one
            (get, h2("?x", true)),
            (get, h2("?x", false)),
            (&Method::CONNECT, h2("?x", true)),
            // ... also in HTTP/1 without the absolute-form
            (get, h1_parts("?x", false)),
            (&Method::OPTIONS, h1_parts("?x", false)),
            // Extended CONNECT (it has a `:path`) without an `:authority`, or no authority at all
            (&Method::CONNECT, h2("#x", false)),
            (
                &Method::CONNECT,
                (
                    Uri::from_parts(http::uri::Parts::default()).unwrap(),
                    Version::HTTP_2,
                ),
            ),
            (get, h1("*")),
            // Authority-form
            (get, h1("foo.bar:443")),
            (get, h1("admin")),
        ] {
            let req = req(method, target);
            assert!(
                !is_valid_request_target(&req),
                "{method} {} {:?}",
                req.uri(),
                req.version()
            );
        }

        // `http` doesn't take these for a path since 1.4.1 (so `h2` resets the streams with
        // such a `:path`), otherwise they'd be in the URI path as is
        for path in [
            "http://other.host/admin",
            "@other.host/admin",
            "admin",
            "*foo",
        ] {
            assert!(path.parse::<http::uri::PathAndQuery>().is_err(), "{path}");
        }
    }

    #[test]
    fn test_url_to_uri() {
        let url = "https://foo.bar/baz?dead=beef".parse().unwrap();

        assert_eq!(
            url_to_uri(&url).unwrap(),
            Uri::from_static("https://foo.bar/baz?dead=beef")
        );

        let url = "unix:/foo/bar".parse().unwrap();
        assert!(url_to_uri(&url).is_err());
    }

    #[tokio::test]
    async fn test_redirect_to_https() {
        let mut request = axum::extract::Request::new(Body::empty());
        *request.uri_mut() = Uri::from_static("http://foo/bar/baz.bin?a=b");

        let router = Router::new().fallback(redirect_to_https);

        let response = router.oneshot(request).await.unwrap();
        let location = response.headers().get(LOCATION).unwrap().to_str().unwrap();
        assert_eq!(location, "https://foo/bar/baz.bin?a=b");
    }
}
