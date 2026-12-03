// Clippy complains that these are interior-mutable.
// We don't mutate them, so silence it.
// https://rust-lang.github.io/rust-clippy/master/index.html#/declare_interior_mutable_const
#![allow(clippy::declare_interior_mutable_const)]
#![allow(clippy::borrow_interior_mutable_const)]

use http::header::{
    CONNECTION, HeaderMap, HeaderName, HeaderValue, TE, TRANSFER_ENCODING, UPGRADE,
};

#[macro_export]
macro_rules! hname {
    ($id:expr) => {{ http::header::HeaderName::from_static($id) }};
}

#[macro_export]
macro_rules! hval {
    ($id:expr) => {{ http::header::HeaderValue::from_static($id) }};
}

// Header names
pub const X_IC_CACHE_STATUS: HeaderName = hname!("x-ic-cache-status");
pub const X_IC_CACHE_BYPASS_REASON: HeaderName = hname!("x-ic-cache-bypass-reason");
pub const X_IC_SUBNET_ID: HeaderName = hname!("x-ic-subnet-id");
pub const X_IC_NODE_ID: HeaderName = hname!("x-ic-node-id");
pub const X_IC_SUBNET_TYPE: HeaderName = hname!("x-ic-subnet-type");
pub const X_IC_CANISTER_ID_CBOR: HeaderName = hname!("x-ic-canister-id-cbor");
pub const X_IC_METHOD_NAME: HeaderName = hname!("x-ic-method-name");
pub const X_IC_SENDER: HeaderName = hname!("x-ic-sender");
pub const X_IC_RETRIES: HeaderName = hname!("x-ic-retries");
pub const X_IC_ERROR_CAUSE: HeaderName = hname!("x-ic-error-cause");
pub const X_IC_REQUEST_TYPE: HeaderName = hname!("x-ic-request-type");
pub const X_IC_CANISTER_ID: HeaderName = hname!("x-ic-canister-id");
pub const X_IC_COUNTRY_CODE: HeaderName = hname!("x-ic-country-code");
pub const X_CACHE_TTL: HeaderName = hname!("x-cache-ttl");
pub const X_FORWARDED_FOR: HeaderName = hname!("x-forwarded-for");
pub const X_FORWARDED_HOST: HeaderName = hname!("x-forwarded-host");
pub const X_REQUEST_ID: HeaderName = hname!("x-request-id");
pub const X_REQUESTED_WITH: HeaderName = hname!("x-requested-with");
pub const X_REAL_IP: HeaderName = hname!("x-real-ip");

// Header values
pub const CONTENT_TYPE_CBOR: HeaderValue = hval!("application/cbor");
pub const CONTENT_TYPE_OCTET_STREAM: HeaderValue = hval!("application/octet-stream");
pub const CONTENT_TYPE_HTML: HeaderValue = hval!("text/html; charset=utf-8");
pub const HSTS_1YEAR: HeaderValue = hval!("max-age=31536000; includeSubDomains");
pub const X_CONTENT_TYPE_OPTIONS_NO_SNIFF: HeaderValue = hval!("nosniff");
pub const X_FRAME_OPTIONS_DENY: HeaderValue = hval!("DENY");

static CONNECTION_HEADERS: [HeaderName; 5] = [
    hname!("keep-alive"),
    hname!("proxy-connection"),
    hname!("http2-settings"),
    TRANSFER_ENCODING,
    UPGRADE,
];

/// Headers that a proxy sets to tell the next hop about the client and the request.
/// They are never removed because a `Connection` header names them: otherwise a client
/// could remove the values that the proxy (e.g. `request_meta` middleware) has set.
/// Keeping them gives the client nothing it can't get by not naming them.
static PROTECTED_HEADERS: [HeaderName; 6] = [
    hname!("forwarded"),
    X_FORWARDED_FOR,
    X_FORWARDED_HOST,
    hname!("x-forwarded-proto"),
    X_REAL_IP,
    X_REQUEST_ID,
];

/// Strip connection-related headers from an HTTP/1.1
/// request so that it becomes a valid HTTP/2 request.
///
/// Headers named in the `Connection` header are removed too, except for these
/// forwarding headers: `X-Real-IP`, `X-Request-Id`, `X-Forwarded-For`,
/// `X-Forwarded-Host`, `X-Forwarded-Proto` and `Forwarded`.
/// So it's safe to call this after the proxy has set them.
pub fn strip_connection_headers(headers: &mut HeaderMap) {
    for header in &CONNECTION_HEADERS {
        headers.remove(header);
    }

    // TE is forbidden unless it's "trailers"
    if headers
        .get(TE)
        .is_some_and(|te_header| te_header != "trailers")
    {
        headers.remove(TE);
    }

    // A `Connection` header may have a comma-separated list of names of other headers that
    // are meant for only this specific connection, and it may appear more than once.
    // Parse the raw bytes of every value: they come from the client and can contain
    // non-visible-ASCII bytes (obs-text), which must not cause a panic.
    // Tokens that are not valid header names are skipped.
    // Look the names up as `&str` so that no allocation is made per token.
    // `HeaderMap` only lowercases ASCII letters when looking a name up, so comparing with
    // `eq_ignore_ascii_case` catches every token that would remove a protected header.
    let values: Vec<HeaderValue> = headers.get_all(CONNECTION).iter().cloned().collect();
    headers.remove(CONNECTION);

    for value in &values {
        for name in value.as_bytes().split(|&b| b == b',') {
            if let Ok(name) = std::str::from_utf8(name.trim_ascii())
                && !PROTECTED_HEADERS
                    .iter()
                    .any(|x| x.as_str().eq_ignore_ascii_case(name))
            {
                headers.remove(name);
            }
        }
    }
}

/// Sets the header, replacing its existing values, without panicking when the map is full.
///
/// `HeaderMap::insert` panics once the map reaches its maximum capacity, and the number of
/// headers in a response is controlled by the upstream. If the header can't be set, its
/// existing values are removed, so the header is either ours or absent.
pub(crate) fn set_header(headers: &mut HeaderMap, name: &HeaderName, value: HeaderValue) {
    if headers.try_insert(name, value).is_err() {
        headers.remove(name);
    }
}

/// Builds a header map that is at its maximum capacity, so that no header can be added to it.
/// The given headers are appended first.
#[cfg(test)]
pub(crate) fn full_header_map(headers: &[(HeaderName, HeaderValue)]) -> HeaderMap {
    let mut map = HeaderMap::new();
    for (k, v) in headers {
        map.append(k, v.clone());
    }

    // A failed insert alone doesn't mean that the map is full: it might be a failed attempt
    // to grow it because of the hash collisions, after which the inserts succeed again.
    for i in 0.. {
        let name = HeaderName::try_from(format!("x-fill-{i}")).unwrap();
        if map.try_insert(name, hval!("x")).is_err() && map.keys_len() == map.capacity() {
            break;
        }
    }

    // Make sure that it's indeed full
    assert!(
        map.clone()
            .try_insert(hname!("x-probe"), hval!("x"))
            .is_err()
    );
    map
}

#[cfg(test)]
mod test {
    use http::HeaderValue;

    use super::*;

    #[test]
    fn test_strips_hop_by_hop_headers() {
        let mut headers = HeaderMap::new();
        headers.insert(
            HeaderName::from_static("keep-alive"),
            HeaderValue::from_static("timeout=5"),
        );
        headers.insert(
            HeaderName::from_static("proxy-connection"),
            HeaderValue::from_static("keep-alive"),
        );
        headers.insert(
            HeaderName::from_static("http2-settings"),
            HeaderValue::from_static("foo"),
        );
        headers.insert(TRANSFER_ENCODING, HeaderValue::from_static("chunked"));
        headers.insert(UPGRADE, HeaderValue::from_static("websocket"));
        headers.insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("text/plain"),
        );

        strip_connection_headers(&mut headers);

        assert!(headers.get("keep-alive").is_none());
        assert!(headers.get("proxy-connection").is_none());
        assert!(headers.get("http2-settings").is_none());
        assert!(headers.get(TRANSFER_ENCODING).is_none());
        assert!(headers.get(UPGRADE).is_none());
        assert_eq!(
            headers.get(http::header::CONTENT_TYPE).unwrap(),
            "text/plain"
        );
    }

    #[test]
    fn test_te_trailers_is_kept() {
        let mut headers = HeaderMap::new();
        headers.insert(TE, HeaderValue::from_static("trailers"));

        strip_connection_headers(&mut headers);

        assert_eq!(headers.get(TE).unwrap(), "trailers");
    }

    #[test]
    fn test_te_non_trailers_is_removed() {
        let mut headers = HeaderMap::new();
        headers.insert(TE, HeaderValue::from_static("gzip"));

        strip_connection_headers(&mut headers);

        assert!(headers.get(TE).is_none());
    }

    #[test]
    fn test_headers_listed_in_connection_are_removed() {
        let mut headers = HeaderMap::new();
        headers.insert(CONNECTION, HeaderValue::from_static("x-foo, x-bar"));
        headers.insert(
            HeaderName::from_static("x-foo"),
            HeaderValue::from_static("1"),
        );
        headers.insert(
            HeaderName::from_static("x-bar"),
            HeaderValue::from_static("2"),
        );
        headers.insert(
            HeaderName::from_static("x-baz"),
            HeaderValue::from_static("3"),
        );

        strip_connection_headers(&mut headers);

        assert!(headers.get(CONNECTION).is_none());
        assert!(headers.get("x-foo").is_none());
        assert!(headers.get("x-bar").is_none());
        assert_eq!(headers.get("x-baz").unwrap(), "3");
    }

    #[test]
    fn test_non_ascii_connection_does_not_panic() {
        let mut headers = HeaderMap::new();
        headers.insert(CONNECTION, HeaderValue::from_bytes(b"\xff\x80").unwrap());
        headers.insert(
            HeaderName::from_static("x-baz"),
            HeaderValue::from_static("3"),
        );

        strip_connection_headers(&mut headers);

        assert!(headers.get(CONNECTION).is_none());
        assert_eq!(headers.get("x-baz").unwrap(), "3");
    }

    #[test]
    fn test_non_ascii_connection_valid_tokens_are_removed() {
        let mut headers = HeaderMap::new();
        headers.insert(
            CONNECTION,
            HeaderValue::from_bytes(b"x-foo, \xff, x-bar").unwrap(),
        );
        headers.insert(
            HeaderName::from_static("x-foo"),
            HeaderValue::from_static("1"),
        );
        headers.insert(
            HeaderName::from_static("x-bar"),
            HeaderValue::from_static("2"),
        );
        headers.insert(
            HeaderName::from_static("x-baz"),
            HeaderValue::from_static("3"),
        );

        strip_connection_headers(&mut headers);

        assert!(headers.get(CONNECTION).is_none());
        assert!(headers.get("x-foo").is_none());
        assert!(headers.get("x-bar").is_none());
        assert_eq!(headers.get("x-baz").unwrap(), "3");
    }

    #[test]
    fn test_multiple_connection_headers() {
        let valid = HeaderValue::from_static("x-bar");
        let invalid = HeaderValue::from_bytes(b"\xfe\xff").unwrap();

        // Check both orders so that names from any `Connection` value are honored
        for values in [[&valid, &invalid], [&invalid, &valid]] {
            let mut headers = HeaderMap::new();
            for v in values {
                headers.append(CONNECTION, v.clone());
            }
            headers.insert(
                HeaderName::from_static("x-bar"),
                HeaderValue::from_static("2"),
            );
            headers.insert(
                HeaderName::from_static("x-baz"),
                HeaderValue::from_static("3"),
            );

            strip_connection_headers(&mut headers);

            assert!(headers.get(CONNECTION).is_none());
            assert!(headers.get("x-bar").is_none());
            assert_eq!(headers.get("x-baz").unwrap(), "3");
        }
    }

    #[test]
    fn test_connection_invalid_tokens_are_skipped() {
        let mut headers = HeaderMap::new();
        headers.insert(
            CONNECTION,
            HeaderValue::from_bytes(b"x-foo, , \t,x;y, a b, x-f\xffoo, \"q\",").unwrap(),
        );
        headers.insert(
            HeaderName::from_static("x-foo"),
            HeaderValue::from_static("1"),
        );
        headers.insert(
            HeaderName::from_static("x-baz"),
            HeaderValue::from_static("3"),
        );

        strip_connection_headers(&mut headers);

        assert!(headers.get(CONNECTION).is_none());
        assert!(headers.get("x-foo").is_none());
        assert_eq!(headers.get("x-baz").unwrap(), "3");
    }

    #[test]
    fn test_connection_long_name_is_removed() {
        // Names longer than 64 bytes take a different parsing path in `http`
        let name = format!("x-{}", "a".repeat(100));
        let mut headers = HeaderMap::new();
        headers.insert(
            CONNECTION,
            HeaderValue::from_str(&name.to_uppercase()).unwrap(),
        );
        headers.insert(
            HeaderName::from_bytes(name.as_bytes()).unwrap(),
            HeaderValue::from_static("1"),
        );

        strip_connection_headers(&mut headers);

        assert!(headers.get(CONNECTION).is_none());
        assert!(headers.get(name.as_str()).is_none());
    }

    #[test]
    fn test_connection_names_are_normalized() {
        let mut headers = HeaderMap::new();
        headers.insert(CONNECTION, HeaderValue::from_static("X-Foo ,\tx-bar"));
        headers.insert(
            HeaderName::from_static("x-foo"),
            HeaderValue::from_static("1"),
        );
        headers.insert(
            HeaderName::from_static("x-bar"),
            HeaderValue::from_static("2"),
        );

        strip_connection_headers(&mut headers);

        assert!(headers.get(CONNECTION).is_none());
        assert!(headers.get("x-foo").is_none());
        assert!(headers.get("x-bar").is_none());
    }

    #[test]
    fn test_connection_cannot_remove_protected_headers() {
        // Every casing and whitespace variant, spread over several `Connection` lines
        let mut headers = HeaderMap::new();
        headers.append(
            CONNECTION,
            hval!("X-Real-IP, x-request-id ,\tX-FORWARDED-HOST"),
        );
        headers.append(CONNECTION, hval!("x-forwarded-for,Forwarded"));
        headers.append(CONNECTION, hval!(" X-Forwarded-Proto , x-foo"));

        // Listed here rather than taken from `PROTECTED_HEADERS`,
        // so that a name dropped from it fails the test
        let protected = [
            "forwarded",
            "x-forwarded-for",
            "x-forwarded-host",
            "x-forwarded-proto",
            "x-real-ip",
            "x-request-id",
        ];
        for h in protected {
            headers.insert(h, hval!("proxy"));
        }
        headers.insert(hname!("x-foo"), hval!("1"));

        strip_connection_headers(&mut headers);

        assert!(headers.get(CONNECTION).is_none());
        for h in protected {
            assert_eq!(headers.get(h).unwrap(), "proxy", "{h} was removed");
        }
        // Other named headers are still removed
        assert!(headers.get("x-foo").is_none());
    }

    #[test]
    fn test_set_header() {
        let name = hname!("x-foo");

        // Replaces all the existing values
        let mut headers = HeaderMap::new();
        headers.append(&name, hval!("1"));
        headers.append(&name, hval!("2"));
        set_header(&mut headers, &name, hval!("3"));
        assert_eq!(headers.get_all(&name).iter().count(), 1);
        assert_eq!(headers.get(&name).unwrap(), "3");

        // Doesn't panic when the map is full, removes all the existing values instead
        let mut headers =
            full_header_map(&[(name.clone(), hval!("1")), (name.clone(), hval!("2"))]);
        let len = headers.len();
        set_header(&mut headers, &name, hval!("3"));
        assert!(headers.get(&name).is_none());
        assert_eq!(headers.len(), len - 2);

        // Doesn't panic when the map is full and the header is absent
        let mut headers = full_header_map(&[]);
        let len = headers.len();
        set_header(&mut headers, &name, hval!("3"));
        assert!(headers.get(&name).is_none());
        assert_eq!(headers.len(), len);
    }

    #[test]
    fn test_unrelated_headers_are_untouched() {
        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );

        strip_connection_headers(&mut headers);

        assert_eq!(
            headers.get(http::header::CONTENT_TYPE).unwrap(),
            "application/json"
        );
    }
}
