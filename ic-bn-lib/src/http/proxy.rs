use std::sync::Arc;

use axum::{body::Body, extract::Request, response::Response};
use url::Url;

use super::{body::SyncBody, headers::strip_connection_headers};
use crate::http::{
    Error,
    client::{Client, ClientHttp},
};

/// Proxies provided Axum request to a given URL using `Client` trait object and returns Axum response
pub async fn proxy(
    url: Url,
    request: Request,
    http_client: &Arc<dyn Client>,
) -> Result<Response, Error> {
    // Convert Axum request into Reqwest one
    let (mut parts, body) = request.into_parts();

    // Strip connection-related headers so that the request fits HTTP/2
    strip_connection_headers(&mut parts.headers);

    let mut request = reqwest::Request::new(parts.method.clone(), url);
    *request.headers_mut() = parts.headers;

    // Use SyncBody wrapper that is Sync (Axum body is !Sync)
    *request.body_mut() = Some(reqwest::Body::wrap(SyncBody::new(body)));

    // Execute the request
    let response = http_client.execute(request).await?;

    // Convert Reqwest response into Axum one
    let response: http::Response<_> = response.into();
    let (parts, body) = response.into_parts();

    Ok(Response::from_parts(parts, Body::new(body)))
}

/// Proxies provided request to a given URL using `ClientHttp` trait object and returns Axum response
pub async fn proxy_http<B>(
    mut request: Request<B>,
    http_client: &Arc<dyn ClientHttp<B>>,
) -> Result<Response, Error> {
    // Strip connection-related headers so that the request fits HTTP/2
    strip_connection_headers(request.headers_mut());

    // Execute the request
    let response = http_client.execute(request).await?;

    // Convert the response into Axum one
    let (parts, body) = response.into_parts();
    Ok(Response::from_parts(parts, Body::new(body)))
}

#[cfg(test)]
mod test {
    use std::{
        net::{IpAddr, Ipv4Addr, SocketAddr},
        sync::{Arc, Mutex},
    };

    use axum::{
        Router, body::Body, extract::Request, middleware::from_fn_with_state, routing::get,
    };
    use http::{HeaderMap, header::CONNECTION};
    use http_body::Body as _;
    use tower::ServiceExt;

    use crate::{
        hname,
        http::{
            ClientHttp, Error,
            client::Client,
            headers::{X_FORWARDED_HOST, X_REAL_IP, X_REQUEST_ID},
            middleware::request_meta::{self, RequestMetaState},
            proxy::{proxy, proxy_http},
            server::conn::ConnInfo,
        },
        hval,
        network::Addr,
    };

    #[derive(Debug)]
    struct HttpClient;

    #[async_trait::async_trait]
    impl Client for HttpClient {
        async fn execute(&self, _: reqwest::Request) -> Result<reqwest::Response, reqwest::Error> {
            Ok(reqwest::Response::from(
                http::response::Builder::new()
                    .status(200)
                    .body(reqwest::Body::from("foobarbaz"))
                    .unwrap(),
            ))
        }
    }

    #[tokio::test]
    async fn test_size_hint() {
        let cli = Arc::new(HttpClient) as Arc<dyn Client>;
        let url = url::Url::parse("http://foo.bar").unwrap();
        let request = Request::new(Body::empty());
        let resp = proxy(url, request, &cli).await.unwrap();

        assert_eq!(resp.body().size_hint().exact(), Some(9));
    }

    /// Stores the headers of the request it gets
    #[derive(Debug, Default)]
    struct CapturingClient(Mutex<Option<HeaderMap>>);

    #[async_trait::async_trait]
    impl Client for CapturingClient {
        async fn execute(
            &self,
            req: reqwest::Request,
        ) -> Result<reqwest::Response, reqwest::Error> {
            *self.0.lock().unwrap() = Some(req.headers().clone());
            Ok(reqwest::Response::from(http::Response::new(
                reqwest::Body::from(""),
            )))
        }
    }

    #[async_trait::async_trait]
    impl ClientHttp<Body> for CapturingClient {
        async fn execute(&self, req: Request) -> Result<http::Response<Body>, Error> {
            *self.0.lock().unwrap() = Some(req.headers().clone());
            Ok(http::Response::new(Body::empty()))
        }
    }

    /// A client can't remove the headers set by the proxy by naming them in `Connection`
    #[tokio::test]
    async fn test_connection_cannot_remove_proxy_headers() {
        let client_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5));

        for use_proxy_http in [false, true] {
            let cli = Arc::new(CapturingClient::default());
            let cli_dyn = cli.clone() as Arc<dyn Client>;
            let cli_http = cli.clone() as Arc<dyn ClientHttp<Body>>;

            let handler = move |mut req: Request| async move {
                // The way ic-http-lb sets it
                req.headers_mut()
                    .insert(X_FORWARDED_HOST, hval!("proxy.example.com"));

                if use_proxy_http {
                    proxy_http(req, &cli_http).await.unwrap()
                } else {
                    let url = url::Url::parse("http://foo.bar").unwrap();
                    proxy(url, req, &cli_dyn).await.unwrap()
                }
            };

            let state = Arc::new(RequestMetaState::new(vec![], vec![]));
            let app = Router::new()
                .route("/", get(handler))
                .layer(from_fn_with_state(state, request_meta::middleware));

            let mut req = Request::builder()
                .header(CONNECTION, "X-Real-IP, x-request-id")
                .header(CONNECTION, " X-FORWARDED-HOST ,\tx-foo")
                .header(X_REAL_IP, "1.2.3.4")
                .header(X_FORWARDED_HOST, "attacker.example.com")
                .header("x-foo", "1")
                .body(Body::empty())
                .unwrap();
            req.extensions_mut().insert(Arc::new(ConnInfo {
                remote_addr: Addr::Tcp(SocketAddr::new(client_ip, 4433)),
                ..Default::default()
            }));

            let resp = app.oneshot(req).await.unwrap();
            let request_id = resp.headers().get(X_REQUEST_ID).unwrap().clone();

            let upstream = cli.0.lock().unwrap().take().unwrap();
            assert_eq!(upstream.get(X_REAL_IP).unwrap(), &client_ip.to_string());
            assert_eq!(upstream.get(X_REQUEST_ID).unwrap(), request_id);
            assert_eq!(upstream.get(X_FORWARDED_HOST).unwrap(), "proxy.example.com");
            assert!(upstream.get(CONNECTION).is_none());
            assert!(upstream.get(hname!("x-foo")).is_none());
        }
    }
}
