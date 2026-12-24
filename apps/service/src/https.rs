//! A small HTTPS client over direct or proxied connections.
//!
//! It verifies certificates against the bundled roots, follows no redirect
//! and reads no environment proxy.

use crate::upstream::{Resolve, Stream, Upstream, connect_host};
use anyhow::{Context, Result};
use http_body_util::{BodyExt, Full};
use hyper::{
    Request, StatusCode,
    body::Bytes,
    header::{HOST, HeaderValue},
};
use hyper_util::rt::TokioIo;
use std::{
    sync::{Arc, OnceLock},
    time::Duration,
};
use tokio::time::timeout;
use tokio_rustls::{
    TlsConnector,
    client::TlsStream,
    rustls::{ClientConfig, RootCertStore, crypto::ring, pki_types::ServerName},
};
use url::Url;

/// The request failed before a complete response arrived. The message leaves
/// out the URL, which may hold a token.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("Download failed: {0}")]
    Transfer(String),
    #[error("Download timed out")]
    Timeout,
    #[error("Response exceeds the size limit")]
    TooLarge,
}

pub struct Options<'a> {
    pub upstream: Option<&'a Upstream>,
    pub resolve: Resolve,
    pub timeout: Duration,
    /// Largest accepted response body in bytes.
    pub limit: usize,
}

/// Sends `request` to an HTTPS `url`. The request's own URI is replaced.
pub async fn fetch(
    url: &Url,
    request: Request<Full<Bytes>>,
    options: Options<'_>,
) -> Result<(StatusCode, Vec<u8>), Error> {
    timeout(options.timeout, exchange(url, request, &options))
        .await
        .map_err(|_| Error::Timeout)?
        .map_err(|error| match error.downcast::<Error>() {
            Ok(error) => error,
            Err(error) => Error::Transfer(format!("{error:#}")),
        })
}

async fn exchange(
    url: &Url,
    mut request: Request<Full<Bytes>>,
    options: &Options<'_>,
) -> Result<(StatusCode, Vec<u8>)> {
    let host = url.host_str().context("Missing host")?;
    let port = url.port_or_known_default().context("Missing port")?;
    *request.uri_mut() = url[url::Position::BeforePath..url::Position::AfterQuery].parse()?;
    let authority = &url[url::Position::BeforeHost..url::Position::AfterPort];
    request
        .headers_mut()
        .insert(HOST, HeaderValue::from_str(authority)?);

    let host = host.trim_matches(['[', ']']);
    let stream = connect_host(host, port, options.upstream, options.resolve).await?;
    let stream = handshake(host, stream).await?;
    let (mut sender, connection) =
        hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
    let response = async {
        let mut response = sender.send_request(request).await?;
        let status = response.status();
        let mut body = Vec::new();
        while let Some(frame) = response.frame().await {
            if let Ok(data) = frame?.into_data() {
                if body.len() + data.len() > options.limit {
                    return Err(Error::TooLarge.into());
                }
                body.extend_from_slice(&data);
            }
        }
        Ok((status, body))
    };
    // The connection makes progress only while polled. It may end as soon as
    // the server closes, before the buffered response was read.
    tokio::pin!(response, connection);
    tokio::select! {
        result = &mut response => return result,
        result = &mut connection => result?,
    }
    response.await
}

/// Starts TLS with certificate verification.
pub async fn handshake(host: &str, stream: Box<dyn Stream>) -> Result<TlsStream<Box<dyn Stream>>> {
    static CONFIG: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    let config = CONFIG.get_or_init(|| {
        let roots = RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        // The suggested aws-lc-rs adds a second C library to the build.
        #[expect(deprecated)]
        let provider = ring::default_provider();
        Arc::new(
            ClientConfig::builder_with_provider(Arc::new(provider))
                .with_safe_default_protocol_versions()
                .expect("ring supports the default TLS versions")
                .with_root_certificates(roots)
                .with_no_client_auth(),
        )
    });
    let name = ServerName::try_from(host.to_owned()).context("Invalid server name")?;
    TlsConnector::from(config.clone())
        .connect(name, stream)
        .await
        .context("TLS handshake failed")
}
