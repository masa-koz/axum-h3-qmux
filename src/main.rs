use anyhow::Context;
use argh::FromArgs;
use axum::{Router, body::Bytes, http::header};
use axum_h3::H3Router;
use h3_util::msquic_async::{
    H3MsQuicAsyncAcceptor,
    h3_msquic_async::{msquic, msquic_async},
};
use std::{io::Write, net::SocketAddr, sync::Arc, time::Duration};
use tempfile::NamedTempFile;
use tokio_util::sync::CancellationToken;
use tower::ServiceBuilder;
use tower_http::{
    LatencyUnit, ServiceBuilderExt,
    trace::{DefaultMakeSpan, DefaultOnResponse, TraceLayer},
};
use tracing_subscriber::EnvFilter;

fn make_msquic_async_listner(
    addr: Option<SocketAddr>,
    cert_path: Option<String>,
    key_path: Option<String>,
) -> anyhow::Result<(Arc<msquic::Registration>, msquic_async::Listener)> {
    let registration = msquic::Registration::new(&msquic::RegistrationConfig::default())?;
    let alpn = [msquic::BufferRef::from("h3qx-01")];
    let configuration = msquic::Configuration::open(
        &registration,
        &alpn,
        Some(
            &msquic::Settings::new()
                .set_IdleTimeoutMs(10000)
                .set_PeerBidiStreamCount(100)
                .set_PeerUnidiStreamCount(100)
                .set_DatagramReceiveEnabled()
                .set_StreamMultiReceiveEnabled(),
        ),
    )?;

    let (cert_path, _cert_temp) = if let Some(cert_path) = cert_path {
        (cert_path, None)
    } else {
        let cert = include_bytes!("cert.pem");
        let mut cert_file = NamedTempFile::new()?;
        cert_file.write_all(cert)?;
        let cert_path = cert_file.into_temp_path();
        (cert_path.to_string_lossy().into_owned(), Some(cert_path))
    };

    let (key_path, _key_temp) = if let Some(key_path) = key_path {
        (key_path, None)
    } else {
        let key = include_bytes!("key.pem");
        let mut key_file = NamedTempFile::new()?;
        key_file.write_all(key)?;
        let key_path = key_file.into_temp_path();
        (key_path.to_string_lossy().into_owned(), Some(key_path))
    };

    let cred_config = msquic::CredentialConfig::new().set_credential(
        msquic::Credential::CertificateFile(msquic::CertificateFile::new(key_path, cert_path)),
    );

    configuration
        .load_credential(&cred_config)
        .context("Failed to load credential")?;
    let listner = msquic_async::Listener::new_qmux(&registration, configuration)?;
    listner.start(&alpn, addr)?;
    Ok((Arc::new(registration), listner))
}

#[derive(FromArgs, Clone)]
/// server args
pub struct CmdOptions {
    /// service address
    #[argh(option, default = "String::from(\"127.0.0.1:4433\")")]
    service_addr: String,

    /// TLS certificate file path
    #[argh(option)]
    cert_path: Option<String>,

    /// TLS key file path
    #[argh(option)]
    key_path: Option<String>,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let file_appender = tracing_appender::rolling::RollingFileAppender::builder()
        .rotation(tracing_appender::rolling::Rotation::DAILY)
        .filename_prefix("axum-h3-qmux")
        .filename_suffix("log")
        .build("./logs")
        .expect("Failed to create log file appender");

    let filter = EnvFilter::try_from_env("SEERA_LOG").unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_ansi(false)
        .with_writer(file_appender)
        .init();

    let cmd_opts: CmdOptions = argh::from_env();

    let token = CancellationToken::new();

    let service_addr: SocketAddr = cmd_opts.service_addr.parse()?;
    let (_registration, listener) =
        make_msquic_async_listner(Some(service_addr), cmd_opts.cert_path, cmd_opts.key_path)?;
    let listen_addr = listener.local_addr()?;
    tracing::info!("service listening on: {}", listen_addr);
    let acceptor = H3MsQuicAsyncAcceptor::new(listener);

    let sensitive_headers: Arc<[_]> = vec![header::AUTHORIZATION, header::COOKIE].into();
    let middleware = ServiceBuilder::new()
        .sensitive_request_headers(sensitive_headers.clone())
        .layer(
            TraceLayer::new_for_http()
                .on_body_chunk(|chunk: &Bytes, latency: Duration, _: &tracing::Span| {
                    tracing::debug!(size_bytes = chunk.len(), latency = ?latency, "sending body chunk")
                })
                .make_span_with(DefaultMakeSpan::new().include_headers(true))
                .on_response(DefaultOnResponse::new().include_headers(true).latency_unit(LatencyUnit::Micros)),
        );
    let router = Router::new()
        .route("/", axum::routing::get(|| async { "Hello, QMUX!" }))
        .layer(middleware);

    let token_cloned = token.clone();
    let handle_svc = tokio::spawn(async move {
        let _ = H3Router::new(router)
            .serve_with_shutdown(acceptor, async move { token_cloned.cancelled().await })
            .await;
    });

    tokio::signal::ctrl_c()
        .await
        .expect("failed to listen for event");
    token.cancel();
    let _ = handle_svc.await?;

    Ok(())
}
