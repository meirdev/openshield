#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

mod access_log;
mod client;
mod config;
mod proxy;
mod reload;
mod tls;
mod upstream;

use std::sync::Arc;

use access_log::AccessLog;
use clap::Parser;
use config::ServerConfig;
use log::{error, info, warn};
use openshield_core::Waf;
use openshield_core::geoip::GeoIp;
use openshield_core::logging::FileSink;
use pingora::listeners::tls::TlsSettings;
use pingora::prelude::*;
use pingora::proxy::http_proxy_service;
use pingora::server::configuration::{Opt as PingoraOpt, ServerConf};

#[derive(Parser)]
#[command(name = "openshield", version, about = "OpenShield proxy")]
struct Cli {
    /// Path to config file
    #[arg(short = 'c', long = "config", default_value = "config.yaml")]
    config: std::path::PathBuf,

    /// Upgrade from a running instance (receive listening sockets)
    #[arg(short, long)]
    upgrade: bool,

    /// Test config and exit
    #[arg(short, long)]
    test: bool,
}

fn main() {
    let cli = Cli::parse();

    let config = match ServerConfig::load(&cli.config) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Failed to load config from {:?}: {}", cli.config, e);
            std::process::exit(1);
        }
    };

    env_logger::Builder::from_env(
        env_logger::Env::default()
            .default_filter_or(format!("openshield={},pingora=info", config.logging.level)),
    )
    .format_timestamp_millis()
    .init();
    info!("Config loaded from {:?}", cli.config);

    if let Err(e) = run(cli, config) {
        error!("{e}");
        std::process::exit(1);
    }
}

fn run(cli: Cli, config: ServerConfig) -> Result<(), Box<dyn std::error::Error>> {
    let signals = reload::register()?;
    let waf = build_waf(&config)?;
    let access_log =
        AccessLog::open(&config.logging.access_log, config.logging.format).map_err(|e| {
            format!(
                "Failed to open access log {:?}: {e}",
                config.logging.access_log
            )
        })?;
    info!(
        "Access log: {:?} ({:?})",
        config.logging.access_log, config.logging.format
    );
    if let Some(tls) = &config.tls {
        tls::check(tls)?;
    }

    // Pingora binds in the background and only logs a failure, so find out
    // here. On an upgrade the old process still holds the port.
    if !cli.upgrade && !cli.test {
        check_listen(&config.listen)
            .map_err(|e| format!("Failed to listen on {}: {e}", config.listen))?;
    }

    // Server
    let defaults = ServerConf::default();
    let conf = ServerConf {
        threads: config.workers.unwrap_or_else(|| {
            std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(1)
        }),
        upstream_keepalive_pool_size: config
            .upstream_keepalive_pool
            .unwrap_or(defaults.upstream_keepalive_pool_size),
        pid_file: config.pid_file.clone(),
        upgrade_sock: config.upgrade_sock.clone(),
        ..defaults
    };
    info!(
        "Worker threads: {}, upstream keepalive pool: {}",
        conf.threads, conf.upstream_keepalive_pool_size
    );
    let pingora_opt = PingoraOpt {
        upgrade: cli.upgrade,
        daemon: false,
        nocapture: false,
        test: cli.test,
        conf: None,
    };
    let mut server = Server::new_with_opt_and_conf(Some(pingora_opt), conf);
    // Exits here with `--test`.
    server.bootstrap();

    // Upstream
    for upstream in &config.upstream {
        info!("Reverse proxy: {} -> {upstream}", config.listen);
    }
    let upstreams = background_service("Upstreams", upstream::balancer(&config.upstream)?);

    let handler = proxy::ReverseProxyHandler {
        waf,
        access_log,
        trusted_proxies: config.trusted_proxies,
        upstreams: upstreams.task(),
        upstream_timeouts: config.upstream_timeouts,
    };
    server.add_service(upstreams);

    let mut proxy_service = http_proxy_service(&server.configuration, handler);
    if let Some(tls) = &config.tls {
        let mut tls_settings =
            TlsSettings::intermediate(&tls.cert.to_string_lossy(), &tls.key.to_string_lossy())?;
        tls_settings.enable_h2();
        proxy_service.add_tls_with_settings(&config.listen, None, tls_settings);
        info!("Listening on {} (TLS)", config.listen);
    } else {
        proxy_service.add_tcp(&config.listen);
        info!("Listening on {} (plain HTTP)", config.listen);
    }
    server.add_service(proxy_service);

    if let Some(metrics) = config.metrics.filter(|m| m.enabled) {
        let mut prom_service = pingora_prometheus::prometheus_http_service();
        prom_service.add_tcp(&metrics.listen);
        server.add_service(prom_service);
        info!("Prometheus metrics at {}", metrics.listen);
    }

    reload::start_reload_listener(signals, cli.config);

    server.run_forever();
}

/// Whether `listen` can be bound. The socket never listens, so that nobody
/// can connect to it and take the proxy for running.
fn check_listen(listen: &str) -> std::io::Result<()> {
    use std::net::ToSocketAddrs;

    use tokio::net::TcpSocket;

    let mut result = Err(std::io::ErrorKind::AddrNotAvailable.into());
    for addr in listen.to_socket_addrs()? {
        let socket = if addr.is_ipv4() {
            TcpSocket::new_v4()?
        } else {
            TcpSocket::new_v6()?
        };
        socket.set_reuseaddr(true)?;
        result = socket.bind(addr);
        if result.is_ok() {
            break;
        }
    }
    result
}

fn build_waf(config: &ServerConfig) -> Result<Arc<Waf>, Box<dyn std::error::Error>> {
    let audit_log = &config.audit_log;
    let sink = FileSink::from_config(audit_log)
        .map_err(|e| format!("Failed to open audit log {:?}: {e}", audit_log.path))?;
    info!("Audit log: {:?} ({:?})", audit_log.path, audit_log.format);

    let mut builder = Waf::builder(&config.waf)
        .body_settings(config.body.clone())
        .audit_sink(sink);
    if let Some(geo) = &config.geoip {
        let geoip = GeoIp::open(&geo.city_mmdb, &geo.asn_mmdb)
            .map_err(|e| format!("Failed to open MaxMind databases: {e}"))?;
        info!(
            "GeoIP loaded: city={:?}, asn={:?}",
            geo.city_mmdb, geo.asn_mmdb
        );
        builder = builder.geoip(geoip);
    }
    let waf = builder
        .build()
        .map_err(|e| format!("Failed to initialize WAF: {e}"))?;
    if waf.uses_geo() && config.geoip.is_none() {
        warn!("Rules read ip.src.* fields, but without 'geoip' those are never set");
    }
    Ok(waf)
}
