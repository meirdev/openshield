#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

mod access_log;
mod config;
mod proxy;
mod reload;

use std::sync::Arc;

use clap::Parser;
use config::ServerConfig;
use log::{error, info};
use openshield_core::Waf;
use openshield_core::geoip::GeoIp;
use openshield_core::logging::FileSink;
use pingora::prelude::*;
use pingora::proxy::http_proxy_service;
use pingora::server::configuration::Opt as PingoraOpt;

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

fn parse_upstream(addr: &str) -> (String, u16, bool) {
    let (addr, tls) = if let Some(rest) = addr.strip_prefix("https://") {
        (rest, true)
    } else if let Some(rest) = addr.strip_prefix("http://") {
        (rest, false)
    } else {
        (addr, false)
    };
    let (host, port) = if let Some((h, p)) = addr.rsplit_once(':') {
        (h.to_string(), p.parse::<u16>().expect("invalid port"))
    } else if tls {
        (addr.to_string(), 443)
    } else {
        (addr.to_string(), 80)
    };
    (host, port, tls)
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

    let mut waf = match Waf::from_config(&config.waf) {
        Ok(waf) => waf,
        Err(e) => {
            error!("Failed to initialize WAF: {}", e);
            std::process::exit(1);
        }
    };
    waf.set_body_settings(config.body.clone());
    match FileSink::from_config(&config.audit_log) {
        Ok(sink) => {
            info!(
                "Audit log: {} ({:?})",
                config.audit_log.path.display(),
                config.audit_log.format
            );
            waf.add_audit_sink(Box::new(sink));
        }
        Err(e) => {
            error!(
                "Failed to open audit log {}: {}",
                config.audit_log.path.display(),
                e
            );
            std::process::exit(1);
        }
    }
    if let Some(geo) = &config.geoip {
        match GeoIp::open(&geo.city_mmdb, &geo.asn_mmdb) {
            Ok(geoip) => {
                info!(
                    "GeoIP loaded: city={:?}, asn={:?}",
                    geo.city_mmdb, geo.asn_mmdb
                );
                waf.set_geoip(geoip);
            }
            Err(e) => {
                error!("Failed to open MaxMind databases: {}", e);
                std::process::exit(1);
            }
        }
    }
    let waf = Arc::new(waf);

    // Access log
    let access_log =
        match access_log::AccessLog::open(&config.logging.access_log, config.logging.format) {
            Ok(log) => Arc::new(log),
            Err(e) => {
                error!(
                    "Failed to open access log {:?}: {}",
                    config.logging.access_log, e
                );
                std::process::exit(1);
            }
        };
    info!(
        "Access log: {:?} ({:?})",
        config.logging.access_log, config.logging.format
    );

    // Upstream
    let (upstream_host, upstream_port, upstream_tls) = parse_upstream(&config.upstream);
    info!(
        "Reverse proxy: {} -> {}:{} (tls={})",
        config.listen, &upstream_host, upstream_port, upstream_tls
    );

    // Server
    let mut conf = pingora::server::configuration::ServerConf::default();
    conf.threads = config.workers.unwrap_or_else(|| {
        std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
    });
    if let Some(pool_size) = config.upstream_keepalive_pool {
        conf.upstream_keepalive_pool_size = pool_size;
    }
    conf.pid_file = config.pid_file.clone();
    conf.upgrade_sock = config.upgrade_sock.clone();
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
    server.bootstrap();

    let http_client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(5))
        .build()
        .expect("HTTP client");
    let handler = proxy::ReverseProxyHandler {
        waf,
        access_log,
        http_client,
        upstream_tls,
        upstream_host,
        upstream_port,
    };

    let mut proxy_service = http_proxy_service(&server.configuration, handler);
    if let Some(ref tls_cfg) = config.tls {
        use pingora::listeners::tls::TlsSettings;
        let mut tls_settings = TlsSettings::intermediate(
            tls_cfg.cert.to_str().expect("invalid cert path"),
            tls_cfg.key.to_str().expect("invalid key path"),
        )
        .expect("Failed to load TLS cert/key");
        tls_settings.enable_h2();
        proxy_service.add_tls_with_settings(&config.listen, None, tls_settings);
        info!("Listening on {} (TLS)", config.listen);
    } else {
        proxy_service.add_tcp(&config.listen);
        info!("Listening on {} (plain HTTP)", config.listen);
    }
    server.add_service(proxy_service);

    if let Some(ref metrics_cfg) = config.metrics {
        if metrics_cfg.enabled {
            let mut prom_service = pingora_prometheus::prometheus_http_service();
            prom_service.add_tcp(&metrics_cfg.listen);
            server.add_service(prom_service);
            info!("Prometheus metrics at {}", metrics_cfg.listen);
        }
    }

    reload::start_reload_listener(cli.config.clone());

    server.run_forever();
}
