use super::*;
use axum::http::StatusCode;
use axum_server::tls_rustls::RustlsConfig;
use rustls::{
    RootCertStore, ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    server::WebPkiClientVerifier,
};
use sqlx::{
    ConnectOptions, Connection, PgPool,
    postgres::{PgConnectOptions, PgPoolOptions},
};

impl From<sqlx::Error> for Fault {
    fn from(_: sqlx::Error) -> Self {
        Fault::Unavailable
    }
}

/// Each service owns its database. Apply the first schema once, even on parallel startup.
pub async fn database(service: &'static str, schema: &'static str) -> io::Result<PgPool> {
    let url = match env::var("DATABASE_URL_FILE") {
        Ok(path) => std::fs::read_to_string(path)?,
        Err(_) => setting("DATABASE_URL")?,
    };
    let options = url
        .trim()
        .parse::<PgConnectOptions>()
        .map_err(|_| io::Error::other("Invalid database URL"))?
        .application_name(service)
        .disable_statement_logging();
    let pool = PgPoolOptions::new()
        .max_connections(12)
        .acquire_timeout(Duration::from_secs(4))
        // SQLx also pings on return. Avoid a second round trip for hot connections.
        .test_before_acquire(false)
        .before_acquire(|conn, meta| {
            Box::pin(async move {
                if meta.idle_for >= Duration::from_secs(15) {
                    conn.ping().await?;
                }
                Ok(true)
            })
        })
        .connect_with(options)
        .await
        .map_err(|_| io::Error::other("Cannot connect to PostgreSQL"))?;
    migrate(&pool, service, schema)
        .await
        .map_err(|_| io::Error::other("Cannot apply initial database schema"))?;
    Ok(pool)
}

async fn migrate(pool: &PgPool, service: &str, schema: &str) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(20261216)")
        .execute(&mut *tx)
        .await?;
    sqlx::query("CREATE TABLE IF NOT EXISTS elsewire_schema(service text PRIMARY KEY, version int NOT NULL)").execute(&mut *tx).await?;
    let installed: Option<(String, i32)> =
        sqlx::query_as("SELECT service, version FROM elsewire_schema")
            .fetch_optional(&mut *tx)
            .await?;
    match installed {
        None => {
            sqlx::raw_sql(schema).execute(&mut *tx).await?;
            sqlx::query("INSERT INTO elsewire_schema VALUES ($1,1)")
                .bind(service)
                .execute(&mut *tx)
                .await?;
        }
        Some((owner, 1)) if owner == service => (),
        _ => {
            return Err(sqlx::Error::Protocol(
                "Wrong service or schema version".into(),
            ));
        }
    }
    tx.commit().await
}

fn credentials() -> io::Result<RustlsConfig> {
    // This trust store must contain only the dedicated core client CA.
    let mut roots = RootCertStore::empty();
    let invalid = |_| io::Error::other("Invalid PEM data");
    for cert in CertificateDer::pem_file_iter(setting("EW_CA_FILE")?).map_err(invalid)? {
        roots
            .add(cert.map_err(invalid)?)
            .map_err(|_| io::Error::other("Invalid client CA"))?;
    }
    #[expect(
        deprecated,
        reason = "The internal TLS client also uses ring and lacks hybrid key exchange"
    )]
    let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
    let verifier = WebPkiClientVerifier::builder_with_provider(roots.into(), provider.clone())
        .build()
        .map_err(|_| io::Error::other("Client CA required"))?;
    let chain = CertificateDer::pem_file_iter(setting("EW_CERT_FILE")?)
        .map_err(invalid)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(invalid)?;
    let key = PrivateKeyDer::from_pem_file(setting("EW_KEY_FILE")?).map_err(invalid)?;
    let config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|_| io::Error::other("TLS protocol unavailable"))?
        .with_client_cert_verifier(verifier)
        .with_single_cert(chain, key)
        .map_err(|_| io::Error::other("Invalid server certificate or key"))?;
    Ok(RustlsConfig::from_config(config.into()))
}

/// Internal RPC uses mTLS. Admin routes stay on a dedicated management socket.
pub async fn serve_private(app: Router, pool: PgPool, metrics: fn() -> String) -> io::Result<()> {
    let admin = Router::new().route(
        "/healthz",
        get(move || async move {
            match sqlx::query("SELECT 1").execute(&pool).await {
                Ok(_) => StatusCode::OK,
                Err(_) => StatusCode::SERVICE_UNAVAILABLE,
            }
        }),
    );
    let server = axum_server::bind_rustls(bind("EW_BIND", "127.0.0.1:8080")?, credentials()?);
    tokio::select! {
        result = serve_admin(admin, metrics) => result,
        result = server.serve(limited(app).into_make_service()) => result,
    }
}
