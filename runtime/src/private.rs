use super::*;
use axum::http::StatusCode;
use axum_server::tls_rustls::RustlsConfig;
use rustls::{
    RootCertStore, ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    server::WebPkiClientVerifier,
};
use sqlx::{
    ConnectOptions, Connection, Executor, PgPool,
    postgres::{PgConnectOptions, PgPoolOptions},
};

impl From<sqlx::Error> for Fault {
    fn from(_: sqlx::Error) -> Self {
        Fault::Unavailable
    }
}

/// Each service owns its database. Apply the first schema once, even on parallel startup.
pub async fn database(service: &'static str, schema: &'static str) -> io::Result<PgPool> {
    database_with_migrations(service, &[schema]).await
}

/// Apply the missing suffix of an append-only, one-based list of migrations.
/// Refuse downgrades and databases owned by another service.
pub async fn database_with_migrations(
    service: &'static str,
    schemas: &[&str],
) -> io::Result<PgPool> {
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
        // Migrations and account locks need a fresh snapshot after waiting.
        // Cancelling a handler can leave PostgreSQL working on its statement
        // while the pool waits to reclaim the connection. Pin even a shorter
        // operator limit so a config reload cannot remove the cap mid-session.
        .after_connect(|conn, _| {
            Box::pin(async move {
                conn.execute(
                    "SET SESSION CHARACTERISTICS AS TRANSACTION ISOLATION LEVEL READ COMMITTED;
                     SELECT set_config('statement_timeout',
                         CASE WHEN current_setting('statement_timeout')::interval
                                   BETWEEN interval '1 ms' AND interval '4 s'
                              THEN current_setting('statement_timeout')
                              ELSE '4s' END, false)",
                )
                .await?;
                Ok(())
            })
        })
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
    migrate(&pool, service, schemas)
        .await
        .map_err(|_| io::Error::other("Cannot apply database schema"))?;
    Ok(pool)
}

async fn migrate(pool: &PgPool, service: &str, schemas: &[&str]) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    // Schema changes can outlast the request budget. Restore the operator's
    // startup timeout only for this transaction, including its advisory lock.
    sqlx::query("SET LOCAL statement_timeout TO DEFAULT")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT pg_advisory_xact_lock(20261216)")
        .execute(&mut *tx)
        .await?;
    sqlx::query("CREATE TABLE IF NOT EXISTS elsewire_schema(service text PRIMARY KEY, version int NOT NULL)").execute(&mut *tx).await?;
    let installed: Vec<(String, i32)> =
        sqlx::query_as("SELECT service, version FROM elsewire_schema LIMIT 2")
            .fetch_all(&mut *tx)
            .await?;
    let version = i32::try_from(schemas.len())
        .map_err(|_| sqlx::Error::Protocol("Too many migrations".into()))?;
    let applied = match installed.as_slice() {
        [] if version > 0 => 0,
        [(owner, installed)] if owner == service && (1..=version).contains(installed) => *installed,
        _ => {
            return Err(sqlx::Error::Protocol(
                "Wrong service or schema version".into(),
            ));
        }
    };
    for schema in &schemas[applied as usize..] {
        sqlx::raw_sql(schema).execute(&mut *tx).await?;
    }
    if applied != version {
        sqlx::query("INSERT INTO elsewire_schema VALUES ($1,$2) ON CONFLICT(service) DO UPDATE SET version=EXCLUDED.version")
            .bind(service)
            .bind(version)
            .execute(&mut *tx)
            .await?;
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

#[tokio::test]
#[ignore = "requires a fresh disposable PostgreSQL database"]
async fn migration_and_service_timeouts_and_schema_ownership() {
    assert_eq!(env::var("EW_TEST_DATABASE").as_deref(), Ok("disposable"));
    let pool = database(
        "first",
        "CREATE TABLE startup AS
         SELECT setting = reset_val AS preserved
         FROM pg_settings WHERE name = 'statement_timeout'",
    )
    .await
    .unwrap();
    assert!(
        sqlx::query_scalar::<_, bool>("SELECT preserved FROM startup")
            .fetch_one(&pool)
            .await
            .unwrap()
    );
    // Check both the migration connection and a newly opened pool member.
    let mut existing = pool.acquire().await.unwrap();
    let mut new = pool.acquire().await.unwrap();
    for conn in [&mut existing, &mut new] {
        assert!(
            sqlx::query_scalar::<_, bool>(
                "SELECT source = 'session'
                    AND setting::int = least(nullif(reset_val::int, 0), 4000)
                 FROM pg_settings WHERE name = 'statement_timeout'",
            )
            .fetch_one(&mut **conn)
            .await
            .unwrap()
        );
    }

    // A second owner makes this database ambiguous regardless of row order.
    sqlx::query("INSERT INTO elsewire_schema VALUES ('second', 1)")
        .execute(&mut *existing)
        .await
        .unwrap();
    for owner in ["first", "second"] {
        assert!(migrate(&pool, owner, &["SELECT 1"]).await.is_err());
    }
}
