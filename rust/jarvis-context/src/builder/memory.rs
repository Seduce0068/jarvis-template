use super::search::{discard_qdrant_error, entries_from_raw_points, parse_point_id};
use super::*;
use qdrant_client::qdrant::point_id::PointIdOptions;
use qdrant_client::qdrant::{
    CreateCollectionBuilder, Distance, PointStruct, SearchPointsBuilder, UpsertPointsBuilder,
    VectorParamsBuilder,
};
use std::collections::HashMap;
use tracing::error;

const PG_POOL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

pub(crate) fn build_pg_pool_config(pg_url: &str) -> deadpool_postgres::Config {
    let mut cfg = deadpool_postgres::Config::new();
    cfg.url = Some(pg_url.into());
    cfg.pool = Some(deadpool_postgres::PoolConfig {
        timeouts: deadpool_postgres::Timeouts {
            wait: Some(PG_POOL_TIMEOUT),
            create: Some(PG_POOL_TIMEOUT),
            recycle: Some(PG_POOL_TIMEOUT),
        },
        ..Default::default()
    });
    cfg
}

pub(crate) async fn create_pg_pool(
    config: &crate::config::ContextConfig,
) -> Result<deadpool_postgres::Pool> {
    let cfg = build_pg_pool_config(config.pg_url());
    let pool = cfg.create_pool(
        Some(deadpool_postgres::Runtime::Tokio1),
        tokio_postgres::NoTls,
    )?;

    // Run migrations (P1-3).
    //
    // sqlx already has the `migrate` feature enabled in the workspace
    // dependency (`runtime-tokio-rustls`, `postgres`, `migrate`), so no new
    // dependency is introduced. A short-lived `sqlx::PgConnection` is used
    // only for migration bookkeeping; the service keeps the deadpool pool
    // for all queries. `Pool::connect` is an inherent API, so no extra
    // trait import is needed here.
    //
    // Baseline for existing databases: deployments that previously ran
    // `batch_execute(001_initial.sql)` already own the 001 tables but have
    // no `_sqlx_migrations` table. On the first start of this build sqlx
    // replays 001; every statement there is `CREATE ... IF NOT EXISTS` or
    // `INSERT ... ON CONFLICT DO NOTHING`, so the replay is a no-op whose
    // only effect is recording version 1 as the baseline. The same applies
    // to 002 (the outbox table, also `IF NOT EXISTS`). No data is lost and
    // no manual step is required.
    //
    // Optional explicit baseline for operators who prefer to prepare the
    // database before deploying (requires sqlx-cli; otherwise let the
    // first startup do it as above):
    //   sqlx migrate baseline --version 1 \
    //     --source rust/migrations \
    //     --url "$JARVIS_CONTEXT_PG_URL"
    // Never delete rows from `_sqlx_migrations`: doing so makes sqlx replay
    // every migration and can break on already-existing versioned changes.
    let migration_pool = sqlx::PgPool::connect(config.pg_url()).await?;
    sqlx::migrate!("../migrations").run(&migration_pool).await?;
    drop(migration_pool);

    Ok(pool)
}

pub(crate) async fn create_qdrant_client(config: &crate::config::ContextConfig) -> Result<Qdrant> {
    // R4-DP2: never restore `skip_compatibility_check()`. The client's
    // default `check_compatibility = true` probes the server at build time
    // and reads its version; disabling that let a server-side API/version
    // change go completely unnoticed at startup.
    //
    // `check_connection()` is what makes a failed probe fail closed. In
    // qdrant-client 1.20.0 a compatibility probe that cannot reach the
    // server (or cannot obtain its version) is otherwise only `println!`ed,
    // so the service would still start. With this flag `build()` returns
    // `Err`, which is mapped below through `discard_qdrant_error` to a
    // fixed-vocabulary `ContextError` and propagated by
    // `ContextBuilder::new()` — startup fails closed without echoing the
    // client's endpoint-bearing error text.
    //
    // CI note (out-of-scope test, intentionally unchanged): the Docker
    // integration test in `tests/integration.rs` starts
    // `qdrant/qdrant:v1.12.4` while Cargo.lock pins qdrant-client 1.20.0.
    // That pair trips the client's minor-version mismatch warning (1.20 vs
    // 1.12). qdrant-client 1.20.0 only prints on a version mismatch, so the
    // ignored test still runs; only a connection failure is an error. If a
    // future client turns that warning into a hard error, the test image
    // must be bumped in a separate change.
    let mut client = Qdrant::from_url(&config.qdrant_url).check_connection();
    if let Some(key) = config.qdrant_api_key() {
        client = client.api_key(key);
    }
    Ok(discard_qdrant_error(client.build())?)
}

/// Reject a nonsensical configured dimension before touching Qdrant.
/// `0` can never be a valid vector size and usually means an invalid
/// `JARVIS_CONTEXT_EMBEDDING_DIM` value.
pub(super) fn validate_embedding_dim(name: &str, embedding_dim: usize) -> Result<()> {
    if embedding_dim == 0 {
        anyhow::bail!(
            "JARVIS_CONTEXT_EMBEDDING_DIM must be greater than zero \
             (got {embedding_dim}); cannot use it for collection '{name}'"
        );
    }
    Ok(())
}

/// Compare an existing collection's real vector size with the configured
/// value. Qdrant cannot resize an existing collection, so a mismatch fails
/// fast with an actionable message instead of surfacing later as an opaque
/// upsert/search error. An unreadable dimension (`actual = None`) only
/// warns and keeps starting in this pure helper, so older single-vector
/// servers stay compatible (`unknown_existing_dimension_only_warns`).
/// A *confirmed* multi-vector collection is no longer a valid reason to
/// warn-and-continue: startup rejects it earlier in
/// [`reject_multi_vector_collection`] (I51-C). Callers must pass `None`
/// only for a *fully parsed* multi-vector response
/// ([`inspected_dimension_from_info`], I49-C); a *failed inspection* or an
/// unparsed response is a different case and is fail-closed in
/// [`check_inspected_dimension`] (I47-C).
pub(super) fn check_existing_dimension(
    name: &str,
    expected: usize,
    actual: Option<u64>,
) -> Result<()> {
    match actual {
        Some(actual) if actual != expected as u64 => anyhow::bail!(
            "Qdrant collection '{name}' has vector dimension {actual}, but \
             JARVIS_CONTEXT_EMBEDDING_DIM is {expected}. Set the env var to \
             {actual} to match the collection, or recreate the collection \
             for the new embedding model."
        ),
        Some(_) => Ok(()),
        None => {
            warn!(
                "could not determine vector dimension of Qdrant collection '{name}'; \
                 assuming configured embedding_dim={expected}"
            );
            Ok(())
        }
    }
}

/// Apply the I47-C dimension-verification policy to a `collection_info`
/// outcome. `inspected` is normally produced by
/// [`inspected_dimension_from_info`]: `Ok(Some(actual))` when an exact size
/// was parsed, `Ok(None)` **only** for a fully parsed multi-vector
/// collection, and `Err(())` when the call failed *or* the response could
/// not be parsed (I49-C).
///
/// Adopted policy: **fail closed on inspection failure**. The only reliable
/// way to establish that an existing collection can serve the configured
/// embedding dimension is a successful, parseable `collection_info`
/// response. If that call fails (transport error, Qdrant 5xx) or its shape
/// changes so the dimension cannot be read, starting anyway would defer a
/// dimension mismatch to every subsequent upsert/search and leave the
/// outbox retrying forever. Startup must therefore fail with an actionable
/// error instead.
///
/// The two successful-response outcomes keep their historical behavior
/// *in this pure helper*: a readable mismatch is a hard error, while
/// `Ok(None)` still warns and continues so
/// `unknown_existing_dimension_only_warns` stays valid. At the startup
/// level a confirmed multi-vector collection is rejected earlier by
/// [`reject_multi_vector_collection`] (I51-C); this helper only classifies
/// the inspection outcome.
///
/// The raw Qdrant error is deliberately discarded at the call site: its
/// `Display` can embed endpoints and response fragments. Only the fixed
/// `error_kind` vocabulary and non-sensitive metadata (collection name and
/// configured dimension) reach the log record or the returned error.
pub(super) fn check_inspected_dimension(
    name: &str,
    embedding_dim: usize,
    inspected: std::result::Result<Option<u64>, ()>,
) -> Result<()> {
    match inspected {
        Ok(actual) => check_existing_dimension(name, embedding_dim, actual),
        Err(()) => {
            let kind = ErrorKind::Qdrant.as_str();
            error!(
                collection = %name,
                embedding_dim = embedding_dim,
                error_kind = kind,
                "could not inspect Qdrant collection dimension; failing closed"
            );
            anyhow::bail!(
                "could not inspect Qdrant collection '{name}' to verify vector \
                 dimension (error_kind={kind}); refusing to start with an unverified \
                 embedding_dim={embedding_dim}"
            )
        }
    }
}

/// Extract the dense vector size from a collection-info response.
/// `None` when the server omitted the config or the collection uses
/// multiple named vectors (no single dimension to compare against).
pub(super) fn configured_vector_size(info: &qdrant_client::qdrant::CollectionInfo) -> Option<u64> {
    use qdrant_client::qdrant::vectors_config::Config;
    let vectors = info
        .config
        .as_ref()?
        .params
        .as_ref()?
        .vectors_config
        .as_ref()?;
    match vectors.config.as_ref()? {
        Config::Params(params) => Some(params.size),
        Config::ParamsMap(params_map) => {
            let mut sizes = params_map.map.values().map(|params| params.size);
            let first = sizes.next()?;
            sizes.next().is_none().then_some(first)
        }
    }
}

/// Parse a `collection_info` response into the three-way input consumed by
/// [`check_inspected_dimension`].
///
/// The plain `Option` returned by [`configured_vector_size`] cannot tell a
/// *confirmed* multi-vector collection from a *shape change* in the
/// response: both produce `None` through its chain of `?`. `Ok(None)` must
/// only mean the former (a confirmed multi-vector collection), so this helper
/// first verifies that every field on the path is present and that a named
/// vector map is non-empty. Anything else is "unparsed" and is mapped to
/// `Err(())`, the same fail-closed branch used for a failed
/// `collection_info` call (I49-C).
///
/// - `Ok(Some(size))` — a single dense vector or a single named vector was
///   parsed; the exact dimension is known.
/// - `Ok(None)` — the response was fully parsed and holds 2+ named vectors
///   (no single dimension to compare); its own warn-and-continue behavior
///   in [`check_existing_dimension`] is retained for the pure helpers, but
///   startup now fails closed via [`reject_multi_vector_collection`]
///   (I51-C / I53-A) because the upsert/search paths use an unnamed vector.
///   A single named vector yields `Ok(Some(size))` here, but is still
///   rejected by that guard at startup (I53-A).
/// - `Err(())` — a field was missing, the named-vector map was empty, or
///   the response could not otherwise be interpreted; fail startup.
pub(super) fn inspected_dimension_from_info(
    info: &qdrant_client::qdrant::CollectionInfo,
) -> std::result::Result<Option<u64>, ()> {
    use qdrant_client::qdrant::vectors_config::Config;

    let config = info.config.as_ref().ok_or(())?;
    let params = config.params.as_ref().ok_or(())?;
    let vectors = params.vectors_config.as_ref().ok_or(())?;
    match vectors.config.as_ref().ok_or(())? {
        // A single dense vector config always yields an exact size.
        Config::Params(_) => Ok(configured_vector_size(info)),
        // An empty named-vector map carries no usable dimension; that is
        // an unparseable response, not a confirmed multi-vector collection.
        Config::ParamsMap(params_map) if params_map.map.is_empty() => Err(()),
        // Fully parsed. `configured_vector_size` returns None here only
        // when the map holds 2+ named vectors (confirmed multi-vector).
        Config::ParamsMap(_) => Ok(configured_vector_size(info)),
    }
}

/// Reject a collection configured with named vectors (`Config::ParamsMap`,
/// I51-C / I53-A).
///
/// Adopted policy: **fail startup (fail-closed)**. Both write and read paths
/// in this file address a single *unnamed* vector: [`upsert_vector`] builds
/// its point with `PointStruct::new`, and [`search_vectors`] builds its query
/// with `SearchPointsBuilder`. Qdrant rejects unnamed-vector points/queries
/// against a named-vector collection — including one holding only a *single*
/// named vector — so treating it as a healthy startup would make *every*
/// memory save/search fail afterwards while the `pending_embeddings` outbox
/// retries forever — a mismatch that is far cheaper to detect here than at
/// runtime.
///
/// The alternative policy — read a vector name from configuration and pass
/// named vectors to upsert/search — would require a new config field and
/// changes outside this file, so it is deliberately **not** adopted for this
/// file-only change. A single *unnamed* vector collection (`Config::Params`)
/// is unaffected, and the warn-and-continue path for an unreadable dimension
/// ([`check_existing_dimension`], `unknown_existing_dimension_only_warns`) is
/// left untouched: this guard fires for every non-empty named-vector map
/// (`named >= 1`). An empty map carries no usable vector config and is
/// classified as unparsed by [`inspected_dimension_from_info`], which fails
/// closed through [`check_inspected_dimension`].
///
/// As everywhere in this module, no raw response or error text is ever
/// formatted. Only the fixed `error_kind` vocabulary, the collection name
/// and the parsed (non-sensitive) vector count reach the log and the error.
pub(super) fn reject_multi_vector_collection(
    name: &str,
    info: &qdrant_client::qdrant::CollectionInfo,
) -> Result<()> {
    use qdrant_client::qdrant::vectors_config::Config;
    let Some(config) = info.config.as_ref() else {
        return Ok(());
    };
    let Some(params) = config.params.as_ref() else {
        return Ok(());
    };
    let Some(vectors) = params.vectors_config.as_ref() else {
        return Ok(());
    };
    let Some(inner) = vectors.config.as_ref() else {
        return Ok(());
    };
    let Config::ParamsMap(params_map) = inner else {
        return Ok(());
    };
    // I53-A: `Config::ParamsMap` is named-vector mode regardless of the
    // number of entries. Even a single named vector makes Qdrant reject the
    // unnamed points/queries built by `upsert_vector`/`search_vectors`, so
    // every non-empty map (`named >= 1`) must fail startup. An empty map has
    // no usable vector config and is classified as unparsed by
    // `inspected_dimension_from_info`, which already fails closed; leave it
    // to that path.
    if params_map.map.is_empty() {
        return Ok(());
    }
    let named = params_map.map.len();
    let kind = ErrorKind::Qdrant.as_str();
    error!(
        collection = %name,
        named_vectors = named,
        error_kind = kind,
        "Qdrant collection uses named vectors; failing closed"
    );
    anyhow::bail!(
        "Qdrant collection '{name}' has {named} named vectors (error_kind={kind}); \
         this builder addresses a single unnamed vector and cannot upsert into or \
         search a named-vector collection; refusing to start"
    )
}

pub(crate) async fn ensure_collection(
    client: &Qdrant,
    name: &str,
    embedding_dim: usize,
) -> Result<()> {
    validate_embedding_dim(name, embedding_dim)?;

    let collections = discard_qdrant_error(client.list_collections().await)?;
    if !collections.collections.iter().any(|c| c.name == name) {
        let vectors = VectorParamsBuilder::new(embedding_dim as u64, Distance::Cosine);
        discard_qdrant_error(
            client
                .create_collection(CreateCollectionBuilder::new(name).vectors_config(vectors))
                .await,
        )?;
        // A successful create response is not proof that the collection can
        // serve the configured dimension. Fall through and read the real
        // size back below, using the same fail-closed path as a collection
        // that already existed (I49-C).
    }

    // Shared verification for both newly created and pre-existing
    // collections. Measure the real vector size and fail fast on a mismatch
    // rather than letting upsert/search fail with an opaque error. Without
    // a successful, parseable `collection_info` response we cannot verify
    // dimension compatibility, so `Builder::new` must not report a healthy
    // startup: a failed call, a missing `result` payload and an unparsed
    // response all map to `Err(())` and fail closed (I47-C / I49-C).
    let inspected = match client.collection_info(name).await {
        Ok(response) => match response.result.as_ref() {
            Some(info) => {
                // I51-C / I53-A: any named-vector collection (even a single
                // named vector) cannot be served by the unnamed-vector
                // upsert and search paths below. Fail startup here instead
                // of warning and continuing into a healthy-looking but
                // fully broken runtime with an endlessly retrying outbox.
                reject_multi_vector_collection(name, info)?;
                inspected_dimension_from_info(info)
            }
            None => Err(()),
        },
        // Drop the raw error: its Display can embed endpoints and response
        // fragments, which must never reach logs. The failure kind is
        // conveyed by the fixed `error_kind` vocabulary in the helper.
        Err(_) => Err(()),
    };
    check_inspected_dimension(name, embedding_dim, inspected)
}

pub(crate) async fn upsert_vector(
    client: &Qdrant,
    collection: &str,
    memory: &MemoryEntry,
) -> Result<()> {
    let mut payload_map: HashMap<String, qdrant_client::qdrant::Value> = HashMap::new();
    if let Value::Object(obj) = &memory.metadata {
        for (k, v) in obj {
            payload_map.insert(k.clone(), v.clone().into());
        }
    }
    let point = PointStruct::new(memory.id.to_string(), memory.embedding.clone(), payload_map);
    discard_qdrant_error(
        client
            .upsert_points(UpsertPointsBuilder::new(collection, vec![point]))
            .await,
    )?;
    Ok(())
}

/// Extract a UUID string from a Qdrant scored point id.
///
/// A missing `point_id`, missing `point_id_options` or a numeric id cannot
/// match PostgreSQL's `uuid` column, so all three map to `None` and the
/// point is skipped instead of becoming a fabricated nil/random id.
fn scored_point_id(scored: &qdrant_client::qdrant::ScoredPoint) -> Option<String> {
    match scored
        .id
        .as_ref()
        .and_then(|id| id.point_id_options.as_ref())
    {
        Some(PointIdOptions::Uuid(u)) => Some(u.to_string()),
        Some(PointIdOptions::Num(_)) | None => None,
    }
}

/// Return Qdrant hits as `(memory id, optional similarity score)` pairs in
/// relevance order. The score is captured here because the later PostgreSQL
/// refetch only returns row columns and cannot reconstruct it (P1-1). An id
/// without a usable score keeps `None` instead of a fabricated `0.0`.
pub(crate) async fn search_vectors(
    client: &Qdrant,
    collection: &str,
    embedding: &[f32],
    limit: usize,
) -> Result<Vec<(Uuid, Option<f32>)>> {
    let response = discard_qdrant_error(
        client
            .search_points(
                SearchPointsBuilder::new(collection, embedding.to_vec(), limit as u64)
                    .with_payload(true),
            )
            .await,
    )?;

    let scores: HashMap<Uuid, Option<f32>> = response
        .result
        .iter()
        .filter_map(|scored| {
            let id = parse_point_id(scored_point_id(scored).as_deref())?;
            Some((id, Some(scored.score)))
        })
        .collect();
    let points = response
        .result
        .into_iter()
        .map(|scored| (scored_point_id(&scored), scored.payload))
        .collect();

    // Reuse the same validation as the entry path so a skipped point never
    // contributes a foreign score to a valid id.
    Ok(entries_from_raw_points(points)
        .into_iter()
        .map(|entry| (entry.id, scores.get(&entry.id).copied().flatten()))
        .collect())
}
