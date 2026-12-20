use super::*;
use serde_json::json;
use std::collections::HashMap;

#[test]
fn configured_embedding_dim_defaults_to_384() {
    assert_eq!(crate::config::ContextConfig::default().embedding_dim, 384);
}

/// I55-A: the core store re-checks the same required fields as the shared
/// ingress validator, so a direct caller cannot push a wrong-sized vector
/// or a non-object payload into Qdrant.
#[test]
fn store_boundary_rejects_invalid_required_fields() {
    let mut memory = entry_with_expiry(None);
    memory.embedding = vec![0.1_f32; 3];
    assert!(crate::config::validation::validate_memory_for_store(&memory, 3).is_ok());

    memory.embedding.clear();
    assert_eq!(
        crate::config::validation::validate_memory_for_store(&memory, 3)
            .expect_err("an empty vector is never a valid embedding")
            .field,
        "embedding"
    );

    memory.embedding = vec![0.1_f32; 3];
    memory.metadata = json!("text");
    assert_eq!(
        crate::config::validation::validate_memory_for_store(&memory, 3)
            .expect_err("a non-object metadata produces an empty Qdrant payload")
            .field,
        "metadata"
    );
}

#[test]
fn zero_embedding_dim_is_rejected_before_qdrant_access() {
    let err = memory::validate_embedding_dim("jarvis_memories", 0)
        .expect_err("a zero dimension can never create a valid collection");
    let message = format!("{err:#}");
    assert!(
        message.contains("JARVIS_CONTEXT_EMBEDDING_DIM"),
        "{message}"
    );
    assert!(message.contains("jarvis_memories"), "{message}");
}

#[test]
fn existing_collection_dimension_mismatch_is_an_actionable_error() {
    assert!(
        memory::check_existing_dimension("jarvis_memories", 768, Some(768)).is_ok(),
        "a matching dimension is accepted"
    );

    let err = memory::check_existing_dimension("jarvis_memories", 768, Some(384))
        .expect_err("a 384-dim collection cannot serve a 768-dim model");
    let message = format!("{err:#}");
    assert!(message.contains("jarvis_memories"), "{message}");
    assert!(message.contains("384"), "{message}");
    assert!(message.contains("768"), "{message}");
    assert!(
        message.contains("JARVIS_CONTEXT_EMBEDDING_DIM"),
        "{message}"
    );
}

#[test]
fn unknown_existing_dimension_only_warns() {
    assert!(
        memory::check_existing_dimension("jarvis_memories", 384, None).is_ok(),
        "older servers may omit the config; warn and keep starting"
    );
}

#[test]
fn failed_dimension_inspection_fails_closed() {
    // I47-C: a `collection_info` failure must not be recorded as a
    // successful compatibility check. The raw Qdrant error is discarded by
    // the seam, so only the fixed `error_kind` vocabulary and non-sensitive
    // metadata (collection + configured dimension) can reach the caller.
    let err = memory::check_inspected_dimension("jarvis_memories", 384, Err(()))
        .expect_err("an unverifiable collection must fail startup");
    let message = format!("{err:#}");
    assert!(
        message.contains("jarvis_memories"),
        "the error must name the collection: {message}"
    );
    assert!(
        message.contains("error_kind=qdrant"),
        "the error must carry the fixed vocabulary token: {message}"
    );
    assert!(
        message.contains("384"),
        "the error must report the configured dimension: {message}"
    );
    assert!(
        !message.contains("http") && !message.contains("response"),
        "no endpoint or response fragment may leak: {message}"
    );
}

#[test]
fn inspected_dimension_preserves_successful_response_outcomes() {
    // A readable matching dimension is accepted.
    assert!(memory::check_inspected_dimension("jarvis_memories", 384, Ok(Some(384))).is_ok());
    // A readable mismatch is still a hard error.
    assert!(memory::check_inspected_dimension("jarvis_memories", 384, Ok(Some(768))).is_err());
    // An unreadable dimension keeps the historical warn-only behavior.
    assert!(memory::check_inspected_dimension("jarvis_memories", 384, Ok(None)).is_ok());
}

#[test]
fn configured_vector_size_reads_dense_collection_config() {
    use qdrant_client::qdrant::vectors_config::Config;
    use qdrant_client::qdrant::{
        CollectionConfig, CollectionInfo, CollectionParams, VectorParams, VectorsConfig,
    };

    let info = CollectionInfo {
        config: Some(CollectionConfig {
            params: Some(CollectionParams {
                vectors_config: Some(VectorsConfig {
                    config: Some(Config::Params(VectorParams {
                        size: 768,
                        ..Default::default()
                    })),
                }),
                ..Default::default()
            }),
            ..Default::default()
        }),
        ..Default::default()
    };
    assert_eq!(memory::configured_vector_size(&info), Some(768));
    assert_eq!(
        memory::configured_vector_size(&CollectionInfo::default()),
        None
    );
}

#[test]
fn unparsed_collection_info_response_fails_closed() {
    use qdrant_client::qdrant::vectors_config::Config;
    use qdrant_client::qdrant::{
        CollectionConfig, CollectionInfo, CollectionParams, VectorParams, VectorParamsMap,
        VectorsConfig,
    };

    // A missing `config` field (e.g. an upstream response-shape change)
    // must NOT be mistaken for a confirmed multi-vector collection.
    let no_config = memory::inspected_dimension_from_info(&CollectionInfo::default());
    assert_eq!(no_config, Err(()), "an empty response is unparsed");
    let err = memory::check_inspected_dimension("jarvis_memories", 384, no_config)
        .expect_err("an unparsed response must fail startup like a failed call");
    let message = format!("{err:#}");
    assert!(message.contains("error_kind=qdrant"), "{message}");
    assert!(message.contains("jarvis_memories"), "{message}");
    assert!(message.contains("384"), "{message}");
    assert!(
        !message.contains("http") && !message.contains("response"),
        "no endpoint or response fragment may leak: {message}"
    );

    // Every intermediate field on the parse path is required. Missing any
    // one of them is "unparsed", not the historical warn-only case.
    let no_params = CollectionInfo {
        config: Some(CollectionConfig::default()),
        ..Default::default()
    };
    assert_eq!(memory::inspected_dimension_from_info(&no_params), Err(()));

    let no_vectors_config = CollectionInfo {
        config: Some(CollectionConfig {
            params: Some(CollectionParams::default()),
            ..Default::default()
        }),
        ..Default::default()
    };
    assert_eq!(
        memory::inspected_dimension_from_info(&no_vectors_config),
        Err(())
    );

    let no_inner_config = CollectionInfo {
        config: Some(CollectionConfig {
            params: Some(CollectionParams {
                vectors_config: Some(VectorsConfig::default()),
                ..Default::default()
            }),
            ..Default::default()
        }),
        ..Default::default()
    };
    assert_eq!(
        memory::inspected_dimension_from_info(&no_inner_config),
        Err(())
    );

    // An empty named-vector map has no usable dimension: unparsed.
    let empty_map = CollectionInfo {
        config: Some(CollectionConfig {
            params: Some(CollectionParams {
                vectors_config: Some(VectorsConfig {
                    config: Some(Config::ParamsMap(VectorParamsMap::default())),
                }),
                ..Default::default()
            }),
            ..Default::default()
        }),
        ..Default::default()
    };
    assert_eq!(memory::inspected_dimension_from_info(&empty_map), Err(()));

    // Over-correction guard: a fully parsed multi-vector collection keeps
    // the historical warn-only behavior (`Ok(None)` -> startup succeeds).
    let multi = CollectionInfo {
        config: Some(CollectionConfig {
            params: Some(CollectionParams {
                vectors_config: Some(VectorsConfig {
                    config: Some(Config::ParamsMap(VectorParamsMap {
                        map: HashMap::from([
                            (
                                "a".to_string(),
                                VectorParams {
                                    size: 384,
                                    ..Default::default()
                                },
                            ),
                            (
                                "b".to_string(),
                                VectorParams {
                                    size: 768,
                                    ..Default::default()
                                },
                            ),
                        ]),
                    })),
                }),
                ..Default::default()
            }),
            ..Default::default()
        }),
        ..Default::default()
    };
    assert_eq!(memory::inspected_dimension_from_info(&multi), Ok(None));
    assert!(
        memory::check_inspected_dimension("jarvis_memories", 384, Ok(None)).is_ok(),
        "confirmed multi-vector collections must keep the warn-only path"
    );
}

#[test]
fn newly_created_collection_dimension_is_read_back_and_verified() {
    use qdrant_client::qdrant::vectors_config::Config;
    use qdrant_client::qdrant::{
        CollectionConfig, CollectionInfo, CollectionParams, VectorParams, VectorParamsMap,
        VectorsConfig,
    };

    // `ensure_collection` no longer trusts the create response: it calls
    // `collection_info` for the new collection and verifies the real size
    // through `inspected_dimension_from_info` + `check_inspected_dimension`,
    // the same fail-closed path used for pre-existing collections.
    let info_for = |size| CollectionInfo {
        config: Some(CollectionConfig {
            params: Some(CollectionParams {
                vectors_config: Some(VectorsConfig {
                    config: Some(Config::Params(VectorParams {
                        size,
                        ..Default::default()
                    })),
                }),
                ..Default::default()
            }),
            ..Default::default()
        }),
        ..Default::default()
    };

    // Real dimension matches the configured embedding_dim: startup OK.
    let matching = memory::inspected_dimension_from_info(&info_for(384));
    assert_eq!(matching, Ok(Some(384)));
    assert!(memory::check_inspected_dimension("jarvis_memories", 384, matching).is_ok());

    // The read-back size differs from the configured embedding_dim: even
    // for a freshly created collection this must fail startup.
    let mismatched = memory::inspected_dimension_from_info(&info_for(768));
    assert_eq!(mismatched, Ok(Some(768)));
    let err = memory::check_inspected_dimension("jarvis_memories", 384, mismatched)
        .expect_err("a wrong real dimension must fail startup even after create");
    let message = format!("{err:#}");
    assert!(
        message.contains("768") && message.contains("384"),
        "{message}"
    );

    // A single named vector also yields an exact, verified size.
    let named = CollectionInfo {
        config: Some(CollectionConfig {
            params: Some(CollectionParams {
                vectors_config: Some(VectorsConfig {
                    config: Some(Config::ParamsMap(VectorParamsMap {
                        map: HashMap::from([(
                            "dense".to_string(),
                            VectorParams {
                                size: 384,
                                ..Default::default()
                            },
                        )]),
                    })),
                }),
                ..Default::default()
            }),
            ..Default::default()
        }),
        ..Default::default()
    };
    assert_eq!(memory::inspected_dimension_from_info(&named), Ok(Some(384)));
}

// --- I51-C: confirmed multi-vector collections must fail startup ---

/// Build a `collection_info` response with `count` equally sized named
/// vectors. Pure data, no live Qdrant involved.
fn named_vector_info(names: &[&str]) -> qdrant_client::qdrant::CollectionInfo {
    use qdrant_client::qdrant::vectors_config::Config;
    use qdrant_client::qdrant::{
        CollectionConfig, CollectionInfo, CollectionParams, VectorParams, VectorParamsMap,
        VectorsConfig,
    };
    CollectionInfo {
        config: Some(CollectionConfig {
            params: Some(CollectionParams {
                vectors_config: Some(VectorsConfig {
                    config: Some(Config::ParamsMap(VectorParamsMap {
                        map: names
                            .iter()
                            .map(|name| {
                                (
                                    (*name).to_string(),
                                    VectorParams {
                                        size: 384,
                                        ..Default::default()
                                    },
                                )
                            })
                            .collect(),
                    })),
                }),
                ..Default::default()
            }),
            ..Default::default()
        }),
        ..Default::default()
    }
}

#[test]
fn multi_vector_collection_fails_closed_at_startup() {
    let multi = named_vector_info(&["text", "image"]);

    // Still "confirmed multi-vector" at the inspection layer (I49-C)...
    assert_eq!(memory::inspected_dimension_from_info(&multi), Ok(None));

    // ... but startup must now reject it instead of warn+continue.
    let err = memory::reject_multi_vector_collection("jarvis_memories", &multi)
        .expect_err("a 2+ named-vector collection cannot be served by unnamed vectors");
    let message = format!("{err:#}");
    assert!(message.contains("jarvis_memories"), "{message}");
    assert!(message.contains("error_kind=qdrant"), "{message}");
    assert!(
        message.contains('2'),
        "the parsed vector count is reported: {message}"
    );
    assert!(
        !message.contains("http") && !message.contains("response"),
        "no endpoint or response fragment may leak: {message}"
    );
}

#[test]
fn single_vector_collections_are_not_rejected_by_multi_vector_guard() {
    use qdrant_client::qdrant::vectors_config::Config;
    use qdrant_client::qdrant::{
        CollectionConfig, CollectionInfo, CollectionParams, VectorParams, VectorsConfig,
    };

    // Historical name: since I53-A a single *named* vector IS rejected (see
    // `single_named_vector_collection_fails_closed_at_startup`). What still
    // holds is that this guard leaves the non-named cases alone: a single
    // unnamed vector and an unparsed response.

    // A single unnamed vector (the normal collection created here).
    let dense = CollectionInfo {
        config: Some(CollectionConfig {
            params: Some(CollectionParams {
                vectors_config: Some(VectorsConfig {
                    config: Some(Config::Params(VectorParams {
                        size: 384,
                        ..Default::default()
                    })),
                }),
                ..Default::default()
            }),
            ..Default::default()
        }),
        ..Default::default()
    };
    assert!(memory::reject_multi_vector_collection("jarvis_memories", &dense).is_ok());

    // I53-A: a single named vector is still named-vector mode. Qdrant
    // rejects unnamed points/queries against it, so the guard must reject.
    let single_named = named_vector_info(&["dense"]);
    assert!(
        memory::reject_multi_vector_collection("jarvis_memories", &single_named).is_err(),
        "a single named vector must fail closed (I53-A)"
    );

    // An unparsed response must not be swallowed by this guard; it stays a
    // fail-closed error through `check_inspected_dimension` (I47-C/I49-C).
    assert!(
        memory::reject_multi_vector_collection(
            "jarvis_memories",
            &qdrant_client::qdrant::CollectionInfo::default()
        )
        .is_ok()
    );

    // The single-vector unreadable-dimension warn path is unchanged.
    assert!(
        memory::check_existing_dimension("jarvis_memories", 384, None).is_ok(),
        "single-vector unknown dimension keeps warn-and-continue"
    );
}

#[test]
fn single_named_vector_collection_fails_closed_at_startup() {
    // I53-A: one named vector is enough. `Config::ParamsMap` is named-vector
    // mode even with a single entry, and the builder's unnamed upsert/search
    // paths cannot serve it, so startup must fail closed with the same fixed
    // vocabulary used for the 2+ named-vector case.
    let single = named_vector_info(&["dense"]);

    // The pure inspection layer still reports the exact size of the single
    // named vector (that classification is unchanged); it is the startup
    // guard that rejects it now.
    assert_eq!(
        memory::inspected_dimension_from_info(&single),
        Ok(Some(384))
    );

    let err = memory::reject_multi_vector_collection("jarvis_memories", &single)
        .expect_err("a single named vector cannot be served by unnamed vectors");
    let message = format!("{err:#}");
    assert!(message.contains("jarvis_memories"), "{message}");
    assert!(message.contains("error_kind=qdrant"), "{message}");
    assert!(
        message.contains("1 named vector"),
        "the parsed vector count is reported: {message}"
    );
    assert!(
        !message.contains("http") && !message.contains("response"),
        "no endpoint or response fragment may leak: {message}"
    );
    assert!(
        !message.contains("dense"),
        "named-vector identifiers must not leak: {message}"
    );
}

#[tokio::test]
async fn unreachable_qdrant_fails_client_creation_fail_closed() {
    // No live Qdrant is needed: nothing listens on this loopback port, so
    // the startup compatibility probe must fail instead of being skipped
    // (R4-DP2). This guards the fail-closed behavior without Docker.
    let config = crate::config::ContextConfig {
        qdrant_url: "http://127.0.0.1:6999".into(),
        ..Default::default()
    };

    // `expect_err` would require `Qdrant: Debug`, so match explicitly.
    let err = match memory::create_qdrant_client(&config).await {
        Ok(_) => panic!("an unverifiable Qdrant server must fail startup"),
        Err(err) => err,
    };
    let message = format!("{err:#}");
    assert!(
        message.contains("Qdrant"),
        "the error must name the failing dependency: {message}"
    );
}
