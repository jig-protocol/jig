//! Bridge registry: server's load-time policy gate + lifecycle owner.
//!
//! Constructed once at AppState boot from [`JigServerConfig::bridges`].
//! For each `bridge_permitted(name)` bridge, the registry instantiates the
//! bridge (in alpha.1a, only the test fixtures; alpha.email registers the
//! real `jig-bridge-email`), calls `start()`, and tracks it for shutdown.

use anyhow::Result;
use base64::Engine as _;
use jig_bridge_core::Bridge;
use jig_config::v0_0_2_server::JigServerConfig;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::Mutex;

/// A loaded bridge, owned behind `Arc<Mutex<_>>` so both the server-driven
/// outbound dispatch task and `shutdown_all` can reach the same instance.
type LoadedBridge = Arc<Mutex<Box<dyn Bridge>>>;

pub struct BridgeRegistry {
    loaded: Mutex<HashMap<String, LoadedBridge>>,
    permitted_names: Vec<String>,
}

impl BridgeRegistry {
    /// Construct from config. Does NOT call `Bridge::start` — that happens
    /// in `register_and_start`. This separation lets tests construct a
    /// registry, register a TestBridge fixture, then call start.
    pub fn new(config: &JigServerConfig) -> Self {
        // Compute the list of permitted bridge names from the config so
        // observability surfaces (e.g., /.well-known/jig) can list them
        // even before any bridge factory has registered.
        let permitted: Vec<String> = config
            .bridges
            .per_bridge
            .keys()
            .filter(|name| config.bridge_permitted(name))
            .cloned()
            .collect();
        Self {
            loaded: Mutex::new(HashMap::new()),
            permitted_names: permitted,
        }
    }

    /// Bridge names that policy permits to load. Returned by
    /// `/.well-known/jig` so peers see what's bridged.
    pub fn permitted_names(&self) -> &[String] {
        &self.permitted_names
    }

    /// Register a bridge instance. Returns `Ok(false)` if policy denies the
    /// bridge (bridge dropped without calling start). Returns `Ok(true)` if
    /// the bridge was registered and `start()` succeeded.
    ///
    /// Builds the real [`jig_bridge_core::BridgeContext`]: the submit handle
    /// runs bridge submissions through `ingest` as [`IngestSource::Bridge`];
    /// storage is a bridge-name-scoped [`SqliteBridgeStorage`]; managed DIDs
    /// register into the fanout bridge-sink; and a spawned dispatch task turns
    /// each fanout delivery into a [`Bridge::outbound`] call.
    ///
    /// [`IngestSource::Bridge`]: jig_pipeline::ingest::IngestSource::Bridge
    /// [`SqliteBridgeStorage`]: crate::v0_0_2_bridge_storage::SqliteBridgeStorage
    pub async fn register_and_start(
        &self,
        bridge: Box<dyn Bridge>,
        config: &JigServerConfig,
        store: Arc<jig_pipeline::persist::SqliteStore>,
        ingest_ctx: Arc<jig_pipeline::ingest::IngestContext>,
        fanout: Arc<jig_pipeline::fanout::Fanout>,
        router_mount: jig_bridge_core::RouterMount,
    ) -> Result<bool> {
        let name = bridge.name().to_string();
        if !config.bridge_permitted(&name) {
            return Ok(false);
        }

        // submit handle: bridge payload (manifest, code, sig) -> ingest.
        let ingest_for_submit = ingest_ctx.clone();
        let submit = jig_bridge_core::SubmitHandle::new(move |payload: Vec<u8>| {
            let ctx = ingest_for_submit.clone();
            async move { submit_via_ingest(ctx, payload).await }
        });

        // storage: a bridge-name-scoped view over the server's SQLite store.
        let storage: Arc<dyn jig_bridge_core::BridgeStorage> = Arc::new(
            crate::v0_0_2_bridge_storage::SqliteBridgeStorage::new(store.clone(), name.clone()),
        );

        // managed-DID registrar -> fanout bridge-sink. A single mpsc carries
        // fanout deliveries for every managed DID this bridge owns; the
        // outbound task (below) turns them into Bridge::outbound calls.
        let (sink_tx, mut sink_rx) =
            tokio::sync::mpsc::unbounded_channel::<jig_pipeline::fanout::BridgeDelivery>();
        let fanout_for_reg = fanout.clone();
        let sink_tx_for_reg = sink_tx.clone();
        let registrar = jig_bridge_core::ManagedDidRegistrar::new(move |did: String| {
            // register_bridge_did is synchronous, so registration completes
            // before the bridge's register() call returns — no spawn, no race.
            fanout_for_reg.register_bridge_did(did, sink_tx_for_reg.clone());
        });

        // bridge-specific config from `[bridges.per_bridge.<name>.config]`.
        let bridge_config = config
            .bridges
            .per_bridge
            .get(&name)
            .map(|b| toml::Value::Table(b.config.clone()))
            .unwrap_or_else(|| toml::Value::Table(Default::default()));

        let ctx = jig_bridge_core::BridgeContext::new_with_web(
            submit,
            jig_bridge_core::SubscribeHandle::new(),
            bridge_config,
            storage,
            registrar,
            router_mount,
        );

        let mut bridge = bridge;
        bridge.start(ctx).await?;

        // Registry owns the bridge behind Arc<Mutex> so the outbound task +
        // shutdown both reach it.
        let bridge_arc: LoadedBridge = Arc::new(Mutex::new(bridge));
        let bridge_for_outbound = bridge_arc.clone();
        tokio::spawn(async move {
            while let Some(delivery) = sink_rx.recv().await {
                let delivered = delivered_to_bridge(&delivery);
                let b = bridge_for_outbound.lock().await;
                if let Err(e) = b.outbound(&delivered).await {
                    tracing::warn!("bridge {} outbound error: {e}", b.name());
                }
            }
        });

        self.loaded.lock().await.insert(name, bridge_arc);
        Ok(true)
    }

    /// List loaded bridge names (post-start). Differs from `permitted_names`
    /// in that this reflects what actually started successfully.
    pub async fn loaded_names(&self) -> Vec<String> {
        self.loaded.lock().await.keys().cloned().collect()
    }

    /// Shut down all loaded bridges in registration order. Errors are
    /// logged via tracing but do not abort the shutdown loop.
    pub async fn shutdown_all(&self) -> Result<()> {
        let mut loaded = self.loaded.lock().await;
        for (name, bridge) in loaded.iter() {
            if let Err(e) = bridge.lock().await.shutdown().await {
                tracing::warn!("bridge {name} shutdown error: {e}");
            }
        }
        loaded.clear();
        Ok(())
    }
}

/// What a bridge is handed for one fanout delivery. A carried block (#454)
/// has no receipt of this server's, so it lists none, and says it was not
/// sequenced here.
fn delivered_to_bridge(
    delivery: &jig_pipeline::fanout::BridgeDelivery,
) -> jig_bridge_core::DeliveredBlock {
    jig_bridge_core::DeliveredBlock {
        bundle_b64: base64::engine::general_purpose::STANDARD.encode(&delivery.block.bundle_bytes),
        receipts: delivery
            .receipt
            .iter()
            .map(|r| jig_bridge_core::ReceiptRef {
                receipt_cid: r.cid.clone(),
                render_hash: r.render_hash.clone(),
                produced_at: r.produced_at,
            })
            .collect(),
        delivery_cid: delivery.block.cid.clone(),
        sequenced_here: delivery.sequenced_here,
    }
}

/// Construct + start every config-permitted bridge the server knows how to
/// build, mounting their routes into `state.bridge_router_mount`. Call this at
/// boot BEFORE `build_v0_0_2_router` drains the mount. A per-bridge start
/// failure is logged and skipped (the server runs without that bridge) — it
/// does not abort the whole boot.
pub async fn start_configured_bridges(state: &crate::v0_0_2::AppState) -> anyhow::Result<()> {
    if state.config.bridge_permitted("email") {
        match build_email_bridge(&state.config) {
            Ok(bridge) => {
                let started = state
                    .bridges
                    .register_and_start(
                        bridge,
                        &state.config,
                        state.ingest_ctx.store.clone(),
                        state.ingest_ctx.clone(),
                        state.ingest_ctx.fanout.clone(),
                        state.bridge_router_mount.clone(),
                    )
                    .await;
                match started {
                    Ok(true) => tracing::info!("email bridge started"),
                    Ok(false) => tracing::warn!("email bridge denied by policy after permit check"),
                    Err(e) => tracing::error!("email bridge failed to start: {e}"),
                }
            }
            Err(e) => tracing::error!("email bridge config invalid, not starting: {e}"),
        }
    }
    Ok(())
}

fn build_email_bridge(
    config: &JigServerConfig,
) -> anyhow::Result<Box<dyn jig_bridge_core::Bridge>> {
    let bcfg = config
        .bridges
        .per_bridge
        .get("email")
        .map(|b| toml::Value::Table(b.config.clone()))
        .unwrap_or_else(|| toml::Value::Table(Default::default()));
    let email_cfg = jig_bridge_email::EmailBridgeConfig::from_toml(&bcfg)?;
    Ok(Box::new(jig_bridge_email::EmailBridge::from_config(
        email_cfg,
    )))
}

/// Decode a bridge submit payload `(manifest_bytes, code_bytes, sig)` and run
/// it through the ingest pipeline as [`IngestSource::Bridge`]. Maps
/// [`IngestError`] to [`SubmitDenied`] so the bridge can translate it back to
/// its transport's failure semantics.
///
/// The payload is `serde_json::to_vec(&(manifest_bytes, code_bytes, sig))` — a
/// 3-tuple. `jig_pipeline::ingest::ingest` takes the signature separately from
/// the bundle, so the sig travels alongside the bundle bytes here (this is the
/// same canonical-bytes-plus-sig shape jig-client's `BuiltBlock` produces,
/// extended with the explicit sig field).
///
/// [`IngestSource::Bridge`]: jig_pipeline::ingest::IngestSource::Bridge
/// [`IngestError`]: jig_pipeline::ingest::IngestError
/// [`SubmitDenied`]: jig_bridge_core::SubmitDenied
async fn submit_via_ingest(
    ingest_ctx: Arc<jig_pipeline::ingest::IngestContext>,
    payload: Vec<u8>,
) -> Result<String, jig_bridge_core::SubmitDenied> {
    use jig_bridge_core::SubmitDenied;
    let (manifest_bytes, code_bytes, sig): (Vec<u8>, Vec<u8>, Vec<u8>) =
        serde_json::from_slice(&payload).map_err(|e| SubmitDenied::PolicyBlocked {
            reason: format!("malformed bridge payload: {e}"),
        })?;
    let bundle = jig_core::BlockBundle {
        manifest_bytes: &manifest_bytes,
        code_bytes: &code_bytes,
        resources: vec![],
    };
    jig_pipeline::ingest::ingest(
        &ingest_ctx,
        bundle,
        sig,
        jig_pipeline::ingest::IngestSource::Bridge,
    )
    .await
    .map_err(map_ingest_err)
}

/// Translate an ingest failure into the bridge-facing [`SubmitDenied`]. Policy
/// and validation failures map to `PolicyBlocked` (the bridge can bounce them);
/// persistence / internal failures map to `Unavailable` (transient — the bridge
/// may retry).
fn map_ingest_err(e: jig_pipeline::ingest::IngestError) -> jig_bridge_core::SubmitDenied {
    use jig_bridge_core::SubmitDenied;
    use jig_pipeline::ingest::IngestError;
    match e {
        IngestError::DisallowedBlockKind { kind } => SubmitDenied::PolicyBlocked {
            reason: format!("disallowed block kind: {kind}"),
        },
        IngestError::ManifestLog { reason } => SubmitDenied::PolicyBlocked {
            reason: reason.clone(),
        },
        IngestError::KindRequired => SubmitDenied::PolicyBlocked {
            reason: "block kind required".into(),
        },
        ref e @ IngestError::NonCanonicalDid { .. } => SubmitDenied::PolicyBlocked {
            reason: e.to_string(),
        },
        IngestError::InvalidSignature => SubmitDenied::PolicyBlocked {
            reason: "invalid signature".into(),
        },
        IngestError::BundleMalformed(m) => SubmitDenied::PolicyBlocked {
            reason: format!("bundle malformed: {m}"),
        },
        ref e @ IngestError::BundleTooLarge { .. } => SubmitDenied::PolicyBlocked {
            reason: e.to_string(),
        },
        ref e @ IngestError::ManifestGate(_) => SubmitDenied::PolicyBlocked {
            reason: e.to_string(),
        },
        // PolicyBlocked, not Unavailable: retrying will not conjure the
        // channel. The bridge should bounce, and the operator should look at
        // why its ensure-channel step didn't run.
        ref e @ IngestError::UnknownChannel { .. } => SubmitDenied::PolicyBlocked {
            reason: e.to_string(),
        },
        IngestError::Identity(ide) => SubmitDenied::PolicyBlocked {
            reason: format!("identity: {ide}"),
        },
        // The bridge built a block without the field the kind requires — its bug,
        // and a retry sends the same thing again.
        ref e @ IngestError::MissingMetadata { .. } => SubmitDenied::PolicyBlocked {
            reason: e.to_string(),
        },
        // This server does not execute the kind at all, which is a standing
        // property of its configuration rather than a passing condition.
        ref e @ IngestError::NoExecutor { .. } => SubmitDenied::PolicyBlocked {
            reason: e.to_string(),
        },
        // The bridge's shadow identity tried to change a channel it does not
        // own. A retry sends the same signature; bounce it.
        ref e @ IngestError::NotChannelOwner { .. } => SubmitDenied::PolicyBlocked {
            reason: e.to_string(),
        },
        ref e @ IngestError::NotChannelMember { .. } => SubmitDenied::PolicyBlocked {
            reason: e.to_string(),
        },
        // Channel terms and roles: the same signed block is refused again on
        // retry, so the bridge bounces it.
        ref e @ (IngestError::NotSequencer { .. }
        | IngestError::SequencerRequired { .. }
        | IngestError::CarriedChannel { .. }
        | IngestError::MoveRefused { .. }
        | IngestError::KeyLinkRefused { .. }
        | IngestError::MlsKeyLinkUnsupported { .. }
        | IngestError::SequencerMoved { .. }
        | IngestError::RelayedOutsideShare { .. }
        | IngestError::GrantRefused { .. }
        | IngestError::InvalidTerms { .. }
        | IngestError::UnknownTier { .. }
        | IngestError::TierSuiteMismatch { .. }
        | IngestError::TierFixed { .. }
        | IngestError::TierUnsupported { .. }
        | IngestError::DmIsAPair { .. }
        | IngestError::MemberDeclined { .. }
        | IngestError::MissingRight { .. }
        | IngestError::RootOwnerRole { .. }
        | IngestError::UnknownRole { .. }
        | IngestError::SequencerOnly { .. }
        | IngestError::BadContractBlock { .. }
        | IngestError::InvalidSlug { .. }) => SubmitDenied::PolicyBlocked {
            reason: e.to_string(),
        },
        // Retrying sends the same bytes, which is what was refused.
        ref e @ IngestError::DuplicateBlock { .. } => SubmitDenied::PolicyBlocked {
            reason: e.to_string(),
        },
        // The channel is gone for good; the bridge should bounce.
        ref e @ IngestError::ChannelArchived { .. } => SubmitDenied::PolicyBlocked {
            reason: e.to_string(),
        },
        // The slug is taken; retrying cannot change that.
        ref e @ IngestError::ChannelExists { .. } => SubmitDenied::PolicyBlocked {
            reason: e.to_string(),
        },
        // The bridge stamped a time ahead of this server's clock; resending
        // the same block cannot fix that.
        ref e @ IngestError::ClockSkew { .. } => SubmitDenied::PolicyBlocked {
            reason: e.to_string(),
        },
        // Over its rate: a retry later can succeed.
        IngestError::NotAdmitted {
            refusal: jig_pipeline::ingest::AdmissionRefusal::RateLimited,
            ..
        } => SubmitDenied::RateLimited {
            retry_after_secs: 1,
        },
        // This server refuses the block's author; a retry changes nothing.
        ref e @ IngestError::NotAdmitted { .. } => SubmitDenied::PolicyBlocked {
            reason: e.to_string(),
        },
        // Bridges post plaintext; an encrypted channel will never take it, nor
        // will a restricted one (D25), and the same bytes will be refused the
        // same way again.
        ref e @ (IngestError::OwnerCannotLeave { .. }
        | IngestError::BadSeen { .. }
        | IngestError::RemoveEndsStale { .. }
        | IngestError::RemoveEndsRequired { .. }
        | IngestError::RemovePredatesMembership { .. }
        | IngestError::UnknownSuite { .. }
        | IngestError::SuiteMismatch { .. }
        | IngestError::RestrictedRequiresMls { .. }
        | IngestError::ChannelFrozen { .. }
        | IngestError::MlsRejected { .. }) => SubmitDenied::PolicyBlocked {
            reason: e.to_string(),
        },
        // Someone else committed first; rebuilding against the new epoch may
        // well succeed.
        IngestError::StaleEpoch { .. } => SubmitDenied::Unavailable,
        // PolicyBlocked: the block needs more fuel or stack than this server
        // allows, every time, so a bridge retrying it would retry forever.
        ref e @ IngestError::RenderFailed { cause, .. } if cause.is_too_expensive() => {
            SubmitDenied::PolicyBlocked {
                reason: e.to_string(),
            }
        }
        // Unavailable, not PolicyBlocked: a missed deadline or a host fault says
        // nothing against the block, so a retry may well succeed.
        IngestError::RenderFailed { .. } => SubmitDenied::Unavailable,
        IngestError::Persist(_) | IngestError::Other(_) => SubmitDenied::Unavailable,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use jig_bridge_core::{BridgeContext, DeliveredBlock, RouterMount};
    use jig_pipeline::{
        executor::BlockExecutor,
        fanout::Fanout,
        hlc::HlcClock,
        identity::TofuResolver,
        ingest::{IngestContext, IngestSource, ingest},
        persist::{SqliteStore, StoredChannel, StoredMembership},
    };
    use std::sync::Arc;
    use tokio::sync::Mutex;

    /// A block this server sequenced is handed with its receipt; a carried
    /// one (#454) with none, and marked as not sequenced here.
    #[test]
    fn a_carried_delivery_lists_no_receipt_and_says_so() {
        use jig_pipeline::fanout::BridgeDelivery;
        use jig_pipeline::persist::{StoredBlock, StoredReceipt};
        let block = StoredBlock {
            cid: "bafy-post".to_string(),
            channel_id: Some("bafy-channel".to_string()),
            block_kind: "text-render".to_string(),
            sender_did: "did:jig:zBob".to_string(),
            sender_sig: vec![0; 64],
            bundle_bytes: b"{}".to_vec(),
            is_synthetic: false,
            hlc_wall_ms: 0,
            hlc_logical: 0,
            hlc_origin: "did:jig:zBob".to_string(),
            posted_at: 0,
            origin_server: "wss://owner".to_string(),
            federated_from: None,
        };
        let receipt = StoredReceipt {
            cid: "bafy-receipt".to_string(),
            block_cid: "bafy-post".to_string(),
            server_id: "did:jig:zHere".to_string(),
            receipt_bytes: b"{}".to_vec(),
            render_hash: Some("h".to_string()),
            produced_at: 7,
        };
        let here = delivered_to_bridge(&BridgeDelivery {
            block: block.clone(),
            receipt: Some(receipt),
            sequenced_here: true,
        });
        assert!(here.sequenced_here);
        assert_eq!(here.receipts.len(), 1);
        assert_eq!(here.receipts[0].receipt_cid, "bafy-receipt");
        assert_eq!(here.delivery_cid, "bafy-post");

        let carried = delivered_to_bridge(&BridgeDelivery {
            block,
            receipt: None,
            sequenced_here: false,
        });
        assert!(!carried.sequenced_here);
        assert!(carried.receipts.is_empty(), "this server executed nothing");
        assert_eq!(carried.delivery_cid, "bafy-post");
    }

    struct TestBridge {
        name: &'static str,
        started: Arc<Mutex<bool>>,
    }

    impl TestBridge {
        fn new(name: &'static str) -> Self {
            Self {
                name,
                started: Arc::new(Mutex::new(false)),
            }
        }
        fn started_flag(&self) -> Arc<Mutex<bool>> {
            self.started.clone()
        }
    }

    #[async_trait]
    impl Bridge for TestBridge {
        fn name(&self) -> &'static str {
            self.name
        }
        async fn start(&mut self, _ctx: BridgeContext) -> Result<()> {
            *self.started.lock().await = true;
            Ok(())
        }
        async fn outbound(&self, _b: &DeliveredBlock) -> Result<()> {
            Ok(())
        }
        async fn shutdown(&mut self) -> Result<()> {
            Ok(())
        }
    }

    /// A bridge that, on `start()`, registers a managed (shadow) DID and counts
    /// every `outbound()` call. Used to prove the server-driven outbound path:
    /// ingest a block on a channel containing the shadow DID -> fanout routes
    /// it to the bridge sink -> the dispatch task calls `outbound()`.
    struct RecordingBridge {
        name: &'static str,
        shadow_did: String,
        outbound_hits: Arc<Mutex<u32>>,
    }

    #[async_trait]
    impl Bridge for RecordingBridge {
        fn name(&self) -> &'static str {
            self.name
        }
        async fn start(&mut self, ctx: BridgeContext) -> Result<()> {
            ctx.register_managed_did(self.shadow_did.clone());
            Ok(())
        }
        async fn outbound(&self, _b: &DeliveredBlock) -> Result<()> {
            *self.outbound_hits.lock().await += 1;
            Ok(())
        }
        async fn shutdown(&mut self) -> Result<()> {
            Ok(())
        }
    }

    /// Build the dependency bundle `register_and_start` now requires. Mirrors
    /// `AppState::for_test`'s `IngestContext` build (in-memory SQLite, TOFU
    /// resolver, generated server key, text-render allowed) and shares one
    /// `Arc<Fanout>` between the ingest context and the returned fanout so a
    /// block ingested through `ingest_ctx` reaches the registered bridge sink.
    fn test_deps() -> (
        Arc<SqliteStore>,
        Arc<IngestContext>,
        Arc<Fanout>,
        RouterMount,
    ) {
        let store = Arc::new(SqliteStore::open_in_memory().unwrap());
        let secret: [u8; 32] = rand::random();
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&secret);
        let server_did = jig_core::Did::from_ed25519_pubkey(signing_key.verifying_key().as_bytes());
        let identity = Arc::new(TofuResolver::new(store.clone()));
        let hlc_clock = Arc::new(HlcClock::new(server_did.clone()));
        let fanout = Arc::new(Fanout::new());
        let ingest_ctx = Arc::new(IngestContext {
            admission: Arc::new(jig_pipeline::ingest::AdmitEveryone),
            store: store.clone(),
            identity,
            hlc_clock,
            allowed_block_kinds: vec!["text-render".to_string()],
            server_did: server_did.clone(),
            server_key: signing_key,
            fanout: fanout.clone(),
            server_url: "ws://127.0.0.1:0".to_string(),
            naively_allow_unknown_handles_fallback: false,
            executor: Some(BlockExecutor::shared()),
            require_remove_ends: false,
        });
        (store, ingest_ctx, fanout, RouterMount::new())
    }

    #[tokio::test]
    async fn registry_default_config_denies_all() {
        let cfg = JigServerConfig::default();
        let reg = BridgeRegistry::new(&cfg);
        let bridge = TestBridge::new("email");
        let started_flag = bridge.started_flag();
        let (store, ingest_ctx, fanout, mount) = test_deps();

        let started = reg
            .register_and_start(Box::new(bridge), &cfg, store, ingest_ctx, fanout, mount)
            .await
            .unwrap();
        assert!(
            !started,
            "deny-by-default: TestBridge with no policy entry should not start"
        );
        assert!(!*started_flag.lock().await);
        assert!(reg.loaded_names().await.is_empty());
    }

    #[tokio::test]
    async fn registry_loads_allowlisted_enabled_bridge() {
        let toml = r##"
            [bridges]
            allow_list = ["email"]

            [bridges.per_bridge.email]
            enabled = true
        "##;
        let cfg: JigServerConfig = toml::from_str(toml).unwrap();
        let reg = BridgeRegistry::new(&cfg);
        let bridge = TestBridge::new("email");
        let started_flag = bridge.started_flag();
        let (store, ingest_ctx, fanout, mount) = test_deps();

        let started = reg
            .register_and_start(Box::new(bridge), &cfg, store, ingest_ctx, fanout, mount)
            .await
            .unwrap();
        assert!(started);
        assert!(*started_flag.lock().await);
        assert_eq!(reg.loaded_names().await, vec!["email".to_string()]);
    }

    #[tokio::test]
    async fn registry_skips_disabled_bridge() {
        let toml = r##"
            [bridges]
            allow_list = ["email"]

            [bridges.per_bridge.email]
            enabled = false
        "##;
        let cfg: JigServerConfig = toml::from_str(toml).unwrap();
        let reg = BridgeRegistry::new(&cfg);
        let bridge = TestBridge::new("email");
        let started_flag = bridge.started_flag();
        let (store, ingest_ctx, fanout, mount) = test_deps();

        let started = reg
            .register_and_start(Box::new(bridge), &cfg, store, ingest_ctx, fanout, mount)
            .await
            .unwrap();
        assert!(
            !started,
            "enabled=false acts as kill-switch even if allowlisted"
        );
        assert!(!*started_flag.lock().await);
    }

    #[tokio::test]
    async fn registry_deny_star_blocks_everything() {
        let toml = r##"
            [bridges]
            allow_list = ["email"]
            deny_list = ["*"]

            [bridges.per_bridge.email]
            enabled = true
        "##;
        let cfg: JigServerConfig = toml::from_str(toml).unwrap();
        let reg = BridgeRegistry::new(&cfg);
        let bridge = TestBridge::new("email");
        let (store, ingest_ctx, fanout, mount) = test_deps();

        let started = reg
            .register_and_start(Box::new(bridge), &cfg, store, ingest_ctx, fanout, mount)
            .await
            .unwrap();
        assert!(
            !started,
            "deny_list = [\"*\"] blocks even allowlisted+enabled bridges"
        );
    }

    #[tokio::test]
    async fn permitted_names_lists_policy_permitted_bridges() {
        let toml = r##"
            [bridges]
            allow_list = ["email", "slack"]

            [bridges.per_bridge.email]
            enabled = true

            [bridges.per_bridge.slack]
            enabled = false
        "##;
        let cfg: JigServerConfig = toml::from_str(toml).unwrap();
        let reg = BridgeRegistry::new(&cfg);
        // permitted_names lists what POLICY allows (= email; slack is disabled)
        // Order is by BTreeMap iteration (sorted).
        let names = reg.permitted_names();
        assert_eq!(names, &["email".to_string()]);
    }

    #[tokio::test]
    async fn registered_managed_did_receives_outbound_on_matching_block() {
        use jig_client::{Identity, blocks::build_text_render};
        use jig_core::{BlockBundle, HlcTimestamp};
        use tempfile::tempdir;

        let toml = r##"
            [bridges]
            allow_list = ["email"]

            [bridges.per_bridge.email]
            enabled = true
        "##;
        let cfg: JigServerConfig = toml::from_str(toml).unwrap();
        let (store, ingest_ctx, fanout, mount) = test_deps();

        // A recording bridge that registers a shadow DID in start().
        let shadow_did = "did:jig:zShadowAlice".to_string();
        let outbound_hits = Arc::new(Mutex::new(0u32));
        let bridge = RecordingBridge {
            name: "email",
            shadow_did: shadow_did.clone(),
            outbound_hits: outbound_hits.clone(),
        };

        let reg = BridgeRegistry::new(&cfg);
        let started = reg
            .register_and_start(
                Box::new(bridge),
                &cfg,
                store.clone(),
                ingest_ctx.clone(),
                fanout.clone(),
                mount,
            )
            .await
            .unwrap();
        assert!(started);

        // Channel "#dm/x" has the shadow DID as a member. Channels are keyed by
        // their channel-create CID (not the slug), and memberships reference that
        // CID — so we create the channel row with a CID-shaped id distinct from
        // the slug, and key the membership on that id. Ingest resolves the
        // block's slug -> channel CID via get_channel_by_slug before listing
        // members (see jig-pipeline ingest bridge-sink dispatch).
        store
            .upsert_channel(&StoredChannel {
                id: jig_pipeline::ingest_record::label_cid("dm x"),
                slug: "#dm/x".to_string(),
                // Bridges carry plaintext, which only an open channel takes (D25).
                visibility: "open".to_string(),
                created_at: 0,
                owner_did: shadow_did.clone(),
                suite: "none".to_string(),
                sequencer_did: String::new(),
                co_owners: Vec::new(),
                tiering: jig_pipeline::persist::ChannelTiering::current("open", "none"),
            })
            .unwrap();
        store
            .upsert_membership(&StoredMembership {
                channel_id: jig_pipeline::ingest_record::label_cid("dm x"),
                member_did: shadow_did.clone(),
                role: "member".to_string(),
                joined_at: 0,
                source_block_cid: "seed".to_string(),
            })
            .unwrap();

        // Bob (NOT the shadow DID) posts a text-render block to "#dm/x". He
        // is the channel's other member, exactly as the bridge would have
        // enrolled him; delivery to the shadow DID follows membership.
        let dir = tempdir().unwrap();
        let bob = Identity::generate_for_tests(&dir.keep());
        store
            .upsert_membership(&StoredMembership {
                channel_id: jig_pipeline::ingest_record::label_cid("dm x"),
                member_did: bob.did_string(),
                role: "member".to_string(),
                joined_at: 0,
                source_block_cid: "seed".to_string(),
            })
            .unwrap();
        let hlc = HlcTimestamp {
            wall_ms: 1_747_680_000_000,
            logical: 0,
            server_did: bob.did().clone(),
        };
        let block = build_text_render(&bob, "#dm/x", "hello shadow", hlc);
        let bundle = BlockBundle {
            manifest_bytes: &block.manifest_bytes,
            code_bytes: &block.code_bytes,
            resources: vec![],
        };
        ingest(
            &ingest_ctx,
            bundle,
            block.sender_sig.clone(),
            IngestSource::LocalClient {
                conn_id: 1,
                tiers: true,
            },
        )
        .await
        .unwrap();

        // Give the dispatch task time to deliver the fanout item to outbound().
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert_eq!(
            *outbound_hits.lock().await,
            1,
            "managed DID member should trigger exactly one outbound"
        );
    }

    /// A bridge is told to give up on a block too expensive to render, and to
    /// retry one that missed its deadline or hit a host fault.
    #[test]
    fn a_render_failure_is_permanent_only_when_the_block_is_too_expensive() {
        use jig_pipeline::ingest::{IngestError, RenderCause};
        let denied = |cause| {
            map_ingest_err(IngestError::RenderFailed {
                kind: "text-render".to_string(),
                cause,
                detail: "the render is incomplete".to_string(),
            })
        };
        for cause in [RenderCause::FuelExhausted, RenderCause::StackExhausted] {
            assert!(
                matches!(
                    denied(cause),
                    jig_bridge_core::SubmitDenied::PolicyBlocked { .. }
                ),
                "{cause:?}"
            );
        }
        for cause in [RenderCause::DeadlineExceeded, RenderCause::HostFault] {
            assert!(
                matches!(denied(cause), jig_bridge_core::SubmitDenied::Unavailable),
                "{cause:?}"
            );
        }
    }

    #[tokio::test]
    async fn submit_via_ingest_rejects_malformed_payload() {
        let (_s, ingest_ctx, _f, _m) = test_deps();
        let err = submit_via_ingest(ingest_ctx, b"not a tuple".to_vec())
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            jig_bridge_core::SubmitDenied::PolicyBlocked { .. }
        ));
    }

    #[tokio::test]
    async fn boot_starts_and_mounts_email_bridge_when_permitted() {
        use tower::ServiceExt;

        // Config that permits the email bridge with a minimal valid config.
        let toml = r##"
            [bridges]
            allow_list = ["email"]

            [bridges.per_bridge.email]
            enabled = true

            [bridges.per_bridge.email.config]
            bridge_secret = "s3cr3t"
            bridge_domain = "jig.onl"
            resend_api_key = "rk_test"
            resend_webhook_secret = "whsec_test"
        "##;
        let cfg: JigServerConfig = toml::from_str(toml).expect("parse config");
        let state = std::sync::Arc::new(
            crate::v0_0_2::AppState::for_test_with_config(cfg).expect("build state"),
        );

        start_configured_bridges(&state).await.unwrap();

        // The bridge actually started.
        assert!(
            state
                .bridges
                .loaded_names()
                .await
                .contains(&"email".to_string()),
            "email bridge should be in loaded_names after boot"
        );

        // Its inbound route is mounted: build the router (drains the mount) and
        // POST to /_bridge/email/inbound — expect NOT 404 (route exists). With no
        // svix signature headers the ResendProvider verify fails -> some non-404 status.
        let router = crate::v0_0_2_ws::build_v0_0_2_router(state.clone());
        let req = axum::http::Request::builder()
            .method("POST")
            .uri("/_bridge/email/inbound")
            .body(axum::body::Body::empty())
            .unwrap();
        let resp = router.oneshot(req).await.unwrap();
        assert_ne!(
            resp.status(),
            axum::http::StatusCode::NOT_FOUND,
            "inbound route should be mounted (got {})",
            resp.status()
        );
    }
}
