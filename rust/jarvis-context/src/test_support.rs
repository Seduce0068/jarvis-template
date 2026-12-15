//! Test-only helpers shared by the unit tests of the lib and bin targets.
//!
//! `tracing` caches each callsite's interest process-wide. A callsite that is
//! first hit on a test thread without a subscriber can latch to `never`, so a
//! later test that installs a capturing subscriber with `with_default`
//! silently loses the event and its assertions fail depending on test
//! scheduling (the two tests race on the shared cache). Keeping one permissive
//! subscriber installed for the whole test binary keeps every callsite
//! enabled; `with_default` still overrides it per test for capture.

/// Run `f` with `subscriber` as the thread-local default.
///
/// Install the process-wide permissive subscriber first so the callsite
/// interest cache can never be latched to `never` by a concurrent test.
pub(crate) fn with_default<F, R>(
    subscriber: impl tracing::Subscriber + Send + Sync + 'static,
    f: F,
) -> R
where
    F: FnOnce() -> R,
{
    install_permissive_global_subscriber();
    tracing::subscriber::with_default(subscriber, f)
}

fn install_permissive_global_subscriber() {
    static ONCE: std::sync::OnceLock<()> = std::sync::OnceLock::new();
    ONCE.get_or_init(|| {
        // `registry()` has no layers, so it writes nothing, but it enables
        // every callsite. A failure means another test already installed a
        // global default, which serves the same purpose.
        let _ = tracing::subscriber::set_global_default(tracing_subscriber::registry());
    });
}
