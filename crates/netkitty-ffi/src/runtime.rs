use std::future::Future;
use std::sync::LazyLock;

use tokio::runtime::{Builder, Runtime};

use crate::CoreError;

static RUNTIME: LazyLock<Runtime> = LazyLock::new(|| {
    Builder::new_multi_thread()
        .enable_all()
        .thread_name("netkitty-core")
        .build()
        .expect("the tokio runtime starts")
});

/// Runs a future on the shared runtime, so that sockets and background tasks outlive the
/// host language's executor.
pub(crate) async fn on_runtime<T: Send + 'static>(
    future: impl Future<Output = Result<T, CoreError>> + Send + 'static,
) -> Result<T, CoreError> {
    match RUNTIME.spawn(future).await {
        Ok(result) => result,
        Err(_) => Err(CoreError::Internal {
            reason: "a core task panicked".to_owned(),
        }),
    }
}

pub(crate) fn spawn(future: impl Future<Output = ()> + Send + 'static) {
    RUNTIME.spawn(future);
}
