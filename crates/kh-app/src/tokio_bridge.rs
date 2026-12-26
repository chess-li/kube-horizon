//! Minimal bounded Tokio runtime bridge (`worker_threads = 2`) for executing async
//! `kh-kube`, `kh-helm`, and `kh-terminal` work without inflating thread-stack RSS.

use std::future::Future;

use tokio::runtime::{Builder, Handle, Runtime};
use tokio::task::JoinHandle;

/// Shared Tokio runtime sized conservatively (`2` worker threads) for the `< 500 MB` RSS budget.
pub struct TokioBridge {
    runtime: Runtime,
}

impl TokioBridge {
    pub fn new() -> Result<Self, std::io::Error> {
        let runtime = Builder::new_multi_thread()
            .worker_threads(2)
            .max_blocking_threads(8)
            .thread_name("kh-tokio")
            .enable_all()
            .build()?;
        Ok(Self { runtime })
    }

    pub fn handle(&self) -> &Handle {
        self.runtime.handle()
    }

    pub fn spawn<F>(&self, fut: F) -> JoinHandle<F::Output>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        self.runtime.spawn(fut)
    }

    pub fn block_on<F: Future>(&self, fut: F) -> F::Output {
        self.runtime.block_on(fut)
    }
}
