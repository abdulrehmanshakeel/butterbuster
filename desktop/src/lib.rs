//! `butterbuster-desktop`: zero-bloat Windows desktop browser shell backed by `butterbuster-core`.

pub mod job;
pub mod lifecycle;
pub mod profile;
pub mod runtime;

pub use job::JobGuard;
pub use lifecycle::{DesktopConfig, DesktopError, DesktopSession};
pub use profile::{ui_bundle_size_bytes, EphemeralProfile};
pub use runtime::{launch_runtime, locate_runtime_binary};
