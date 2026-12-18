//! Local mTLS proxy for CI jobs that talk to edge.

pub mod cli;
pub mod daemon;
pub mod error;
pub mod net;
pub mod system;
pub mod tls;

pub use daemon::state;
pub use net::{http_client, oidc, proxy};
pub use system::{hosts, trust};
pub use tls::{edge_client, x509};
