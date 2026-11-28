use std::error::Error as StdError;
use std::io;
use thiserror::Error;

/// Type-erased boxed error returned by pluggable protocols, transports, and inbounds.
pub type BoxError = Box<dyn StdError + Send + Sync + 'static>;

/// Result alias for `rose-runtime` operations.
pub type Result<T> = std::result::Result<T, Error>;

/// Errors produced by `rose-runtime` assembly, registry, routing, and lifecycle operations.
#[derive(Debug, Error)]
pub enum Error {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    #[error("core error: {0}")]
    Core(#[from] rose_core::Error),

    #[error("invalid configuration: {0}")]
    InvalidConfig(String),

    #[error("plugin not found ({kind}): {name}")]
    PluginNotFound { kind: &'static str, name: String },

    #[error("duplicate plugin ({kind}): {name}")]
    DuplicatePlugin { kind: &'static str, name: String },

    #[error("duplicate inbound tag: {0}")]
    DuplicateInbound(String),

    #[error("inbound not found: {0}")]
    InboundNotFound(String),

    #[error("listener or socket already consumed by an earlier start")]
    ListenerConsumed,

    #[error("protocol '{protocol}' error: {source}")]
    Protocol {
        protocol: &'static str,
        #[source]
        source: BoxError,
    },

    #[error("upgrade '{upgrade}' error: {source}")]
    Upgrade {
        upgrade: &'static str,
        #[source]
        source: BoxError,
    },

    #[error("transport '{transport}' error: {source}")]
    Transport {
        transport: &'static str,
        #[source]
        source: BoxError,
    },

    #[error("inbound '{tag}' error: {source}")]
    Inbound {
        tag: String,
        #[source]
        source: BoxError,
    },
}

impl Error {
    pub fn protocol<E>(protocol: &'static str, err: E) -> Self
    where
        E: StdError + Send + Sync + 'static,
    {
        Self::Protocol {
            protocol,
            source: Box::new(err),
        }
    }

    pub fn upgrade<E>(upgrade: &'static str, err: E) -> Self
    where
        E: StdError + Send + Sync + 'static,
    {
        Self::Upgrade {
            upgrade,
            source: Box::new(err),
        }
    }

    pub fn transport<E>(transport: &'static str, err: E) -> Self
    where
        E: StdError + Send + Sync + 'static,
    {
        Self::Transport {
            transport,
            source: Box::new(err),
        }
    }

    pub fn inbound<E>(tag: impl Into<String>, err: E) -> Self
    where
        E: StdError + Send + Sync + 'static,
    {
        Self::Inbound {
            tag: tag.into(),
            source: Box::new(err),
        }
    }
}
