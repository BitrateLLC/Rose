//! Remote upgrades requested by the control plane.
//!
//! The agent never replaces its own binary: an upgrade restarts the agent, and the agent
//! usually runs without the rights to do it. It hands the request to an [`Upgrader`] and
//! later reports the [`UpgradeOutcome`] the upgrader left behind, which is often after the
//! restart, from the new process.

/// Hands upgrade requests to whatever performs them on this host.
///
/// Both methods may block briefly (a small file, a service status query).
pub trait Upgrader: Send + Sync + 'static {
    /// Asks for an upgrade to release `version`. `Err` means nothing was started; its text
    /// is shown to the panel's administrator.
    fn request(&self, id: &str, version: &str) -> Result<(), String>;

    /// The outcome of the last finished upgrade, if there was one.
    fn outcome(&self) -> Option<UpgradeOutcome>;
}

/// How a requested upgrade ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpgradeOutcome {
    /// The id from the panel's `upgrade` message.
    pub id: String,
    /// Why it failed; `None` if the release is installed and running.
    pub error: Option<String>,
}

/// The states of an upgrade that the agent reports in `upgrade_status`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UpgradeStatus {
    /// Handed to the upgrader; the outcome follows.
    Accepted,
    /// Not started, with the reason. The host is unchanged.
    Refused(String),
    /// Started but failed, with the reason. The previous release keeps running.
    Failed(String),
    /// The requested release is installed and running.
    Done,
}

impl UpgradeStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Accepted => "accepted",
            Self::Refused(_) => "refused",
            Self::Failed(_) => "failed",
            Self::Done => "done",
        }
    }

    pub fn error(&self) -> Option<&str> {
        match self {
            Self::Refused(e) | Self::Failed(e) => Some(e),
            Self::Accepted | Self::Done => None,
        }
    }
}
