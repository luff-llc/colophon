//! What a command can end in, and the exit code each maps to (docs/agent-access.md §5).
use colophon_core::v05::readers::LeftBehind;
use colophon_core::v05::write::format_date;
use serde_json::{json, Value};

/// Success.
pub const EXIT_OK: i32 = 0;
/// A usage mistake or a local failure (a file that cannot be read, a damaged member directory).
pub const EXIT_LOCAL: i32 = 1;
/// The core or the home refused, with a reason code.
pub const EXIT_REFUSED: i32 = 2;
/// Not joined, awaiting approval, expired or revoked: ask the person.
pub const EXIT_NOT_JOINED: i32 = 3;
/// The home could not be reached, or asked us to wait: retry later.
pub const EXIT_TRANSPORT: i32 = 4;

/// Reasons that mean this member cannot act until a person does something.
const STANDING_REASONS: &[&str] = &[
    "expired",
    "revoked",
    "ended",
    "awaitingApproval",
    "notJoined",
];

/// A command's failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliError {
    /// A sync could not yet verify the authority named by the home.
    HeadAhead,
    /// The command line is wrong.
    Usage(String),
    /// Something on this machine failed.
    Local(String),
    /// A refusal with its reason code (the core's or the home's §1 code).
    Refused {
        /// The reason code.
        reason: String,
        /// A sentence for a person.
        detail: String,
    },
    /// This member cannot act: `notJoined`, `awaitingApproval`, `expired` or `revoked`.
    Standing {
        /// The reason code.
        reason: String,
        /// A sentence for a person.
        detail: String,
    },
    /// The change is signed here and waits for another owner of the library to sign it too.
    NeedsOwner {
        /// What to do, in words, with the line in it.
        detail: String,
        /// The line the other owner signs.
        line: String,
        /// Who may complete it, by label.
        owners: Vec<String>,
    },
    /// The change would leave these members behind, and nobody said to go ahead.
    LeavesBehind {
        /// The list in words, and how to go ahead.
        detail: String,
        /// Who, as data.
        left: Vec<LeftBehind>,
    },
    /// This version can't read what a newer one wrote to the library. Never a home that was
    /// merely not reached.
    CannotFollow {
        /// `newerFormat` when the change itself says so, else `cannotFollow`.
        reason: &'static str,
        /// Since when, how old this computer's copy is, and how to update.
        detail: String,
        /// Since when, in milliseconds.
        since: Option<i64>,
        /// The last catch-up that completed, in milliseconds.
        as_of: Option<i64>,
    },
    /// The home was not reached, or rate-limited us.
    Transport {
        /// A sentence for a person.
        detail: String,
        /// Seconds the home asked us to wait, when it said.
        retry_after: Option<u64>,
    },
}

pub(crate) fn usage(s: impl Into<String>) -> CliError {
    CliError::Usage(s.into())
}

impl CliError {
    pub(crate) fn with_detail(mut self, describe: impl FnOnce(&str) -> String) -> Self {
        let detail = match &mut self {
            Self::HeadAhead => return Self::refused(self.reason(), &describe(self.detail())),
            Self::Usage(detail)
            | Self::Local(detail)
            | Self::Refused { detail, .. }
            | Self::Standing { detail, .. }
            | Self::NeedsOwner { detail, .. }
            | Self::LeavesBehind { detail, .. }
            | Self::CannotFollow { detail, .. }
            | Self::Transport { detail, .. } => detail,
        };
        *detail = describe(detail);
        self
    }

    /// A refusal, sorted into a standing problem when the reason is one.
    pub fn refused(reason: &str, detail: &str) -> Self {
        if STANDING_REASONS.contains(&reason) {
            Self::Standing {
                reason: reason.into(),
                detail: detail.into(),
            }
        } else {
            Self::Refused {
                reason: reason.into(),
                detail: detail.into(),
            }
        }
    }
    /// A standing problem.
    pub fn standing(reason: &str, detail: &str) -> Self {
        Self::Standing {
            reason: reason.into(),
            detail: detail.into(),
        }
    }
    /// A local failure.
    pub fn local(detail: impl Into<String>) -> Self {
        Self::Local(detail.into())
    }
    /// A transport failure.
    pub fn transport(detail: impl Into<String>) -> Self {
        Self::Transport {
            detail: detail.into(),
            retry_after: None,
        }
    }
    /// The home asked this computer to wait `secs`: `why`, then when to try again.
    pub fn wait(why: &str, now_ms: i64, secs: u64) -> Self {
        Self::Transport {
            detail: format!("{why} {}", crate::words::try_after(now_ms, secs)),
            retry_after: Some(secs),
        }
    }
    /// The process exit code.
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::Usage(_) | Self::Local(_) => EXIT_LOCAL,
            Self::Refused { .. } | Self::HeadAhead | Self::LeavesBehind { .. } | Self::CannotFollow { .. } => {
                EXIT_REFUSED
            }
            Self::Standing { .. } | Self::NeedsOwner { .. } => EXIT_NOT_JOINED,
            Self::Transport { .. } => EXIT_TRANSPORT,
        }
    }
    /// The reason code a script reads.
    pub fn reason(&self) -> &str {
        match self {
            Self::Usage(_) => "usage",
            Self::HeadAhead => "unavailable",
            Self::Local(_) => "local",
            Self::Refused { reason, .. } | Self::Standing { reason, .. } => reason,
            Self::NeedsOwner { .. } => "needsOwner",
            Self::LeavesBehind { .. } => "leavesBehind",
            Self::CannotFollow { reason, .. } => reason,
            Self::Transport { retry_after, .. } => {
                if retry_after.is_some() {
                    "rateLimited"
                } else {
                    "transport"
                }
            }
        }
    }
    /// The sentence for a person.
    pub fn detail(&self) -> &str {
        match self {
            Self::Usage(d) | Self::Local(d) => d,
            Self::HeadAhead => {
                "The library's home has changes this computer can't check yet. Sync again in a moment, and update this app if that doesn't help."
            }
            Self::Refused { detail, .. }
            | Self::Standing { detail, .. }
            | Self::NeedsOwner { detail, .. }
            | Self::LeavesBehind { detail, .. }
            | Self::CannotFollow { detail, .. }
            | Self::Transport { detail, .. } => detail,
        }
    }
    /// The JSON object printed for this failure.
    pub fn to_json(&self) -> Value {
        let mut v = json!({"ok": false, "reason": self.reason(), "detail": self.detail()});
        if let Self::Transport {
            retry_after: Some(s),
            ..
        } = self
        {
            v["retryAfter"] = json!(s);
        }
        if let Self::NeedsOwner { line, owners, .. } = self {
            v["cosign"] = json!(line);
            v["owners"] = json!(owners);
        }
        if let Self::LeavesBehind { left, .. } = self {
            v["leavesBehind"] = crate::behind::rows(left);
        }
        if let Self::CannotFollow { since, as_of, .. } = self {
            v["since"] = json!(since.map(format_date));
            v["asOf"] = json!(as_of.map(format_date));
        }
        v
    }
}

impl std::fmt::Display for CliError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.reason(), self.detail())
    }
}
impl std::error::Error for CliError {}

impl From<colophon_core::v05::Failure> for CliError {
    fn from(f: colophon_core::v05::Failure) -> Self {
        use colophon_core::v05::Failure;
        match &f {
            Failure::Refused(_) => {
                let code = f.code().replace("refused:", "");
                // A core refusal's detail is often its code alone: say it in words.
                let detail = match crate::words::reason(&code) {
                    Some(words) if !f.detail().contains(' ') => words,
                    _ => f.detail(),
                };
                Self::refused(&code, detail)
            }
            Failure::Rule(why) => Self::refused("rule", &format!("The change breaks a rule of this kind of record ({why}).")),
            Failure::Unavailable(why) if ["notReadByAll: ", "noHomeToSay: ", "noListYet: "].iter().any(|code| why.starts_with(code)) => {
                let (code, words) = why.split_once(": ").unwrap_or((why, why));
                Self::refused(code, crate::words::reason(code).unwrap_or(words))
            }
            _ => Self::Refused {
                reason: f.code(),
                detail: f.detail().to_string(),
            },
        }
    }
}

impl From<std::io::Error> for CliError {
    fn from(e: std::io::Error) -> Self {
        Self::Local(e.to_string())
    }
}

/// Result of a command.
pub type CliResult<T> = Result<T, CliError>;

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn exit_codes_tell_ask_the_person_from_retry() {
        assert_eq!(CliError::Usage("x".into()).exit_code(), 1);
        assert_eq!(CliError::local("x").exit_code(), 1);
        assert_eq!(CliError::refused("outOfScope", "").exit_code(), 2);
        assert_eq!(CliError::refused("budgetSpent", "").exit_code(), 2);
        assert_eq!(CliError::refused("invalidPayload", "").exit_code(), 2);
        assert_eq!(CliError::refused("conflict", "").exit_code(), 2);
        assert_eq!(CliError::refused("expired", "").exit_code(), 3);
        assert_eq!(CliError::refused("revoked", "").exit_code(), 3);
        assert_eq!(CliError::standing("awaitingApproval", "").exit_code(), 3);
        assert_eq!(CliError::standing("notJoined", "").exit_code(), 3);
        assert_eq!(CliError::transport("down").exit_code(), 4);
        // Refused at the finish or at the start, it is the same reason.
        let older = CliError::from(colophon_core::v05::Failure::Unavailable(colophon_core::v05::readers::NOT_READ_BY_ALL.into()));
        assert_eq!((older.reason(), older.exit_code()), ("notReadByAll", 2));
        let limited = CliError::Transport {
            detail: "slow down".into(),
            retry_after: Some(30),
        };
        assert_eq!(limited.exit_code(), 4);
        assert_eq!(limited.to_json()["reason"], "rateLimited");
        assert_eq!(limited.to_json()["retryAfter"], 30);
    }

    #[test]
    fn a_core_refusal_keeps_its_code() {
        use colophon_core::v05::{Failure, Reason};
        let e: CliError = Failure::Refused(Reason::Revoked).into();
        assert_eq!(e.reason(), "revoked");
        assert_eq!(e.exit_code(), 3);
        let e: CliError = Failure::Refused(Reason::OutOfScope).into();
        assert_eq!(e.reason(), "outOfScope");
        assert_eq!(e.exit_code(), 2);
    }
}
