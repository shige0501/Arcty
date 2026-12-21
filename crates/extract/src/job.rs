//! Extraction job lifecycle and cancellation synchronization.
//!
//! A job has no access to output bytes or file handles. It only records the
//! bounded write count and decides whether verification has completed and
//! whether a result may become visible. Commit and cancellation share one
//! mutex, so concurrent callers observe exactly one winner.

use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

/// Observable phase of an extraction job.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JobPhase {
    Writing,
    Ready,
    Done,
    Cancelled,
    Failed,
}

impl JobPhase {
    pub const fn is_active(self) -> bool {
        matches!(self, Self::Writing | Self::Ready)
    }
}

/// Result of requesting cancellation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CancelOutcome {
    /// The request moved an active job to `Cancelled`.
    Cancelled,
    /// The job was already cancelled; the request is idempotent.
    AlreadyCancelled,
    /// The result was committed first and remains valid and visible.
    TooLate,
}

/// Rejected job transition. No failing operation mutates job state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JobError {
    InvalidTransition {
        phase: JobPhase,
        action: &'static str,
    },
    LimitExceeded {
        written: u64,
        requested: u64,
        limit: u64,
    },
    Incomplete {
        written: u64,
        expected: u64,
    },
    NotReady {
        phase: JobPhase,
    },
    Cancelled,
    Failed,
    AlreadyDone,
}

impl fmt::Display for JobError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidTransition { phase, action } => {
                write!(f, "cannot {action} while job is {phase:?}")
            }
            Self::LimitExceeded {
                written,
                requested,
                limit,
            } => write!(
                f,
                "write of {requested} bytes after {written} would exceed job limit {limit}"
            ),
            Self::Incomplete { written, expected } => {
                write!(
                    f,
                    "verification requires {expected} bytes but only {written} were written"
                )
            }
            Self::NotReady { phase } => write!(f, "job is not ready to commit ({phase:?})"),
            Self::Cancelled => f.write_str("job was cancelled"),
            Self::Failed => f.write_str("job failed"),
            Self::AlreadyDone => f.write_str("job was already committed"),
        }
    }
}

impl std::error::Error for JobError {}

#[derive(Debug)]
struct JobInner {
    phase: JobPhase,
    written: u64,
    expected: u64,
    limit: u64,
    checked: bool,
    visible: bool,
}

/// Thread-safe, cloneable handle to one extraction job's lifecycle.
#[derive(Clone)]
pub struct Job {
    inner: Arc<Mutex<JobInner>>,
}

impl fmt::Debug for Job {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let inner = self.lock();
        f.debug_struct("Job")
            .field("phase", &inner.phase)
            .field("written", &inner.written)
            .field("expected", &inner.expected)
            .field("limit", &inner.limit)
            .field("checked", &inner.checked)
            .field("visible", &inner.visible)
            .finish()
    }
}

impl Job {
    /// Create a job in `Writing` with `expected` required output bytes and an
    /// absolute write budget of `limit` bytes.
    pub fn new(expected: u64, limit: u64) -> Self {
        Self {
            inner: Arc::new(Mutex::new(JobInner {
                phase: JobPhase::Writing,
                written: 0,
                expected,
                limit,
                checked: false,
                visible: false,
            })),
        }
    }

    fn lock(&self) -> MutexGuard<'_, JobInner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn phase(&self) -> JobPhase {
        self.lock().phase
    }

    pub fn written(&self) -> u64 {
        self.lock().written
    }

    pub fn expected(&self) -> u64 {
        self.lock().expected
    }

    pub fn limit(&self) -> u64 {
        self.lock().limit
    }

    pub fn is_visible(&self) -> bool {
        self.lock().visible
    }

    pub fn is_checked(&self) -> bool {
        self.lock().checked
    }

    /// Account for bytes accepted by the output adapter. The limit check uses
    /// checked arithmetic and happens before `written` changes.
    pub fn record_written(&self, bytes: u64) -> Result<u64, JobError> {
        let mut inner = self.lock();
        if inner.phase != JobPhase::Writing {
            return Err(JobError::InvalidTransition {
                phase: inner.phase,
                action: "record_written",
            });
        }
        let effective_limit = inner.expected.min(inner.limit);
        let Some(next) = inner.written.checked_add(bytes) else {
            return Err(JobError::LimitExceeded {
                written: inner.written,
                requested: bytes,
                limit: effective_limit,
            });
        };
        if next > effective_limit {
            return Err(JobError::LimitExceeded {
                written: inner.written,
                requested: bytes,
                limit: effective_limit,
            });
        }
        inner.written = next;
        Ok(next)
    }

    /// Move `Writing -> Ready` only after every expected byte has been written
    /// and the caller has checked sizes and integrity.
    pub fn finish_verification(&self) -> Result<(), JobError> {
        let mut inner = self.lock();
        if inner.phase != JobPhase::Writing {
            return Err(JobError::InvalidTransition {
                phase: inner.phase,
                action: "finish_verification",
            });
        }
        if inner.written != inner.expected {
            return Err(JobError::Incomplete {
                written: inner.written,
                expected: inner.expected,
            });
        }
        inner.checked = true;
        inner.phase = JobPhase::Ready;
        Ok(())
    }

    /// Move `Ready -> Done` and make the completed result visible. This is the
    /// only operation that sets `visible = true`.
    pub fn commit(&self) -> Result<(), JobError> {
        let mut inner = self.lock();
        match inner.phase {
            JobPhase::Ready if inner.checked => {
                inner.visible = true;
                inner.phase = JobPhase::Done;
                Ok(())
            }
            JobPhase::Ready => Err(JobError::InvalidTransition {
                phase: inner.phase,
                action: "commit",
            }),
            JobPhase::Writing => Err(JobError::NotReady { phase: inner.phase }),
            JobPhase::Cancelled => Err(JobError::Cancelled),
            JobPhase::Failed => Err(JobError::Failed),
            JobPhase::Done => Err(JobError::AlreadyDone),
        }
    }

    /// Accept cancellation for an active job. A committed result is never
    /// revoked: the caller receives `TooLate` and `Done` remains visible.
    pub fn cancel(&self) -> Result<CancelOutcome, JobError> {
        let mut inner = self.lock();
        match inner.phase {
            JobPhase::Writing | JobPhase::Ready => {
                inner.phase = JobPhase::Cancelled;
                inner.visible = false;
                Ok(CancelOutcome::Cancelled)
            }
            JobPhase::Cancelled => Ok(CancelOutcome::AlreadyCancelled),
            JobPhase::Done => Ok(CancelOutcome::TooLate),
            JobPhase::Failed => Err(JobError::InvalidTransition {
                phase: inner.phase,
                action: "cancel",
            }),
        }
    }

    /// Move an active job to `Failed`, discarding visibility.
    pub fn fail(&self) -> Result<(), JobError> {
        let mut inner = self.lock();
        if inner.phase.is_active() {
            inner.phase = JobPhase::Failed;
            inner.visible = false;
            Ok(())
        } else {
            Err(JobError::InvalidTransition {
                phase: inner.phase,
                action: "fail",
            })
        }
    }
}

/// Cooperative cancellation flag checked at read/write boundaries.
#[derive(Debug, Clone, Default)]
pub struct CancelToken {
    flag: Arc<AtomicBool>,
}

impl CancelToken {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cancel(&self) {
        self.flag.store(true, Ordering::SeqCst);
    }

    pub fn is_cancelled(&self) -> bool {
        self.flag.load(Ordering::SeqCst)
    }
}

/// Shared control surface for one extraction run.
///
/// Clone it and call [`ExtractionControl::cancel`] from another thread. The
/// job's mutex linearizes cancellation against commit; the token is set only
/// when cancellation is actually accepted.
#[derive(Debug, Clone)]
pub struct ExtractionControl {
    pub(crate) job: Job,
    pub(crate) token: CancelToken,
}

impl ExtractionControl {
    pub fn new(expected: u64, limit: u64) -> Self {
        Self {
            job: Job::new(expected, limit),
            token: CancelToken::new(),
        }
    }

    /// Create control state whose required output and budget match a plan.
    pub fn for_plan(plan: &crate::plan::ExtractionPlan) -> Self {
        Self::new(plan.total_output(), plan.limits().max_total_output)
    }

    pub fn job(&self) -> &Job {
        &self.job
    }

    pub fn cancel_token(&self) -> CancelToken {
        self.token.clone()
    }

    /// Request cancellation. A `TooLate` result leaves the token untouched so
    /// a committed result stays usable.
    pub fn cancel(&self) -> Result<CancelOutcome, JobError> {
        let outcome = self.job.cancel()?;
        if matches!(
            outcome,
            CancelOutcome::Cancelled | CancelOutcome::AlreadyCancelled
        ) {
            self.token.cancel();
        }
        Ok(outcome)
    }

    pub fn is_cancelled(&self) -> bool {
        self.token.is_cancelled() || self.job.phase() == JobPhase::Cancelled
    }
}
