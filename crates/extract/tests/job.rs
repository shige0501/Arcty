use std::sync::{Arc, Barrier};
use std::thread;

use arcty_extract::{CancelOutcome, CancelToken, ExtractionControl, Job, JobError, JobPhase};

#[test]
fn job_becomes_visible_only_after_budgeted_writes_verification_and_commit() {
    let job = Job::new(5, 10);
    assert_eq!(job.phase(), JobPhase::Writing);
    assert!(!job.is_visible());
    assert_eq!(job.written(), 0);

    assert_eq!(job.record_written(2), Ok(2));
    assert_eq!(
        job.finish_verification(),
        Err(JobError::Incomplete {
            written: 2,
            expected: 5
        })
    );
    assert_eq!(job.phase(), JobPhase::Writing);
    assert!(!job.is_visible());

    assert_eq!(job.record_written(3), Ok(5));
    assert_eq!(
        job.commit(),
        Err(JobError::NotReady {
            phase: JobPhase::Writing
        })
    );
    assert!(!job.is_visible());

    assert_eq!(job.finish_verification(), Ok(()));
    assert_eq!(job.phase(), JobPhase::Ready);
    assert!(!job.is_visible());

    assert_eq!(job.commit(), Ok(()));
    assert_eq!(job.phase(), JobPhase::Done);
    assert!(job.is_visible());
    assert_eq!(job.commit(), Err(JobError::AlreadyDone));
    assert_eq!(job.cancel(), Ok(CancelOutcome::TooLate));
    assert_eq!(job.phase(), JobPhase::Done);
    assert!(job.is_visible());
    assert!(matches!(
        job.fail(),
        Err(JobError::InvalidTransition {
            phase: JobPhase::Done,
            action: "fail"
        })
    ));
}

#[test]
fn writes_beyond_expected_or_limit_are_rejected_before_state_changes() {
    let job = Job::new(10, 8);
    assert_eq!(job.record_written(5), Ok(5));
    assert_eq!(
        job.record_written(4),
        Err(JobError::LimitExceeded {
            written: 5,
            requested: 4,
            limit: 8
        })
    );
    assert_eq!(job.written(), 5);
    assert_eq!(job.phase(), JobPhase::Writing);
    assert_eq!(
        job.record_written(u64::MAX),
        Err(JobError::LimitExceeded {
            written: 5,
            requested: u64::MAX,
            limit: 8
        })
    );
    assert_eq!(job.written(), 5);

    let job = Job::new(3, 10);
    assert_eq!(job.record_written(3), Ok(3));
    assert_eq!(
        job.record_written(1),
        Err(JobError::LimitExceeded {
            written: 3,
            requested: 1,
            limit: 3
        })
    );
    assert_eq!(job.written(), 3);
}

#[test]
fn cancel_before_commit_is_absorbing_and_never_visible() {
    for ready in [false, true] {
        let job = Job::new(2, 2);
        job.record_written(2).unwrap();
        if ready {
            job.finish_verification().unwrap();
        }
        assert_eq!(job.cancel(), Ok(CancelOutcome::Cancelled));
        assert_eq!(job.phase(), JobPhase::Cancelled);
        assert!(!job.is_visible());
        assert_eq!(job.commit(), Err(JobError::Cancelled));
        assert_eq!(job.cancel(), Ok(CancelOutcome::AlreadyCancelled));
        assert_eq!(
            job.record_written(1),
            Err(JobError::InvalidTransition {
                phase: JobPhase::Cancelled,
                action: "record_written"
            })
        );
        assert_eq!(
            job.finish_verification(),
            Err(JobError::InvalidTransition {
                phase: JobPhase::Cancelled,
                action: "finish_verification"
            })
        );
        assert!(matches!(
            job.fail(),
            Err(JobError::InvalidTransition {
                phase: JobPhase::Cancelled,
                ..
            })
        ));
        assert_eq!(job.phase(), JobPhase::Cancelled);
        assert!(!job.is_visible());
    }
}

#[test]
fn failure_is_absorbing_and_cannot_be_committed_or_cancelled_into_visibility() {
    let job = Job::new(4, 4);
    job.record_written(1).unwrap();
    assert_eq!(job.fail(), Ok(()));
    assert_eq!(job.phase(), JobPhase::Failed);
    assert!(!job.is_visible());
    assert_eq!(job.commit(), Err(JobError::Failed));
    assert_eq!(
        job.record_written(1),
        Err(JobError::InvalidTransition {
            phase: JobPhase::Failed,
            action: "record_written"
        })
    );
    assert_eq!(
        job.finish_verification(),
        Err(JobError::InvalidTransition {
            phase: JobPhase::Failed,
            action: "finish_verification"
        })
    );
    assert!(matches!(
        job.fail(),
        Err(JobError::InvalidTransition {
            phase: JobPhase::Failed,
            action: "fail"
        })
    ));
    assert!(matches!(
        job.cancel(),
        Err(JobError::InvalidTransition {
            phase: JobPhase::Failed,
            action: "cancel"
        })
    ));
    assert_eq!(job.phase(), JobPhase::Failed);
    assert!(!job.is_visible());
}

#[test]
fn zero_length_job_can_finish_and_commit_without_writes() {
    let job = Job::new(0, 0);
    assert_eq!(job.record_written(0), Ok(0));
    assert_eq!(job.finish_verification(), Ok(()));
    assert_eq!(job.commit(), Ok(()));
    assert_eq!(job.phase(), JobPhase::Done);
    assert!(job.is_visible());
}

#[test]
fn cancellation_token_is_shared_across_clones() {
    let token = CancelToken::new();
    let clone = token.clone();
    assert!(!token.is_cancelled());
    clone.cancel();
    assert!(token.is_cancelled());
    token.cancel();
    assert!(clone.is_cancelled());
}

#[test]
fn control_cancel_sets_token_only_when_cancel_is_accepted() {
    let control = ExtractionControl::new(2, 2);
    control.job().record_written(2).unwrap();
    control.job().finish_verification().unwrap();
    control.job().commit().unwrap();
    assert_eq!(control.cancel(), Ok(CancelOutcome::TooLate));
    assert!(!control.cancel_token().is_cancelled());
    assert_eq!(control.job().phase(), JobPhase::Done);
    assert!(control.job().is_visible());

    let control = ExtractionControl::new(2, 2);
    let other = control.clone();
    assert_eq!(control.cancel(), Ok(CancelOutcome::Cancelled));
    assert!(other.is_cancelled());
    assert!(other.cancel_token().is_cancelled());
    assert_eq!(other.job().phase(), JobPhase::Cancelled);
    assert_eq!(other.cancel(), Ok(CancelOutcome::AlreadyCancelled));
}

#[test]
fn concurrent_commit_and_cancel_are_serialized_to_exactly_one_winner() {
    for _ in 0..300 {
        let control = ExtractionControl::new(1, 1);
        control.job().record_written(1).unwrap();
        control.job().finish_verification().unwrap();
        let barrier = Arc::new(Barrier::new(3));
        let committing = control.clone();
        let cancelling = control.clone();
        let barrier_commit = Arc::clone(&barrier);
        let barrier_cancel = Arc::clone(&barrier);
        let commit_thread = thread::spawn(move || {
            barrier_commit.wait();
            committing.job().commit()
        });
        let cancel_thread = thread::spawn(move || {
            barrier_cancel.wait();
            cancelling.cancel()
        });
        barrier.wait();
        let commit_result = commit_thread.join().unwrap();
        let cancel_result = cancel_thread.join().unwrap();
        match (commit_result, cancel_result) {
            (Ok(()), Ok(CancelOutcome::TooLate)) => {
                assert_eq!(control.job().phase(), JobPhase::Done);
                assert!(control.job().is_visible());
                assert!(!control.is_cancelled());
            }
            (Err(JobError::Cancelled), Ok(CancelOutcome::Cancelled)) => {
                assert_eq!(control.job().phase(), JobPhase::Cancelled);
                assert!(!control.job().is_visible());
                assert!(control.is_cancelled());
            }
            (commit, cancel) => {
                panic!("unexpected race outcome: commit={commit:?} cancel={cancel:?}")
            }
        }
    }
}
