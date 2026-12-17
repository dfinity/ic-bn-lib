use std::time::Duration;

use candid::Principal;
use derive_new::new;
use fqdn::FQDN;
use ic_custom_domains_canister_api::{
    InputTask as ApiInputTask, IssueCertificateOutput as ApiIssueCertificateOutput,
    RateLimit as ApiRateLimit, TaskFailReason as ApiTaskFailReason, TaskKind as ApiTaskKind,
    TaskOutcome as ApiTaskOutcome, TaskOutput as ApiTaskOutput, TaskResult as ApiTaskResult,
};
use strum::{AsRefStr, Display, IntoStaticStr};

use crate::{custom_domains::base::traits::time::UtcTimestamp, truncate};

/// Represents different types of domain certificate tasks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Display, AsRefStr)]
#[strum(serialize_all = "snake_case")]
pub enum TaskKind {
    /// Initial certificate issuance for a new domain
    Issue,
    /// Certificate renewal for an existing domain
    Renew,
    /// Update domain configuration if canister ID changes
    Update,
    /// Delete domain and revoke its certificate
    Delete,
}

/// A task submitted by user for further scheduling and execution.
#[derive(Debug, Clone, PartialEq, Eq, new)]
pub struct InputTask {
    /// The type of task to perform
    pub kind: TaskKind,
    /// The domain to process
    pub domain: FQDN,
    /// Whether to also include a `*.domain` wildcard SAN in the certificate
    pub wildcard: bool,
    /// The canister ID associated with the domain (if known at submission time)
    pub canister_id: Option<Principal>,
    /// The canister the domain was validated to point to at submission. It doesn't replace
    /// validation (the worker validates the domain again when executing the task). The custom
    /// domains canister uses it to:
    /// - group tasks by canister, to share task execution fairly between canisters
    /// - bound the registrations without a certificate pending per canister (for an `Issue`)
    /// - accept, without scheduling it, an `Update` that changes nothing: one validated against
    ///   the canister the domain points to already, or the same as the pending `Update`
    /// - keep an `Update` without it (and without `canister_id`) from replacing a pending
    ///   `Update`, as it has no target to tell it apart
    #[new(default)]
    pub validated_canister_id: Option<Principal>,
}

impl InputTask {
    pub const fn with_validated_canister_id(mut self, canister_id: Principal) -> Self {
        self.validated_canister_id = Some(canister_id);
        self
    }
}

/// Scheduled task that is ready for execution by a worker.
#[derive(Debug, Clone, PartialEq, Eq, new)]
pub struct ScheduledTask {
    /// The type of task to perform
    pub kind: TaskKind,
    /// The domain to process
    pub domain: FQDN,
    /// Unique task identifier (timestamp)
    pub task_id: UtcTimestamp,
    /// Existing certificate data (for renewal/deletion tasks)
    pub cert: Option<Vec<u8>>,
    /// Whether to also include a `*.domain` wildcard SAN in the certificate
    pub wildcard: bool,
    /// The canister ID associated with the domain (if known at submission time)
    pub canister_id: Option<Principal>,
}

/// Represents the result of a task execution submitted by a worker to the repository.
///
/// Contains all relevant information about task completion:
/// - If `output` is `Some`, the task succeeded.
/// - If `failure` is `Some`, the task failed.
///   Only one of these can be `Some`.
#[derive(Debug, Clone)]
pub struct TaskResult {
    /// The domain that was processed
    pub domain: FQDN,
    /// Task outcome
    pub outcome: TaskOutcome,
    /// Unique task identifier
    pub task_id: UtcTimestamp,
    /// The type of task that was executed
    pub task_kind: TaskKind,
    /// Time taken to execute the task
    pub duration: Duration,
    /// For an `Issue`/`Renew` task: whether the attempt created an order at the CA, which
    /// spends from the order limits of the CA. `Some(true)` if it did, and for a failure only if
    /// the CA failed the order: it then counts against the registrant. `None` if unknown, if a
    /// step on our side failed after it created one (e.g. at the DNS provider), or if the
    /// outcome is uncertain (e.g. the CA's answer didn't come, or was an error of the CA):
    /// spent, but not counted as failed.
    pub order_created: Option<bool>,
    /// For a `RateLimited` failure: the rate limit that the CA answered with, if known
    pub rate_limit: Option<RateLimit>,
}

/// A rate limit that the CA answered an attempt to issue a certificate with
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RateLimit {
    /// Whether it limits the orders of the whole ACME account, rather than those for the names
    /// of the task
    pub account_wide: bool,
    /// When the CA said to retry, if it did
    pub retry_at: Option<UtcTimestamp>,
}

impl From<RateLimit> for ApiRateLimit {
    fn from(limit: RateLimit) -> Self {
        Self {
            account_wide: limit.account_wide,
            retry_at: limit.retry_at,
        }
    }
}

impl TaskResult {
    /// Creates a successful task result.
    pub const fn success(
        domain: FQDN,
        output: TaskOutput,
        task_id: UtcTimestamp,
        task_kind: TaskKind,
    ) -> Self {
        Self {
            domain,
            outcome: TaskOutcome::Success(output),
            task_id,
            task_kind,
            duration: Duration::ZERO,
            order_created: None,
            rate_limit: None,
        }
    }

    /// Creates a failed task result.
    pub const fn failure(
        domain: FQDN,
        failure: TaskFailReason,
        task_id: UtcTimestamp,
        task_kind: TaskKind,
    ) -> Self {
        Self {
            domain,
            outcome: TaskOutcome::Failure(failure),
            task_id,
            task_kind,
            duration: Duration::ZERO,
            order_created: None,
            rate_limit: None,
        }
    }
}

impl TaskResult {
    /// Sets the duration for this task result.
    pub const fn with_duration(mut self, duration: Duration) -> Self {
        self.duration = duration;
        self
    }

    /// Sets whether the attempt created an order at the CA
    pub const fn with_order_created(mut self, order_created: Option<bool>) -> Self {
        self.order_created = order_created;
        self
    }

    /// Sets the rate limit that the CA answered with
    pub const fn with_rate_limit(mut self, rate_limit: Option<RateLimit>) -> Self {
        self.rate_limit = rate_limit;
        self
    }

    /// Checks if the task execution was successful
    pub const fn is_success(&self) -> bool {
        matches!(self.outcome, TaskOutcome::Success(_))
    }
}

/// Outcome of a task execution
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TaskOutcome {
    Success(TaskOutput),
    Failure(TaskFailReason),
}

impl From<TaskOutcome> for ApiTaskOutcome {
    fn from(value: TaskOutcome) -> Self {
        match value {
            TaskOutcome::Success(v) => Self::Success(v.into()),
            TaskOutcome::Failure(v) => Self::Failure(v.into()),
        }
    }
}

/// Output data from successful task execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TaskOutput {
    /// Certificate issuance output containing cert, key, and validity info
    Issue(IssueCertificateOutput),
    /// Domain update output containing the new canister ID
    Update(Principal),
    /// Domain deletion output (no additional data)
    Delete,
}

// TODO: add request_id to the body? (should be already in the header once intergrated into ic-gateway)
#[derive(Debug, Clone, PartialEq, Eq, IntoStaticStr)]
#[strum(serialize_all = "snake_case")]
pub enum TaskFailReason {
    /// Domain validation failed with a specific error message
    ValidationFailed(String),
    /// Task execution exceeded the allowed time limit
    Timeout { duration_secs: u64 },
    /// Let's Encrypt rate limit exceeded (https://letsencrypt.org/docs/rate-limits/)
    RateLimited,
    /// Generic failure with error details
    GenericFailure(String),
}

/// Output from successful certificate issuance containing all certificate data.
#[derive(Debug, Clone, PartialEq, Eq, new)]
pub struct IssueCertificateOutput {
    /// The canister ID this certificate is issued for
    pub canister_id: Principal,
    /// The PEM-encoded certificate chain
    pub cert: Vec<u8>,
    /// The PEM-encoded private key
    pub priv_key: Vec<u8>,
    /// Certificate validity start time (Unix timestamp)
    pub not_before: UtcTimestamp,
    /// Certificate validity end time (Unix timestamp)
    pub not_after: UtcTimestamp,
}

impl From<ApiTaskKind> for TaskKind {
    fn from(task_kind: ApiTaskKind) -> Self {
        match task_kind {
            ApiTaskKind::Issue => Self::Issue,
            ApiTaskKind::Renew => Self::Renew,
            ApiTaskKind::Update => Self::Update,
            ApiTaskKind::Delete => Self::Delete,
        }
    }
}

impl From<InputTask> for ApiInputTask {
    fn from(task: InputTask) -> Self {
        Self {
            kind: task.kind.into(),
            domain: task.domain.to_string(),
            wildcard: Some(task.wildcard),
            canister_id: task.canister_id,
            validated_canister_id: task.validated_canister_id,
        }
    }
}

impl From<TaskKind> for ApiTaskKind {
    fn from(task_kind: TaskKind) -> Self {
        match task_kind {
            TaskKind::Issue => Self::Issue,
            TaskKind::Renew => Self::Renew,
            TaskKind::Update => Self::Update,
            TaskKind::Delete => Self::Delete,
        }
    }
}

impl From<TaskOutput> for ApiTaskOutput {
    fn from(output: TaskOutput) -> Self {
        match output {
            TaskOutput::Issue(issue_output) => Self::Issue(issue_output.into()),
            TaskOutput::Update(principal) => Self::Update(principal),
            TaskOutput::Delete => Self::Delete,
        }
    }
}

impl From<IssueCertificateOutput> for ApiIssueCertificateOutput {
    fn from(output: IssueCertificateOutput) -> Self {
        Self {
            canister_id: output.canister_id,
            enc_cert: output.cert,
            enc_priv_key: output.priv_key,
            not_before: output.not_before,
            not_after: output.not_after,
        }
    }
}

impl From<TaskResult> for ApiTaskResult {
    fn from(task_result: TaskResult) -> Self {
        Self {
            domain: task_result.domain.to_string(),
            outcome: task_result.outcome.into(),
            task_id: task_result.task_id,
            task_kind: ApiTaskKind::from(task_result.task_kind),
            duration_secs: task_result.duration.as_secs(),
            order_created: task_result.order_created,
            rate_limit: task_result.rate_limit.map(Into::into),
        }
    }
}

/// Maximum length (in bytes) of a failure reason message submitted to the canister.
/// Messages can embed external data (DNS records, upstream errors), so they are bounded.
const MAX_FAIL_REASON_LEN: usize = 512;

impl From<TaskFailReason> for ApiTaskFailReason {
    fn from(failure: TaskFailReason) -> Self {
        let bound = |reason: String| truncate(&reason, MAX_FAIL_REASON_LEN).to_string();

        match failure {
            TaskFailReason::ValidationFailed(reason) => Self::ValidationFailed(bound(reason)),
            TaskFailReason::Timeout { duration_secs } => Self::Timeout { duration_secs },
            TaskFailReason::RateLimited => Self::RateLimited,
            TaskFailReason::GenericFailure(reason) => Self::GenericFailure(bound(reason)),
        }
    }
}

#[cfg(test)]
mod test {
    use fqdn::fqdn;

    use crate::principal;

    use super::*;

    const ALL_KINDS: [TaskKind; 4] = [
        TaskKind::Issue,
        TaskKind::Renew,
        TaskKind::Update,
        TaskKind::Delete,
    ];

    fn issue_output() -> IssueCertificateOutput {
        IssueCertificateOutput::new(
            principal!("qoctq-giaaa-aaaaa-aaaea-cai"),
            b"CERTIFICATE".to_vec(),
            b"PRIVATEKEY".to_vec(),
            1_000,
            2_000,
        )
    }

    // ---- TaskKind ----

    #[test]
    fn task_kind_display_is_snake_case() {
        assert_eq!(TaskKind::Issue.to_string(), "issue");
        assert_eq!(TaskKind::Renew.to_string(), "renew");
        assert_eq!(TaskKind::Update.to_string(), "update");
        assert_eq!(TaskKind::Delete.to_string(), "delete");
    }

    #[test]
    fn task_kind_as_ref_matches_display() {
        for kind in ALL_KINDS {
            assert_eq!(kind.as_ref(), kind.to_string(), "kind: {kind:?}");
        }
    }

    #[test]
    fn task_kind_maps_to_matching_api_variant() {
        // Pinned individually: a collapsed or reordered match arm must fail here.
        assert_eq!(ApiTaskKind::from(TaskKind::Issue), ApiTaskKind::Issue);
        assert_eq!(ApiTaskKind::from(TaskKind::Renew), ApiTaskKind::Renew);
        assert_eq!(ApiTaskKind::from(TaskKind::Update), ApiTaskKind::Update);
        assert_eq!(ApiTaskKind::from(TaskKind::Delete), ApiTaskKind::Delete);

        assert_eq!(TaskKind::from(ApiTaskKind::Issue), TaskKind::Issue);
        assert_eq!(TaskKind::from(ApiTaskKind::Renew), TaskKind::Renew);
        assert_eq!(TaskKind::from(ApiTaskKind::Update), TaskKind::Update);
        assert_eq!(TaskKind::from(ApiTaskKind::Delete), TaskKind::Delete);
    }

    #[test]
    fn task_kind_api_roundtrip_is_lossless() {
        for kind in ALL_KINDS {
            let back = TaskKind::from(ApiTaskKind::from(kind));
            assert_eq!(back, kind);
            // The wire name must agree on both sides of the boundary.
            assert_eq!(
                <&'static str>::from(ApiTaskKind::from(kind)),
                kind.as_ref(),
                "kind: {kind:?}"
            );
        }
    }

    // ---- InputTask -> ApiInputTask ----

    #[test]
    fn input_task_into_api_preserves_fields() {
        let task = InputTask::new(
            TaskKind::Renew,
            fqdn!("Example.COM."),
            true,
            Some(principal!("qoctq-giaaa-aaaaa-aaaea-cai")),
        );
        let api = ApiInputTask::from(task);

        assert_eq!(api.kind, ApiTaskKind::Renew);
        // FQDN normalizes case and drops the trailing dot on the wire.
        assert_eq!(api.domain, "example.com");
        assert_eq!(api.wildcard, Some(true));
        assert_eq!(
            api.canister_id,
            Some(principal!("qoctq-giaaa-aaaaa-aaaea-cai"))
        );
    }

    #[test]
    fn input_task_into_api_keeps_wildcard_and_missing_canister_id() {
        let api = ApiInputTask::from(InputTask::new(
            TaskKind::Issue,
            fqdn!("a.example.com"),
            false,
            None,
        ));

        // `false` must encode as Some(false), not None: the canister treats
        // None as "unspecified", which is a different thing.
        assert_eq!(api.wildcard, Some(false));
        assert!(api.canister_id.is_none());
        assert_eq!(api.kind, ApiTaskKind::Issue);
    }

    // ---- ScheduledTask ----

    #[test]
    fn scheduled_task_new_assigns_every_field() {
        let task = ScheduledTask::new(
            TaskKind::Delete,
            fqdn!("example.com"),
            42,
            Some(b"CERT".to_vec()),
            true,
            Some(principal!("aaaaa-aa")),
        );

        assert_eq!(task.kind, TaskKind::Delete);
        assert_eq!(task.domain, fqdn!("example.com"));
        assert_eq!(task.task_id, 42);
        assert_eq!(task.cert.as_deref(), Some(b"CERT".as_slice()));
        assert!(task.wildcard);
        assert_eq!(task.canister_id, Some(principal!("aaaaa-aa")));
    }

    #[test]
    fn scheduled_task_equality_is_field_sensitive_and_domain_case_insensitive() {
        let base = ScheduledTask::new(TaskKind::Issue, fqdn!("example.com"), 1, None, false, None);

        let same_domain_other_case =
            ScheduledTask::new(TaskKind::Issue, fqdn!("EXAMPLE.com"), 1, None, false, None);
        assert_eq!(base, same_domain_other_case);

        let other_id =
            ScheduledTask::new(TaskKind::Issue, fqdn!("example.com"), 2, None, false, None);
        assert_ne!(base, other_id);

        let other_kind =
            ScheduledTask::new(TaskKind::Renew, fqdn!("example.com"), 1, None, false, None);
        assert_ne!(base, other_kind);

        let other_wildcard =
            ScheduledTask::new(TaskKind::Issue, fqdn!("example.com"), 1, None, true, None);
        assert_ne!(base, other_wildcard);
    }

    // ---- TaskResult constructors ----

    #[test]
    fn success_result_has_zero_duration_and_given_outcome() {
        let result = TaskResult::success(
            fqdn!("example.com"),
            TaskOutput::Update(principal!("aaaaa-aa")),
            7,
            TaskKind::Update,
        );

        assert!(result.is_success());
        assert_eq!(result.duration, Duration::ZERO);
        assert_eq!(result.task_id, 7);
        assert_eq!(result.task_kind, TaskKind::Update);
        assert_eq!(result.domain, fqdn!("example.com"));
        assert_eq!(
            result.outcome,
            TaskOutcome::Success(TaskOutput::Update(principal!("aaaaa-aa")))
        );
    }

    #[test]
    fn failure_result_is_not_success() {
        let result = TaskResult::failure(
            fqdn!("example.com"),
            TaskFailReason::RateLimited,
            9,
            TaskKind::Issue,
        );

        assert!(!result.is_success());
        assert_eq!(result.duration, Duration::ZERO);
        assert_eq!(
            result.outcome,
            TaskOutcome::Failure(TaskFailReason::RateLimited)
        );
    }

    #[test]
    fn with_duration_changes_only_the_duration() {
        let base = TaskResult::failure(
            fqdn!("example.com"),
            TaskFailReason::Timeout { duration_secs: 5 },
            3,
            TaskKind::Delete,
        );
        let timed = base.clone().with_duration(Duration::from_secs(5));

        assert_eq!(timed.duration, Duration::from_secs(5));
        assert_eq!(timed.domain, base.domain);
        assert_eq!(timed.task_id, base.task_id);
        assert_eq!(timed.task_kind, base.task_kind);
        assert_eq!(timed.outcome, base.outcome);
        assert!(!timed.is_success());
    }

    #[test]
    fn with_duration_is_idempotent_on_last_write() {
        let result = TaskResult::success(
            fqdn!("example.com"),
            TaskOutput::Delete,
            1,
            TaskKind::Delete,
        )
        .with_duration(Duration::from_secs(1))
        .with_duration(Duration::from_secs(90));

        assert_eq!(result.duration, Duration::from_secs(90));
    }

    // ---- TaskOutcome / TaskOutput -> Api ----

    #[test]
    fn task_outcome_into_api_keeps_success_and_failure_sides() {
        let api = ApiTaskOutcome::from(TaskOutcome::Success(TaskOutput::Delete));
        assert!(
            matches!(api, ApiTaskOutcome::Success(ApiTaskOutput::Delete)),
            "got {api:?}"
        );

        let api = ApiTaskOutcome::from(TaskOutcome::Failure(TaskFailReason::RateLimited));
        match api {
            ApiTaskOutcome::Failure(reason) => {
                assert_eq!(reason, ApiTaskFailReason::RateLimited);
            }
            other => panic!("expected Failure, got {other:?}"),
        }
    }

    #[test]
    fn task_output_into_api_maps_each_variant() {
        let api = ApiTaskOutput::from(TaskOutput::Issue(issue_output()));
        match api {
            ApiTaskOutput::Issue(out) => assert_eq!(out.enc_cert, b"CERTIFICATE"),
            other => panic!("expected Issue, got {other:?}"),
        }

        let api = ApiTaskOutput::from(TaskOutput::Update(principal!("aaaaa-aa")));
        match api {
            ApiTaskOutput::Update(p) => assert_eq!(p, principal!("aaaaa-aa")),
            other => panic!("expected Update, got {other:?}"),
        }

        let api = ApiTaskOutput::from(TaskOutput::Delete);
        assert!(matches!(api, ApiTaskOutput::Delete), "got {api:?}");
    }

    #[test]
    fn issue_output_into_api_does_not_swap_cert_and_key() {
        let api = ApiIssueCertificateOutput::from(issue_output());

        assert_eq!(api.canister_id, principal!("qoctq-giaaa-aaaaa-aaaea-cai"));
        assert_eq!(api.enc_cert, b"CERTIFICATE");
        assert_eq!(api.enc_priv_key, b"PRIVATEKEY");
        // Distinct values so a swapped pair is detectable.
        assert_eq!(api.not_before, 1_000);
        assert_eq!(api.not_after, 2_000);
    }

    // ---- TaskFailReason ----

    #[test]
    fn fail_reason_into_api_preserves_payloads() {
        assert_eq!(
            ApiTaskFailReason::from(TaskFailReason::ValidationFailed("bad CNAME".to_string())),
            ApiTaskFailReason::ValidationFailed("bad CNAME".to_string())
        );
        assert_eq!(
            ApiTaskFailReason::from(TaskFailReason::Timeout { duration_secs: 140 }),
            ApiTaskFailReason::Timeout { duration_secs: 140 }
        );
        assert_eq!(
            ApiTaskFailReason::from(TaskFailReason::RateLimited),
            ApiTaskFailReason::RateLimited
        );
        assert_eq!(
            ApiTaskFailReason::from(TaskFailReason::GenericFailure("boom".to_string())),
            ApiTaskFailReason::GenericFailure("boom".to_string())
        );
    }

    #[test]
    fn fail_reason_static_str_is_snake_case() {
        let cases = [
            (
                TaskFailReason::ValidationFailed(String::new()),
                "validation_failed",
            ),
            (TaskFailReason::Timeout { duration_secs: 0 }, "timeout"),
            (TaskFailReason::RateLimited, "rate_limited"),
            (
                TaskFailReason::GenericFailure(String::new()),
                "generic_failure",
            ),
        ];

        for (reason, expected) in cases {
            // Metric labels are derived from this, and the API side must agree.
            assert_eq!(<&'static str>::from(&reason), expected);
            assert_eq!(
                <&'static str>::from(&ApiTaskFailReason::from(reason)),
                expected
            );
        }
    }

    #[test]
    fn task_fail_reason_into_api_is_bounded() {
        use crate::custom_domains::base::traits::validation::ValidationError;

        // Oversized multi-record `_canister-id` TXT answer, Debug-escaping expands control bytes
        let records = vec!["\u{1}".repeat(60_000); 4];
        let error = ValidationError::MultipleDnsTxtCanisterId {
            src: "_canister-id.example.com".into(),
            records,
        };
        let msg = error.to_string();
        assert!(msg.len() > 100_000);

        let reasons = [
            ApiTaskFailReason::from(TaskFailReason::ValidationFailed(msg.clone())),
            ApiTaskFailReason::from(TaskFailReason::GenericFailure(msg.clone())),
        ];
        for reason in reasons {
            let (ApiTaskFailReason::ValidationFailed(m) | ApiTaskFailReason::GenericFailure(m)) =
                reason
            else {
                panic!("unexpected reason {reason:?}");
            };
            assert!(m.len() <= MAX_FAIL_REASON_LEN && m.len() > 500);
            assert!(msg.starts_with(&m));
        }

        // Short reasons are kept as they are
        assert_eq!(
            ApiTaskFailReason::from(TaskFailReason::ValidationFailed("x".into())),
            ApiTaskFailReason::ValidationFailed("x".into())
        );
    }

    // ---- TaskResult -> ApiTaskResult ----

    #[test]
    fn task_result_into_api_truncates_sub_second_duration() {
        let api = ApiTaskResult::from(
            TaskResult::failure(
                fqdn!("Sub.Example.COM."),
                TaskFailReason::GenericFailure("nope".to_string()),
                11,
                TaskKind::Renew,
            )
            .with_duration(Duration::from_millis(1_999)),
        );

        assert_eq!(api.domain, "sub.example.com");
        assert_eq!(api.task_id, 11);
        assert_eq!(api.task_kind, ApiTaskKind::Renew);
        // `as_secs()` truncates rather than rounds.
        assert_eq!(api.duration_secs, 1);
        match api.outcome {
            ApiTaskOutcome::Failure(reason) => assert_eq!(
                reason,
                ApiTaskFailReason::GenericFailure("nope".to_string())
            ),
            other => panic!("expected Failure, got {other:?}"),
        }
    }

    #[test]
    fn task_result_into_api_keeps_the_order_and_rate_limit() {
        let result = TaskResult::failure(
            fqdn!("example.com"),
            TaskFailReason::RateLimited,
            11,
            TaskKind::Issue,
        );
        let api = ApiTaskResult::from(result.clone());
        assert_eq!((api.order_created, api.rate_limit), (None, None));

        let api = ApiTaskResult::from(result.with_order_created(Some(false)).with_rate_limit(
            Some(RateLimit {
                account_wide: true,
                retry_at: Some(1_700_000_000),
            }),
        ));
        assert_eq!(api.order_created, Some(false));
        assert_eq!(
            api.rate_limit,
            Some(ApiRateLimit {
                account_wide: true,
                retry_at: Some(1_700_000_000),
            })
        );
    }

    #[test]
    fn task_result_into_api_keeps_zero_duration() {
        let api = ApiTaskResult::from(
            TaskResult::success(
                fqdn!("example.com"),
                TaskOutput::Delete,
                1,
                TaskKind::Delete,
            )
            .with_duration(Duration::from_millis(999)),
        );
        assert_eq!(api.duration_secs, 0);
    }

    #[test]
    fn api_task_result_survives_candid_roundtrip() {
        let api = ApiTaskResult::from(
            TaskResult::success(
                fqdn!("example.com"),
                TaskOutput::Issue(issue_output()),
                123,
                TaskKind::Issue,
            )
            .with_duration(Duration::from_secs(12)),
        );

        let bytes = candid::encode_one(&api).expect("encode");
        let back: ApiTaskResult = candid::decode_one(&bytes).expect("decode");

        assert_eq!(back.domain, "example.com");
        assert_eq!(back.task_id, 123);
        assert_eq!(back.task_kind, ApiTaskKind::Issue);
        assert_eq!(back.duration_secs, 12);
        match back.outcome {
            ApiTaskOutcome::Success(ApiTaskOutput::Issue(out)) => {
                assert_eq!(out.enc_cert, b"CERTIFICATE");
                assert_eq!(out.enc_priv_key, b"PRIVATEKEY");
                assert_eq!(out.not_before, 1_000);
                assert_eq!(out.not_after, 2_000);
                assert_eq!(out.canister_id, principal!("qoctq-giaaa-aaaaa-aaaea-cai"));
            }
            other => panic!("expected Success(Issue), got {other:?}"),
        }
    }
}
