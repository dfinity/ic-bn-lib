use std::{
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime},
};

use anyhow::{Context, bail};
use async_trait::async_trait;
use candid::Principal;
use derive_new::new;
use fqdn::FQDN;
use instant_acme::{RevocationReason, RevocationRequest};
use pem::parse_many;
use prometheus::{
    GaugeVec, HistogramVec, IntCounterVec, Registry, register_gauge_vec_with_registry,
    register_histogram_vec_with_registry, register_int_counter_vec_with_registry,
};
use rustls::pki_types::CertificateDer;
use tokio::{
    select,
    time::{self, sleep},
};
use tokio_util::{sync::CancellationToken, task::TaskTracker};
use tracing::{Span, debug, error, info, instrument, warn};
use x509_parser::{parse_x509_certificate, prelude::GeneralName};

use crate::{
    DurationDisplay,
    custom_domains::base::{
        helpers::{format_error_chain, retry_async},
        traits::{repository::Repository, time::UtcTimestamp, validation::ValidatesDomains},
        types::task::{
            IssueCertificateOutput, RateLimit, ScheduledTask, TaskFailReason, TaskKind,
            TaskOutcome, TaskOutput, TaskResult,
        },
    },
    tasks::Run,
    tls::acme::{AcmeCertificateClient, Error as AcmeError},
};

pub const TASK_DURATION_BUCKETS: &[f64] = &[5.0, 30.0, 60.0, 90.0, 120.0, 180.0, 300.0, 400.0];

/// How long to wait between polling attempts when no tasks are available.
const DEFAULT_POLLING_INTERVAL_NO_TASKS: Duration = Duration::from_secs(20);
/// Maximum time a worker is allowed to spend processing a single task.
/// An issuance must end on its own before it, including the wait for the cleanup of its
/// challenges, so it must exceed the validation timeout plus the ACME client's issue timeout
/// & cleanup wait.
const DEFAULT_TASK_TIMEOUT: Duration = Duration::from_secs(6 * 60);
/// Maximum time a task may spend validating its domain. Validation waits on the registrant's
/// DNS servers and canister, so it is bounded separately and much tighter than the whole task.
const DEFAULT_VALIDATION_TIMEOUT: Duration = Duration::from_secs(60);
/// Maximum time allowed to attempt submitting the result of a completed task.
const DEFAULT_TASK_SUBMIT_TIMEOUT: Duration = Duration::from_secs(60);
/// Interval to wait before retrying to submit a failed task result.
const DEFAULT_TASK_RESUBMIT_INTERVAL: Duration = Duration::from_secs(5);
/// Interval to wait before retrying to fetch a new task if the previous fetch failed.
const DEFAULT_TASK_FETCH_RETRY_INTERVAL: Duration = Duration::from_secs(5);
/// The time window over which each worker's utilization is measured.
const WORKER_UTILIZATION_WINDOW: Duration = Duration::from_secs(3 * 60);
/// Delay before revoking an old certificate after a successful certificate renewal.
const CERT_REVOCATION_DELAY_AFTER_RENEWAL: Duration = Duration::from_secs(10 * 60);

/// Configuration settings for worker behavior and timeouts.
#[derive(Debug, Clone, new)]
pub struct WorkerConfig {
    /// How long to wait between polling attempts when no tasks are available
    pub polling_interval_no_tasks: Duration,
    /// Maximum time a worker is allowed to spend processing a single task.
    /// Must exceed `validation_timeout` plus the ACME client's issue timeout & cleanup wait.
    pub task_timeout: Duration,
    /// Maximum time allowed to attempt submitting the result of a completed task
    pub task_submit_timeout: Duration,
    /// Interval to wait before retrying to submit a failed task result
    pub task_resubmit_interval: Duration,
    /// Interval to wait before retrying to fetch a new task if the previous fetch failed
    pub task_fetch_retry_interval: Duration,
    /// The time window over which each worker's utilization is measured
    pub worker_utilization_window: Duration,
    /// Delay before revoking on old certificate after a successful renewal
    pub cert_revocation_delay: Duration,
    /// Maximum time a task may spend validating its domain (part of `task_timeout`)
    #[new(value = "DEFAULT_VALIDATION_TIMEOUT")]
    pub validation_timeout: Duration,
}

impl Default for WorkerConfig {
    fn default() -> Self {
        Self::new(
            DEFAULT_POLLING_INTERVAL_NO_TASKS,
            DEFAULT_TASK_TIMEOUT,
            DEFAULT_TASK_SUBMIT_TIMEOUT,
            DEFAULT_TASK_RESUBMIT_INTERVAL,
            DEFAULT_TASK_FETCH_RETRY_INTERVAL,
            WORKER_UTILIZATION_WINDOW,
            CERT_REVOCATION_DELAY_AFTER_RENEWAL,
        )
    }
}

/// Builder methods for `WorkerConfig`.
impl WorkerConfig {
    pub const fn with_polling_interval_no_tasks(mut self, interval: Duration) -> Self {
        self.polling_interval_no_tasks = interval;
        self
    }

    pub const fn with_task_timeout(mut self, timeout: Duration) -> Self {
        self.task_timeout = timeout;
        self
    }

    pub const fn with_task_submit_timeout(mut self, timeout: Duration) -> Self {
        self.task_submit_timeout = timeout;
        self
    }

    pub const fn with_task_resubmit_interval(mut self, interval: Duration) -> Self {
        self.task_resubmit_interval = interval;
        self
    }

    pub const fn with_validation_timeout(mut self, timeout: Duration) -> Self {
        self.validation_timeout = timeout;
        self
    }
}

/// A worker that processes tasks.
///
/// Workers poll for tasks from a repository, validate domains, issue/renew/delete certificates
/// via ACME, and submit results back to the repository. Each worker tracks metrics
/// and can be gracefully shut down via a cancellation token.
pub struct Worker {
    /// Unique identifier for this worker instance
    pub name: String,
    /// Repository interface for fetching tasks and submitting results
    pub repository: Arc<dyn Repository>,
    /// Domain validator for checking DNS configuration
    pub validator: Arc<dyn ValidatesDomains>,
    /// ACME client for certificate operations
    pub acme_client: Arc<dyn AcmeCertificateClient>,
    /// Configuration settings for timeouts and intervals
    pub config: WorkerConfig,
    /// Metrics collection for observability
    pub shared_metrics: Arc<WorkerMetrics>,
    /// Total seconds since metrics reset
    pub total_sec_since_reset: Arc<AtomicU64>,
    /// Idle seconds since metrics reset
    pub idle_sec_since_reset: Arc<AtomicU64>,
    /// Cancellation token for graceful shutdown
    pub token: CancellationToken,
    /// Task tracker for a graceful shutdown of revocation tasks
    pub task_tracker: TaskTracker,
}

impl std::fmt::Display for Worker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "CustomDomainsWorker({})", self.name)
    }
}

impl Worker {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        name: String,
        repository: Arc<dyn Repository>,
        validator: Arc<dyn ValidatesDomains>,
        acme_client: Arc<dyn AcmeCertificateClient>,
        config: WorkerConfig,
        shared_metrics: Arc<WorkerMetrics>,
        token: CancellationToken,
    ) -> Self {
        Self {
            name,
            repository,
            validator,
            acme_client,
            config,
            shared_metrics,
            total_sec_since_reset: Arc::new(AtomicU64::new(0)),
            idle_sec_since_reset: Arc::new(AtomicU64::new(0)),
            token,
            task_tracker: TaskTracker::new(),
        }
    }

    #[instrument(skip_all, fields(domain = %domain))]
    pub fn schedule_revocation_with_delay(&self, domain: FQDN, cert: Vec<u8>, delay: Duration) {
        let acme_client = self.acme_client.clone();
        let metrics = self.shared_metrics.clone();
        // Use a child token to allow cancelling revocation tasks independently of the worker
        // Not used at the moment, but could be useful in the future (or as a precaution)
        let token = self.token.child_token();

        self.task_tracker.spawn(async move {
            if delay.is_zero() {
                info!("Certificate revocation starts now");
            } else {
                info!(
                    delay = %delay.display(),
                    "Certificate revocation scheduled"
                );
            }

            select! {
                _ = sleep(delay) => {
                    revoke_certificate_with_metrics_update(domain, &cert, acme_client, &metrics).await;
                }

                _ = token.cancelled() => {
                    warn!("Certificate revocation cancelled externally");
                }
            }
        });
    }

    /// Waits for all revocation tasks to complete
    pub async fn shutdown_revocation_tasks(&self) {
        self.task_tracker.close();
        self.task_tracker.wait().await;
    }

    async fn execute_task_with_timeout(&self, task: ScheduledTask) -> TaskResult {
        let start = Instant::now();

        let domain = task.domain;
        let task_id = task.task_id;
        let task_kind = task.kind;
        let certificate = task.cert;
        let wildcard = task.wildcard;
        let canister_id = task.canister_id;
        // The renewal of a certificate, for the same names, which Let's Encrypt doesn't count
        // as a new order. Also without the certificate, which the canister may leave out (e.g.
        // one too large to send): it counts every `Renew` as a renewal, as it only creates or
        // accepts them for domains that have a certificate.
        let renewal = task.kind == TaskKind::Renew;

        info!("Task execution started");

        let task_result = match time::timeout(self.config.task_timeout, async {
            let domain = domain.clone();

            match task.kind {
                TaskKind::Issue => {
                    issue_task(
                        domain,
                        self.validator.clone(),
                        self.acme_client.clone(),
                        task_id,
                        task_kind,
                        wildcard,
                        canister_id,
                        self.config.validation_timeout,
                        renewal,
                    )
                    .await
                }

                TaskKind::Renew => {
                    // - Issue a new certificate.
                    // - If successful, schedule revocation of the old one.
                    //   Revocation is delayed to ensure the new certificate has time to propagate across services (e.g., HTTP gateways).
                    let result = issue_task(
                        domain.clone(),
                        self.validator.clone(),
                        self.acme_client.clone(),
                        task_id,
                        task_kind,
                        wildcard,
                        canister_id,
                        self.config.validation_timeout,
                        renewal,
                    )
                    .await;

                    if result.is_success() {
                        if let Some(certificate) = certificate {
                            self.schedule_revocation_with_delay(
                                domain.clone(),
                                certificate,
                                self.config.cert_revocation_delay,
                            );
                        } else {
                            warn!("No old certificate provided for renewal task");
                        }
                    }

                    result
                }

                TaskKind::Update => {
                    update_task(
                        domain,
                        self.validator.clone(),
                        task_id,
                        task_kind,
                        canister_id,
                        self.config.validation_timeout,
                    )
                    .await
                }

                TaskKind::Delete => {
                    self.delete_task(domain, task_id, task_kind, certificate)
                        .await
                }
            }
        })
        .await
        {
            Ok(task_result) => task_result.with_duration(start.elapsed()),
            Err(_) => TaskResult::failure(
                domain.clone(),
                TaskFailReason::Timeout {
                    duration_secs: self.config.task_timeout.as_secs(),
                },
                task.task_id,
                task_kind,
            )
            .with_duration(start.elapsed()),
        };

        match &task_result.outcome {
            TaskOutcome::Success(v) => {
                let validity = match v {
                    TaskOutput::Issue(v) => Some((
                        format_log_timestamp(v.not_before),
                        format_log_timestamp(v.not_after),
                    )),

                    _ => None,
                };

                info!(
                    duration = %task_result.duration.display(),
                    not_before = validity.as_ref().map(|x| &x.0),
                    not_after = validity.as_ref().map(|x| &x.1),
                    "Task execution succeeded"
                )
            }

            TaskOutcome::Failure(err) => {
                error!(
                    duration = %task_result.duration.display(),
                    error = ?err,
                    "Task execution failed"
                );
            }
        }

        task_result
    }

    /// Executes a delete task:
    /// - validates DNS records for deletion
    /// - schedules immediate certificate revocation
    async fn delete_task(
        &self,
        domain: FQDN,
        task_id: UtcTimestamp,
        task_kind: TaskKind,
        cert: Option<Vec<u8>>,
    ) -> TaskResult {
        match time::timeout(
            self.config.validation_timeout,
            self.validator.validate_deletion(&domain),
        )
        .await
        {
            Err(_) => TaskResult::failure(
                domain,
                validation_timeout_failure(self.config.validation_timeout),
                task_id,
                task_kind,
            ),
            Ok(Ok(())) => {
                // Schedule immediate certificate revocation if certificate is present
                if let Some(certificate) = cert {
                    self.schedule_revocation_with_delay(
                        domain.clone(),
                        certificate,
                        Duration::ZERO,
                    );
                }

                TaskResult::success(domain, TaskOutput::Delete, task_id, task_kind)
            }
            Ok(Err(err)) => TaskResult::failure(
                domain,
                TaskFailReason::ValidationFailed(err.to_string()),
                task_id,
                task_kind,
            ),
        }
    }
}

// Indicates that worker was stopped externally and it should stop running.
#[derive(Debug, PartialEq, Eq)]
struct WorkerStopped;

impl Worker {
    /// Runs the worker loop, continuously fetching and processing tasks.
    ///
    /// The worker will keep running until the cancellation token is triggered.
    /// Each cycle fetches a task from the repository, processes it, and updates metrics.
    pub async fn run(&self) {
        info!("Started");

        loop {
            let cycle_start = Instant::now();

            // Check for cancellation before proceeding
            if self.token.is_cancelled() {
                warn!("Stopped due to cancellation");
                break;
            }

            // Fetch and process the next pending task
            if self.fetch_and_process_task().await.is_err() {
                break;
            }

            // Publish worker utilization metric if a time window has passed
            let cycle_duration = cycle_start.elapsed().as_secs();
            self.total_sec_since_reset
                .fetch_add(cycle_duration, Ordering::SeqCst);
            self.maybe_update_utilization_metric();
        }

        info!("Shutting down");
        self.shutdown_revocation_tasks().await;
        // An issuance interrupted by the shutdown unsets its challenges in the background.
        // With the ACME client of this crate, that ends within twice its cleanup timeout.
        self.acme_client.wait_for_cleanup().await;
        info!("Shutdown complete");
    }

    /// Fetches the next task and processes it, returning whether the worker should continue running
    async fn fetch_and_process_task(&self) -> Result<(), WorkerStopped> {
        let repository = self.repository.clone();

        let task = match repository.fetch_next_task().await {
            Ok(task) => {
                self.shared_metrics
                    .task_fetches
                    .with_label_values(&[self.name.as_str(), "success", ""])
                    .inc();
                task
            }

            Err(err) => {
                error!(
                    error = ?err,
                    duration = %self.config.task_fetch_retry_interval.display(),
                    "Failed to fetch pending task, sleeping before retry"
                );
                self.shared_metrics
                    .task_fetches
                    .with_label_values(&[self.name.as_str(), "failure", err.into()])
                    .inc();
                sleep(self.config.task_fetch_retry_interval).await;

                // Update worker idle time for utilization metric
                self.idle_sec_since_reset.fetch_add(
                    self.config.task_fetch_retry_interval.as_secs(),
                    Ordering::SeqCst,
                );

                return Ok(());
            }
        };

        match task {
            Some(task) => self.process_task(task).await,
            None => self.handle_no_tasks().await,
        }
    }

    /// Processes a single task with execution and submission, returning whether the worker should continue running
    #[instrument(skip_all, fields(domain = %task.domain, task_id = task.task_id, task_kind = %task.kind, canister_id))]
    async fn process_task(&self, task: ScheduledTask) -> Result<(), WorkerStopped> {
        let task_start = Instant::now();

        // Execute the task with a timeout
        let task_result = select! {
            _ = self.token.cancelled() => {
                warn!("Stopped due to cancellation during task processing");
                return Err(WorkerStopped);
            }

            result = self.execute_task_with_timeout(task.clone()) => result,
        };

        // Submit task result with retries
        self.submit_task_result(&task, task_result.clone()).await?;

        // Calculate task duration
        let task_duration = task_start.elapsed();

        let execution_status = if task_result.is_success() {
            "success"
        } else {
            "failure"
        };

        let execution_failure = if let TaskOutcome::Failure(ref v) = task_result.outcome {
            v.into()
        } else {
            ""
        };

        // Update metrics
        self.shared_metrics
            .task_executions
            .with_label_values(&[
                self.name.as_str(),
                task.kind.as_ref(),
                execution_status,
                execution_failure,
            ])
            .observe(task_duration.as_secs_f64());

        Ok(())
    }

    /// Submits the task result with retries, returning whether the worker should continue running
    async fn submit_task_result(
        &self,
        task: &ScheduledTask,
        task_result: TaskResult,
    ) -> Result<(), WorkerStopped> {
        let closure = || async {
            let repository = self.repository.clone();
            let task_result = task_result.clone();
            repository.submit_task_result(task_result).await
        };

        select! {
            _ = self.token.cancelled() => {
                warn!("Stopped due to cancellation during submission");
                return Err(WorkerStopped);
            }

            result = retry_async(
                None,
                None,
                self.config.task_submit_timeout,
                self.config.task_resubmit_interval,
                closure,
            ) => {
                let (attempt, status, failure) = match result {
                    Ok((attempt, _)) => {
                        info!("Task result submitted successfully");
                        (attempt.to_string(), "success", "")
                    },

                    Err(err) => {
                        let attempts = err.attempts.to_string();

                        error!(
                            duration = %self.config.task_submit_timeout.display(),
                            "Failed to submit task result after {attempts} attempts: {err:?}",
                        );

                        (err.attempts.to_string(), "failure", err.last_error.into())
                    }
                };

                self.shared_metrics
                    .task_submissions
                    .with_label_values(&[
                        self.name.as_str(),
                        task.kind.as_ref(),
                        status,
                        &attempt,
                        failure,
                    ])
                    .inc();
            }
        }

        Ok(())
    }

    /// Handles no available tasks, returning whether the worker should continue running
    async fn handle_no_tasks(&self) -> Result<(), WorkerStopped> {
        debug!(
            duration = %self.config.polling_interval_no_tasks.display(),
            "No pending tasks found, sleeping"
        );

        select! {
            _ = self.token.cancelled() => {
                warn!("Stopped due to cancellation during idle");
                return Err(WorkerStopped);
            }

            _ = sleep(self.config.polling_interval_no_tasks) => {
                // Update worker idle time for utilization metric
                self.idle_sec_since_reset.fetch_add(
                    self.config.polling_interval_no_tasks.as_secs(),
                    Ordering::SeqCst,
                );
            }
        }

        Ok(())
    }

    /// Updates the worker utilization metric if the window has elapsed
    fn maybe_update_utilization_metric(&self) {
        let total = self.total_sec_since_reset.load(Ordering::SeqCst);

        if total < self.config.worker_utilization_window.as_secs() {
            return;
        }

        // Take values and reset
        let idle = self.idle_sec_since_reset.swap(0, Ordering::SeqCst) as f64;
        let total = self.total_sec_since_reset.swap(0, Ordering::SeqCst) as f64;
        if total == 0.0 {
            return;
        }
        let active = total - idle;

        let utilization = (active * 1000.0 / total).round() / 10.0;

        debug!(
            active_secs = total - idle,
            total_secs = total,
            utilization = utilization,
            "Utilization metric published"
        );

        self.shared_metrics
            .worker_utilization
            .with_label_values(&[self.name.as_str()])
            .set(utilization);
    }
}

#[async_trait]
impl Run for Worker {
    #[instrument(skip_all, name = "custom_domains_worker", fields(name = self.name))]
    async fn run(&self, _token: CancellationToken) -> Result<(), anyhow::Error> {
        // Wait a bit until the rest is initialized
        sleep(Duration::from_secs(15)).await;
        self.run().await;
        Ok(())
    }
}

const fn validation_timeout_failure(timeout: Duration) -> TaskFailReason {
    TaskFailReason::Timeout {
        duration_secs: timeout.as_secs(),
    }
}

/// Formats a UNIX timestamp like chrono's `DateTime<Utc>` did, e.g. `2026-12-08 09:05:07 UTC`.
/// Values outside the years -9999 to 9999 fall back to the epoch, as chrono's
/// `unwrap_or_default()` did outside its wider range. Certificate dates are always within them.
fn format_log_timestamp(ts: UtcTimestamp) -> String {
    // `::time`, since `time` is `tokio::time` here
    ::time::OffsetDateTime::from_unix_timestamp(ts as i64)
        .unwrap_or(::time::OffsetDateTime::UNIX_EPOCH)
        .format(::time::macros::format_description!(
            "[year]-[month]-[day] [hour]:[minute]:[second] UTC"
        ))
        .unwrap_or_default()
}

/// Validates the domain of a task and returns its canister ID.
///
/// If a canister ID is provided, it is validated with limited checks. Otherwise, a full
/// validation derives the canister ID from DNS. Validation waits on the registrant's DNS
/// servers and canister, so it is cut off after `timeout`, however long the task may run.
async fn validate_task_domain(
    domain: &FQDN,
    validator: &dyn ValidatesDomains,
    canister_id: Option<Principal>,
    timeout: Duration,
) -> Result<Principal, TaskFailReason> {
    let validation = async {
        match canister_id {
            Some(v) => validator.validate_limited(domain).await.map(|()| v),
            None => validator.validate(domain).await,
        }
    };

    match time::timeout(timeout, validation).await {
        Ok(Ok(v)) => Ok(v),
        Ok(Err(e)) => Err(TaskFailReason::ValidationFailed(e.to_string())),
        Err(_) => Err(validation_timeout_failure(timeout)),
    }
}

/// Validates that the CAA records of the domain (and of `*.domain` if `wildcard`) allow the CA
/// to issue a certificate for it, within `timeout`. A lookup that fails or takes longer doesn't
/// fail the validation.
async fn validate_task_caa(
    domain: &FQDN,
    validator: &dyn ValidatesDomains,
    wildcard: bool,
    timeout: Duration,
) -> Result<(), TaskFailReason> {
    match time::timeout(timeout, validator.validate_caa(domain, wildcard)).await {
        Ok(Err(e)) => Err(TaskFailReason::ValidationFailed(e.to_string())),
        Ok(Ok(())) => Ok(()),
        Err(_) => {
            warn!("CAA validation timed out, not checking it");
            Ok(())
        }
    }
}

/// Seconds since the Unix epoch of a time to retry at, rounded up so that it isn't earlier: the
/// canister takes a retry time that has passed as none, and pauses orders for its default time
fn retry_timestamp(time: SystemTime) -> UtcTimestamp {
    let since_epoch = time
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default();
    since_epoch
        .as_secs()
        .saturating_add(u64::from(since_epoch.subsec_nanos() > 0))
}

/// Issues a certificate for the domain of a task: of an `Issue`, or of a `Renew` (a
/// `renewal`). The result tells whether the attempt created an order at the CA, and which rate
/// limit the CA answered with, if any: the canister paces the tasks that create orders with
/// them.
#[allow(clippy::too_many_arguments)]
async fn issue_task(
    domain: FQDN,
    validator: Arc<dyn ValidatesDomains>,
    acme_client: Arc<dyn AcmeCertificateClient>,
    task_id: UtcTimestamp,
    task_kind: TaskKind,
    wildcard: bool,
    canister_id: Option<Principal>,
    validation_timeout: Duration,
    renewal: bool,
) -> TaskResult {
    // Fails before an order is created
    let no_order = |domain, reason| {
        TaskResult::failure(domain, reason, task_id, task_kind).with_order_created(Some(false))
    };

    let validation_start = time::Instant::now();
    let canister_id =
        match validate_task_domain(&domain, validator.as_ref(), canister_id, validation_timeout)
            .await
        {
            Ok(v) => v,
            Err(reason) => return no_order(domain, reason),
        };

    Span::current().record("canister_id", canister_id.to_string());

    // The CA would refuse names whose CAA records exclude it. Checked within what's left of
    // the time for validation, so that the issuance still ends before the task's timeout.
    let caa_timeout = validation_timeout.saturating_sub(validation_start.elapsed());
    if let Err(reason) = validate_task_caa(&domain, validator.as_ref(), wildcard, caa_timeout).await
    {
        return no_order(domain, reason);
    }

    // No new order until the CA allows the account new ones again (renewals are exempt)
    if !renewal && let Some(until) = acme_client.new_orders_paused_until() {
        let rate_limit = RateLimit {
            account_wide: true,
            retry_at: Some(retry_timestamp(until)),
        };
        return no_order(domain, TaskFailReason::RateLimited).with_rate_limit(Some(rate_limit));
    }

    match issue_certificate(&domain, canister_id, wildcard, acme_client).await {
        Ok(output) => TaskResult::success(domain.clone(), output, task_id, task_kind)
            .with_order_created(Some(true)),
        Err(err) => {
            let acme_err = err.downcast_ref::<AcmeError>();
            let failure = match acme_err {
                Some(err) if err.rate_limited() => TaskFailReason::RateLimited,
                _ => TaskFailReason::GenericFailure(format_error_chain(&err)),
            };
            // The order that the attempt created counts as failed at the CA (against the
            // registrant, see `TaskResult::order_created`) only if the CA failed it, not if a
            // step on our side did (e.g. setting the challenge at the DNS provider, or
            // processing the certificate that the CA issued, which any other error comes from),
            // nor if the outcome is uncertain (e.g. the CA's answer didn't come, was a 5xx, or
            // refused a request rather than the order, as for a bad nonce), nor if the CA
            // rate-limited a later request (see `AcmeError::failed_at_ca`)
            let order_created = acme_err.and_then(|err| match err.order_created() {
                Some(true) => err.failed_at_ca().then_some(true),
                created => created,
            });
            let rate_limit = acme_err
                .and_then(AcmeError::rate_limit)
                .map(|limit| RateLimit {
                    account_wide: limit.account_wide,
                    retry_at: limit.retry_at.map(retry_timestamp),
                });
            TaskResult::failure(domain, failure, task_id, task_kind)
                .with_order_created(order_created)
                .with_rate_limit(rate_limit)
        }
    }
}

#[instrument(skip_all, fields(domain = %domain, canister_id = %canister_id))]
async fn issue_certificate(
    domain: &FQDN,
    canister_id: Principal,
    wildcard: bool,
    acme_client: Arc<dyn AcmeCertificateClient>,
) -> anyhow::Result<TaskOutput> {
    let domain_str = domain.to_string();

    // Build the SAN list: always the bare domain, plus `*.domain` when wildcard is requested
    let mut names = vec![domain_str.clone()];
    if wildcard {
        names.push(format!("*.{domain_str}"));
    }

    // Issue certificate
    let certificate = acme_client
        .issue(names, None)
        .await
        .context("certificate issuance failed")?;

    // Parse certificate chain
    let pem_str =
        std::str::from_utf8(&certificate.cert).context("certificate contains invalid UTF-8")?;

    let pems = parse_many(pem_str).context("failed to parse PEM certificates")?;

    let Some(first_cert) = pems.first() else {
        bail!("No certificates found in PEM chain");
    };

    // Extract validity period
    let (_, cert) = parse_x509_certificate(first_cert.contents())
        .context("failed to parse X509 certificate")?;

    // Validate that issued certificate is for the requested domain
    let subject_alt_names = cert
        .subject_alternative_name()?
        .map(|ext| &ext.value.general_names)
        .context("certificate has no Subject Alternative Name")?;

    let cert_domains: Vec<String> = subject_alt_names
        .iter()
        .filter_map(|name| match name {
            GeneralName::DNSName(dns) => Some(dns.to_string()),
            _ => None,
        })
        .collect();

    if !cert_domains.contains(&domain_str) {
        bail!("Certificate does not contain the requested domain: {domain_str}");
    }

    if wildcard && !cert_domains.contains(&format!("*.{domain_str}")) {
        bail!("Certificate does not contain the requested wildcard domain: *.{domain_str}");
    }

    let validity = cert.validity();
    let not_before = validity.not_before.to_datetime().unix_timestamp() as UtcTimestamp;
    let not_after = validity.not_after.to_datetime().unix_timestamp() as UtcTimestamp;

    if not_after <= not_before {
        bail!("Invalid certificate validity period: not_after <= not_before");
    }

    Ok(TaskOutput::Issue(IssueCertificateOutput::new(
        canister_id,
        certificate.cert,
        certificate.key,
        not_before,
        not_after,
    )))
}

async fn update_task(
    domain: FQDN,
    validator: Arc<dyn ValidatesDomains>,
    task_id: UtcTimestamp,
    task_kind: TaskKind,
    canister_id: Option<Principal>,
    validation_timeout: Duration,
) -> TaskResult {
    let canister_id =
        match validate_task_domain(&domain, validator.as_ref(), canister_id, validation_timeout)
            .await
        {
            Ok(v) => v,
            Err(reason) => return TaskResult::failure(domain, reason, task_id, task_kind),
        };

    Span::current().record("canister_id", canister_id.to_string());
    TaskResult::success(domain, TaskOutput::Update(canister_id), task_id, task_kind)
}

/// Revokes a certificate using the ACME protocol.
async fn revoke_certificate(
    cert: &[u8],
    acme_client: Arc<dyn AcmeCertificateClient>,
) -> anyhow::Result<()> {
    // Parse certificate chain
    let pem_str = std::str::from_utf8(cert).context("certificate contains invalid UTF-8")?;
    let pems = parse_many(pem_str).context("failed to parse PEM certificates")?;

    let Some(first_cert) = pems.first() else {
        bail!("No certificates found in PEM chain");
    };

    // Only the end-entity certificate is needed to initiate revocation
    let cert_der = CertificateDer::from(first_cert.contents().to_vec());

    let revocation_request = RevocationRequest {
        certificate: &cert_der,
        reason: Some(RevocationReason::CessationOfOperation),
    };

    acme_client
        .revoke(&revocation_request)
        .await
        .context("certificate revocation failed")?;

    Ok(())
}

#[instrument(skip_all, fields(domain = %domain))]
async fn revoke_certificate_with_metrics_update(
    domain: FQDN,
    certificate: &[u8],
    acme_client: Arc<dyn AcmeCertificateClient>,
    metrics: &WorkerMetrics,
) {
    match revoke_certificate(certificate, acme_client).await {
        Ok(_) => {
            info!("Certificate revocation succeeded");
            metrics
                .certificate_revocations
                .with_label_values(&["success"])
                .inc();
        }

        Err(err) => {
            error!(error = %err, "Certificate revocation failed");
            metrics
                .certificate_revocations
                .with_label_values(&["failure"])
                .inc();
        }
    }
}

/// Prometheus metrics for monitoring worker performance and activity.
#[derive(Clone)]
pub struct WorkerMetrics {
    /// Histogram tracking task execution durations
    pub task_executions: HistogramVec,
    /// Counter tracking task submissions (including attempts count)
    pub task_submissions: IntCounterVec,
    /// Counter tracking task fetches
    pub task_fetches: IntCounterVec,
    /// Gauge tracking worker utilization percentage
    pub worker_utilization: GaugeVec,
    /// Counter tracking certificate revocations by status
    pub certificate_revocations: IntCounterVec,
}

impl WorkerMetrics {
    pub fn new(registry: &Registry) -> Self {
        Self {
            task_executions: register_histogram_vec_with_registry!(
                "custom_domains_task_execution_duration_seconds",
                "Custom Domains: Task execution durations in seconds",
                &["worker_name", "task_kind", "status", "failure"],
                TASK_DURATION_BUCKETS.to_vec(),
                registry
            )
            .unwrap(),
            task_submissions: register_int_counter_vec_with_registry!(
                "custom_domains_task_submission_with_retries",
                "Custom Domains: Total number of task submission (with retries)",
                &[
                    "worker_name",
                    "task_kind",
                    "status",
                    "attempts",
                    "last_failure"
                ],
                registry
            )
            .unwrap(),
            task_fetches: register_int_counter_vec_with_registry!(
                "custom_domains_task_fetch",
                "Custom Domains: Total number of task fetching attempts",
                &["worker_name", "status", "failure"],
                registry
            )
            .unwrap(),
            worker_utilization: register_gauge_vec_with_registry!(
                "custom_domains_worker_utilization_percent",
                "Custom Domains: Worker utilization percentage",
                &["worker_name"],
                registry
            )
            .unwrap(),
            certificate_revocations: register_int_counter_vec_with_registry!(
                "custom_domains_certificate_revocation",
                "Custom Domains: Total number of certificate revocations by status",
                &["status"],
                registry
            )
            .unwrap(),
        }
    }
}

#[cfg(test)]
mod tests {
    use anyhow;
    use async_trait::async_trait;
    use candid::Principal;
    use fqdn::fqdn;
    use prometheus::Registry;
    use std::{sync::Arc, time::Duration};
    use tokio::{spawn, task, time::sleep};
    use tokio_util::sync::CancellationToken;

    use crate::principal;
    use crate::tls::acme::{
        Error as AcmeError, TokenManager,
        client::test::{MockCa, MockTokenManager, Stall, mock_client},
        instant_acme,
    };
    use crate::{
        custom_domains::base::{
            traits::{
                repository::{MockRepository, RepositoryError},
                validation::{MockValidatesDomains, ValidationError},
            },
            types::{
                task::{
                    IssueCertificateOutput, RateLimit, ScheduledTask, TaskFailReason, TaskKind,
                    TaskOutcome, TaskOutput, TaskResult,
                },
                worker::{Worker, WorkerConfig, WorkerMetrics, WorkerStopped, retry_timestamp},
            },
        },
        tls::acme::{AcmeCert, AcmeCertificateClient},
    };
    use crate::{
        rcgen::{CertificateParams, DnType, KeyPair},
        tls::acme::instant_acme::RevocationRequest,
    };
    use std::{sync::atomic::Ordering as AtomicOrdering, time::SystemTime};
    use tokio::sync::Notify;

    #[test]
    fn test_format_log_timestamp() {
        // As chrono's `DateTime<Utc>` was displayed
        assert_eq!(super::format_log_timestamp(0), "1970-01-01 00:00:00 UTC");
        assert_eq!(
            super::format_log_timestamp(1_700_000_000),
            "2023-11-14 22:13:20 UTC"
        );
        // The first and the last second of the years that a certificate can hold
        assert_eq!(
            super::format_log_timestamp(-62_167_219_200_i64 as u64),
            "0000-01-01 00:00:00 UTC"
        );
        assert_eq!(
            super::format_log_timestamp(253_402_300_799),
            "9999-12-31 23:59:59 UTC"
        );
        // That's -1 as `i64`
        assert_eq!(
            super::format_log_timestamp(u64::MAX),
            "1969-12-31 23:59:59 UTC"
        );
        // Out of range. chrono formatted years up to 262142, but no certificate holds them.
        assert_eq!(
            super::format_log_timestamp(253_402_300_800),
            "1970-01-01 00:00:00 UTC"
        );
        assert_eq!(
            super::format_log_timestamp(i64::MAX as u64),
            "1970-01-01 00:00:00 UTC"
        );
    }

    // A self-signed cert generated once and reused by MockAcmeClient, since key generation
    // and signing are expensive in unoptimized builds and would otherwise dominate the
    // timing-sensitive worker tests.
    fn mock_cert_pem() -> &'static str {
        static CERT_PEM: std::sync::OnceLock<String> = std::sync::OnceLock::new();
        CERT_PEM.get_or_init(|| {
            let key_pair = KeyPair::generate().unwrap();
            let mut params = CertificateParams::new(vec!["example.org".to_string()]).unwrap();
            params
                .distinguished_name
                .push(DnType::CommonName, "example.org");
            params.self_signed(&key_pair).unwrap().pem()
        })
    }

    // Mock ACME client that simulates certificate issuance and revocation
    struct MockAcmeClient;

    #[async_trait]
    impl AcmeCertificateClient for MockAcmeClient {
        async fn issue(
            &self,
            _names: Vec<String>,
            _private_key: Option<Vec<u8>>,
        ) -> Result<AcmeCert, AcmeError> {
            // Simulate some delay to make sure executor switching can happen
            sleep(Duration::from_millis(10)).await;

            Ok(AcmeCert {
                cert: mock_cert_pem().as_bytes().to_vec(),
                key: vec![],
            })
        }

        async fn revoke<'a>(&self, _request: &RevocationRequest<'a>) -> Result<(), AcmeError> {
            // Simulate some delay to make sure executor switching can happen
            sleep(Duration::from_millis(10)).await;
            Ok(())
        }
    }

    #[tokio::test]
    async fn test_worker_run() {
        // Warm up the cached mock certificate so the one-time generation cost isn't
        // counted against the timing budget below.
        mock_cert_pem();

        // Arrange
        let mut repository = MockRepository::new();
        repository
            .expect_fetch_next_task()
            .times(5..) // Expect at least 5 calls
            .returning(|| {
                Box::pin(async {
                    Ok(Some(ScheduledTask::new(
                        TaskKind::Issue,
                        fqdn!("example.org"),
                        123,
                        None,
                        false,
                        Some(principal!("rrkah-fqaaa-aaaaa-aaaaq-cai")),
                    )))
                })
            });

        repository
            .expect_submit_task_result()
            .times(5..) // Should be called for each task that gets executed
            .returning(|_| Box::pin(async { Ok(()) }));

        let mut validator = MockValidatesDomains::new();
        validator
            .expect_validate_limited()
            .returning(|_| Box::pin(async { Ok(()) }));
        validator
            .expect_validate_caa()
            .returning(|_, _| Box::pin(async { Ok(()) }));

        // Create worker with short polling interval to speed up the test
        let config =
            WorkerConfig::default().with_polling_interval_no_tasks(Duration::from_millis(10));

        let token = CancellationToken::new();

        let metrics = Arc::new(WorkerMetrics::new(&Registry::new()));

        let worker = Worker::new(
            "test_worker".to_string(),
            Arc::new(repository),
            Arc::new(validator),
            Arc::new(MockAcmeClient),
            config,
            metrics,
            token.clone(),
        );

        // Act: spawn worker in a separate task
        let worker_handle = task::spawn(async move {
            worker.run().await;
        });

        // Let the worker run for a short time to make multiple fetch and submit calls
        sleep(Duration::from_millis(80)).await;

        // Cancel the worker
        token.cancel();

        // Wait for the worker to finish
        worker_handle.await.unwrap();

        // Assert: mocks are verified automatically
    }

    /// ACME client whose issuance never ends, and which cleans up in the background
    #[derive(Default)]
    struct MockAcmeClientWithCleanup {
        issuing: tokio::sync::Notify,
        cleaned_up: std::sync::atomic::AtomicBool,
    }

    #[async_trait]
    impl AcmeCertificateClient for MockAcmeClientWithCleanup {
        async fn issue(
            &self,
            _names: Vec<String>,
            _private_key: Option<Vec<u8>>,
        ) -> Result<AcmeCert, AcmeError> {
            self.issuing.notify_one();
            std::future::pending().await
        }

        async fn revoke<'a>(&self, _request: &RevocationRequest<'a>) -> Result<(), AcmeError> {
            Ok(())
        }

        async fn wait_for_cleanup(&self) {
            sleep(Duration::from_millis(50)).await;
            self.cleaned_up
                .store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }

    /// An issuance interrupted by a shutdown cleans up its challenges in the background,
    /// which the worker must not abandon.
    #[tokio::test]
    async fn test_worker_waits_for_acme_cleanup_on_shutdown() {
        let mut repository = MockRepository::new();
        repository.expect_fetch_next_task().times(1).returning(|| {
            Box::pin(async {
                Ok(Some(ScheduledTask::new(
                    TaskKind::Issue,
                    fqdn!("example.org"),
                    123,
                    None,
                    false,
                    Some(principal!("rrkah-fqaaa-aaaaa-aaaaq-cai")),
                )))
            })
        });

        let mut validator = MockValidatesDomains::new();
        validator
            .expect_validate_limited()
            .returning(|_| Box::pin(async { Ok(()) }));
        validator
            .expect_validate_caa()
            .returning(|_, _| Box::pin(async { Ok(()) }));

        let acme_client = Arc::new(MockAcmeClientWithCleanup::default());
        let token = CancellationToken::new();

        let worker = Worker::new(
            "test_worker".to_string(),
            Arc::new(repository),
            Arc::new(validator),
            acme_client.clone(),
            WorkerConfig::default(),
            Arc::new(WorkerMetrics::new(&Registry::new())),
            token.clone(),
        );

        let worker_handle = task::spawn(async move {
            worker.run().await;
        });

        // Shut down while the issuance is in flight
        acme_client.issuing.notified().await;
        token.cancel();

        tokio::time::timeout(Duration::from_secs(5), worker_handle)
            .await
            .expect("the worker must stop")
            .unwrap();
        assert!(
            acme_client
                .cleaned_up
                .load(std::sync::atomic::Ordering::SeqCst)
        );
    }

    #[tokio::test]
    async fn test_execute_task_success() {
        // Arrange
        let repository = MockRepository::new();
        let mut validator = MockValidatesDomains::new();
        validator
            .expect_validate()
            .returning(|_| Box::pin(async { Ok(principal!("rrkah-fqaaa-aaaaa-aaaaq-cai")) }));
        validator
            .expect_validate_limited()
            .returning(|_| Box::pin(async { Ok(()) }));
        validator
            .expect_validate_deletion()
            .returning(|_| Box::pin(async { Ok(()) }));
        validator
            .expect_validate_caa()
            .returning(|_, _| Box::pin(async { Ok(()) }));

        let metrics = Arc::new(WorkerMetrics::new(&Registry::new()));

        let worker = Worker::new(
            "test_worker".to_string(),
            Arc::new(repository),
            Arc::new(validator),
            Arc::new(MockAcmeClient),
            WorkerConfig::default(),
            metrics,
            CancellationToken::new(),
        );

        let mut certificate = None;

        // Test all task kinds
        for (task_kind, canister_id) in [
            (
                TaskKind::Issue,
                Some(principal!("rrkah-fqaaa-aaaaa-aaaaq-cai")),
            ),
            (TaskKind::Renew, None),
            (TaskKind::Update, None),
            (TaskKind::Delete, None),
        ] {
            let task = ScheduledTask::new(
                task_kind,
                fqdn!("example.org"),
                123,
                certificate.clone(),
                false,
                canister_id,
            );

            // Act
            let result = worker.execute_task_with_timeout(task.clone()).await;

            // For Issue and Renew tasks, capture the issued certificate to pass it to Delete task
            if task_kind == TaskKind::Issue || task_kind == TaskKind::Renew {
                certificate = match result.clone().outcome {
                    TaskOutcome::Failure(_) => panic!("Expected success"),
                    TaskOutcome::Success(v) => match v {
                        TaskOutput::Issue(output) => Some(output.cert),
                        _ => panic!("Expected certificate"),
                    },
                };
            }

            // Assert
            assert!(result.is_success());
            assert_eq!(result.domain, task.domain);
            assert_eq!(result.task_id, task.task_id);
            assert_eq!(result.task_kind, task.kind);
            assert!(result.duration > Duration::ZERO);
            assert!(matches!(result.outcome, TaskOutcome::Success(_)));
        }
    }

    fn worker_with(
        validator: MockValidatesDomains,
        acme_client: Arc<dyn AcmeCertificateClient>,
    ) -> Worker {
        Worker::new(
            "test_worker".to_string(),
            Arc::new(MockRepository::new()),
            Arc::new(validator),
            acme_client,
            WorkerConfig::default(),
            Arc::new(WorkerMetrics::new(&Registry::new())),
            CancellationToken::new(),
        )
    }

    /// A name whose CAA records exclude the CA is not ordered
    #[tokio::test]
    async fn test_names_excluded_by_caa_are_not_ordered() {
        let mut validator = MockValidatesDomains::new();
        validator
            .expect_validate_limited()
            .returning(|_| Box::pin(async { Ok(()) }));
        validator
            .expect_validate_caa()
            .withf(|domain, wildcard| *domain == fqdn!("example.org") && *wildcard)
            .returning(|_, _| {
                Box::pin(async {
                    Err(ValidationError::CaaForbidsIssuance {
                        name: "*.example.org".into(),
                    })
                })
            });

        // An ACME client whose CA answers every order
        let stuck = Arc::new(Notify::new());
        let ca = MockCa::new(Stall::Never, stuck.clone());
        let orders = ca.orders();
        let tm = Arc::new(MockTokenManager::new(2, stuck));
        let worker = worker_with(validator, Arc::new(mock_client(ca, tm, |b| b).await));

        let task = ScheduledTask::new(
            TaskKind::Issue,
            fqdn!("example.org"),
            123,
            None,
            true,
            Some(principal!("rrkah-fqaaa-aaaaa-aaaaq-cai")),
        );
        let result = worker.execute_task_with_timeout(task).await;

        assert_eq!(
            result.outcome,
            TaskOutcome::Failure(TaskFailReason::ValidationFailed(
                "DNS CAA records of *.example.org don't allow the CA to issue certificates for it"
                    .into()
            ))
        );
        assert_eq!(result.order_created, Some(false));
        assert_eq!(orders.load(AtomicOrdering::SeqCst), 0);
    }

    /// Token manager of a DNS provider that fails to set the challenge tokens (if `set_fails`),
    /// or else to unset them
    struct FailingTokenManager {
        set_fails: bool,
    }

    #[async_trait]
    impl TokenManager for FailingTokenManager {
        async fn set(&self, _id: &str, _token: &str) -> Result<(), anyhow::Error> {
            match self.set_fails {
                true => Err(anyhow::anyhow!("DNS provider unavailable")),
                false => Ok(()),
            }
        }

        async fn unset(&self, _id: &str, _token: &str) -> Result<(), anyhow::Error> {
            Err(anyhow::anyhow!("DNS provider unavailable"))
        }

        async fn verify(&self, _id: &str, _token: &str) -> Result<(), anyhow::Error> {
            Ok(())
        }
    }

    /// ACME client whose issuances fail with the error that it makes
    struct FailingAcmeClient(fn() -> AcmeError);

    #[async_trait]
    impl AcmeCertificateClient for FailingAcmeClient {
        async fn issue(
            &self,
            _names: Vec<String>,
            _private_key: Option<Vec<u8>>,
        ) -> Result<AcmeCert, AcmeError> {
            Err(self.0())
        }

        async fn revoke<'a>(&self, _request: &RevocationRequest<'a>) -> Result<(), AcmeError> {
            Ok(())
        }
    }

    /// Attempts that fail at a step on our side after the order was created (at the DNS
    /// provider, or processing the certificate that the CA issued), or with an uncertain
    /// outcome (an error of the CA, or a timeout), report the order as spent but not failed,
    /// unlike those that the CA fails: the canister counts only the latter against the
    /// registrant
    #[tokio::test]
    async fn test_failures_on_our_side_are_not_failed_orders() {
        let validator = || {
            let mut validator = MockValidatesDomains::new();
            validator
                .expect_validate_limited()
                .returning(|_| Box::pin(async { Ok(()) }));
            validator
                .expect_validate_caa()
                .returning(|_, _| Box::pin(async { Ok(()) }));
            validator
        };
        let task = |domain| {
            ScheduledTask::new(
                TaskKind::Issue,
                domain,
                123,
                None,
                false,
                Some(principal!("rrkah-fqaaa-aaaaa-aaaaq-cai")),
            )
        };
        let failed = |result: &TaskResult| {
            matches!(
                result.outcome,
                TaskOutcome::Failure(TaskFailReason::GenericFailure(_))
            )
        };

        // The DNS provider fails to set the challenge, or to unset it after the CA issued
        for set_fails in [true, false] {
            let ca = MockCa::new(Stall::Never, Arc::new(Notify::new()));
            let orders = ca.orders();
            let tm = Arc::new(FailingTokenManager { set_fails });
            let worker = worker_with(validator(), Arc::new(mock_client(ca, tm, |b| b).await));
            let result = worker
                .execute_task_with_timeout(task(fqdn!("foo.test")))
                .await;
            assert!(failed(&result), "{:?}", result.outcome);
            assert_eq!(result.order_created, None, "{set_fails}");
            assert_eq!(orders.load(AtomicOrdering::SeqCst), 1);
        }

        // The certificate that the CA issued isn't for the name
        let worker = worker_with(validator(), Arc::new(MockAcmeClient));
        let result = worker
            .execute_task_with_timeout(task(fqdn!("example.com")))
            .await;
        assert!(failed(&result), "{:?}", result.outcome);
        assert_eq!(result.order_created, None);

        // The CA answered with an error of its own, or didn't make the order ready in time
        let uncertain: [fn() -> AcmeError; 2] = [
            || {
                let problem = serde_json::from_value(serde_json::json!({
                    "type": "urn:ietf:params:acme:error:serverInternal",
                    "detail": "internal error",
                    "status": 500,
                }))
                .unwrap();
                AcmeError::UnableToFinalizeOrder(instant_acme::Error::Api(problem))
            },
            || AcmeError::OrderUnableToReachReadyStatus(instant_acme::Error::Timeout(None)),
        ];
        for error in uncertain {
            let worker = worker_with(validator(), Arc::new(FailingAcmeClient(error)));
            let result = worker
                .execute_task_with_timeout(task(fqdn!("example.org")))
                .await;
            assert!(failed(&result), "{:?}", result.outcome);
            assert_eq!(result.order_created, None, "{:?}", result.outcome);
        }

        // The CA failed the order
        let worker = worker_with(
            validator(),
            Arc::new(FailingAcmeClient(|| {
                let problem = serde_json::from_value(serde_json::json!({
                    "type": "urn:ietf:params:acme:error:caa",
                    "detail": "CAA record forbids issuance",
                    "status": 403,
                }))
                .unwrap();
                AcmeError::OrderUnableToReachReadyStatus(instant_acme::Error::Api(problem))
            })),
        );
        let result = worker
            .execute_task_with_timeout(task(fqdn!("example.org")))
            .await;
        assert!(failed(&result), "{:?}", result.outcome);
        assert_eq!(result.order_created, Some(true));
    }

    /// Once the CA answered with a rate limit of the account's new orders, no new order is
    /// requested until the time it said (the client bounds it), but renewals are, and the
    /// results tell the canister
    #[tokio::test]
    async fn test_account_rate_limit_stops_new_orders() {
        let mut validator = MockValidatesDomains::new();
        validator
            .expect_validate_limited()
            .returning(|_| Box::pin(async { Ok(()) }));
        validator
            .expect_validate_caa()
            .returning(|_, _| Box::pin(async { Ok(()) }));

        let stuck = Arc::new(Notify::new());
        let ca = MockCa::new(Stall::Never, stuck.clone()).with_rate_limit(
            "too many new orders (300) from this account in the last 3h0m0s, retry after 2999-01-01 00:00:00 UTC: see https://letsencrypt.org/docs/rate-limits/#new-orders-per-account",
        );
        let orders = ca.orders();
        let tm = Arc::new(MockTokenManager::new(2, stuck));
        let worker = worker_with(validator, Arc::new(mock_client(ca, tm, |b| b).await));
        let task = |kind, cert| {
            ScheduledTask::new(
                kind,
                fqdn!("example.org"),
                123,
                cert,
                false,
                Some(principal!("rrkah-fqaaa-aaaaa-aaaaq-cai")),
            )
        };

        // The CA's answer, with the retry time it said
        let result = worker
            .execute_task_with_timeout(task(TaskKind::Issue, None))
            .await;
        assert_eq!(
            result.outcome,
            TaskOutcome::Failure(TaskFailReason::RateLimited)
        );
        assert_eq!(result.order_created, Some(false));
        assert_eq!(
            result.rate_limit,
            Some(RateLimit {
                account_wide: true,
                retry_at: Some(32_472_144_000),
            })
        );
        assert_eq!(orders.load(AtomicOrdering::SeqCst), 1);

        // No new order goes out until then (at most `MAX_ACCOUNT_RATE_LIMIT_PAUSE`)
        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let result = worker
            .execute_task_with_timeout(task(TaskKind::Issue, None))
            .await;
        assert_eq!(
            result.outcome,
            TaskOutcome::Failure(TaskFailReason::RateLimited)
        );
        assert_eq!(result.order_created, Some(false));
        let limit = result.rate_limit.unwrap();
        assert!(limit.account_wide);
        let retry_at = limit.retry_at.unwrap();
        assert!(retry_at > now + 3 * 3600 - 60 && retry_at <= now + 3 * 3600 + 60);
        assert_eq!(orders.load(AtomicOrdering::SeqCst), 1);

        // But renewals are ordered (Let's Encrypt exempts them), also one without the
        // certificate (which the canister leaves out if it's too large to send), which the
        // canister counts as a renewal too
        for cert in [Some(b"cert".to_vec()), None] {
            let result = worker
                .execute_task_with_timeout(task(TaskKind::Renew, cert))
                .await;
            assert_eq!(
                result.outcome,
                TaskOutcome::Failure(TaskFailReason::RateLimited)
            );
        }
        assert_eq!(orders.load(AtomicOrdering::SeqCst), 3);
    }

    /// ACME client whose new orders are paused until the given time
    struct PausedAcmeClient(SystemTime);

    #[async_trait]
    impl AcmeCertificateClient for PausedAcmeClient {
        async fn issue(
            &self,
            _names: Vec<String>,
            _private_key: Option<Vec<u8>>,
        ) -> Result<AcmeCert, AcmeError> {
            unreachable!("no order is created during the pause")
        }

        async fn revoke<'a>(&self, _request: &RevocationRequest<'a>) -> Result<(), AcmeError> {
            Ok(())
        }

        fn new_orders_paused_until(&self) -> Option<SystemTime> {
            Some(self.0)
        }
    }

    /// A pause that ends within a second tells the canister the next whole second, not one
    /// that may have passed
    #[tokio::test]
    async fn test_retry_times_of_local_pauses_round_up() {
        let mut validator = MockValidatesDomains::new();
        validator
            .expect_validate_limited()
            .returning(|_| Box::pin(async { Ok(()) }));
        validator
            .expect_validate_caa()
            .returning(|_, _| Box::pin(async { Ok(()) }));
        let until = SystemTime::UNIX_EPOCH + Duration::from_millis(32_472_144_000_001);
        let worker = worker_with(validator, Arc::new(PausedAcmeClient(until)));
        let task = ScheduledTask::new(
            TaskKind::Issue,
            fqdn!("example.org"),
            123,
            None,
            false,
            Some(principal!("rrkah-fqaaa-aaaaa-aaaaq-cai")),
        );

        let result = worker.execute_task_with_timeout(task).await;
        assert_eq!(
            result.outcome,
            TaskOutcome::Failure(TaskFailReason::RateLimited)
        );
        assert_eq!(
            result.rate_limit,
            Some(RateLimit {
                account_wide: true,
                retry_at: Some(32_472_144_001),
            })
        );

        // A whole second stays as it is
        let at = SystemTime::UNIX_EPOCH + Duration::from_secs(32_472_144_000);
        assert_eq!(retry_timestamp(at), 32_472_144_000);
    }

    #[tokio::test]
    async fn test_execute_task_with_validation_failure() {
        // Arrange
        let repository = MockRepository::new();
        let mut validator = MockValidatesDomains::new();
        validator.expect_validate().returning(|_| {
            Box::pin(async {
                Err(ValidationError::UnexpectedError(anyhow::anyhow!(
                    "Domain validation failed"
                )))
            })
        });

        let metrics = Arc::new(WorkerMetrics::new(&Registry::new()));

        let worker = Worker::new(
            "test_worker".to_string(),
            Arc::new(repository),
            Arc::new(validator),
            Arc::new(MockAcmeClient),
            WorkerConfig::default(),
            metrics,
            CancellationToken::new(),
        );

        let task = ScheduledTask::new(
            TaskKind::Issue,
            fqdn!("example.org"),
            123,
            None,
            false,
            None,
        );

        // Act
        let result = worker.execute_task_with_timeout(task.clone()).await;

        // Assert
        assert!(!result.is_success());
        assert_eq!(result.domain, task.domain);
        assert_eq!(result.task_id, task.task_id);
        assert_eq!(result.task_kind, task.kind);
        assert!(result.duration > Duration::ZERO);
        assert_eq!(
            result.outcome,
            TaskOutcome::Failure(TaskFailReason::ValidationFailed(
                "Domain validation failed".to_string()
            ))
        );
    }

    #[tokio::test]
    async fn test_execute_task_with_timeout() {
        // Arrange
        let repository = MockRepository::new();
        let mut validator = MockValidatesDomains::new();
        validator.expect_validate_limited().returning(|_| {
            Box::pin(async {
                // Slow validation causing task timeout
                sleep(Duration::from_millis(100)).await;
                Ok(())
            })
        });

        let metrics = Arc::new(WorkerMetrics::new(&Registry::new()));

        let worker = Worker::new(
            "test_worker".to_string(),
            Arc::new(repository),
            Arc::new(validator),
            Arc::new(MockAcmeClient),
            WorkerConfig::default().with_task_timeout(Duration::from_millis(10)), // Set very short timeout
            metrics,
            CancellationToken::new(),
        );

        let task = ScheduledTask::new(
            TaskKind::Issue,
            fqdn!("example.org"),
            123,
            None,
            false,
            Some(principal!("rrkah-fqaaa-aaaaa-aaaaq-cai")),
        );

        // Act
        let result = worker.execute_task_with_timeout(task.clone()).await;

        // Assert
        assert!(!result.is_success());
        assert_eq!(result.domain, task.domain);
        assert_eq!(result.task_id, task.task_id);
        assert_eq!(result.task_kind, task.kind);
        assert!(result.duration > Duration::ZERO);
        assert_eq!(
            result.outcome,
            TaskOutcome::Failure(TaskFailReason::Timeout { duration_secs: 0 })
        );
    }

    #[tokio::test]
    async fn test_slow_validation_is_cut_off_before_task_timeout() {
        // A registrant's DNS servers and canister answering as slowly as they like
        let mut validator = MockValidatesDomains::new();
        validator.expect_validate().returning(|_| {
            Box::pin(async {
                sleep(Duration::from_secs(600)).await;
                Ok(principal!("rrkah-fqaaa-aaaaa-aaaaq-cai"))
            })
        });
        validator.expect_validate_deletion().returning(|_| {
            Box::pin(async {
                sleep(Duration::from_secs(600)).await;
                Ok(())
            })
        });

        let worker = Worker::new(
            "test_worker".to_string(),
            Arc::new(MockRepository::new()),
            Arc::new(validator),
            Arc::new(MockAcmeClient),
            // The default task timeout is left as is
            WorkerConfig::default().with_validation_timeout(Duration::from_millis(50)),
            Arc::new(WorkerMetrics::new(&Registry::new())),
            CancellationToken::new(),
        );

        for kind in [
            TaskKind::Issue,
            TaskKind::Renew,
            TaskKind::Update,
            TaskKind::Delete,
        ] {
            let task = ScheduledTask::new(kind, fqdn!("example.org"), 123, None, false, None);

            let result = worker.execute_task_with_timeout(task).await;

            assert_eq!(
                result.outcome,
                TaskOutcome::Failure(TaskFailReason::Timeout { duration_secs: 0 }),
                "{kind:?}"
            );
            assert!(result.duration < Duration::from_secs(5), "{kind:?}");
        }
    }

    #[tokio::test]
    async fn test_submit_task_result_success() {
        // Arrange
        let mut repository = MockRepository::new();
        repository
            .expect_submit_task_result()
            .times(1)
            .returning(|_| Box::pin(async { Ok(()) }));

        let registry = Registry::new();
        let metrics = Arc::new(WorkerMetrics::new(&registry));
        let worker = Worker::new(
            "test_worker".to_string(),
            Arc::new(repository),
            Arc::new(MockValidatesDomains::new()),
            Arc::new(MockAcmeClient),
            WorkerConfig::default(),
            metrics,
            CancellationToken::new(),
        );

        let task = ScheduledTask::new(
            TaskKind::Issue,
            fqdn!("example.org"),
            123,
            None,
            false,
            Some(principal!("rrkah-fqaaa-aaaaa-aaaaq-cai")),
        );

        let task_result = TaskResult::success(
            task.domain.clone(),
            TaskOutput::Issue(IssueCertificateOutput::new(
                Principal::from_text("rrkah-fqaaa-aaaaa-aaaaq-cai").unwrap(),
                vec![],
                vec![],
                123,
                456,
            )),
            task.task_id,
            task.kind,
        );

        // Act
        let result = worker.submit_task_result(&task, task_result).await;

        // Assert
        assert!(result.is_ok());
        let metric_families = registry.gather();
        let submission_metric = metric_families
            .iter()
            .find(|family| family.name() == "custom_domains_task_submission_with_retries")
            .expect("custom_domains_task_submission_with_retries metric should exist");
        let metric = submission_metric
            .get_metric()
            .iter()
            .find(|m| {
                let labels = m.get_label();
                labels
                    .iter()
                    .any(|l| l.name() == "worker_name" && l.value() == "test_worker")
                    && labels
                        .iter()
                        .any(|l| l.name() == "task_kind" && l.value() == "issue")
                    && labels
                        .iter()
                        .any(|l| l.name() == "attempts" && l.value() == "1")
                    && labels
                        .iter()
                        .any(|l| l.name() == "status" && l.value() == "success")
            })
            .expect("no metric found");
        assert_eq!(metric.get_counter().value, Some(1.0));
    }

    #[tokio::test]
    async fn test_submit_task_result_with_retries_eventual_success() {
        // Arrange
        let mut repository = MockRepository::new();
        repository
            .expect_submit_task_result()
            .times(3) // First 2 calls fail, 3rd succeeds
            .returning({
                let mut call_count = 0;
                move |_| {
                    call_count += 1;
                    Box::pin(async move {
                        if call_count < 3 {
                            Err(RepositoryError::InternalError(anyhow::anyhow!(
                                "Unexpected failure"
                            )))
                        } else {
                            Ok(())
                        }
                    })
                }
            });

        let config = WorkerConfig::default()
            .with_task_submit_timeout(Duration::from_secs(10))
            .with_task_resubmit_interval(Duration::from_millis(10));

        let registry = Registry::new();
        let metrics = Arc::new(WorkerMetrics::new(&registry));
        let worker = Worker::new(
            "test_worker".to_string(),
            Arc::new(repository),
            Arc::new(MockValidatesDomains::new()),
            Arc::new(MockAcmeClient),
            config,
            metrics,
            CancellationToken::new(),
        );

        let task = ScheduledTask::new(
            TaskKind::Update,
            fqdn!("example.com"),
            456,
            None,
            false,
            None,
        );

        let task_result = TaskResult::failure(
            task.domain.clone(),
            TaskFailReason::ValidationFailed("some error".to_string()),
            task.task_id,
            task.kind,
        );

        // Act
        let result = worker.submit_task_result(&task, task_result).await;

        // Assert
        assert!(result.is_ok());
        let metric_families = registry.gather();
        let submission_metric = metric_families
            .iter()
            .find(|family| family.name() == "custom_domains_task_submission_with_retries")
            .expect("custom_domains_task_submission_with_retries metric should exist");
        let metric = submission_metric
            .get_metric()
            .iter()
            .find(|m| {
                let labels = m.get_label();
                labels
                    .iter()
                    .any(|l| l.name() == "worker_name" && l.value() == "test_worker")
                    && labels
                        .iter()
                        .any(|l| l.name() == "task_kind" && l.value() == "update")
                    && labels
                        .iter()
                        .any(|l| l.name() == "attempts" && l.value() == "3")
                    && labels
                        .iter()
                        .any(|l| l.name() == "status" && l.value() == "success")
            })
            .expect("no metric found");
        assert_eq!(metric.get_counter().value, Some(1.0));
    }

    #[tokio::test]
    async fn test_submit_task_result_timeout_after_retries() {
        // Arrange
        let mut repository = MockRepository::new();
        repository
            .expect_submit_task_result()
            .times(5..) // Expect multiple calls until timeout
            .returning(|_| {
                Box::pin(async {
                    Err(RepositoryError::InternalError(anyhow::anyhow!(
                        "Some persistent failure"
                    )))
                })
            });

        let registry = Registry::new();
        let config = WorkerConfig::default()
            .with_task_submit_timeout(Duration::from_millis(100)) // Some short timeout
            .with_task_resubmit_interval(Duration::from_millis(10));

        let metrics = Arc::new(WorkerMetrics::new(&registry));
        let worker = Worker::new(
            "test_worker".to_string(),
            Arc::new(repository),
            Arc::new(MockValidatesDomains::new()),
            Arc::new(MockAcmeClient),
            config,
            metrics,
            CancellationToken::new(),
        );

        let task = ScheduledTask::new(
            TaskKind::Issue,
            fqdn!("example.net"),
            123,
            None,
            false,
            Some(principal!("rrkah-fqaaa-aaaaa-aaaaq-cai")),
        );

        let task_result = TaskResult::success(
            task.domain.clone(),
            TaskOutput::Issue(IssueCertificateOutput::new(
                Principal::from_text("rrkah-fqaaa-aaaaa-aaaaq-cai").unwrap(),
                vec![],
                vec![],
                123,
                456,
            )),
            task.task_id,
            task.kind,
        );

        // Act
        let result = worker.submit_task_result(&task, task_result).await;

        // Assert
        assert!(result.is_ok()); // Function should succeed even if all submissions fails
        let metric_families = registry.gather();
        assert!(!metric_families.is_empty());
    }

    #[tokio::test]
    async fn test_submit_task_result_cancellation_during_retry() {
        // Arrange
        let mut repository = MockRepository::new();
        repository.expect_submit_task_result().returning(|_| {
            Box::pin(async {
                // Slow execution that allows cancellation to kick in
                sleep(Duration::from_millis(2000)).await;
                Err(RepositoryError::InternalError(anyhow::anyhow!(
                    "Some unexpected failure"
                )))
            })
        });

        let token = CancellationToken::new();
        let metrics = Arc::new(WorkerMetrics::new(&Registry::new()));
        let worker = Worker::new(
            "test_worker".to_string(),
            Arc::new(repository),
            Arc::new(MockValidatesDomains::new()),
            Arc::new(MockAcmeClient),
            WorkerConfig::default(),
            metrics,
            token.clone(),
        );

        let task = ScheduledTask::new(
            TaskKind::Delete,
            fqdn!("example.org"),
            123,
            Some(vec![]),
            false,
            None,
        );

        let task_result = TaskResult::success(
            task.domain.clone(),
            TaskOutput::Delete,
            task.task_id,
            task.kind,
        );

        // Act: spawn submission in the background
        let handle = spawn(async move { worker.submit_task_result(&task, task_result).await });

        // Cancel worker after a short delay
        sleep(Duration::from_millis(25)).await;
        token.cancel();

        let result = handle.await.unwrap();

        // Assert:
        assert_eq!(result.unwrap_err(), WorkerStopped);
    }
}
