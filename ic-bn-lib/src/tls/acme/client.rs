use std::{
    mem,
    pin::Pin,
    sync::{Arc, Mutex, PoisonError, Weak},
    time::{Duration, SystemTime},
};

use ahash::AHashMap;
use anyhow::{Context, anyhow};
use async_trait::async_trait;
use bytes::Bytes;
use futures::future::join_all;
use http::Request;
use hyper_util::client::legacy::{Client as HyperClient, connect::HttpConnector};
use instant_acme::{
    Account, AccountBuilder, AccountCredentials, AuthorizationHandle, AuthorizationStatus,
    BodyWrapper, BytesResponse, ChallengeHandle, ChallengeType, Error as AcmeError,
    HttpClient as AcmeHttpClientTrait, Identifier, NewAccount, NewOrder, Order, OrderStatus,
    RetryPolicy, RevocationRequest,
};
use itertools::Itertools;
use rcgen::{CertificateParams, DistinguishedName, KeyPair};
use rustls::ClientConfig;
use tokio::{runtime::Handle, task::JoinHandle};
use tokio_util::task::TaskTracker;
use tracing::{Instrument, Span, debug, info, instrument, warn};

use crate::{
    RetryError,
    dns::resolvers::{CloneableHyperDnsResolver, Resolver},
    http::client::{ClientOptions, clients_hyper},
    retry_async,
    tls::{
        acme::{AcmeCert, AcmeCertificateClient, AcmeUrl, Error, TokenManager},
        verify::NoopServerCertVerifier,
    },
};

pub struct HttpClient<R> {
    cli: HyperClient<hyper_rustls::HttpsConnector<HttpConnector<R>>, BodyWrapper<Bytes>>,
    timeout: Duration,
    timeout_read: Duration,
}

impl Default for HttpClient<Resolver> {
    fn default() -> Self {
        Self::new(ClientOptions::default(), Resolver::default())
    }
}

impl HttpClient<Resolver> {
    /// Create a client with TLS certificate verification disabled.
    /// To be used only in tests.
    pub fn default_insecure() -> Self {
        let mut opts = ClientOptions::default();
        opts.tls_config = Some(
            ClientConfig::builder()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(NoopServerCertVerifier::default()))
                .with_no_client_auth(),
        );

        Self::new(opts, Resolver::default())
    }
}

impl<R: CloneableHyperDnsResolver> HttpClient<R> {
    /// Create a new ACME HTTP client
    pub fn new(opts: ClientOptions, resolver: R) -> Self {
        Self {
            timeout: opts.timeout,
            timeout_read: opts.timeout_read,
            cli: clients_hyper::new(opts, resolver),
        }
    }
}

impl<R: CloneableHyperDnsResolver> AcmeHttpClientTrait for HttpClient<R> {
    fn request(
        &self,
        req: Request<BodyWrapper<Bytes>>,
    ) -> Pin<Box<dyn Future<Output = Result<BytesResponse, AcmeError>> + Send>> {
        let fut = clients_hyper::request_with_timeouts(
            self.cli.request(req),
            self.timeout,
            self.timeout_read,
        );

        Box::pin(async move {
            match fut.await {
                Ok(rsp) => Ok(BytesResponse::from(rsp)),
                Err(e) => Err(AcmeError::Other(Box::new(e))),
            }
        })
    }
}

/// Client options
pub struct Opts {
    pub challenge: ChallengeType,
    pub url: AcmeUrl,
    pub order_timeout: Duration,
    pub token_timeout: Duration,
    /// Limit for a whole issuance, except for the cleanup of its challenge tokens
    pub issue_timeout: Duration,
    /// Limit for unsetting the challenge tokens of an issuance, which can go on in the background
    /// after `issue()` returns. Waiting beforehand for tokens still being set and for the
    /// removals of other issuances of the same identifiers is given that long as well, so the
    /// cleanup ends within twice this.
    pub cleanup_timeout: Duration,
    /// How long `issue()` waits for the cleanup before leaving it to the background
    pub cleanup_wait: Duration,
}

impl Default for Opts {
    fn default() -> Self {
        Self {
            challenge: ChallengeType::Dns01,
            url: AcmeUrl::LetsEncryptStaging,
            order_timeout: Duration::from_secs(60),
            token_timeout: Duration::from_secs(60),
            // Leaves room for the per-step limits above with two authorizations (wildcard)
            issue_timeout: Duration::from_secs(5 * 60),
            cleanup_timeout: Duration::from_secs(3 * 60),
            cleanup_wait: Duration::from_secs(60),
        }
    }
}

/// How long new orders are paused after a rate limit of the whole account without a retry time
const DEFAULT_ACCOUNT_RATE_LIMIT_PAUSE: Duration = Duration::from_secs(5 * 60);

/// Longest pause of new orders after a rate limit of the whole account: the window of Let's
/// Encrypt's new orders per account (3 hours). Bounds what a wrong retry time does.
const MAX_ACCOUNT_RATE_LIMIT_PAUSE: Duration = Duration::from_secs(3 * 60 * 60);

/// Builder for the ACME [`Client`]
pub struct ClientBuilder {
    opts: Opts,
    account: Option<Account>,
    account_builder: Option<AccountBuilder>,
    token_manager: Option<Arc<dyn TokenManager>>,
}

impl Default for ClientBuilder {
    fn default() -> Self {
        Self::new(Box::new(HttpClient::default()))
    }
}

impl ClientBuilder {
    /// Create a new builder with a provided HTTP client implementation
    pub fn new(client: Box<dyn AcmeHttpClientTrait>) -> Self {
        Self {
            opts: Opts::default(),
            account: None,
            account_builder: Some(Account::builder_with_http(client)),
            token_manager: None,
        }
    }

    /// Create a new builder that creates an HTTP client from provided options & resolver
    pub fn new_with_http_opts<R: CloneableHyperDnsResolver>(
        opts: ClientOptions,
        resolver: R,
    ) -> Self {
        let client = HttpClient::new(opts, resolver);
        Self::new(Box::new(client))
    }

    /// Create the account with the provided contact
    pub async fn create_account(
        mut self,
        contact: &str,
    ) -> Result<(Self, AccountCredentials), AcmeError> {
        let (account, creds) = self
            .account_builder
            .take()
            .ok_or_else(|| {
                AcmeError::Other(Box::new(std::io::Error::other("account already loaded")))
            })?
            .create(
                &NewAccount {
                    contact: &[&format!("mailto:{contact}")],
                    terms_of_service_agreed: true,
                    only_return_existing: false,
                },
                self.opts.url.to_string(),
                None,
            )
            .await?;

        self.account = Some(account);
        Ok((self, creds))
    }

    /// Restore the account from the provided credentials
    pub async fn load_account(
        mut self,
        credentials: AccountCredentials,
    ) -> Result<Self, AcmeError> {
        let account = self
            .account_builder
            .take()
            .ok_or_else(|| {
                AcmeError::Other(Box::new(std::io::Error::other("account already loaded")))
            })?
            .from_credentials(credentials)
            .await?;

        self.account = Some(account);
        Ok(self)
    }

    /// Build the client
    pub async fn build(self) -> Result<Client, Error> {
        let account = self
            .account
            .context("no account has been created or loaded")?;
        let token_manager = self.token_manager.context("no token manager provided")?;

        Ok(Client::new(self.opts, account, token_manager))
    }

    /// Use the provided token manager
    pub fn with_token_manager(mut self, token_manager: Arc<dyn TokenManager>) -> Self {
        self.token_manager = Some(token_manager);
        self
    }

    /// Set the order timeout.
    /// Default is 60s.
    pub const fn with_order_timeout(mut self, order_timeout: Duration) -> Self {
        self.opts.order_timeout = order_timeout;
        self
    }

    /// Set the token timeout.
    /// Default is 60s.
    pub const fn with_token_timeout(mut self, token_timeout: Duration) -> Self {
        self.opts.token_timeout = token_timeout;
        self
    }

    /// Set the limit for a whole issuance, except for the cleanup of its challenge tokens.
    /// Together with the cleanup wait it should fit under any deadline that the caller
    /// imposes on `issue()`. Default is 5min.
    pub const fn with_issue_timeout(mut self, issue_timeout: Duration) -> Self {
        self.opts.issue_timeout = issue_timeout;
        self
    }

    /// Set the limit for unsetting the challenge tokens of an issuance, which can go on in the
    /// background after `issue()` returns. It should cover the whole removal with the DNS
    /// provider (e.g. lookups, pagination & deletion). Waiting for other issuances' removals
    /// of the same identifiers gets as long, so the cleanup ends within twice this.
    /// Default is 3min.
    pub const fn with_cleanup_timeout(mut self, cleanup_timeout: Duration) -> Self {
        self.opts.cleanup_timeout = cleanup_timeout;
        self
    }

    /// Set how long `issue()` waits for the cleanup of the challenge tokens before leaving it
    /// to the background. Default is 60s.
    pub const fn with_cleanup_wait(mut self, cleanup_wait: Duration) -> Self {
        self.opts.cleanup_wait = cleanup_wait;
        self
    }

    /// Set the ACME URL.
    /// Default is LetsEncrypt Staging.
    pub fn with_acme_url(mut self, url: AcmeUrl) -> Self {
        self.opts.url = url;
        self
    }

    /// Set the challenge type.
    /// Default is DNS-01.
    pub fn with_challenge(mut self, challenge: ChallengeType) -> Self {
        self.opts.challenge = challenge;
        self
    }
}

#[async_trait]
impl AcmeCertificateClient for Client {
    /// Issue the certificate with provided names and an optional private key.
    /// Key must be in PEM format, if it's not provided - new one will be generated.
    #[instrument(level = "debug", skip_all, fields(names = %names.join(", ")))]
    async fn issue(
        &self,
        names: Vec<String>,
        private_key: Option<Vec<u8>>,
    ) -> Result<AcmeCert, Error> {
        let result = self.issue_inner(&names, private_key).await;

        // Keep in mind until when the CA refuses new orders of the account
        if let Some(limit) = result
            .as_ref()
            .err()
            .and_then(Error::rate_limit)
            .filter(|limit| limit.account_wide)
        {
            let now = SystemTime::now();
            let until = limit
                .retry_at
                .filter(|at| *at > now)
                .unwrap_or(now + DEFAULT_ACCOUNT_RATE_LIMIT_PAUSE)
                .min(now + MAX_ACCOUNT_RATE_LIMIT_PAUSE);
            warn!("The CA rate-limited the orders of the account until {until:?}");
            let mut paused_until = self
                .new_orders_paused_until
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            *paused_until = paused_until.max(Some(until));
        }

        result
    }

    /// Revokes the certificate according to the provided request
    async fn revoke<'a>(&self, request: &RevocationRequest<'a>) -> Result<(), Error> {
        self.account
            .revoke(request)
            .await
            .map_err(|e| Error::Generic(e.into()))
    }

    /// Waits for the cleanups of the challenge tokens that run in the background,
    /// e.g. because the issuance they belong to was cancelled.
    async fn wait_for_cleanup(&self) {
        // `wait()` only returns for a closed tracker. It still tracks tasks spawned later,
        // so the client stays usable.
        self.cleanups.close();
        self.cleanups.wait().await;
    }

    /// Until when the CA refuses new orders of the account, as it answered an issuance with a
    /// rate limit of the whole account
    fn new_orders_paused_until(&self) -> Option<SystemTime> {
        let paused_until = *self
            .new_orders_paused_until
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        paused_until.filter(|until| *until > SystemTime::now())
    }
}

/// Locks of the identifiers whose challenge tokens are being unset, across all issuances of
/// a client: tokens of the same identifier share a record name, see `unset_tokens`. A cleanup
/// can go on in the background while that of a later issuance for the same identifier starts.
/// This only coordinates the issuances within this process, not between separate instances.
///
/// A lock lives as long as somebody holds or waits for it (they keep a strong reference),
/// the map only keeps weak ones.
#[derive(Default)]
struct UnsetLocks(Mutex<AHashMap<String, Weak<tokio::sync::Mutex<()>>>>);

impl UnsetLocks {
    fn get(&self, id: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut locks = self.0.lock().unwrap_or_else(PoisonError::into_inner);

        if let Some(v) = locks.get(id).and_then(Weak::upgrade) {
            return v;
        }

        // Drop the entries of the identifiers nobody unsets anymore before the map has to
        // grow. This keeps it at most ~2x the live entries.
        if locks.len() >= locks.capacity() {
            locks.retain(|_, v| v.strong_count() > 0);
        }

        let lock = Arc::new(tokio::sync::Mutex::new(()));
        locks.insert(id.to_string(), Arc::downgrade(&lock));
        lock
    }
}

/// Challenge tokens set during one issuance, which have to be unset however it ends.
///
/// The caller can drop the issuance future at any await point, e.g. on its own timeout,
/// which would skip a cleanup that runs as part of it and leave the challenges (e.g. DNS TXT
/// records) behind. So the tokens are unset in a task of their own, which ends within twice
/// `timeout`: once to wait for writes in flight & other removals, once to unset the tokens.
/// `Drop` can't `.await`, so if the issuance is dropped before `cleanup()`, it spawns the task.
///
/// Tokens are set in tasks of their own as well, and the cleanup waits for them: dropping a
/// write in flight wouldn't stop it from landing, possibly after its unset found nothing.
struct ChallengeTokens {
    token_manager: Arc<dyn TokenManager>,
    tracker: TaskTracker,
    unset_locks: Arc<UnsetLocks>,
    timeout: Duration,
    span: Span,
    tokens: Vec<(String, String)>,
    /// Tokens being set
    sets: TaskTracker,
    /// Runtime that the tokens are set on, to spawn the cleanup on if this is dropped outside
    /// of a runtime context: e.g. after `Runtime::block_on()` that polled the issuance returned
    runtime: Option<Handle>,
}

impl ChallengeTokens {
    fn new(
        token_manager: Arc<dyn TokenManager>,
        tracker: TaskTracker,
        unset_locks: Arc<UnsetLocks>,
        timeout: Duration,
        span: Span,
    ) -> Self {
        Self {
            token_manager,
            tracker,
            unset_locks,
            timeout,
            span,
            tokens: vec![],
            sets: TaskTracker::new(),
            runtime: None,
        }
    }

    /// Sets the token, and records it to be unset.
    /// If this future is dropped, setting goes on, bounded by `timeout`.
    async fn set(&mut self, id: String, token: String) -> Result<(), anyhow::Error> {
        let runtime = Handle::try_current().context("no async runtime")?;
        self.runtime.get_or_insert_with(|| runtime.clone());
        // Recorded first: once the write is sent, it may land however the issuance ends
        self.tokens.push((id.clone(), token.clone()));

        let token_manager = self.token_manager.clone();
        let timeout = self.timeout;
        let set = async move {
            tokio::time::timeout(timeout, token_manager.set(&id, &token))
                .await
                .unwrap_or_else(|_| Err(anyhow!("timed out after {timeout:?}")))
        };

        self.sets
            .spawn_on(set.in_current_span(), &runtime)
            .await
            .unwrap_or_else(|e| Err(anyhow!("set task failed: {e}")))
    }

    /// Spawns the unsetting of all recorded tokens, so that each is unset only once.
    /// Returns `None` if there are no tokens, or no runtime to spawn on.
    fn spawn_cleanup(&mut self) -> Option<JoinHandle<Result<(), Error>>> {
        if self.tokens.is_empty() {
            return None;
        }

        let tokens = mem::take(&mut self.tokens);
        let ids = tokens.iter().map(|x| &x.0).join(", ");

        // This can run in `drop()`, possibly outside of a runtime context, where spawning
        // would panic. Then there's the runtime that the tokens were set on.
        let Some(runtime) = Handle::try_current().ok().or_else(|| self.runtime.clone()) else {
            warn!("ACME: no async runtime, unable to unset the challenge tokens for '{ids}'");
            return None;
        };

        let token_manager = self.token_manager.clone();
        let unset_locks = self.unset_locks.clone();
        let timeout = self.timeout;
        let sets = self.sets.clone();
        let cleanup = async move {
            // Waiting before the removal has a budget of its own, so that it doesn't eat into
            // that of the removal
            let queue_deadline = tokio::time::Instant::now() + timeout;

            // Let the writes in flight finish first, however they end: one landing after its
            // unset would stay behind. They're bounded by `timeout` from their earlier start.
            sets.close();
            sets.wait().await;

            unset_tokens(
                token_manager.as_ref(),
                &unset_locks,
                &tokens,
                queue_deadline,
                timeout,
            )
            .await
            .inspect_err(|_| warn!("ACME: unable to unset the challenge tokens for '{ids}'"))
        };

        Some(
            self.tracker
                .spawn_on(cleanup.instrument(self.span.clone()), &runtime),
        )
    }

    /// Unsets all recorded tokens, waiting for that up to `wait`.
    /// Afterwards, or if this future is dropped, the unsetting goes on in the background.
    async fn cleanup(mut self, wait: Duration) -> Result<(), Error> {
        if self.tokens.is_empty() {
            return Ok(());
        }

        let Some(task) = self.spawn_cleanup() else {
            return Err(Error::UnableToUnsetChallengeToken(vec![anyhow!(
                "no async runtime"
            )]));
        };

        tokio::time::timeout(wait, task).await.map_or_else(
            |_| {
                info!("ACME: unsetting the challenge tokens goes on in the background");
                Ok(())
            },
            |v| {
                v.unwrap_or_else(|e| {
                    Err(Error::UnableToUnsetChallengeToken(vec![anyhow!(
                        "cleanup task failed: {e}"
                    )]))
                })
            },
        )
    }
}

impl Drop for ChallengeTokens {
    fn drop(&mut self) {
        if !self.tokens.is_empty() {
            warn!("ACME: issuance was cancelled, unsetting its challenge tokens in the background");
            let _ = self.spawn_cleanup();
        }
    }
}

/// Unsets the challenge tokens within `timeout`, after waiting until `queue_deadline` at most
/// for other issuances to unset theirs.
///
/// Tokens of different identifiers are unset concurrently, so that a slow one doesn't keep
/// the others from being attempted. Those of the same identifier (e.g. `example.com` &
/// `*.example.com`) are unset one by one, also with respect to other issuances (see
/// `UnsetLocks`): they share a record name, and removing one while the records of that name
/// are being listed page by page for another can shift the other onto a page that was read
/// already, so that it's missed. Each of them gets a fair share of the time left, so that
/// one not answering doesn't keep the rest from being attempted.
#[instrument(level = "debug", skip_all, fields(ids = %tokens.iter().map(|x| &x.0).join(", ")))]
async fn unset_tokens(
    token_manager: &dyn TokenManager,
    unset_locks: &UnsetLocks,
    tokens: &[(String, String)],
    queue_deadline: tokio::time::Instant,
    timeout: Duration,
) -> Result<(), Error> {
    debug!("Cleaning up the authorization tokens");

    let by_id = tokens.iter().into_group_map_by(|x| &x.0);
    let errors = join_all(by_id.into_iter().map(|(id, tokens)| async move {
        // The removals of another issuance may take all of their time, so waiting for them
        // is bounded separately: one not answering doesn't hold this one up indefinitely,
        // nor leave it without time for its own removals.
        let lock = unset_locks.get(id);
        let Ok(_guard) = tokio::time::timeout_at(queue_deadline, lock.lock()).await else {
            warn!("Unable to unset the tokens for '{id}': other removals for it took too long");
            return vec![anyhow!("timed out waiting for other removals for '{id}'")];
        };
        let deadline = tokio::time::Instant::now() + timeout;

        let mut errors = vec![];
        for (i, (_, token)) in tokens.iter().enumerate() {
            debug!("Unsetting token for '{id}' : {token}");

            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            let share = left / (tokens.len() - i) as u32;
            let result = tokio::time::timeout(share, token_manager.unset(id, token))
                .await
                .unwrap_or_else(|_| Err(anyhow!("timed out after {share:?}")));

            if let Err(e) = result {
                warn!("Unable to unset token '{token}' for '{id}': {e:#}");
                errors.push(e);
            }
        }

        errors
    }))
    .await
    .into_iter()
    .flatten()
    .collect::<Vec<_>>();

    if errors.is_empty() {
        Ok(())
    } else {
        Err(Error::UnableToUnsetChallengeToken(errors))
    }
}

/// Generic ACME client that is using TokenManager to set a challenge token
#[derive(derive_new::new)]
pub struct Client {
    opts: Opts,
    account: Account,
    token_manager: Arc<dyn TokenManager>,
    /// Cleanups of challenge tokens, which may outlive their issuance
    #[new(default)]
    cleanups: TaskTracker,
    /// Lets the cleanups of different issuances unset the tokens of an identifier one by one
    #[new(default)]
    unset_locks: Arc<UnsetLocks>,
    /// Until when the CA refuses new orders of the account (see `new_orders_paused_until`)
    #[new(default)]
    new_orders_paused_until: Mutex<Option<SystemTime>>,
}

impl Client {
    /// The URL of the ACME account, which identifies it, e.g. in the `accounturi` parameter of
    /// CAA records (RFC 8657)
    pub fn account_id(&self) -> &str {
        self.account.id()
    }

    /// Creates or retrieves an order for given ids
    async fn prepare_order(&self, ids: Vec<Identifier>) -> Result<Order, Error> {
        let mut order = self
            .account
            .new_order(&NewOrder::new(&ids))
            .await
            .map_err(Error::UnableToCreateOrder)?;

        let status = order.state().status;

        if ![OrderStatus::Pending, OrderStatus::Ready].contains(&status) {
            return Err(Error::UnexpectedOrderStatus(status));
        }

        Ok(order)
    }

    /// Poll the token manager to verify if the token was correctly set
    async fn poll_token(&self, id: &str, token: &str) -> Result<(), Error> {
        retry_async! {
            async {
                self.token_manager
                    .verify(id, token)
                    .await
                    .map_err(RetryError::Transient)
            },
            self.opts.token_timeout
        }
        .map_err(Error::UnableToVerifyChallengeToken)
    }

    fn authorization_extract_challenge<'a>(
        &self,
        authz: &'a mut AuthorizationHandle<'a>,
    ) -> Result<Option<(String, String, ChallengeHandle<'a>)>, Error> {
        match authz.status {
            AuthorizationStatus::Valid => {
                debug!("Authorization already valid");
                return Ok(None);
            }

            AuthorizationStatus::Pending => {}
            _ => {
                return Err(Error::UnexpectedAuthorizationStatus(authz.status));
            }
        }

        // Get the challenge
        let challenge = authz
            .challenge(self.opts.challenge.clone())
            .ok_or_else(|| Error::NoChallengeFound(self.opts.challenge.clone()))?;

        // Get an identifier & a token from the challenge
        let identifier = challenge.identifier().identifier;

        // Currently we support DNS only.
        // TODO add IP address too?
        let id = match identifier {
            Identifier::Dns(v) => v.clone(),
            _ => return Err(Error::UnsupportedIdentifierType(identifier.clone())),
        };
        let token = challenge.key_authorization().dns_value();

        Ok(Some((id, token, challenge)))
    }

    /// Process a single challenge
    #[instrument(level = "debug", skip_all, fields(id = id))]
    async fn process_challenge(
        &self,
        id: String,
        token: String,
        mut challenge: ChallengeHandle<'_>,
        challenge_tokens: &mut ChallengeTokens,
    ) -> Result<(), Error> {
        debug!("Got id '{id}' and token '{token}', setting it");

        // Set token on the identifier
        challenge_tokens
            .set(id.clone(), token.clone())
            .await
            .map_err(Error::UnableToSetChallengeToken)?;

        debug!("Token set, polling to verify");

        // Verify that the token is correcly set
        self.poll_token(&id, &token).await?;

        debug!("Token verified, setting challenge ready");

        // Set the challenge as ready
        challenge
            .set_ready()
            .await
            .map_err(Error::UnableToSetChallengeReady)?;

        debug!("Challenge set as ready");
        Ok(())
    }

    /// Iterates over authorizations in the order and tries to fulfill them.
    #[instrument(level = "debug", skip_all)]
    async fn process_authorizations(
        &self,
        order: &mut Order,
        challenge_tokens: &mut ChallengeTokens,
    ) -> Result<(), Error> {
        let mut authorizations = order.authorizations();

        while let Some(authz) = authorizations.next().await {
            let mut authz = authz.map_err(Error::UnableToGetAuthorizations)?;
            // Extract id, token & challenge from an authorization
            let Some((id, token, challenge)) = self.authorization_extract_challenge(&mut authz)?
            else {
                continue;
            };

            self.process_challenge(id, token, challenge, challenge_tokens)
                .await?;
        }

        Ok(())
    }

    /// Creates the order, fulfills its challenges and retrieves the certificate
    async fn issue_order(
        &self,
        names: &[String],
        private_key: Option<Vec<u8>>,
        challenge_tokens: &mut ChallengeTokens,
    ) -> Result<AcmeCert, Error> {
        // Prepare order identifiers
        let ids = names
            .iter()
            .map(|x| Identifier::Dns(x.to_string()))
            .collect::<Vec<_>>();

        debug!("Preparing the order");

        // Prepare the order
        let mut order = self.prepare_order(ids).await?;

        debug!(
            "Order obtained (status: {:?}), processing authorizations",
            order.state().status
        );

        // Process authorizations and fulfill their challenges
        self.process_authorizations(&mut order, challenge_tokens)
            .await?;

        debug!("Authorizations processed, waiting for the order to reach Ready state");

        let retry_policy = RetryPolicy::new().timeout(self.opts.order_timeout);

        // Wait until the order reaches Ready state or becomes invalid. Not all CAs tell why it
        // did: Let's Encrypt makes it invalid without an error when an authorization fails.
        let status = order
            .poll_ready(&retry_policy)
            .await
            .map_err(Error::OrderUnableToReachReadyStatus)?;
        if status != OrderStatus::Ready {
            return Err(Error::UnexpectedOrderStatus(status));
        }

        debug!("Order reached Ready state, creating CSR");

        // Prepare the signing request
        let mut params =
            CertificateParams::new(names).map_err(Error::UnableToGenerateCertificateParams)?;
        params.distinguished_name = DistinguishedName::new();

        // Parse or create the private key
        let key_pair = if let Some(v) = private_key {
            KeyPair::from_pem(&String::from_utf8_lossy(&v))
                .map_err(Error::UnableToParsePrivateKey)?
        } else {
            KeyPair::generate().map_err(Error::UnableToGeneratePrivateKey)?
        };

        let csr = params
            .serialize_request(&key_pair)
            .map_err(Error::UnableToCreateCSR)?;

        // Issue the certificate
        debug!("Finalizing the order");
        order
            .finalize_csr(csr.der())
            .await
            .map_err(Error::UnableToFinalizeOrder)?;

        debug!("Order is finalized, polling for the certificate");

        // Retrieve the certificate.
        // It polls until the order is Valid, Invalid or times out. An order that the CA made
        // invalid without an error failed at the CA, as above (the ACME library only tells
        // that its state is invalid then).
        let cert = match order.poll_certificate(&retry_policy).await {
            Ok(cert) => cert,
            Err(_)
                if order.state().status == OrderStatus::Invalid
                    && order.state().error.is_none() =>
            {
                return Err(Error::UnexpectedOrderStatus(OrderStatus::Invalid));
            }
            Err(e) => return Err(Error::UnableToGetCertificate(e)),
        };

        Ok(AcmeCert {
            cert: cert.as_bytes().to_vec(),
            key: key_pair.serialize_pem().as_bytes().to_vec(),
        })
    }

    #[instrument(level = "debug", skip_all)]
    async fn issue_inner(
        &self,
        names: &[String],
        private_key: Option<Vec<u8>>,
    ) -> Result<AcmeCert, Error> {
        // Once challenges get set up (DNS-01 TXT record / ALPN response), they must be cleaned
        // up however issuance ends - on error, or when the caller drops this future. Otherwise
        // a dangling challenge stays behind until, if ever, a later `issue()` call for the
        // exact same domain set happens to clean it up first.
        let mut challenge_tokens = ChallengeTokens::new(
            self.token_manager.clone(),
            self.cleanups.clone(),
            self.unset_locks.clone(),
            self.opts.cleanup_timeout,
            Span::current(),
        );

        // The steps have limits of their own, but there may be many of them. Bound the whole
        // issuance, so that with the (bounded) wait for the cleanup it ends before the caller's
        // deadline: the caller would cut it short, possibly while the challenges are still set
        // up. The cleanup itself may need longer, so whatever is left of it goes on afterwards.
        let result = tokio::time::timeout(
            self.opts.issue_timeout,
            self.issue_order(names, private_key, &mut challenge_tokens),
        )
        .await
        .unwrap_or_else(|_| {
            Err(Error::Generic(anyhow!(
                "issuance timed out after {:?}",
                self.opts.issue_timeout
            )))
        });

        debug!("Cleaning up the challenge tokens");
        if let Err(e) = challenge_tokens.cleanup(self.opts.cleanup_wait).await {
            warn!("Unable to clean up ACME challenge tokens: {e:#}");

            // Only surface the cleanup error if issuance itself succeeded -
            // otherwise the original error is the more important one and
            // shouldn't be masked by a secondary cleanup failure.
            if result.is_ok() {
                return Err(e);
            }
        }

        result
    }
}

#[cfg(test)]
pub(crate) mod test {
    use std::{
        sync::{
            Mutex,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        },
        time::Instant,
    };

    use http::{StatusCode, header::LOCATION};
    use instant_acme::{Problem, RevocationReason};
    use serde_json::json;
    use tokio::sync::{Notify, Semaphore};

    use crate::{
        tests::pebble::{Env, dns::TokenManagerPebble},
        tls::pem_convert_to_rustls,
    };

    use super::*;

    pub const CA: &str = "http://ca.test";
    const CERT: &str = "-----BEGIN CERTIFICATE-----\nMOCK\n-----END CERTIFICATE-----\n";

    pub fn names() -> Vec<String> {
        // Two authorizations, like a wildcard custom domain
        vec!["foo.test".into(), "*.foo.test".into()]
    }

    /// Where the mock CA stops answering
    #[derive(Clone, Copy, PartialEq, Eq)]
    pub enum Stall {
        Never,
        /// Polling the order until it's ready
        OrderReady,
        Finalize,
        /// Downloading the certificate
        Certificate,
    }

    /// Mock ACME CA that serves orders for `names` (by default `names()`), each with tokens of
    /// its own, and stops answering at `stall`. `stuck` is notified once it does.
    pub struct MockCa {
        stall: Stall,
        stuck: Arc<Notify>,
        names: Vec<String>,
        /// Requests for new orders
        orders: Arc<AtomicUsize>,
        finalized: AtomicBool,
        /// The detail of the rate limit to answer requests for new orders with, if any
        rate_limit: Option<String>,
        /// Orders become invalid rather than ready, as Let's Encrypt makes them after a failed
        /// validation (without an error)
        invalid: bool,
        /// Orders become invalid rather than valid once finalized, without an error
        invalid_when_finalized: bool,
        /// Requests to finalize orders are answered with `badNonce`
        bad_nonce: bool,
        /// Requests to finalize orders
        finalizations: Arc<AtomicUsize>,
    }

    impl MockCa {
        pub fn new(stall: Stall, stuck: Arc<Notify>) -> Self {
            Self {
                stall,
                stuck,
                names: names(),
                orders: Arc::new(AtomicUsize::new(0)),
                finalized: AtomicBool::new(false),
                rate_limit: None,
                invalid: false,
                invalid_when_finalized: false,
                bad_nonce: false,
                finalizations: Arc::new(AtomicUsize::new(0)),
            }
        }

        pub fn with_names(mut self, names: Vec<String>) -> Self {
            self.names = names;
            self
        }

        pub fn with_rate_limit(mut self, detail: &str) -> Self {
            self.rate_limit = Some(detail.into());
            self
        }

        pub const fn with_invalid_orders(mut self) -> Self {
            self.invalid = true;
            self
        }

        pub const fn with_orders_invalid_when_finalized(mut self) -> Self {
            self.invalid_when_finalized = true;
            self
        }

        pub const fn with_bad_nonces(mut self) -> Self {
            self.bad_nonce = true;
            self
        }

        /// The number of requests for new orders it got
        pub fn orders(&self) -> Arc<AtomicUsize> {
            self.orders.clone()
        }

        /// The number of requests to finalize orders it got
        pub fn finalizations(&self) -> Arc<AtomicUsize> {
            self.finalizations.clone()
        }

        /// A problem document of `kind`, with the status of the answer
        fn problem(
            status: StatusCode,
            kind: &str,
            detail: &str,
        ) -> (StatusCode, Option<String>, String) {
            let body = json!({
                "type": format!("urn:ietf:params:acme:error:{kind}"),
                "detail": detail,
                "status": status.as_u16(),
            });
            (status, None, body.to_string())
        }

        /// Order `n`, whose authorizations are numbered on from those of the previous ones
        fn order(&self, n: usize, status: &str) -> String {
            let count = self.names.len();

            json!({
                "status": status,
                "authorizations": (n * count..(n + 1) * count)
                    .map(|i| format!("{CA}/authz/{i}"))
                    .collect::<Vec<_>>(),
                "finalize": format!("{CA}/finalize/{n}"),
                "certificate": (status == "valid").then(|| format!("{CA}/cert")),
            })
            .to_string()
        }

        /// Returns the status, location & body to answer with, `None` to never answer
        fn respond(&self, path: &str) -> Option<(StatusCode, Option<String>, String)> {
            let ok = |body: String| Some((StatusCode::OK, None, body));

            match path {
                "/dir" => ok(json!({
                    "newNonce": format!("{CA}/nonce"),
                    "newAccount": format!("{CA}/account"),
                    "newOrder": format!("{CA}/order"),
                })
                .to_string()),
                "/nonce" => ok(String::new()),
                "/account" => Some((
                    StatusCode::CREATED,
                    Some(format!("{CA}/account/1")),
                    "{}".into(),
                )),
                "/order" => {
                    let n = self.orders.fetch_add(1, Ordering::SeqCst);
                    if let Some(detail) = &self.rate_limit {
                        return Some((
                            StatusCode::TOO_MANY_REQUESTS,
                            None,
                            json!({
                                "type": "urn:ietf:params:acme:error:rateLimited",
                                "detail": detail,
                                "status": 429,
                            })
                            .to_string(),
                        ));
                    }
                    Some((
                        StatusCode::CREATED,
                        Some(format!("{CA}/order/{n}")),
                        self.order(n, "pending"),
                    ))
                }
                "/cert" => {
                    (self.stall != Stall::Certificate).then(|| (StatusCode::OK, None, CERT.into()))
                }
                _ => {
                    if let Some(n) = path.strip_prefix("/order/") {
                        let n = n.parse().unwrap();

                        return if self.finalized.load(Ordering::SeqCst) {
                            let status = if self.invalid_when_finalized {
                                "invalid"
                            } else {
                                "valid"
                            };
                            ok(self.order(n, status))
                        } else if self.stall == Stall::OrderReady {
                            None
                        } else if self.invalid {
                            ok(self.order(n, "invalid"))
                        } else {
                            ok(self.order(n, "ready"))
                        };
                    }

                    if let Some(n) = path.strip_prefix("/finalize/") {
                        let n = n.parse().unwrap();
                        self.finalizations.fetch_add(1, Ordering::SeqCst);
                        // As Boulder answers
                        if self.invalid {
                            return Some(Self::problem(
                                StatusCode::FORBIDDEN,
                                "orderNotReady",
                                "Order's status (\"invalid\") is not acceptable for finalization",
                            ));
                        }
                        if self.bad_nonce {
                            return Some(Self::problem(
                                StatusCode::BAD_REQUEST,
                                "badNonce",
                                "JWS has an invalid anti-replay nonce",
                            ));
                        }

                        return (self.stall != Stall::Finalize).then(|| {
                            self.finalized.store(true, Ordering::SeqCst);
                            (StatusCode::OK, None, self.order(n, "processing"))
                        });
                    }

                    if let Some(i) = path.strip_prefix("/authz/") {
                        let i = i.parse::<usize>().unwrap();
                        let name = &self.names[i % self.names.len()];

                        return ok(json!({
                            "status": "pending",
                            "identifier": {"type": "dns", "value": name.trim_start_matches("*.")},
                            "wildcard": name.starts_with("*."),
                            "challenges": [{
                                "type": "dns-01",
                                "url": format!("{CA}/chall/{i}"),
                                "token": format!("token-{i}"),
                                "status": "pending",
                            }],
                        })
                        .to_string());
                    }

                    if path.starts_with("/chall/") {
                        return ok(json!({
                            "type": "dns-01",
                            "url": format!("{CA}{path}"),
                            "token": "token",
                            "status": "processing",
                        })
                        .to_string());
                    }

                    panic!("unexpected request to {path}");
                }
            }
        }
    }

    impl AcmeHttpClientTrait for MockCa {
        fn request(
            &self,
            req: Request<BodyWrapper<Bytes>>,
        ) -> Pin<Box<dyn Future<Output = Result<BytesResponse, AcmeError>> + Send>> {
            let Some((status, location, body)) = self.respond(req.uri().path()) else {
                self.stuck.notify_one();
                return Box::pin(std::future::pending());
            };

            let mut rsp = http::Response::builder()
                .status(status)
                .header("Replay-Nonce", "nonce");
            if let Some(v) = location {
                rsp = rsp.header(LOCATION, v);
            }

            let rsp = BytesResponse::from(rsp.body(body).unwrap());
            Box::pin(async move { Ok(rsp) })
        }
    }

    pub type Tokens = Mutex<Vec<(String, String)>>;

    pub fn sorted(tokens: &Tokens) -> Vec<(String, String)> {
        tokens.lock().unwrap().iter().cloned().sorted().collect()
    }

    /// Permits that let all setting or unsetting through
    const GATE_OPEN: usize = 1000;

    /// Token manager that records the calls, and which tokens landed with the provider.
    /// Only the first `visible` tokens that get set pass the verification.
    pub struct MockTokenManager {
        visible: usize,
        /// Setting waits for a permit before the token lands
        set_gate: Semaphore,
        /// Unsetting waits for a permit
        unset_gate: Semaphore,
        unset_delay: Duration,
        stuck: Arc<Notify>,
        pub set: Tokens,
        unset_started: Tokens,
        pub unset: Tokens,
        /// Tokens that landed with the provider
        landed: Tokens,
        /// Tokens that landed with the provider, and weren't unset since
        pub records: Tokens,
    }

    impl MockTokenManager {
        pub fn new(visible: usize, stuck: Arc<Notify>) -> Self {
            Self {
                visible,
                set_gate: Semaphore::new(GATE_OPEN),
                unset_gate: Semaphore::new(GATE_OPEN),
                unset_delay: Duration::ZERO,
                stuck,
                set: Mutex::default(),
                unset_started: Mutex::default(),
                unset: Mutex::default(),
                landed: Mutex::default(),
                records: Mutex::default(),
            }
        }

        /// Setting doesn't finish until `set_gate` gets permits
        fn with_set_gate_closed(mut self) -> Self {
            self.set_gate = Semaphore::new(0);
            self
        }

        /// Unsetting doesn't finish until `unset_gate` gets permits
        fn with_unset_gate_closed(mut self) -> Self {
            self.unset_gate = Semaphore::new(0);
            self
        }

        pub const fn with_unset_delay(mut self, delay: Duration) -> Self {
            self.unset_delay = delay;
            self
        }

        async fn pass(&self, gate: &Semaphore) -> Result<(), anyhow::Error> {
            if gate.available_permits() == 0 {
                self.stuck.notify_one();
            }

            let _permit = gate.acquire().await?;
            Ok(())
        }
    }

    #[async_trait]
    impl TokenManager for MockTokenManager {
        async fn set(&self, id: &str, token: &str) -> Result<(), anyhow::Error> {
            self.set.lock().unwrap().push((id.into(), token.into()));
            self.pass(&self.set_gate).await?;
            self.landed.lock().unwrap().push((id.into(), token.into()));
            self.records.lock().unwrap().push((id.into(), token.into()));
            Ok(())
        }

        async fn unset(&self, id: &str, token: &str) -> Result<(), anyhow::Error> {
            self.unset_started
                .lock()
                .unwrap()
                .push((id.into(), token.into()));
            self.pass(&self.unset_gate).await?;
            tokio::time::sleep(self.unset_delay).await;

            // Like a DNS provider, succeeds if there's nothing to remove (yet)
            self.records
                .lock()
                .unwrap()
                .retain(|x| (x.0.as_str(), x.1.as_str()) != (id, token));
            self.unset.lock().unwrap().push((id.into(), token.into()));
            Ok(())
        }

        async fn verify(&self, _id: &str, token: &str) -> Result<(), anyhow::Error> {
            let pos = self.set.lock().unwrap().iter().position(|x| x.1 == token);
            if pos.is_some_and(|i| i < self.visible) {
                return Ok(());
            }

            self.stuck.notify_one();
            Err(anyhow!("TXT record is not visible yet"))
        }
    }

    /// Creates a client for the mock CA, with the default limits unless `configure` changes them
    pub async fn mock_client(
        ca: MockCa,
        token_manager: Arc<dyn TokenManager>,
        configure: impl FnOnce(ClientBuilder) -> ClientBuilder,
    ) -> Client {
        let builder = ClientBuilder::new(Box::new(ca))
            .with_acme_url(AcmeUrl::Custom(format!("{CA}/dir").parse().unwrap()))
            .with_token_manager(token_manager);

        let (builder, _) = configure(builder)
            .create_account("foo@bar.com")
            .await
            .unwrap();

        builder.build().await.unwrap()
    }

    /// After the CA answered with a rate limit of the account's new orders, the client tells
    /// until when it refuses them (bounded), unlike after a limit for some names
    #[tokio::test]
    async fn test_account_rate_limit_pauses_new_orders() {
        for (detail, account_wide, pause) in [
            // Far in the future
            (
                "too many new orders (300) from this account in the last 3h0m0s, retry after 2999-01-01 00:00:00 UTC: see https://letsencrypt.org/docs/rate-limits/#new-orders-per-account",
                true,
                Some(MAX_ACCOUNT_RATE_LIMIT_PAUSE),
            ),
            // Without a retry time
            (
                "too many new orders from this account",
                true,
                Some(DEFAULT_ACCOUNT_RATE_LIMIT_PAUSE),
            ),
            (
                "too many certificates (50) already issued for \"foo.test\" in the last 168h0m0s, retry after 2999-01-01 00:00:00 UTC",
                false,
                None,
            ),
        ] {
            let stuck = Arc::new(Notify::new());
            let tm = Arc::new(MockTokenManager::new(2, stuck.clone()));
            let ca = MockCa::new(Stall::Never, stuck).with_rate_limit(detail);
            let orders = ca.orders();
            let cli = mock_client(ca, tm.clone(), |b| b).await;
            assert_eq!(cli.new_orders_paused_until(), None);

            let before = SystemTime::now();
            let Err(err) = cli.issue(names(), None).await else {
                panic!("{detail}: issued");
            };
            let after = SystemTime::now();
            assert_eq!(err.rate_limit().unwrap().account_wide, account_wide);
            assert_eq!(err.order_created(), Some(false));
            assert_eq!(orders.load(Ordering::SeqCst), 1);
            // No challenge was set up
            assert!(tm.set.lock().unwrap().is_empty());

            let until = cli.new_orders_paused_until();
            match pause {
                Some(pause) => {
                    let until = until.unwrap();
                    assert!(
                        until >= before + pause && until <= after + pause,
                        "{detail}"
                    );
                }
                None => assert_eq!(until, None, "{detail}"),
            }
        }
    }

    /// An order that a failed validation made invalid failed at the CA, also if the CA doesn't
    /// tell why (as Let's Encrypt doesn't), and isn't finalized. So did one that the CA made
    /// invalid without an error once finalized. A request that the CA refused for its nonce,
    /// after the ACME library's attempts, didn't fail the order.
    #[tokio::test]
    async fn test_orders_failed_at_the_ca() {
        let stuck = Arc::new(Notify::new());
        let tm = || Arc::new(MockTokenManager::new(2, stuck.clone()));
        let ca = MockCa::new(Stall::Never, stuck.clone()).with_invalid_orders();
        let finalizations = ca.finalizations();
        let cli = mock_client(ca, tm(), |b| b).await;
        let err = cli.issue(names(), None).await.err().unwrap();
        assert!(
            matches!(err, Error::UnexpectedOrderStatus(OrderStatus::Invalid)),
            "{err}"
        );
        assert!(err.failed_at_ca(), "{err}");
        assert_eq!(err.order_created(), Some(true));
        assert_eq!(finalizations.load(Ordering::SeqCst), 0);

        let ca = MockCa::new(Stall::Never, stuck.clone()).with_orders_invalid_when_finalized();
        let finalizations = ca.finalizations();
        let cli = mock_client(ca, tm(), |b| b).await;
        let err = cli.issue(names(), None).await.err().unwrap();
        assert!(
            matches!(err, Error::UnexpectedOrderStatus(OrderStatus::Invalid)),
            "{err}"
        );
        assert!(err.failed_at_ca(), "{err}");
        assert_eq!(err.order_created(), Some(true));
        assert_eq!(finalizations.load(Ordering::SeqCst), 1);

        let ca = MockCa::new(Stall::Never, stuck.clone()).with_bad_nonces();
        let finalizations = ca.finalizations();
        let cli = mock_client(ca, tm(), |b| b).await;
        let err = cli.issue(names(), None).await.err().unwrap();
        assert!(matches!(err, Error::UnableToFinalizeOrder(_)), "{err}");
        assert!(!err.failed_at_ca(), "{err}");
        assert_eq!(err.order_created(), Some(true));
        assert_eq!(finalizations.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn test_issue_unsets_every_token_once() {
        let stuck = Arc::new(Notify::new());
        let tm = Arc::new(MockTokenManager::new(2, stuck.clone()));
        let ca = MockCa::new(Stall::Never, stuck);
        let cli = mock_client(ca, tm.clone(), |b| b).await;

        let cert = cli.issue(names(), None).await.unwrap();
        assert_eq!(cert.cert, CERT.as_bytes());

        // Nothing is left to be unset in the background on the normal path
        cli.wait_for_cleanup().await;
        assert_eq!(tm.set.lock().unwrap().len(), 2);
        assert_eq!(sorted(&tm.unset_started), sorted(&tm.set));
        assert_eq!(sorted(&tm.unset), sorted(&tm.set));
        assert!(tm.records.lock().unwrap().is_empty());
    }

    /// A caller wraps `issue()` in a timeout shorter than the client's own limits, while the
    /// token never becomes visible. The token that was set must be unset nevertheless.
    #[tokio::test]
    async fn test_issue_unsets_token_when_caller_times_out_during_token_polling() {
        let stuck = Arc::new(Notify::new());
        let tm = Arc::new(MockTokenManager::new(0, stuck.clone()));
        let ca = MockCa::new(Stall::Never, stuck);
        let cli = mock_client(ca, tm.clone(), |b| b).await;

        let res = tokio::time::timeout(Duration::from_secs(3), cli.issue(names(), None)).await;
        assert!(res.is_err(), "the caller's timeout must fire first");

        tokio::time::timeout(Duration::from_secs(5), cli.wait_for_cleanup())
            .await
            .expect("the cleanup must end");
        assert_eq!(tm.set.lock().unwrap().len(), 1);
        assert_eq!(sorted(&tm.unset), sorted(&tm.set));
        assert!(tm.records.lock().unwrap().is_empty());
    }

    /// Drops `issue()` once it gets stuck, as a caller's timeout or a `select!` would.
    /// Then checks that every token that was set gets unset, once, and none is left behind.
    async fn assert_cancelled_issuance_unsets_tokens(
        stall: Stall,
        token_manager: impl FnOnce(Arc<Notify>) -> MockTokenManager,
        expected_set: usize,
    ) -> Arc<MockTokenManager> {
        let stuck = Arc::new(Notify::new());
        let tm = Arc::new(token_manager(stuck.clone()));
        let ca = MockCa::new(stall, stuck.clone());
        let cli = mock_client(ca, tm.clone(), |b| b).await;

        tokio::select! {
            res = cli.issue(names(), None) => panic!("issuance must get stuck: {:?}", res.err()),
            () = stuck.notified() => {},
        }

        // Let the cleanup get going before the writes & removals held back by the test go
        // through: a token that lands only then must be removed all the same.
        tokio::time::sleep(Duration::from_millis(100)).await;
        tm.set_gate.add_permits(GATE_OPEN);
        tm.unset_gate.add_permits(GATE_OPEN);

        tokio::time::timeout(Duration::from_secs(5), async {
            // The cleanup could have ended before a write held back lands
            while tm.landed.lock().unwrap().len() < tm.set.lock().unwrap().len() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            cli.wait_for_cleanup().await;
        })
        .await
        .expect("the writes & the cleanup must end");

        assert_eq!(tm.set.lock().unwrap().len(), expected_set);
        assert_eq!(sorted(&tm.unset_started), sorted(&tm.set));
        assert_eq!(sorted(&tm.unset), sorted(&tm.set));
        assert!(tm.records.lock().unwrap().is_empty());
        tm
    }

    #[tokio::test]
    async fn test_cancelled_issuance_unsets_tokens_during_token_polling() {
        // The 1st token becomes visible, the 2nd one never does
        assert_cancelled_issuance_unsets_tokens(Stall::Never, |s| MockTokenManager::new(1, s), 2)
            .await;
    }

    #[tokio::test]
    async fn test_cancelled_issuance_unsets_token_that_lands_after_cleanup_started() {
        // The caller gives up while the DNS provider is creating the record, which lands only
        // after the cleanup started: an unset that ran right away would find nothing to remove.
        assert_cancelled_issuance_unsets_tokens(
            Stall::Never,
            |s| MockTokenManager::new(2, s).with_set_gate_closed(),
            1,
        )
        .await;
    }

    #[tokio::test]
    async fn test_cancelled_issuance_unsets_tokens_during_order_polling() {
        assert_cancelled_issuance_unsets_tokens(
            Stall::OrderReady,
            |s| MockTokenManager::new(2, s),
            2,
        )
        .await;
    }

    #[tokio::test]
    async fn test_cancelled_issuance_unsets_tokens_during_finalization() {
        assert_cancelled_issuance_unsets_tokens(
            Stall::Finalize,
            |s| MockTokenManager::new(2, s),
            2,
        )
        .await;
    }

    #[tokio::test]
    async fn test_cancelled_issuance_unsets_tokens_during_certificate_polling() {
        assert_cancelled_issuance_unsets_tokens(
            Stall::Certificate,
            |s| MockTokenManager::new(2, s),
            2,
        )
        .await;
    }

    #[tokio::test]
    async fn test_cancelled_issuance_unsets_tokens_during_cleanup() {
        // The certificate is issued, and the caller gives up while the tokens are being unset
        let tm = assert_cancelled_issuance_unsets_tokens(
            Stall::Never,
            |s| MockTokenManager::new(2, s).with_unset_gate_closed(),
            2,
        )
        .await;

        // The unsetting wasn't restarted when the issuance was dropped
        assert_eq!(tm.unset_started.lock().unwrap().len(), 2);
    }

    /// A slow cleanup must not hold back the result beyond the cleanup wait: it finishes
    /// in the background instead.
    #[tokio::test]
    async fn test_issue_leaves_slow_cleanup_to_the_background() {
        const CLEANUP_WAIT: Duration = Duration::from_millis(100);

        let stuck = Arc::new(Notify::new());
        let tm = Arc::new(
            MockTokenManager::new(2, stuck.clone()).with_unset_delay(Duration::from_secs(1)),
        );
        let ca = MockCa::new(Stall::Never, stuck);
        let cli = mock_client(ca, tm.clone(), |b| {
            b.with_cleanup_wait(CLEANUP_WAIT)
                .with_cleanup_timeout(Duration::from_secs(10))
        })
        .await;

        let cert = cli.issue(names(), None).await.unwrap();
        assert_eq!(cert.cert, CERT.as_bytes());
        // Returned while the tokens were still being unset
        assert_eq!(tm.records.lock().unwrap().len(), 2);
        assert!(tm.unset.lock().unwrap().is_empty());

        tokio::time::timeout(Duration::from_secs(5), cli.wait_for_cleanup())
            .await
            .expect("the cleanup must end");
        assert_eq!(sorted(&tm.unset), sorted(&tm.set));
        assert!(tm.records.lock().unwrap().is_empty());
    }

    /// With a CA or DNS provider that never answers, `issue()` must end on its own, after
    /// starting the cleanup, within its issue timeout & cleanup wait: before the caller's
    /// deadline. The cleanup must end on its own, too.
    async fn assert_issuance_ends_on_its_own(
        stall: Stall,
        token_manager: impl FnOnce(Arc<Notify>) -> MockTokenManager,
        expected_set: usize,
    ) {
        const ISSUE_TIMEOUT: Duration = Duration::from_millis(1000);
        const CLEANUP_WAIT: Duration = Duration::from_millis(500);
        const CLEANUP_TIMEOUT: Duration = Duration::from_millis(1000);
        // Stands for the worker's task timeout
        const CALLER_TIMEOUT: Duration = Duration::from_secs(10);

        let stuck = Arc::new(Notify::new());
        // Unsetting never answers either
        let tm = Arc::new(token_manager(stuck.clone()).with_unset_gate_closed());
        let ca = MockCa::new(stall, stuck);
        let cli = mock_client(ca, tm.clone(), |b| {
            b.with_issue_timeout(ISSUE_TIMEOUT)
                .with_cleanup_wait(CLEANUP_WAIT)
                .with_cleanup_timeout(CLEANUP_TIMEOUT)
        })
        .await;

        let start = Instant::now();
        let err = tokio::time::timeout(CALLER_TIMEOUT, cli.issue(names(), None))
            .await
            .expect("issue() must end on its own")
            .err()
            .expect("issue() must fail");
        let elapsed = start.elapsed();

        assert!(err.to_string().contains("timed out"), "{err}");
        // It waited for the cleanup, up to the limit
        assert!(elapsed >= ISSUE_TIMEOUT + CLEANUP_WAIT, "{elapsed:?}");
        assert!(elapsed < CALLER_TIMEOUT, "{elapsed:?}");

        // A write in flight gets up to the cleanup timeout, and so does the unsetting
        tokio::time::timeout(Duration::from_secs(3), cli.wait_for_cleanup())
            .await
            .expect("no cleanup must be left running");
        assert_eq!(tm.set.lock().unwrap().len(), expected_set);
        assert_eq!(sorted(&tm.unset_started), sorted(&tm.set));
        assert!(tm.unset.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn test_issue_ends_on_its_own_when_ca_never_answers() {
        assert_issuance_ends_on_its_own(Stall::OrderReady, |s| MockTokenManager::new(2, s), 2)
            .await;
    }

    #[tokio::test]
    async fn test_issue_ends_on_its_own_when_dns_provider_never_answers() {
        assert_issuance_ends_on_its_own(
            Stall::Never,
            |s| MockTokenManager::new(2, s).with_set_gate_closed(),
            1,
        )
        .await;
    }

    /// An issuance polled inside `Runtime::block_on()` & dropped after it returned has no
    /// runtime context when it's dropped. Its tokens must still be unset, on its runtime.
    #[test]
    fn test_issuance_dropped_outside_of_runtime_context_unsets_tokens() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();

        let stuck = Arc::new(Notify::new());
        let tm = Arc::new(MockTokenManager::new(2, stuck.clone()));
        let ca = MockCa::new(Stall::OrderReady, stuck.clone());
        let cli = runtime.block_on(mock_client(ca, tm.clone(), |b| b));

        let mut issue = cli.issue(names(), None);
        runtime.block_on(async {
            tokio::select! {
                res = &mut issue => panic!("issuance must get stuck: {:?}", res.err()),
                () = stuck.notified() => {},
            }
        });

        assert!(Handle::try_current().is_err());
        drop(issue);

        runtime.block_on(async {
            tokio::time::timeout(Duration::from_secs(5), cli.wait_for_cleanup())
                .await
                .expect("the cleanup must end");
        });
        assert_eq!(tm.set.lock().unwrap().len(), 2);
        assert_eq!(sorted(&tm.unset), sorted(&tm.set));
        assert!(tm.records.lock().unwrap().is_empty());
    }

    /// The cleanup of an earlier issuance for the same identifier can hold the lock for most
    /// of its time. A later cleanup that waited for it must still get all of its own time.
    #[tokio::test]
    async fn test_cleanup_waiting_for_an_earlier_one_still_gets_its_time() {
        const CLEANUP_TIMEOUT: Duration = Duration::from_millis(1000);

        let stuck = Arc::new(Notify::new());
        // Unsetting takes most of the cleanup timeout
        let tm = Arc::new(
            MockTokenManager::new(2, stuck.clone()).with_unset_delay(CLEANUP_TIMEOUT * 7 / 10),
        );
        // One token per order. The issuances get stuck after setting it, and time out.
        let ca = MockCa::new(Stall::OrderReady, stuck).with_names(vec!["foo.test".into()]);
        let cli = mock_client(ca, tm.clone(), |b| {
            b.with_issue_timeout(Duration::from_millis(500))
                .with_cleanup_wait(Duration::from_millis(100))
                .with_cleanup_timeout(CLEANUP_TIMEOUT)
        })
        .await;

        // The cleanup of the 2nd issuance starts while the 1st one's is unsetting
        let issue = async |delay| {
            tokio::time::sleep(delay).await;
            cli.issue(vec!["foo.test".into()], None).await.err()
        };
        let errors: [_; 2] =
            tokio::join!(issue(Duration::ZERO), issue(Duration::from_millis(100))).into();
        for err in errors {
            let err = err.expect("issuance must fail");
            assert!(err.to_string().contains("timed out"), "{err}");
        }

        tokio::time::timeout(Duration::from_secs(5), cli.wait_for_cleanup())
            .await
            .expect("the cleanups must end");
        assert_eq!(tm.set.lock().unwrap().len(), 2);
        assert_eq!(sorted(&tm.unset), sorted(&tm.set));
        assert!(tm.records.lock().unwrap().is_empty());
    }

    #[test]
    fn test_dropping_tokens_outside_of_runtime_does_not_panic() {
        let tm = Arc::new(MockTokenManager::new(0, Arc::new(Notify::new())));
        let mut tokens = ChallengeTokens::new(
            tm.clone(),
            TaskTracker::new(),
            Arc::default(),
            Duration::from_secs(1),
            Span::none(),
        );
        tokens.tokens.push(("foo.test".into(), "token".into()));

        drop(tokens);
        assert!(tm.unset_started.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn test_http_client_timeout() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

        // Accepts connections and never answers
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((s, _)) = listener.accept().await {
                // Keep the connection open, but silent
                std::mem::forget(s);
            }
        });

        let cli = HttpClient::new(
            ClientOptions {
                timeout: Duration::from_millis(200),
                ..Default::default()
            },
            Resolver::default(),
        );

        let req = Request::builder()
            .uri(format!("http://{addr}/directory"))
            .body(BodyWrapper::default())
            .unwrap();

        let res = tokio::time::timeout(Duration::from_secs(5), cli.request(req))
            .await
            .expect("the request must not hang");
        assert!(res.is_err());
    }

    #[ignore]
    #[tokio::test]
    async fn test_acme_client() {
        // rustls 0.23+ requires a process-level CryptoProvider to be installed
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let pebble_env = Env::new().await;

        let tm = Arc::new(TokenManagerPebble::new(
            format!("http://{}", pebble_env.addr_dns_management())
                .parse()
                .unwrap(),
        ));

        let builder = ClientBuilder::new(Box::new(HttpClient::default_insecure()))
            .with_acme_url(AcmeUrl::Custom(
                format!("https://{}/dir", pebble_env.addr_acme())
                    .parse()
                    .unwrap(),
            ))
            .with_token_manager(tm);

        let (builder, _) = builder.create_account("foo@bar.com").await.unwrap();
        let cli = builder.build().await.unwrap();

        let cert = cli
            .issue(vec!["foo".to_string(), "*.foo".to_string()], None)
            .await
            .unwrap();

        let cert = pem_convert_to_rustls(&cert.key, &cert.cert).unwrap();
        cli.revoke(&RevocationRequest {
            certificate: cert.end_entity_cert().unwrap(),
            reason: Some(RevocationReason::Superseded),
        })
        .await
        .unwrap();
    }

    #[test]
    fn test_rate_limited_detection() {
        // An example of rate limiting error from Let's Encrypt (normally both type and status are present)
        let problem = Problem {
            r#type: Some("urn:ietf:params:acme:error:rateLimited".to_string()),
            detail: Some("too many certificates (5) already issued for this exact set of identifiers in the last 168h0m0s, retry after 2025-08-30 19:01:33 UTC: see https://letsencrypt.org/docs/rate-limits/#new-certificates-per-exact-set-of-identifiers".to_string()),
            status: Some(429),
            subproblems: vec![],
        };

        let client_error = Error::UnableToCreateOrder(AcmeError::Api(problem));

        assert!(
            client_error.rate_limited(),
            "Detect rate limiting from type"
        );
    }
}
