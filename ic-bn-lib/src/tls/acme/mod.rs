#[cfg(feature = "acme-alpn")]
pub mod alpn;
#[cfg(feature = "acme")]
pub mod client;
#[cfg(feature = "acme-dns")]
pub mod dns;
#[cfg(any(feature = "acme-dns", feature = "acme-alpn"))]
mod private_files;
#[cfg(feature = "acme")]
pub use instant_acme;

use std::{
    fmt::Display,
    str::FromStr,
    time::{Duration, SystemTime},
};

use anyhow::Context;
use async_trait::async_trait;
use instant_acme::{
    AuthorizationStatus, ChallengeType, Error as AcmeError, Identifier, LetsEncrypt, OrderStatus,
    Problem, RevocationRequest,
};
use strum::{Display, EnumString};
use url::Url;

/// ACME token manager trait to manage challenges
#[async_trait]
pub trait TokenManager: Sync + Send {
    async fn set(&self, id: &str, token: &str) -> Result<(), anyhow::Error>;
    async fn unset(&self, id: &str, token: &str) -> Result<(), anyhow::Error>;
    async fn verify(&self, id: &str, token: &str) -> Result<(), anyhow::Error>;
}

/// Token manager that does nothing.
/// Usable when you don't need to set tokens like in DNS-PERSIST-01 challenge
pub struct TokenManagerNoop;

#[async_trait]
impl TokenManager for TokenManagerNoop {
    async fn verify(&self, _zone: &str, _token: &str) -> Result<(), anyhow::Error> {
        Ok(())
    }

    async fn set(&self, _zone: &str, _token: &str) -> Result<(), anyhow::Error> {
        Ok(())
    }

    async fn unset(&self, _zone: &str, _token: &str) -> Result<(), anyhow::Error> {
        Ok(())
    }
}

/// ACME client trait to issue and revoke certificates
#[async_trait]
pub trait AcmeCertificateClient: Sync + Send {
    /// Issue the certificate with provided names and an optional private key.
    async fn issue(
        &self,
        names: Vec<String>,
        private_key: Option<Vec<u8>>,
    ) -> Result<AcmeCert, Error>;

    /// Revoke the certificate according to the provided request
    async fn revoke<'a>(&self, request: &RevocationRequest<'a>) -> Result<(), Error>;

    /// Wait for the cleanups of the challenges that run in the background, e.g. because
    /// the issuance they belong to was cancelled. Call it before shutting down, so that they
    /// aren't abandoned. The client stays usable.
    async fn wait_for_cleanup(&self) {}

    /// The time until which the CA refuses orders of new certificates for the account, as it
    /// answered an issuance with a rate limit of the whole account (see
    /// [`Error::rate_limit`]), if that's later than now. Orders of new certificates should
    /// wait until then. Renewals may not be limited by it (Let's Encrypt exempts them).
    fn new_orders_paused_until(&self) -> Option<SystemTime> {
        None
    }
}

/// Challenge type
#[derive(Clone, Display, EnumString, PartialEq, Eq)]
#[strum(serialize_all = "snake_case")]
pub enum Challenge {
    Alpn,
    Dns,
    DnsPersist,
}

/// Type of ACME server.
/// Can be either Prod or Staging LetsEncrypt or a custom one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AcmeUrl {
    LetsEncryptStaging,
    LetsEncryptProduction,
    Custom(Url),
}

impl Display for AcmeUrl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::LetsEncryptStaging => write!(f, "{}", LetsEncrypt::Staging.url()),
            Self::LetsEncryptProduction => write!(f, "{}", LetsEncrypt::Production.url()),
            Self::Custom(v) => write!(f, "{v}"),
        }
    }
}

impl FromStr for AcmeUrl {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "le_prod" => Ok(Self::LetsEncryptProduction),
            "le_stag" => Ok(Self::LetsEncryptStaging),
            _ => Ok(Self::Custom(Url::parse(s).context("unable to parse URL")?)),
        }
    }
}

/// Certificate and private key pair issued by ACME
pub struct AcmeCert {
    pub cert: Vec<u8>,
    pub key: Vec<u8>,
}

/// Type of DNS backend to use
#[derive(Clone, Display, EnumString)]
#[strum(serialize_all = "snake_case")]
#[non_exhaustive]
pub enum DnsBackend {
    Cloudflare,
    IcDnsLb,
}

/// Record type for DnsManager trait
#[derive(Debug, PartialEq, Eq)]
pub enum Record {
    Txt(String),
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn test_acme_url() {
        assert_eq!(
            AcmeUrl::from_str("le_prod").unwrap(),
            AcmeUrl::LetsEncryptProduction
        );
        assert_eq!(
            AcmeUrl::from_str("le_stag").unwrap(),
            AcmeUrl::LetsEncryptStaging
        );
        assert_eq!(
            AcmeUrl::from_str("https://foo.bar/dir").unwrap(),
            AcmeUrl::Custom("https://foo.bar/dir".parse().unwrap())
        );
        assert!(AcmeUrl::from_str("123#3##!").is_err());
    }

    /// An error of the ACME library with the problem document that the CA answered with
    fn problem(status: u16, detail: &str) -> AcmeError {
        AcmeError::Api(
            serde_json::from_value(serde_json::json!({
                "type": "urn:ietf:params:acme:error:rateLimited",
                "detail": detail,
                "status": status,
            }))
            .unwrap(),
        )
    }

    /// An error of the ACME library with a problem document of `kind` (RFC 8555, section 6.7)
    fn problem_of(kind: &str, status: Option<u16>, detail: &str) -> AcmeError {
        AcmeError::Api(
            serde_json::from_value(serde_json::json!({
                "type": format!("urn:ietf:params:acme:error:{kind}"),
                "detail": detail,
                "status": status,
            }))
            .unwrap(),
        )
    }

    /// As Let's Encrypt words them (see `ratelimits/limiter.go` of Boulder)
    const NEW_ORDERS_PER_ACCOUNT: &str = "too many new orders (300) from this account in the last 3h0m0s, retry after 2025-01-02 03:04:05 UTC: see https://letsencrypt.org/docs/rate-limits/#new-orders-per-account";
    const CERTIFICATES_PER_DOMAIN: &str = "too many certificates (50) already issued for \"example.com\" in the last 168h0m0s, retry after 2024-02-29 23:59:59 UTC: see https://letsencrypt.org/docs/rate-limits/#new-certificates-per-registered-domain";
    const FAILED_AUTHORIZATIONS: &str = "too many failed authorizations (5) for \"www.example.com\" in the last 1h0m0s, retry after 1970-01-01 00:18:15 UTC: see https://letsencrypt.org/docs/rate-limits/#authorization-failures-per-hostname-per-account";

    fn unix(secs: u64) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(secs)
    }

    #[test]
    fn test_rate_limits_of_lets_encrypt() {
        let err = Error::UnableToCreateOrder(problem(429, NEW_ORDERS_PER_ACCOUNT));
        assert!(err.rate_limited());
        assert_eq!(
            err.rate_limit(),
            Some(RateLimit {
                account_wide: true,
                retry_at: Some(unix(1_735_787_045)),
            })
        );
        assert_eq!(err.order_created(), Some(false));

        for (detail, retry_at) in [
            (CERTIFICATES_PER_DOMAIN, 1_709_251_199),
            (FAILED_AUTHORIZATIONS, 1095),
        ] {
            let err = Error::UnableToCreateOrder(problem(429, detail));
            assert_eq!(
                err.rate_limit(),
                Some(RateLimit {
                    account_wide: false,
                    retry_at: Some(unix(retry_at)),
                }),
                "{detail}"
            );
        }

        // A rate limit in another wording: its retry time is unknown
        let err = Error::UnableToFinalizeOrder(problem(429, "slow down"));
        assert_eq!(
            err.rate_limit(),
            Some(RateLimit {
                account_wide: false,
                retry_at: None,
            })
        );
        assert_eq!(err.order_created(), Some(true));

        // Not rate limits
        let err = Error::UnableToCreateOrder(problem(400, NEW_ORDERS_PER_ACCOUNT));
        assert!(!err.rate_limited());
        assert_eq!(err.rate_limit(), None);
        assert_eq!(err.order_created(), Some(false));
        let err = Error::Generic(anyhow::anyhow!("{NEW_ORDERS_PER_ACCOUNT}"));
        assert_eq!(err.rate_limit(), None);
        assert_eq!(err.order_created(), None);
    }

    /// Only a request for an order that the CA refused created none: one that failed otherwise
    /// may have been after the CA created it
    #[test]
    fn test_orders_created_by_failed_requests() {
        for (err, created) in [
            (problem(400, "malformed"), Some(false)),
            (problem(403, "unauthorized"), Some(false)),
            (problem(500, "internal error"), None),
            (problem(503, "service unavailable"), None),
            // The answer that the CA created it couldn't be read
            (
                AcmeError::Json(serde_json::from_str::<u8>("{").unwrap_err()),
                None,
            ),
            (AcmeError::Other("connection reset".into()), None),
            (AcmeError::Str("location header"), None),
        ] {
            let message = err.to_string();
            let err = Error::UnableToCreateOrder(err);
            assert_eq!(err.order_created(), created, "{message}");
        }

        // Without a status
        let err = Error::UnableToCreateOrder(AcmeError::Api(
            serde_json::from_value(serde_json::json!({ "detail": "no" })).unwrap(),
        ));
        assert_eq!(err.order_created(), None);
        // After the order was created
        let err = Error::UnableToFinalizeOrder(AcmeError::Other("connection reset".into()));
        assert_eq!(err.order_created(), Some(true));
    }

    /// Only an answer of the CA that refuses the order's names or fails their validation fails
    /// an order that the issuance created: not failures of steps on our side, nor uncertain
    /// outcomes, nor problems with a request
    #[test]
    fn test_orders_failed_at_the_ca() {
        // Steps on our side
        for err in [
            Error::UnableToSetChallengeToken(anyhow::anyhow!("DNS provider unavailable")),
            Error::UnableToVerifyChallengeToken(anyhow::anyhow!("record not found")),
            Error::UnableToUnsetChallengeToken(vec![anyhow::anyhow!("DNS provider unavailable")]),
            Error::UnableToGeneratePrivateKey(rcgen::Error::KeyGenerationUnavailable),
        ] {
            assert!(!err.failed_at_ca(), "{err}");
            assert_eq!(err.order_created(), Some(true), "{err}");
        }

        // Uncertain outcomes: a request that failed without an answer, with one that can't be
        // read, with an error of the CA or a problem without a status, or polling that timed out
        let without_status = || {
            AcmeError::Api(serde_json::from_value(serde_json::json!({ "detail": "no" })).unwrap())
        };
        for err in [
            Error::UnableToGetCertificate(AcmeError::Other("connection reset".into())),
            Error::UnableToFinalizeOrder(AcmeError::Json(
                serde_json::from_str::<u8>("{").unwrap_err(),
            )),
            Error::UnableToSetChallengeReady(problem(500, "internal error")),
            Error::UnableToGetAuthorizations(problem(503, "service unavailable")),
            Error::OrderUnableToReachReadyStatus(AcmeError::Timeout(None)),
            Error::UnableToGetCertificate(AcmeError::Timeout(None)),
            Error::OrderUnableToReachReadyStatus(without_status()),
        ] {
            assert!(!err.failed_at_ca(), "{err}");
            assert_eq!(err.order_created(), Some(true), "{err}");
        }

        // Rate limits of later requests, which leave the order as it was
        for err in [
            Error::UnableToGetAuthorizations(problem(429, "slow down")),
            Error::UnableToSetChallengeReady(problem(429, "slow down")),
            Error::UnableToFinalizeOrder(problem(429, "slow down")),
            Error::OrderUnableToReachReadyStatus(problem(429, "slow down")),
        ] {
            assert!(!err.failed_at_ca(), "{err}");
            assert_eq!(err.order_created(), Some(true), "{err}");
            assert!(err.rate_limit().is_some(), "{err}");
        }

        // Problems with a request rather than the order (e.g. a nonce that the ACME library got
        // refused three times, or an order finalized before it's ready), errors of the CA, our
        // CSR, or problems of unknown types
        let without_type = || {
            AcmeError::Api(
                serde_json::from_value(serde_json::json!({ "status": 403, "detail": "no" }))
                    .unwrap(),
            )
        };
        for err in [
            Error::UnableToSetChallengeReady(problem_of("badNonce", Some(400), "bad nonce")),
            Error::OrderUnableToReachReadyStatus(problem_of("badNonce", Some(400), "bad nonce")),
            Error::UnableToFinalizeOrder(problem_of("badNonce", Some(400), "bad nonce")),
            Error::UnableToGetCertificate(problem_of("badNonce", Some(400), "bad nonce")),
            Error::UnableToGetAuthorizations(problem_of("malformed", Some(404), "expired")),
            Error::UnableToSetChallengeReady(problem_of("malformed", Some(404), "no challenge")),
            Error::UnableToFinalizeOrder(problem_of("orderNotReady", Some(403), "pending")),
            Error::UnableToFinalizeOrder(problem_of("badCSR", Some(400), "bad CSR")),
            Error::UnableToGetCertificate(problem_of("serverInternal", Some(500), "failed")),
            Error::UnableToFinalizeOrder(problem_of("conflict", Some(409), "unknown")),
            Error::UnableToFinalizeOrder(without_type()),
            // A rate limit or an error of the CA, whatever the type
            Error::UnableToFinalizeOrder(problem_of("caa", Some(429), "slow down")),
            Error::UnableToSetChallengeReady(problem_of("dns", Some(500), "resolver failed")),
            Error::OrderUnableToReachReadyStatus(problem_of("unauthorized", Some(503), "busy")),
        ] {
            assert!(!err.failed_at_ca(), "{err}");
            assert_eq!(err.order_created(), Some(true), "{err}");
        }

        // Answers of the CA that refuse the names or fail their validation: in the order or a
        // challenge (with or without a status), or to a later request (e.g. CAA records checked
        // again at finalization), and order or authorization statuses
        for err in [
            Error::OrderUnableToReachReadyStatus(problem_of(
                "caa",
                Some(403),
                "CAA record forbids issuance",
            )),
            Error::OrderUnableToReachReadyStatus(problem_of(
                "unauthorized",
                Some(403),
                "Incorrect TXT record",
            )),
            Error::UnableToSetChallengeReady(problem_of("dns", None, "SERVFAIL")),
            Error::UnableToSetChallengeReady(problem_of("connection", Some(400), "timeout")),
            Error::UnableToFinalizeOrder(problem_of("caa", Some(403), "CAA forbids issuance")),
            Error::UnableToFinalizeOrder(problem_of("rejectedIdentifier", Some(400), "blocked")),
            Error::UnableToGetCertificate(problem_of("unauthorized", Some(403), "policy")),
            Error::UnableToGetAuthorizations(problem_of("unsupportedIdentifier", None, "ip")),
            Error::UnexpectedAuthorizationStatus(AuthorizationStatus::Invalid),
            Error::UnexpectedOrderStatus(OrderStatus::Invalid),
        ] {
            assert!(err.failed_at_ca(), "{err}");
            assert_eq!(err.order_created(), Some(true), "{err}");
        }

        // No order was created, or it's unknown whether one was
        for err in [
            Error::UnableToCreateOrder(problem(400, "rejected identifier")),
            Error::UnableToCreateOrder(problem_of("rejectedIdentifier", Some(400), "blocked")),
            Error::UnableToCreateOrder(problem(503, "service unavailable")),
            Error::Generic(anyhow::anyhow!("issuance timed out")),
        ] {
            assert!(!err.failed_at_ca(), "{err}");
            assert_ne!(err.order_created(), Some(true), "{err}");
        }
    }

    #[test]
    fn test_retry_after() {
        for (detail, expected) in [
            ("retry after 1970-01-01 00:00:00 UTC", Some(0)),
            (
                "x, Retry after 2000-03-01 00:00:01 UTC: see",
                Some(951_868_801),
            ),
            ("retry after 2100-12-31 23:59:59 UTC", Some(4_133_980_799)),
            ("retry after 2024-13-01 00:00:00 UTC", None),
            ("retry after 2024-01-01 24:00:00 UTC", None),
            ("retry after 2024-01-01 00:00:00 CET", None),
            ("retry after 2024-01-01 00:00 UTC", None),
            ("retry after 99999999999999999-01-01 00:00:00 UTC", None),
            ("retry after soon", None),
            ("", None),
        ] {
            assert_eq!(retry_after(detail), expected.map(unix), "{detail}");
        }
    }
}

/// Error thet ACME client returns
#[derive(thiserror::Error, Debug)]
pub enum Error {
    #[error("Unexpected authorization status: {0:?}")]
    UnexpectedAuthorizationStatus(AuthorizationStatus),
    #[error("Unexpected order status: {0:?}")]
    UnexpectedOrderStatus(OrderStatus),
    #[error("Unable to set challenge token: {0}")]
    UnableToSetChallengeToken(anyhow::Error),
    #[error("Unable to unset challenge token: {0:?}")]
    UnableToUnsetChallengeToken(Vec<anyhow::Error>),
    #[error("Unable to verify challenge token: {0}")]
    UnableToVerifyChallengeToken(anyhow::Error),
    #[error("Unable to create order: {0}")]
    UnableToCreateOrder(AcmeError),
    #[error("Unable to get authorizations: {0}")]
    UnableToGetAuthorizations(AcmeError),
    #[error("Unable to set challenge as ready: {0}")]
    UnableToSetChallengeReady(AcmeError),
    #[error("Unable to finalize order: {0}")]
    UnableToFinalizeOrder(AcmeError),
    #[error("Unable to get certificate: {0}")]
    UnableToGetCertificate(AcmeError),
    #[error("Unable to generate certificate params: {0}")]
    UnableToGenerateCertificateParams(rcgen::Error),
    #[error("Unable to generate private key: {0}")]
    UnableToGeneratePrivateKey(rcgen::Error),
    #[error("Unable to parse private key: {0}")]
    UnableToParsePrivateKey(rcgen::Error),
    #[error("Unable to create CSR: {0}")]
    UnableToCreateCSR(rcgen::Error),
    #[error("No challenge found: {0:?}")]
    NoChallengeFound(ChallengeType),
    #[error("Unsupported identifier type: {0:?}")]
    UnsupportedIdentifierType(Identifier),
    #[error("Order unable to reach ready status: {0}")]
    OrderUnableToReachReadyStatus(AcmeError),
    #[error(transparent)]
    Generic(#[from] anyhow::Error),
}

/// A rate limit that the CA answered with
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RateLimit {
    /// Whether it limits the orders of the whole account (e.g. Let's Encrypt's new orders per
    /// account), rather than those for some names (e.g. per registered domain)
    pub account_wide: bool,
    /// When the CA said to retry, if it did
    pub retry_at: Option<SystemTime>,
}

impl Error {
    /// The problem that the CA answered with, if any
    const fn problem(&self) -> Option<&Problem> {
        let acme_error = match self {
            Self::UnableToCreateOrder(v) => v,
            Self::UnableToGetAuthorizations(v) => v,
            Self::UnableToSetChallengeReady(v) => v,
            Self::UnableToFinalizeOrder(v) => v,
            Self::UnableToGetCertificate(v) => v,
            Self::OrderUnableToReachReadyStatus(v) => v,
            _ => return None,
        };

        match acme_error {
            AcmeError::Api(problem) => Some(problem),
            _ => None,
        }
    }

    /// Checks if the error is due to Let's Encrypt rate limiting
    pub fn rate_limited(&self) -> bool {
        // Check if this is a rate limiting error
        self.problem()
            .is_some_and(|problem| problem.status == Some(429))
    }

    /// The rate limit that the CA answered with, if it did (see [`Self::rate_limited`]).
    /// Let's Encrypt names the limit and the retry time in the detail of the problem, e.g.
    /// "too many new orders (300) from this account in the last 3h0m0s, retry after
    /// 2025-01-01 00:36:00 UTC: see https://letsencrypt.org/docs/rate-limits/#new-orders-per-account"
    /// (it sends the time in a `Retry-After` header as well, which the ACME library doesn't
    /// pass on). Other limits are taken to apply to the names of the order, and the retry time
    /// is unknown if the detail doesn't have that form.
    pub fn rate_limit(&self) -> Option<RateLimit> {
        let problem = self.problem().filter(|_| self.rate_limited())?;
        let detail = problem.detail.as_deref().unwrap_or_default();

        Some(RateLimit {
            account_wide: limits_account(detail),
            retry_at: retry_after(detail),
        })
    }

    /// Whether the issuance that failed with this error created an order at the CA, which
    /// spends from its limits: not if the CA refused to create it (answered the request for it
    /// with a problem of status 4xx, e.g. a rate limit), but if a later step failed. `None` if
    /// unknown, e.g. after a timeout, or if the request failed otherwise (without an answer,
    /// with one that can't be read, or with an error of the CA), which may come after the CA
    /// created it.
    pub const fn order_created(&self) -> Option<bool> {
        match self {
            Self::UnableToCreateOrder(AcmeError::Api(Problem {
                status: Some(400..=499),
                ..
            })) => Some(false),
            Self::UnableToCreateOrder(_) | Self::Generic(_) => None,
            _ => Some(true),
        }
    }

    /// Whether the CA failed the order that the issuance created (see [`Self::order_created`]):
    /// the order or an authorization of it had a status that the issuance couldn't go on from
    /// (e.g. an order made `invalid` by a failed validation), or the CA refused the order's
    /// names or failed their validation with a problem (see `ORDER_FAILURES`), whether in the
    /// order or a challenge or in answer to a later request. Not if a step on our side failed:
    /// setting, verifying or unsetting the challenge tokens (e.g. at the DNS provider, which the
    /// CA had nothing to do with), or generating the key or the CSR. Nor if the outcome is
    /// uncertain: a request failed without an answer or with one that can't be read, polling
    /// the order timed out, or the CA answered with a problem about the request rather than the
    /// order, e.g. `badNonce` (after the ACME library's three attempts), `malformed` or
    /// `orderNotReady`, an error of its own (`serverInternal`), a rate limit (see
    /// [`Self::rate_limit`]), or one without a type: these leave the order as it was, or tell
    /// nothing of it. So does any problem with the status of a rate limit (429) or of an error
    /// of the CA (5xx), whatever its type.
    pub fn failed_at_ca(&self) -> bool {
        match self {
            Self::UnexpectedAuthorizationStatus(_)
            | Self::UnexpectedOrderStatus(_)
            | Self::NoChallengeFound(_)
            | Self::UnsupportedIdentifierType(_) => true,
            // No order was created, or it's unknown whether one was
            Self::UnableToCreateOrder(_) => false,
            _ => self.problem().is_some_and(fails_order),
        }
    }
}

/// The types of the problems (RFC 8555, section 6.7) with which the CA refuses to issue for the
/// names of an order, or fails their validation (e.g. Let's Encrypt's `unauthorized` for a wrong
/// DNS-01 record, `dns` if their DNS servers fail, or `caa`): the order can't be completed. The
/// others are about the request, the CA itself, its limits, or our CSR.
const ORDER_FAILURES: [&str; 8] = [
    "caa",
    "connection",
    "dns",
    "incorrectResponse",
    "rejectedIdentifier",
    "tls",
    "unauthorized",
    "unsupportedIdentifier",
];

/// Whether the CA failed an order with `problem` (see `ORDER_FAILURES`): not with the status of
/// a rate limit or of an error of its own, whatever the type says. A problem in a challenge or an
/// order may have no status.
fn fails_order(problem: &Problem) -> bool {
    !matches!(problem.status, Some(429 | 500..=599))
        && problem
            .r#type
            .as_deref()
            .and_then(|kind| kind.strip_prefix("urn:ietf:params:acme:error:"))
            .is_some_and(|kind| ORDER_FAILURES.contains(&kind))
}

/// Whether the detail of a rate limit problem of Let's Encrypt names a limit of the whole
/// account: that of new orders per account (the others are per name, per registered domain, per
/// set of names, or for account registrations)
fn limits_account(detail: &str) -> bool {
    let detail = detail.to_ascii_lowercase();
    detail.contains("#new-orders-per-account")
        || (detail.contains("new orders") && detail.contains("from this account"))
}

/// The retry time that the detail of a rate limit problem of Let's Encrypt tells: "retry after
/// YYYY-MM-DD HH:MM:SS UTC"
fn retry_after(detail: &str) -> Option<SystemTime> {
    const PREFIX: &str = "retry after ";

    let start = detail.to_ascii_lowercase().find(PREFIX)? + PREFIX.len();
    let mut fields = detail.get(start..)?.splitn(7, ['-', ' ', ':']);
    let mut number = || fields.next()?.parse::<u64>().ok();
    let (year, month, day) = (number()?, number()?, number()?);
    let (hour, minute, second) = (number()?, number()?, number()?);
    if !fields.next()?.starts_with("UTC")
        || !(1970..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }

    // Days since the Unix epoch of the (proleptic Gregorian) date, see
    // http://howardhinnant.github.io/date_algorithms.html#days_from_civil
    let year = i64::try_from(year).ok()? - i64::from(month <= 2);
    let era = year.div_euclid(400);
    let year_of_era = year - era * 400;
    let month = i64::try_from(month).ok()?;
    let day_of_year =
        (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + i64::try_from(day).ok()? - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let days = era * 146_097 + day_of_era - 719_468;

    let secs = u64::try_from(days).ok()? * 86_400 + hour * 3600 + minute * 60 + second;
    SystemTime::UNIX_EPOCH.checked_add(Duration::from_secs(secs))
}
