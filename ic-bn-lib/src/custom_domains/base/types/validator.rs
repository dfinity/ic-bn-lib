use std::{
    net::{IpAddr, Ipv4Addr},
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, anyhow};
use async_trait::async_trait;
use candid::Principal;
use fqdn::{FQDN, fqdn};
use futures::{StreamExt, stream::FuturesUnordered};
use hickory_resolver::{
    config::ProtocolConfig,
    proto::rr::{Name, RData, Record, RecordType, rdata::CAA},
};
use reqwest::{Method, Request, Url};
use tracing::{Span, debug, info, instrument, warn};

use crate::{
    custom_domains::base::traits::validation::{ValidatesDomains, ValidationError},
    dns::{
        Options as DnsOptions, is_error_negative_lookup,
        resolvers::Resolves,
        resolvers::{Resolver, SingleResolver, cname_chain},
    },
    http::{
        Error as HttpError, ReqwestClient, body::buffer_body, client::Client, client::ClientOptions,
    },
};

/// Maximum size of the canister's `/.well-known/ic-domains` body, measured after
/// content decoding. The body is controlled by whoever owns the canister, so it must be capped.
const KNOWN_DOMAINS_MAX_SIZE: usize = 64 * 1024;

/// Maximum time to spend reading the canister's `/.well-known/ic-domains` body
const KNOWN_DOMAINS_BODY_TIMEOUT: Duration = Duration::from_secs(30);

/// Maximum time for a whole request for the canister's `/.well-known/ic-domains` (body
/// included). The requests on all validation domains run at once, so this bounds the time the
/// ownership check waits on the canister, also when validating a submission.
const KNOWN_DOMAINS_REQUEST_TIMEOUT: Duration = Duration::from_secs(20);

/// DNS validator for custom domain registration.
///
/// Validates that a domain is properly configured for custom domain registration
/// by checking DNS records, CNAME delegation, and canister ownership.
pub struct Validator {
    client: Arc<dyn Client>,
    resolver: Arc<dyn Resolves>,
    delegation_domain: FQDN,
    validation_domains: Vec<FQDN>,
    /// The CA's issuer domain names in CAA records, see `with_caa_issuers`
    caa_issuers: Vec<String>,
    /// URL of the ACME account, see `with_caa_account_uri`
    caa_account_uri: Option<String>,
}

impl std::fmt::Debug for Validator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Validator")
    }
}

#[async_trait]
impl ValidatesDomains for Validator {
    #[instrument(level = "info", skip_all, fields(domain = %domain, canister_id))]
    async fn validate(&self, domain: &FQDN) -> Result<Principal, ValidationError> {
        info!("Beginning validation");
        self.validate_cname_delegation(domain).await?;
        self.validate_no_txt_challenge(domain).await?;
        let canister_id = self.validate_canister_mapping(domain).await?;
        Span::current().record("canister_id", canister_id.to_string());
        self.validate_canister_owner(canister_id, domain).await?;
        info!("Validation succeeded");
        Ok(canister_id)
    }

    #[instrument(level = "info", skip_all, fields(domain = %domain))]
    async fn validate_limited(&self, domain: &FQDN) -> Result<(), ValidationError> {
        info!("Beginning validation");
        self.validate_cname_delegation(domain).await?;
        self.validate_no_txt_challenge(domain).await?;
        info!("Validation succeeded");
        Ok(())
    }

    #[instrument(level = "info", skip_all, fields(domain = %domain))]
    async fn validate_deletion(&self, domain: &FQDN) -> Result<(), ValidationError> {
        info!("Beginning deletion validation");
        self.validate_no_canister_id_record(domain).await?;
        info!("Deletion validation succeeded");
        Ok(())
    }

    #[instrument(level = "info", skip_all, fields(domain = %domain, wildcard = wildcard))]
    async fn validate_caa(&self, domain: &FQDN, wildcard: bool) -> Result<(), ValidationError> {
        if self.caa_issuers.is_empty() {
            return Ok(());
        }

        let Some(records) = self.relevant_caa_records(domain).await else {
            return Ok(());
        };

        let name = domain.to_string();
        let names = [(false, name.clone()), (true, format!("*.{name}"))];
        for (wildcard_name, name) in names.into_iter().filter(|(w, _)| !*w || wildcard) {
            if !self.caa_allows_issuance(&records, wildcard_name) {
                return Err(ValidationError::CaaForbidsIssuance { name });
            }
        }
        Ok(())
    }
}

impl Default for Validator {
    fn default() -> Self {
        Self::new(
            fqdn!("icp2.io"),
            vec![fqdn!("icp0.io"), fqdn!("ic0.app")],
            DnsOptions::default(),
        )
        .unwrap()
    }
}

impl Validator {
    /// Create a new Validator
    pub fn new(
        delegation_domain: FQDN,
        validation_domains: Vec<FQDN>,
        mut dns_opts: DnsOptions,
    ) -> Result<Self, ValidationError> {
        if delegation_domain.is_root() {
            return Err(ValidationError::UnexpectedError(anyhow!(
                "Delegation domain cannot be empty"
            )));
        }
        if validation_domains.is_empty() {
            return Err(ValidationError::UnexpectedError(anyhow!(
                "At least one validation domain is required"
            )));
        }

        // The answers prove who controls a domain, and nothing authenticates them for unsigned zones
        if dns_opts
            .cfg
            .name_servers()
            .iter()
            .flat_map(|x| &x.connections)
            .any(|x| matches!(x.protocol, ProtocolConfig::Udp | ProtocolConfig::Tcp))
        {
            warn!(
                "Custom domains: DNS servers are queried in cleartext, so the answers for unsigned zones \
                can be forged on the network path. Use TLS or HTTPS unless the servers are trusted and local"
            );
        }

        dns_opts.opts.cache_size = 0;
        // Keep the CNAME chains in the answers, so that records at an alias's target
        // can be tied to the queried name (see `owned_records()`)
        dns_opts.opts.preserve_intermediates = true;
        let resolver = Resolver::new(dns_opts).context("unable to create Resolver")?;

        let http_resolver = SingleResolver::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)));
        let client = ReqwestClient::new(Self::http_client_options(), Some(http_resolver))
            .context("unable to create HTTP client")?;

        Ok(Self {
            client: Arc::new(client),
            resolver: Arc::new(resolver),
            delegation_domain,
            validation_domains,
            caa_issuers: Vec::new(),
            caa_account_uri: None,
        })
    }

    /// Sets the issuer domain names that identify the CA in CAA records (RFC 8659), e.g.
    /// `letsencrypt.org` for Let's Encrypt. `validate_caa` fails for names whose CAA records
    /// don't allow any of them to issue certificates (e.g. only another CA), so that no order
    /// is created for them, which the CA would refuse. None (the default) disables the check.
    pub fn with_caa_issuers(mut self, issuers: Vec<String>) -> Self {
        self.caa_issuers = issuers
            .into_iter()
            .map(|issuer| caa_domain_name(&issuer))
            .filter(|issuer| !issuer.is_empty())
            .collect();
        self
    }

    /// Sets the URL of the ACME account that orders certificates, for the `accounturi`
    /// parameter of CAA records (RFC 8657): one that names another account doesn't allow the
    /// CA to issue for this one. Without it, the parameter is ignored.
    pub fn with_caa_account_uri(mut self, account_uri: Option<String>) -> Self {
        self.caa_account_uri = account_uri;
        self
    }

    /// The Relevant RRset of CAA records of `domain` (RFC 8659, section 3), which applies to
    /// `*.domain` too: that of the closest of the domain and its ancestors (but the root) that
    /// has some. `None` if there's none, or if a lookup fails before one is found: a DNS error
    /// doesn't block issuance by itself, so that a failure of our own resolver can't make
    /// registrations fail (the CA may refuse such a name, which its registrant's order budget
    /// bounds in the canister).
    async fn relevant_caa_records(&self, domain: &FQDN) -> Option<Vec<CAA>> {
        let name = domain.to_string();
        let mut name = name.trim_end_matches('.');
        while !name.is_empty() {
            let fqdn = format!("{name}.");
            debug!("looking up CAA records at '{fqdn}'");

            match self.resolver.resolve(RecordType::CAA, &fqdn).await {
                Ok(records) => {
                    // Records at the name, or at the names its CNAMEs lead to (the resolver
                    // follows them)
                    let caa = owned_records(&records, &fqdn, RecordType::CAA)
                        .ok()?
                        .into_iter()
                        .filter_map(|record| match &record.data {
                            RData::CAA(caa) => Some(caa.clone()),
                            _ => None,
                        })
                        .collect::<Vec<_>>();
                    if !caa.is_empty() {
                        return Some(caa);
                    }
                }
                Err(err) if is_error_negative_lookup(&err) => {}
                Err(err) => {
                    warn!("unable to look up CAA records at '{fqdn}', not checking them: {err}");
                    return None;
                }
            }

            name = name.split_once('.').map_or("", |(_, parent)| parent);
        }

        None
    }

    /// Whether the Relevant RRset of CAA `records` allows the CA to issue a certificate for the
    /// name, or for the wildcard name (RFC 8659, section 4)
    fn caa_allows_issuance(&self, records: &[CAA], wildcard: bool) -> bool {
        // A critical property that the CA may not know forbids issuance. Let's Encrypt knows
        // those of the issuance of S/MIME (RFC 9495) and of BIMI certificates too, which don't
        // restrict that of TLS ones.
        if records.iter().any(|caa| {
            caa.issuer_critical
                && !["issue", "issuewild", "iodef", "issuemail", "issuevmc"]
                    .iter()
                    .any(|tag| caa.tag.eq_ignore_ascii_case(tag))
        }) {
            return false;
        }

        let tagged = |tag: &str| -> Vec<&CAA> {
            records
                .iter()
                .filter(|caa| caa.tag.eq_ignore_ascii_case(tag))
                .collect()
        };
        // For a wildcard name, `issuewild` properties replace the `issue` ones, if any
        let properties = match wildcard.then(|| tagged("issuewild")) {
            Some(issuewild) if !issuewild.is_empty() => issuewild,
            _ => tagged("issue"),
        };
        // Without any, CAA doesn't restrict issuance
        if properties.is_empty() {
            return true;
        }

        properties.iter().any(|caa| {
            // A malformed value, or an empty issuer (`;`), allows no CA
            let Some((issuer, parameters)) = caa_issue_value(&caa.value) else {
                return false;
            };
            // Names of parameters match exactly, as at Let's Encrypt (Boulder): others, e.g.
            // `AccountURI`, are unknown ones, which don't restrict issuance. One that it knows
            // given more than once allows no account or method.
            let once = |name| parameters.iter().filter(|(tag, _)| *tag == name).count() <= 1;
            self.caa_issuers.contains(&caa_domain_name(issuer))
                && once("validationmethods")
                && once("accounturi")
                && parameters.iter().all(|(tag, value)| match *tag {
                    // Only DNS-01 is used to validate custom domains
                    "validationmethods" => value
                        .split(',')
                        .any(|method| method.trim().eq_ignore_ascii_case("dns-01")),
                    "accounturi" => self
                        .caa_account_uri
                        .as_ref()
                        .is_none_or(|account_uri| same_account_uri(account_uri, value)),
                    _ => true,
                })
        })
    }

    /// Options of the HTTP client that fetches the canisters' known domains.
    ///
    /// Every canister is a host of its own, which is rarely fetched again soon, and the canister
    /// IDs come from the registrants' DNS records. So connections aren't pooled: that would keep
    /// state for every canister checked.
    fn http_client_options() -> ClientOptions {
        ClientOptions {
            pool_idle_max: Some(0),
            ..Default::default()
        }
    }

    /// Validates that the canister declares ownership of the domain.
    ///
    /// Checks the /.well-known/ic-domains asset of the canister to verify
    /// that the domain is listed as a known domain for that canister.
    /// Succeeds if one of the validation domains lists it.
    async fn validate_canister_owner(
        &self,
        canister_id: Principal,
        domain: &FQDN,
    ) -> Result<(), ValidationError> {
        let mut last_error = None;
        let domain_str = domain.to_string();

        // Check on all validation domains at once, so that unresponsive ones can't keep the
        // others from being checked in the time a worker has for validation (see
        // `WorkerConfig::validation_timeout`)
        let mut attempts: FuturesUnordered<_> = self
            .validation_domains
            .iter()
            .map(|validation_domain| {
                // Verify domain name is stored inside the canister, confirming canister ownership
                let url =
                    format!("https://{canister_id}.{validation_domain}/.well-known/ic-domains");
                debug!("checking canister owner, calling '{url}'");

                let domain_str = &domain_str;
                async move {
                    tokio::time::timeout(
                        KNOWN_DOMAINS_REQUEST_TIMEOUT,
                        self.fetch_and_verify_domain_ownership(&url, domain_str, canister_id),
                    )
                    .await
                    .unwrap_or_else(|_| {
                        Err(ValidationError::KnownDomainsUnavailable {
                            id: canister_id.to_string(),
                            error: format!(
                                "timed out after {}s",
                                KNOWN_DOMAINS_REQUEST_TIMEOUT.as_secs()
                            ),
                        })
                    })
                }
            })
            .collect();

        while let Some(attempt) = attempts.next().await {
            match attempt {
                Ok(_) => return Ok(()),
                Err(e) => {
                    info!("got validation error: {e:#}");
                    last_error = Some(e)
                }
            }
        }

        Err(
            last_error.unwrap_or_else(|| ValidationError::MissingKnownDomains {
                id: canister_id.to_string(),
            }),
        )
    }

    /// Helper to handle the request/parsing logic for a single domain
    async fn fetch_and_verify_domain_ownership(
        &self,
        url: &str,
        domain_to_check: &str,
        canister_id: Principal,
    ) -> Result<(), ValidationError> {
        let url_parsed = Url::parse(url).map_err(|e| ValidationError::UnexpectedError(e.into()))?;

        let response = self
            .client
            .execute(Request::new(Method::GET, url_parsed))
            .await
            .map_err(|e| ValidationError::KnownDomainsUnavailable {
                id: canister_id.to_string(),
                error: e.to_string(),
            })?;

        let status = response.status();
        if !status.is_success() {
            return Err(ValidationError::KnownDomainsUnavailable {
                id: canister_id.to_string(),
                error: format!("unexpected HTTP status {status}"),
            });
        }

        // Read the (already decompressed) body with a size limit.
        // The canister controls it and could otherwise make us buffer an arbitrarily large body.
        let body = buffer_body(
            reqwest::Body::from(response),
            KNOWN_DOMAINS_MAX_SIZE,
            KNOWN_DOMAINS_BODY_TIMEOUT,
        )
        .await
        .map_err(|e| ValidationError::KnownDomainsUnavailable {
            id: canister_id.to_string(),
            error: match e {
                HttpError::BodyTooBig => {
                    format!("response body exceeds {KNOWN_DOMAINS_MAX_SIZE} bytes")
                }
                e => e.to_string(),
            },
        })?;

        let text = String::from_utf8_lossy(&body);

        // Check if the file contains our domain on one of the lines
        if text
            .split('\n')
            .any(|x| x.trim().eq_ignore_ascii_case(domain_to_check))
        {
            Ok(())
        } else {
            Err(ValidationError::MissingKnownDomains {
                id: canister_id.to_string(),
            })
        }
    }

    /// Validates that there are no existing canister ID TXT records for the domain.
    ///
    /// This check ensures the domain can be safely deleted or is not already registered.
    async fn validate_no_canister_id_record(&self, domain: &FQDN) -> Result<(), ValidationError> {
        let hostname = format!("_canister-id.{domain}.");
        debug!("checking there's no canister ID record, resolving '{hostname}'");

        match self.resolver.resolve(RecordType::TXT, &hostname).await {
            Ok(_) => Err(ValidationError::ExistingDnsTxtCanisterId { src: hostname }),
            Err(err) => {
                if is_error_negative_lookup(&err) {
                    Ok(())
                } else {
                    Err(ValidationError::UnexpectedError(anyhow!(
                        "Failed to resolve TXT record for {hostname}: {err}"
                    )))
                }
            }
        }
    }

    /// Validates that there are no conflicting ACME challenge TXT records.
    ///
    /// Ensures that any existing ACME challenge records point to the delegation domain
    /// or that no conflicting records exist that would interfere with certificate issuance.
    ///
    /// This covers cases when the domain has both TXT and CNAME records, for example:
    ///
    /// ;; ANSWER SECTION:
    /// _acme-challenge.id.ai.         300 IN CNAME acme-challenge.id.ai.icp2.io.
    /// _acme-challenge.id.ai.icp2.io. 300 IN TXT   "foobar2"
    ///
    /// So we check that `_acme-challenge.id.ai.icp2.io` is a subdomain of `icp2.io`
    async fn validate_no_txt_challenge(&self, domain: &FQDN) -> Result<(), ValidationError> {
        let hostname = format!("_acme-challenge.{domain}.");
        debug!("checking there are no conflicting ACME challenge records, resolving '{hostname}'");

        match self.resolver.resolve(RecordType::TXT, &hostname).await {
            Ok(v) => {
                // If there are records - check that all of them belong to the delegation domain.
                // Skip the rest of the answer (e.g. the CNAME chain, RRSIGs from DNSSEC).
                for rr in v.into_iter().filter(|x| x.record_type() == RecordType::TXT) {
                    let name = rr.name.to_lowercase().to_ascii();
                    debug!("got RR: '{name}'");

                    let name = FQDN::from_ascii_str(&name)
                        .context(format!("unable to parse '{name}' as FQDN"))?;

                    if !name.is_subdomain_of(&self.delegation_domain) {
                        return Err(ValidationError::ExistingDnsTxtChallenge { src: hostname });
                    }
                }

                Ok(())
            }

            Err(err) => {
                if is_error_negative_lookup(&err) {
                    Ok(())
                } else {
                    Err(ValidationError::UnexpectedError(anyhow!(
                        "Failed to resolve TXT record for {hostname}: {err}",
                    )))
                }
            }
        }
    }

    /// Validates that the domain has proper CNAME delegation set up.
    ///
    /// Checks that the ACME challenge subdomain has a CNAME record pointing
    /// to the corresponding delegation domain for certificate validation.
    async fn validate_cname_delegation(&self, domain: &FQDN) -> Result<(), ValidationError> {
        let cname_src = format!("_acme-challenge.{domain}.");
        let expected_cname_dst = format!("_acme-challenge.{domain}.{}.", self.delegation_domain);
        debug!("checking CNAME delegation '{cname_src}' -> '{expected_cname_dst}'");

        // Resolve CNAME record
        let records = self
            .resolver
            .resolve(RecordType::CNAME, &cname_src)
            .await
            .map_err(|err| {
                if is_error_negative_lookup(&err) {
                    ValidationError::MissingDnsCname {
                        src: cname_src.clone(),
                        dst: expected_cname_dst.clone(),
                    }
                } else {
                    ValidationError::UnexpectedError(anyhow!(
                        "Failed to resolve CNAME from {cname_src}: {err}"
                    ))
                }
            })?;

        // Validate expected CNAME record exists. Only the one at the queried name delegates it,
        // so skip CNAMEs at other owners and non-CNAME records (e.g. RRSIG from DNSSEC).
        let src = dns_name(&cname_src)?;
        records
            .iter()
            .filter(|&x| x.data.record_type() == RecordType::CNAME && x.name == src)
            .any(|rr| {
                let cname_dst = rr.data.to_string();
                debug!("got CNAME dst: '{cname_dst}'");
                cname_dst == expected_cname_dst
            })
            .then_some(())
            .ok_or(ValidationError::MissingDnsCname {
                src: cname_src,
                dst: expected_cname_dst,
            })
    }

    /// Validates and extracts the canister ID from DNS TXT records.
    ///
    /// Looks for a TXT record at the canister ID prefix subdomain and validates
    /// that exactly one record exists containing a valid canister Principal.
    async fn validate_canister_mapping(&self, domain: &FQDN) -> Result<Principal, ValidationError> {
        let hostname = format!("_canister-id.{domain}");
        // Fully qualified, so that it's not looked up under the search domains:
        // the records must be owned by this very name (see below)
        let fqdn = format!("{hostname}.");
        debug!("checking canister ID mapping, resolving '{fqdn}'");

        // Resolve TXT record
        let records = self
            .resolver
            .resolve(RecordType::TXT, &fqdn)
            .await
            .map_err(|err| {
                if is_error_negative_lookup(&err) {
                    ValidationError::MissingDnsTxtCanisterId {
                        src: hostname.clone(),
                    }
                } else {
                    ValidationError::UnexpectedError(anyhow!(
                        "Failed to resolve TXT record at {hostname}: {err}",
                    ))
                }
            })?;

        // Only TXT records at the queried name, or at a name its CNAMEs lead to, are the domain's.
        // Filter out the others and non-TXT records (e.g. RRSIG from DNSSEC).
        let records = owned_records(&records, &fqdn, RecordType::TXT)?;

        // Make sure there's exactly one record
        if records.is_empty() {
            return Err(ValidationError::MissingDnsTxtCanisterId { src: hostname });
        }

        if records.len() > 1 {
            let records = records.into_iter().map(|x| x.data.to_string()).collect();
            return Err(ValidationError::MultipleDnsTxtCanisterId {
                src: hostname,
                records,
            });
        }

        let canister_id = records[0].data.to_string();
        debug!("got canister ID: '{canister_id}'");

        // Parse canister ID
        Principal::from_text(&canister_id).map_err(|_| ValidationError::InvalidDnsTxtCanisterId {
            src: hostname,
            id: canister_id,
        })
    }
}

/// An issuer domain name as CAA records are compared with it: in lower case, without a trailing
/// dot
fn caa_domain_name(name: &str) -> String {
    name.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// The issuer domain name and the parameters (tag and value) of the value of an `issue` or
/// `issuewild` CAA property (RFC 8659, section 4.2), as Let's Encrypt (Boulder's
/// `parseCAARecord`) parses it: spaces and tabs around the issuer, the tags and the values don't
/// count. `None` if it's malformed, which allows no CA. Empty parameters (e.g. after a trailing
/// `;`) are left out, which Boulder only does after the issuer: that can only let through an
/// order that the CA refuses.
fn caa_issue_value(value: &[u8]) -> Option<(&str, Vec<(&str, &str)>)> {
    let is_space = |c: char| c == ' ' || c == '\t';
    let value = std::str::from_utf8(value).ok()?;
    let mut parts = value.split(';');
    let issuer = parts.next()?.trim_matches(is_space);
    let parameters = parts
        .filter(|parameter| !parameter.trim_matches(is_space).is_empty())
        .map(|parameter| {
            let (tag, value) = parameter.split_once('=')?;
            let (tag, value) = (tag.trim_matches(is_space), value.trim_matches(is_space));
            // tag = (ALPHA / DIGIT) *( *("-") (ALPHA / DIGIT)), value = *(%x21-3A / %x3C-7E)
            let valid_tag = tag.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
                && tag.starts_with(|c: char| c.is_ascii_alphanumeric())
                && tag.ends_with(|c: char| c.is_ascii_alphanumeric());
            let valid_value = value
                .bytes()
                .all(|c| matches!(c, 0x21..=0x3a | 0x3c..=0x7e));
            (valid_tag && valid_value).then_some((tag, value))
        })
        .collect::<Option<Vec<_>>>()?;
    Some((issuer, parameters))
}

/// Whether the `accounturi` parameter `value` names the ACME account with the URL `account_uri`:
/// that URL, or another one with the same account ID (its last path segment). Let's Encrypt also
/// accepts the URL of the account at its older API, e.g. `.../acme/reg/<id>` for
/// `.../acme/acct/<id>`. Another prefix that the CA doesn't accept can only let through an order
/// that it refuses.
fn same_account_uri(account_uri: &str, value: &str) -> bool {
    fn account_id(uri: &str) -> Option<&str> {
        uri.rsplit_once('/')
            .map(|(_, id)| id)
            .filter(|id| !id.is_empty())
    }
    value == account_uri || account_id(value).is_some_and(|id| account_id(account_uri) == Some(id))
}

/// Parses the given name to compare the records' owners with it
fn dns_name(name: &str) -> Result<Name, ValidationError> {
    Ok(Name::from_utf8(name).context(format!("unable to parse '{name}' as DNS name"))?)
}

/// Returns the records of the given type owned by `name`, or by a name reached from it
/// by following the CNAMEs among `records`
fn owned_records<'a>(
    records: &'a [Record],
    name: &str,
    record_type: RecordType,
) -> Result<Vec<&'a Record>, ValidationError> {
    let name = [dns_name(name)?];
    let chain =
        cname_chain(records, &name).context(format!("unable to follow CNAMEs from {}", name[0]))?;

    Ok(records
        .iter()
        .filter(|x| x.record_type() == record_type && chain.contains(&x.name))
        .collect())
}

#[cfg(test)]
mod test {
    use ::http::Response as HttpResponse;

    use crate::{
        dns::test::{forged_dnssec_denial, forged_dnssec_resolver, signed_dnssec_resolver},
        hickory_resolver::{
            net::{NetError, NoRecords},
            proto::{
                op::{Query, ResponseCode},
                rr::{
                    Name, RData, Record,
                    rdata::{A, CNAME, TXT, caa::KeyValue},
                },
            },
        },
        principal,
    };

    use super::*;

    fn mk_validator(client: Arc<dyn Client>, resolver: Arc<dyn Resolves>) -> Validator {
        Validator {
            client,
            resolver,
            delegation_domain: fqdn!("icp2.io"),
            validation_domains: vec![fqdn!("icp0.io")],
            caa_issuers: Vec::new(),
            caa_account_uri: None,
        }
    }

    /// HTTP client that must not be called (used for DNS-only tests).
    #[derive(Debug)]
    struct UnusedClient;

    #[async_trait]
    impl Client for UnusedClient {
        async fn execute(&self, _: reqwest::Request) -> Result<reqwest::Response, reqwest::Error> {
            unreachable!("HTTP client should not be called in this test")
        }
    }

    /// DNS resolver that must not be called (used for HTTP-only tests).
    struct UnusedResolver;

    #[async_trait]
    impl Resolves for UnusedResolver {
        async fn resolve(&self, _: RecordType, _: &str) -> Result<Vec<Record>, NetError> {
            unreachable!("DNS resolver should not be called in this test")
        }

        fn flush_cache(&self) {}
    }

    /// DNS resolver backed by a closure, so each test can script its own responses.
    ///
    /// A boxed `dyn Fn` is used (rather than a bare generic `F`) because a plain generic
    /// closure parameter does not get inferred as higher-ranked over the `&str` lifetime,
    /// which then fails to unify with the per-call lifetime in `Resolves::resolve`.
    #[allow(clippy::type_complexity)]
    struct MockResolver(
        Box<dyn Fn(RecordType, &str) -> Result<Vec<Record>, NetError> + Send + Sync>,
    );

    impl MockResolver {
        fn new(
            f: impl Fn(RecordType, &str) -> Result<Vec<Record>, NetError> + Send + Sync + 'static,
        ) -> Self {
            Self(Box::new(f))
        }
    }

    #[async_trait]
    impl Resolves for MockResolver {
        async fn resolve(
            &self,
            record_type: RecordType,
            name: &str,
        ) -> Result<Vec<Record>, NetError> {
            (self.0)(record_type, name)
        }

        fn flush_cache(&self) {}
    }

    /// HTTP client backed by a closure, so each test can script its own responses.
    /// See [`MockResolver`] for why this boxes the closure instead of using a bare generic.
    #[allow(clippy::type_complexity)]
    struct MockClient(
        Box<dyn Fn(&reqwest::Request) -> Result<reqwest::Response, reqwest::Error> + Send + Sync>,
    );

    impl MockClient {
        fn new(
            f: impl Fn(&reqwest::Request) -> Result<reqwest::Response, reqwest::Error>
            + Send
            + Sync
            + 'static,
        ) -> Self {
            Self(Box::new(f))
        }
    }

    impl std::fmt::Debug for MockClient {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "MockClient")
        }
    }

    #[async_trait]
    impl Client for MockClient {
        async fn execute(
            &self,
            req: reqwest::Request,
        ) -> Result<reqwest::Response, reqwest::Error> {
            (self.0)(&req)
        }
    }

    fn cname_record(name: &str, target: &str) -> Record {
        Record::from_rdata(
            Name::from_ascii(name).unwrap(),
            300,
            RData::CNAME(CNAME(Name::from_ascii(target).unwrap())),
        )
    }

    fn txt_record(name: &str, value: &str) -> Record {
        Record::from_rdata(
            Name::from_ascii(name).unwrap(),
            300,
            RData::TXT(TXT::try_from(value.to_string()).unwrap()),
        )
    }

    fn a_record(name: &str) -> Record {
        Record::from_rdata(
            Name::from_ascii(name).unwrap(),
            300,
            RData::A(A(Ipv4Addr::new(127, 0, 0, 1))),
        )
    }

    /// Builds a resolver error that `is_error_negative_lookup()` recognizes as "no such record".
    fn negative_lookup_error(name: &str, record_type: RecordType) -> NetError {
        NoRecords::new(
            Query::query(Name::from_ascii(name).unwrap(), record_type),
            ResponseCode::NXDomain,
        )
        .into()
    }

    fn text_response(body: &str) -> reqwest::Response {
        HttpResponse::new(body.to_string()).into()
    }

    /// Builds a real `reqwest::Error` (via a non-2xx response) for HTTP-failure tests.
    fn error_response(status: u16) -> reqwest::Error {
        let resp: reqwest::Response = HttpResponse::builder()
            .status(status)
            .body(String::new())
            .unwrap()
            .into();
        resp.error_for_status().unwrap_err()
    }

    // ---- validate_caa ----

    const ACCOUNT: &str = "https://acme.test/acct/1";

    fn caa(tag: &str, issuer: Option<&str>, parameters: &[(&str, &str)]) -> CAA {
        let issuer = issuer.map(|x| Name::from_ascii(x).unwrap());
        let parameters = parameters
            .iter()
            .map(|(k, v)| KeyValue::new(*k, *v))
            .collect();
        match tag {
            "issue" => CAA::new_issue(false, issuer, parameters),
            "issuewild" => CAA::new_issuewild(false, issuer, parameters),
            _ => unreachable!(),
        }
    }

    fn other_caa(tag: &str, critical: bool) -> CAA {
        let mut caa = CAA::new_iodef(critical, "mailto:caa@example.com".parse().unwrap());
        caa.tag = tag.into();
        caa
    }

    /// A resolver with the CAA records of the given names (none at other names), whose lookups
    /// of the names in `failing` fail
    fn caa_resolver(
        zone: Vec<(&'static str, CAA)>,
        failing: &'static [&'static str],
    ) -> MockResolver {
        MockResolver::new(move |record_type, name| {
            assert_eq!(record_type, RecordType::CAA);
            if failing.contains(&name) {
                return Err(NetError::Timeout);
            }
            let records: Vec<_> = zone
                .iter()
                .filter(|(owner, _)| *owner == name)
                .map(|(owner, caa)| {
                    Record::from_rdata(
                        Name::from_ascii(owner).unwrap(),
                        300,
                        RData::CAA(caa.clone()),
                    )
                })
                .collect();
            if records.is_empty() {
                Err(negative_lookup_error(name, record_type))
            } else {
                Ok(records)
            }
        })
    }

    /// The Relevant RRset of CAA records (the closest of the name and its ancestors that has
    /// some, which applies to the wildcard name too) is checked as RFC 8659 tells, for the
    /// CA's issuer domain name and the ACME account
    #[tokio::test]
    async fn caa_records_allow_or_forbid_issuance_by_the_ca() {
        let le = || caa("issue", Some("letsencrypt.org"), &[]);
        let other = || caa("issue", Some("other-ca.example"), &[]);
        // An `issue` property with the value as it's in the record
        let raw = |value: &str| {
            let mut caa = le();
            caa.value = value.as_bytes().to_vec();
            caa
        };
        let name = "www.example.com";
        let wild = "*.www.example.com";

        #[allow(clippy::type_complexity)]
        let cases: Vec<(
            &str,
            Vec<(&'static str, CAA)>,
            &'static [&'static str],
            bool,
            Option<&str>,
        )> = vec![
            ("no records", vec![], &[], true, None),
            (
                "the CA at the parent",
                vec![("example.com.", le())],
                &[],
                true,
                None,
            ),
            (
                "another CA at the parent",
                vec![("example.com.", other())],
                &[],
                false,
                Some(name),
            ),
            (
                "another CA at the TLD",
                vec![("com.", other())],
                &[],
                false,
                Some(name),
            ),
            (
                "the closest records apply",
                vec![("www.example.com.", le()), ("example.com.", other())],
                &[],
                false,
                None,
            ),
            (
                "the closest records apply, excluding the CA",
                vec![("www.example.com.", other()), ("example.com.", le())],
                &[],
                false,
                Some(name),
            ),
            (
                "one of several CAs",
                vec![("example.com.", other()), ("example.com.", le())],
                &[],
                false,
                None,
            ),
            (
                "case and trailing dot",
                vec![("example.com.", caa("issue", Some("LetsEncrypt.ORG."), &[]))],
                &[],
                false,
                None,
            ),
            (
                "no CA at all",
                vec![("example.com.", caa("issue", None, &[]))],
                &[],
                false,
                Some(name),
            ),
            (
                "issuewild doesn't apply to the name",
                vec![(
                    "example.com.",
                    caa("issuewild", Some("other-ca.example"), &[]),
                )],
                &[],
                false,
                None,
            ),
            (
                "issuewild excludes the CA from the wildcard",
                vec![
                    ("example.com.", le()),
                    ("example.com.", caa("issuewild", None, &[])),
                ],
                &[],
                true,
                Some(wild),
            ),
            (
                "issuewild excludes the CA from the wildcard, which isn't requested",
                vec![
                    ("example.com.", le()),
                    ("example.com.", caa("issuewild", None, &[])),
                ],
                &[],
                false,
                None,
            ),
            (
                "issuewild allows the CA for the wildcard only",
                vec![
                    ("example.com.", other()),
                    (
                        "example.com.",
                        caa("issuewild", Some("letsencrypt.org"), &[]),
                    ),
                ],
                &[],
                true,
                Some(name),
            ),
            (
                "issue applies to the wildcard",
                vec![("example.com.", le())],
                &[],
                true,
                None,
            ),
            (
                "iodef only",
                vec![("example.com.", other_caa("iodef", false))],
                &[],
                false,
                None,
            ),
            (
                "an unknown property",
                vec![("example.com.", other_caa("future", false))],
                &[],
                false,
                None,
            ),
            (
                "an unknown critical property",
                vec![
                    ("example.com.", le()),
                    ("example.com.", other_caa("future", true)),
                ],
                &[],
                false,
                Some(name),
            ),
            (
                "critical properties of other certificates that the CA knows",
                vec![
                    ("example.com.", le()),
                    ("example.com.", other_caa("issuemail", true)),
                    ("example.com.", other_caa("IssueVMC", true)),
                ],
                &[],
                true,
                None,
            ),
            (
                "a critical property of other certificates alone",
                vec![("example.com.", other_caa("issuevmc", true))],
                &[],
                true,
                None,
            ),
            (
                "DNS-01 allowed",
                vec![(
                    "example.com.",
                    caa(
                        "issue",
                        Some("letsencrypt.org"),
                        &[("validationmethods", "http-01,dns-01")],
                    ),
                )],
                &[],
                false,
                None,
            ),
            (
                "DNS-01 not allowed",
                vec![(
                    "example.com.",
                    caa(
                        "issue",
                        Some("letsencrypt.org"),
                        &[("validationmethods", "http-01")],
                    ),
                )],
                &[],
                false,
                Some(name),
            ),
            (
                "our account",
                vec![(
                    "example.com.",
                    caa("issue", Some("letsencrypt.org"), &[("accounturi", ACCOUNT)]),
                )],
                &[],
                false,
                None,
            ),
            (
                "another account",
                vec![(
                    "example.com.",
                    caa(
                        "issue",
                        Some("letsencrypt.org"),
                        &[("accounturi", "https://acme.test/acct/2")],
                    ),
                )],
                &[],
                false,
                Some(name),
            ),
            (
                "parameters named in another case are unknown ones",
                vec![(
                    "example.com.",
                    caa(
                        "issue",
                        Some("letsencrypt.org"),
                        &[
                            ("AccountUri", "https://acme.test/acct/2"),
                            ("ValidationMethods", "http-01"),
                        ],
                    ),
                )],
                &[],
                false,
                None,
            ),
            (
                "spaces and tabs around the issuer and the parameters",
                vec![(
                    "example.com.",
                    raw(
                        " letsencrypt.org\t; validationmethods = dns-01 ;\taccounturi =\thttps://acme.test/acct/1 ",
                    ),
                )],
                &[],
                false,
                None,
            ),
            (
                "an empty parameter",
                vec![(
                    "example.com.",
                    raw("letsencrypt.org; validationmethods=dns-01;"),
                )],
                &[],
                false,
                None,
            ),
            (
                "the account given twice",
                vec![(
                    "example.com.",
                    raw(&format!(
                        "letsencrypt.org; accounturi={ACCOUNT}; accounturi={ACCOUNT}"
                    )),
                )],
                &[],
                false,
                Some(name),
            ),
            (
                "the validation methods given twice",
                vec![(
                    "example.com.",
                    raw("letsencrypt.org; validationmethods=dns-01; validationmethods=dns-01"),
                )],
                &[],
                false,
                Some(name),
            ),
            (
                "our account at the CA's older API",
                vec![(
                    "example.com.",
                    caa(
                        "issue",
                        Some("letsencrypt.org"),
                        &[("accounturi", "https://acme-v1.acme.test/reg/1")],
                    ),
                )],
                &[],
                false,
                None,
            ),
            (
                "a malformed value",
                vec![("example.com.", raw("letsencrypt.org; =x"))],
                &[],
                false,
                Some(name),
            ),
            (
                "a value with a space in it",
                vec![("example.com.", raw("letsencrypt.org; foo=a b"))],
                &[],
                false,
                Some(name),
            ),
            (
                "a failed lookup doesn't block issuance",
                vec![("example.com.", other())],
                &["www.example.com."],
                false,
                None,
            ),
            (
                "a failed lookup after the records doesn't matter",
                vec![("www.example.com.", other())],
                &["example.com."],
                false,
                Some(name),
            ),
        ];

        for (case, zone, failing, wildcard, forbidden) in cases {
            let validator = mk_validator(
                Arc::new(UnusedClient),
                Arc::new(caa_resolver(zone, failing)),
            )
            .with_caa_issuers(vec!["letsencrypt.org".into()])
            .with_caa_account_uri(Some(ACCOUNT.into()));
            let result = validator
                .validate_caa(&fqdn!("www.example.com"), wildcard)
                .await;
            match (result, forbidden) {
                (Ok(()), None) => {}
                (Err(ValidationError::CaaForbidsIssuance { name }), Some(forbidden)) => {
                    assert_eq!(name, forbidden, "{case}")
                }
                (result, _) => panic!("{case}: {result:?}"),
            }
        }
    }

    #[tokio::test]
    async fn caa_is_not_checked_without_issuers() {
        let validator = mk_validator(Arc::new(UnusedClient), Arc::new(UnusedResolver));
        validator
            .validate_caa(&fqdn!("www.example.com"), true)
            .await
            .unwrap();

        // Nor with only empty ones
        let validator = mk_validator(Arc::new(UnusedClient), Arc::new(UnusedResolver))
            .with_caa_issuers(vec![String::new(), " . ".into()]);
        validator
            .validate_caa(&fqdn!("www.example.com"), true)
            .await
            .unwrap();
    }

    /// The records at the name that a CNAME of the queried one leads to are its own (the
    /// resolver follows the CNAMEs)
    #[tokio::test]
    async fn caa_records_at_a_cname_target_apply() {
        let resolver = MockResolver::new(|_, name| match name {
            "www.example.com." => Ok(vec![
                cname_record("www.example.com.", "cdn.example.net."),
                Record::from_rdata(
                    Name::from_ascii("cdn.example.net.").unwrap(),
                    300,
                    RData::CAA(caa("issue", Some("other-ca.example"), &[])),
                ),
            ]),
            name => Err(negative_lookup_error(name, RecordType::CAA)),
        });
        let validator = mk_validator(Arc::new(UnusedClient), Arc::new(resolver))
            .with_caa_issuers(vec!["letsencrypt.org".into()]);
        let err = validator
            .validate_caa(&fqdn!("www.example.com"), false)
            .await
            .unwrap_err();
        assert!(matches!(err, ValidationError::CaaForbidsIssuance { .. }));
    }

    // ---- validate_cname_delegation ----

    #[tokio::test]
    async fn cname_delegation_succeeds_when_cname_matches() {
        let resolver = MockResolver::new(|record_type, name| {
            assert_eq!(record_type, RecordType::CNAME);
            assert_eq!(name, "_acme-challenge.example.com.");
            Ok(vec![cname_record(
                "_acme-challenge.example.com.",
                "_acme-challenge.example.com.icp2.io.",
            )])
        });
        let validator = mk_validator(Arc::new(UnusedClient), Arc::new(resolver));

        validator
            .validate_cname_delegation(&fqdn!("example.com"))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn cname_delegation_ignores_non_cname_records() {
        let resolver = MockResolver::new(|_, _| {
            Ok(vec![
                a_record("_acme-challenge.example.com."),
                cname_record(
                    "_acme-challenge.example.com.",
                    "_acme-challenge.example.com.icp2.io.",
                ),
            ])
        });
        let validator = mk_validator(Arc::new(UnusedClient), Arc::new(resolver));

        validator
            .validate_cname_delegation(&fqdn!("example.com"))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn cname_delegation_fails_on_missing_record() {
        let resolver =
            MockResolver::new(|record_type, name| Err(negative_lookup_error(name, record_type)));
        let validator = mk_validator(Arc::new(UnusedClient), Arc::new(resolver));

        let err = validator
            .validate_cname_delegation(&fqdn!("example.com"))
            .await
            .unwrap_err();

        match err {
            ValidationError::MissingDnsCname { src, dst } => {
                assert_eq!(src, "_acme-challenge.example.com.");
                assert_eq!(dst, "_acme-challenge.example.com.icp2.io.");
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[tokio::test]
    async fn cname_delegation_fails_on_wrong_target() {
        let resolver = MockResolver::new(|_, _| {
            Ok(vec![cname_record(
                "_acme-challenge.example.com.",
                "somewhere-else.com.",
            )])
        });
        let validator = mk_validator(Arc::new(UnusedClient), Arc::new(resolver));

        let err = validator
            .validate_cname_delegation(&fqdn!("example.com"))
            .await
            .unwrap_err();

        assert!(matches!(err, ValidationError::MissingDnsCname { .. }));
    }

    #[tokio::test]
    async fn cname_delegation_propagates_unexpected_resolver_error() {
        let resolver = MockResolver::new(|_, _| Err(NetError::Timeout));
        let validator = mk_validator(Arc::new(UnusedClient), Arc::new(resolver));

        let err = validator
            .validate_cname_delegation(&fqdn!("example.com"))
            .await
            .unwrap_err();

        assert!(matches!(err, ValidationError::UnexpectedError(_)));
    }

    #[tokio::test]
    async fn cname_delegation_ignores_cnames_at_other_owners() {
        // The expected target, but from names other than the queried one
        let resolver = MockResolver::new(|_, _| {
            Ok(vec![
                cname_record(
                    "_acme-challenge.evil.com.",
                    "_acme-challenge.example.com.icp2.io.",
                ),
                cname_record(
                    "_acme-challenge.example.com.icp2.io.",
                    "_acme-challenge.example.com.icp2.io.",
                ),
                cname_record("_acme-challenge.example.com.", "somewhere-else.com."),
            ])
        });
        let validator = mk_validator(Arc::new(UnusedClient), Arc::new(resolver));

        let err = validator
            .validate_cname_delegation(&fqdn!("example.com"))
            .await
            .unwrap_err();

        assert!(matches!(err, ValidationError::MissingDnsCname { .. }));
    }

    // ---- validate_no_txt_challenge ----

    #[tokio::test]
    async fn no_txt_challenge_succeeds_on_missing_record() {
        let resolver =
            MockResolver::new(|record_type, name| Err(negative_lookup_error(name, record_type)));
        let validator = mk_validator(Arc::new(UnusedClient), Arc::new(resolver));

        validator
            .validate_no_txt_challenge(&fqdn!("id.ai"))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn no_txt_challenge_succeeds_when_record_is_subdomain_of_delegation() {
        let resolver = MockResolver::new(|_, _| {
            Ok(vec![txt_record(
                "_acme-challenge.id.ai.icp2.io.",
                "foobar2",
            )])
        });
        let validator = mk_validator(Arc::new(UnusedClient), Arc::new(resolver));

        validator
            .validate_no_txt_challenge(&fqdn!("id.ai"))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn no_txt_challenge_fails_when_record_is_not_subdomain_of_delegation() {
        let resolver = MockResolver::new(|_, _| {
            Ok(vec![txt_record(
                "_acme-challenge.id.ai.evil.io.",
                "foobar2",
            )])
        });
        let validator = mk_validator(Arc::new(UnusedClient), Arc::new(resolver));

        let err = validator
            .validate_no_txt_challenge(&fqdn!("id.ai"))
            .await
            .unwrap_err();

        match err {
            ValidationError::ExistingDnsTxtChallenge { src } => {
                assert_eq!(src, "_acme-challenge.id.ai.");
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[tokio::test]
    async fn no_txt_challenge_fails_on_forged_dnssec_denial() {
        let err = forged_dnssec_denial("_acme-challenge.id.ai.", RecordType::TXT).await;
        let resolver = MockResolver::new(move |_, _| Err(err.clone()));
        let validator = mk_validator(Arc::new(UnusedClient), Arc::new(resolver));

        let err = validator
            .validate_no_txt_challenge(&fqdn!("id.ai"))
            .await
            .unwrap_err();

        assert!(matches!(err, ValidationError::UnexpectedError(_)));
    }

    #[tokio::test]
    async fn no_txt_challenge_propagates_unexpected_resolver_error() {
        let resolver = MockResolver::new(|_, _| Err(NetError::Timeout));
        let validator = mk_validator(Arc::new(UnusedClient), Arc::new(resolver));

        let err = validator
            .validate_no_txt_challenge(&fqdn!("id.ai"))
            .await
            .unwrap_err();

        assert!(matches!(err, ValidationError::UnexpectedError(_)));
    }

    #[tokio::test]
    async fn no_txt_challenge_ignores_cname_chain() {
        // The validator's resolver keeps the CNAME chain in the answer
        let resolver = MockResolver::new(|_, _| {
            Ok(vec![
                cname_record("_acme-challenge.id.ai.", "_acme-challenge.id.ai.icp2.io."),
                txt_record("_acme-challenge.id.ai.icp2.io.", "foobar2"),
            ])
        });
        let validator = mk_validator(Arc::new(UnusedClient), Arc::new(resolver));

        validator
            .validate_no_txt_challenge(&fqdn!("id.ai"))
            .await
            .unwrap();
    }

    // ---- validate_canister_mapping ----

    #[tokio::test]
    async fn canister_mapping_succeeds_with_single_valid_record() {
        let resolver = MockResolver::new(|record_type, name| {
            assert_eq!(record_type, RecordType::TXT);
            assert_eq!(name, "_canister-id.example.com.");
            Ok(vec![txt_record(
                "_canister-id.example.com.",
                "qoctq-giaaa-aaaaa-aaaea-cai",
            )])
        });
        let validator = mk_validator(Arc::new(UnusedClient), Arc::new(resolver));

        let canister_id = validator
            .validate_canister_mapping(&fqdn!("example.com"))
            .await
            .unwrap();

        assert_eq!(canister_id, principal!("qoctq-giaaa-aaaaa-aaaea-cai"));
    }

    #[tokio::test]
    async fn canister_mapping_ignores_non_txt_records() {
        let resolver = MockResolver::new(|_, _| {
            Ok(vec![
                a_record("_canister-id.example.com."),
                txt_record("_canister-id.example.com.", "qoctq-giaaa-aaaaa-aaaea-cai"),
            ])
        });
        let validator = mk_validator(Arc::new(UnusedClient), Arc::new(resolver));

        validator
            .validate_canister_mapping(&fqdn!("example.com"))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn canister_mapping_fails_on_missing_record() {
        let resolver =
            MockResolver::new(|record_type, name| Err(negative_lookup_error(name, record_type)));
        let validator = mk_validator(Arc::new(UnusedClient), Arc::new(resolver));

        let err = validator
            .validate_canister_mapping(&fqdn!("example.com"))
            .await
            .unwrap_err();

        match err {
            ValidationError::MissingDnsTxtCanisterId { src } => {
                assert_eq!(src, "_canister-id.example.com");
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[tokio::test]
    async fn canister_mapping_fails_on_no_records_returned() {
        let resolver = MockResolver::new(|_, _| Ok(vec![]));
        let validator = mk_validator(Arc::new(UnusedClient), Arc::new(resolver));

        let err = validator
            .validate_canister_mapping(&fqdn!("example.com"))
            .await
            .unwrap_err();

        assert!(matches!(
            err,
            ValidationError::MissingDnsTxtCanisterId { .. }
        ));
    }

    #[tokio::test]
    async fn canister_mapping_fails_on_multiple_records() {
        let resolver = MockResolver::new(|_, _| {
            Ok(vec![
                txt_record("_canister-id.example.com.", "aaaaa-aa"),
                txt_record("_canister-id.example.com.", "qoctq-giaaa-aaaaa-aaaea-cai"),
            ])
        });
        let validator = mk_validator(Arc::new(UnusedClient), Arc::new(resolver));

        let err = validator
            .validate_canister_mapping(&fqdn!("example.com"))
            .await
            .unwrap_err();

        match err {
            ValidationError::MultipleDnsTxtCanisterId { src, records } => {
                assert_eq!(src, "_canister-id.example.com");
                assert_eq!(records.len(), 2);
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[tokio::test]
    async fn canister_mapping_fails_on_invalid_principal() {
        let resolver = MockResolver::new(|_, _| {
            Ok(vec![txt_record(
                "_canister-id.example.com.",
                "not-a-principal!!!",
            )])
        });
        let validator = mk_validator(Arc::new(UnusedClient), Arc::new(resolver));

        let err = validator
            .validate_canister_mapping(&fqdn!("example.com"))
            .await
            .unwrap_err();

        match err {
            ValidationError::InvalidDnsTxtCanisterId { src, id } => {
                assert_eq!(src, "_canister-id.example.com");
                assert_eq!(id, "not-a-principal!!!");
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[tokio::test]
    async fn canister_mapping_propagates_unexpected_resolver_error() {
        let resolver = MockResolver::new(|_, _| Err(NetError::Timeout));
        let validator = mk_validator(Arc::new(UnusedClient), Arc::new(resolver));

        let err = validator
            .validate_canister_mapping(&fqdn!("example.com"))
            .await
            .unwrap_err();

        assert!(matches!(err, ValidationError::UnexpectedError(_)));
    }

    #[tokio::test]
    async fn canister_mapping_ignores_records_at_other_owners() {
        // An alias of the queried name from elsewhere, and a record there
        let injected = vec![
            cname_record("_canister-id.evil.com.", "_canister-id.example.com."),
            txt_record("_canister-id.evil.com.", "aaaaa-aa"),
        ];

        let records = [
            vec![txt_record(
                "_canister-id.example.com.",
                "qoctq-giaaa-aaaaa-aaaea-cai",
            )],
            injected.clone(),
        ]
        .concat();
        let resolver = MockResolver::new(move |_, _| Ok(records.clone()));
        let validator = mk_validator(Arc::new(UnusedClient), Arc::new(resolver));
        let canister_id = validator
            .validate_canister_mapping(&fqdn!("example.com"))
            .await
            .unwrap();
        assert_eq!(canister_id, principal!("qoctq-giaaa-aaaaa-aaaea-cai"));

        // Records only at other owners don't supply the canister ID
        let resolver = MockResolver::new(move |_, _| Ok(injected.clone()));
        let validator = mk_validator(Arc::new(UnusedClient), Arc::new(resolver));
        let err = validator
            .validate_canister_mapping(&fqdn!("example.com"))
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            ValidationError::MissingDnsTxtCanisterId { .. }
        ));
    }

    #[tokio::test]
    async fn canister_mapping_follows_cname_from_queried_name() {
        let resolver = MockResolver::new(|_, _| {
            Ok(vec![
                cname_record("_canister-id.example.com.", "_canister-id.other.com."),
                txt_record("_canister-id.other.com.", "qoctq-giaaa-aaaaa-aaaea-cai"),
            ])
        });
        let validator = mk_validator(Arc::new(UnusedClient), Arc::new(resolver));

        let canister_id = validator
            .validate_canister_mapping(&fqdn!("example.com"))
            .await
            .unwrap();

        assert_eq!(canister_id, principal!("qoctq-giaaa-aaaaa-aaaea-cai"));
    }

    // ---- validate_no_canister_id_record (exercised via validate_deletion) ----

    #[tokio::test]
    async fn no_canister_id_record_succeeds_on_missing_record() {
        let resolver =
            MockResolver::new(|record_type, name| Err(negative_lookup_error(name, record_type)));
        let validator = mk_validator(Arc::new(UnusedClient), Arc::new(resolver));

        validator
            .validate_deletion(&fqdn!("example.com"))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn no_canister_id_record_fails_when_record_exists() {
        let resolver = MockResolver::new(|_, _| {
            Ok(vec![txt_record(
                "_canister-id.example.com.",
                "qoctq-giaaa-aaaaa-aaaea-cai",
            )])
        });
        let validator = mk_validator(Arc::new(UnusedClient), Arc::new(resolver));

        let err = validator
            .validate_deletion(&fqdn!("example.com"))
            .await
            .unwrap_err();

        match err {
            ValidationError::ExistingDnsTxtCanisterId { src } => {
                assert_eq!(src, "_canister-id.example.com.");
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[tokio::test]
    async fn no_canister_id_record_fails_even_when_result_is_empty() {
        // Any `Ok` result (even an empty one) means the query returned an answer,
        // which is treated as evidence of an existing record.
        let resolver = MockResolver::new(|_, _| Ok(vec![]));
        let validator = mk_validator(Arc::new(UnusedClient), Arc::new(resolver));

        let err = validator
            .validate_deletion(&fqdn!("example.com"))
            .await
            .unwrap_err();

        assert!(matches!(
            err,
            ValidationError::ExistingDnsTxtCanisterId { .. }
        ));
    }

    #[tokio::test]
    async fn no_canister_id_record_fails_on_forged_dnssec_denial() {
        let err = forged_dnssec_denial("_canister-id.example.com.", RecordType::TXT).await;
        let resolver = MockResolver::new(move |_, _| Err(err.clone()));
        let validator = mk_validator(Arc::new(UnusedClient), Arc::new(resolver));

        let err = validator
            .validate_deletion(&fqdn!("example.com"))
            .await
            .unwrap_err();

        assert!(matches!(err, ValidationError::UnexpectedError(_)));
    }

    #[tokio::test]
    async fn no_canister_id_record_propagates_unexpected_resolver_error() {
        let resolver = MockResolver::new(|_, _| Err(NetError::Timeout));
        let validator = mk_validator(Arc::new(UnusedClient), Arc::new(resolver));

        let err = validator
            .validate_deletion(&fqdn!("example.com"))
            .await
            .unwrap_err();

        assert!(matches!(err, ValidationError::UnexpectedError(_)));
    }

    // ---- validate_canister_owner / fetch_and_verify_domain_ownership ----

    #[tokio::test]
    async fn canister_owner_succeeds_when_domain_listed() {
        let canister_id = principal!("aaaaa-aa");
        let client = MockClient::new(|req: &reqwest::Request| {
            assert_eq!(
                req.url().as_str(),
                "https://aaaaa-aa.icp0.io/.well-known/ic-domains"
            );
            Ok(text_response("foo.bar\nEXAMPLE.com\nbaz.qux"))
        });
        let validator = mk_validator(Arc::new(client), Arc::new(UnusedResolver));

        validator
            .validate_canister_owner(canister_id, &fqdn!("example.com"))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn canister_owner_fails_when_domain_not_listed() {
        let canister_id = principal!("aaaaa-aa");
        let client = MockClient::new(|_: &reqwest::Request| Ok(text_response("foo.bar\nbaz.qux")));
        let validator = mk_validator(Arc::new(client), Arc::new(UnusedResolver));

        let err = validator
            .validate_canister_owner(canister_id, &fqdn!("example.com"))
            .await
            .unwrap_err();

        match err {
            ValidationError::MissingKnownDomains { id } => {
                assert_eq!(id, canister_id.to_string());
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[tokio::test]
    async fn canister_owner_falls_back_to_next_validation_domain() {
        let canister_id = principal!("aaaaa-aa");
        let client = MockClient::new(|req: &reqwest::Request| {
            let body = if req.url().as_str().contains("icp0.io") {
                "foo.bar"
            } else {
                "example.com"
            };
            Ok(text_response(body))
        });

        let validator = Validator {
            client: Arc::new(client),
            resolver: Arc::new(UnusedResolver),
            delegation_domain: fqdn!("icp2.io"),
            validation_domains: vec![fqdn!("icp0.io"), fqdn!("ic0.app")],
            caa_issuers: Vec::new(),
            caa_account_uri: None,
        };

        validator
            .validate_canister_owner(canister_id, &fqdn!("example.com"))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn canister_owner_fails_when_all_validation_domains_fail() {
        let canister_id = principal!("aaaaa-aa");
        let client = MockClient::new(|_: &reqwest::Request| Ok(text_response("foo.bar")));

        let validator = Validator {
            client: Arc::new(client),
            resolver: Arc::new(UnusedResolver),
            delegation_domain: fqdn!("icp2.io"),
            validation_domains: vec![fqdn!("icp0.io"), fqdn!("ic0.app")],
            caa_issuers: Vec::new(),
            caa_account_uri: None,
        };

        let err = validator
            .validate_canister_owner(canister_id, &fqdn!("example.com"))
            .await
            .unwrap_err();

        assert!(matches!(err, ValidationError::MissingKnownDomains { .. }));
    }

    /// HTTP client that never answers for `icp0.io` and lists `example.com` elsewhere
    #[derive(Debug)]
    struct HangingClient;

    #[async_trait]
    impl Client for HangingClient {
        async fn execute(
            &self,
            req: reqwest::Request,
        ) -> Result<reqwest::Response, reqwest::Error> {
            if req.url().as_str().contains("icp0.io") {
                std::future::pending::<()>().await;
            }
            Ok(text_response("example.com"))
        }
    }

    #[tokio::test(start_paused = true)]
    async fn canister_owner_is_not_held_up_by_unresponsive_validation_domain() {
        // An unresponsive validation domain ahead of a working one
        let validator = Validator {
            client: Arc::new(HangingClient),
            resolver: Arc::new(UnusedResolver),
            delegation_domain: fqdn!("icp2.io"),
            validation_domains: vec![fqdn!("icp0.io"), fqdn!("ic0.app")],
            caa_issuers: Vec::new(),
            caa_account_uri: None,
        };

        tokio::time::timeout(
            Duration::from_secs(1),
            validator.validate_canister_owner(principal!("aaaaa-aa"), &fqdn!("example.com")),
        )
        .await
        .unwrap()
        .unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn canister_owner_gives_up_on_unresponsive_validation_domains() {
        let canister_id = principal!("aaaaa-aa");
        let validator = Validator {
            client: Arc::new(HangingClient),
            resolver: Arc::new(UnusedResolver),
            delegation_domain: fqdn!("icp2.io"),
            validation_domains: vec![fqdn!("icp0.io"), fqdn!("a.icp0.io")],
            caa_issuers: Vec::new(),
            caa_account_uri: None,
        };

        let start = tokio::time::Instant::now();
        let err = validator
            .validate_canister_owner(canister_id, &fqdn!("example.com"))
            .await
            .unwrap_err();

        assert_eq!(start.elapsed(), KNOWN_DOMAINS_REQUEST_TIMEOUT);
        match err {
            ValidationError::KnownDomainsUnavailable { id, error } => {
                assert_eq!(id, canister_id.to_string());
                assert!(error.contains("timed out"), "{error}");
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[tokio::test]
    async fn canister_owner_fails_when_http_request_errors() {
        let canister_id = principal!("aaaaa-aa");
        let client = MockClient::new(|_: &reqwest::Request| Err(error_response(500)));
        let validator = mk_validator(Arc::new(client), Arc::new(UnusedResolver));

        let err = validator
            .validate_canister_owner(canister_id, &fqdn!("example.com"))
            .await
            .unwrap_err();

        match err {
            ValidationError::KnownDomainsUnavailable { id, .. } => {
                assert_eq!(id, canister_id.to_string());
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[tokio::test]
    async fn canister_owner_fails_on_non_success_status() {
        let canister_id = principal!("aaaaa-aa");
        // The body lists the domain, but it must not be trusted on an error status
        let client = MockClient::new(|_: &reqwest::Request| {
            Ok(HttpResponse::builder()
                .status(404)
                .body("example.com".to_string())
                .unwrap()
                .into())
        });
        let validator = mk_validator(Arc::new(client), Arc::new(UnusedResolver));

        let err = validator
            .validate_canister_owner(canister_id, &fqdn!("example.com"))
            .await
            .unwrap_err();

        match err {
            ValidationError::KnownDomainsUnavailable { id, error } => {
                assert_eq!(id, canister_id.to_string());
                assert!(error.contains("404"), "{error}");
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    /// Builds a known-domains body listing `example.com` and padded with newlines to `size` bytes
    fn padded_known_domains(size: usize) -> String {
        let mut body = "example.com\n".to_string();
        body.push_str(&"\n".repeat(size - body.len()));
        body
    }

    #[tokio::test]
    async fn canister_owner_fails_when_body_exceeds_limit() {
        let canister_id = principal!("aaaaa-aa");
        let client = MockClient::new(|_: &reqwest::Request| {
            Ok(text_response(&padded_known_domains(
                KNOWN_DOMAINS_MAX_SIZE + 1,
            )))
        });
        let validator = mk_validator(Arc::new(client), Arc::new(UnusedResolver));

        let err = validator
            .validate_canister_owner(canister_id, &fqdn!("example.com"))
            .await
            .unwrap_err();

        match err {
            ValidationError::KnownDomainsUnavailable { id, error } => {
                assert_eq!(id, canister_id.to_string());
                assert!(error.contains("exceeds"), "{error}");
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[tokio::test]
    async fn canister_owner_succeeds_when_body_at_limit() {
        let canister_id = principal!("aaaaa-aa");
        let client = MockClient::new(|_: &reqwest::Request| {
            Ok(text_response(&padded_known_domains(KNOWN_DOMAINS_MAX_SIZE)))
        });
        let validator = mk_validator(Arc::new(client), Arc::new(UnusedResolver));

        validator
            .validate_canister_owner(canister_id, &fqdn!("example.com"))
            .await
            .unwrap();
    }

    fn gzip(chunks: &[&[u8]]) -> Vec<u8> {
        use std::io::Write;

        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
        for chunk in chunks {
            enc.write_all(chunk).unwrap();
        }
        enc.finish().unwrap()
    }

    /// Serves the body produced by `body` with `Content-Encoding: gzip` on a local port and returns its URL
    async fn serve_gzip(
        body: impl Fn() -> axum::body::Body + Clone + Send + Sync + 'static,
    ) -> String {
        let router = axum::Router::new().route(
            "/.well-known/ic-domains",
            axum::routing::get(move || {
                let body = body();
                async move { ([(::http::header::CONTENT_ENCODING, "gzip")], body) }
            }),
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });

        format!("http://{addr}/.well-known/ic-domains")
    }

    fn real_client() -> Arc<dyn Client> {
        Arc::new(ReqwestClient::new(ClientOptions::default(), None::<SingleResolver>).unwrap())
    }

    /// Every canister checked is a host of its own, so the client must keep no connection
    /// state per canister
    #[test]
    fn http_client_does_not_pool_connections() {
        assert_eq!(Validator::http_client_options().pool_idle_max, Some(0));
    }

    #[tokio::test]
    async fn canister_owner_accepts_small_gzip_body() {
        let body = gzip(&[b"foo.bar\nexample.com\n"]);
        let url = serve_gzip(move || body.clone().into()).await;
        let validator = mk_validator(real_client(), Arc::new(UnusedResolver));

        validator
            .fetch_and_verify_domain_ownership(&url, "example.com", principal!("aaaaa-aa"))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn canister_owner_rejects_gzip_bomb() {
        // 16 MiB of newlines after a valid entry: small on the wire, huge once inflated
        let filler = vec![b'\n'; 1024 * 1024];
        let mut chunks: Vec<&[u8]> = vec![b"example.com\n"];
        chunks.extend(std::iter::repeat_n(filler.as_slice(), 16));
        let body = gzip(&chunks);
        // The limit must apply to the decoded size, not to what goes over the wire
        assert!(body.len() < KNOWN_DOMAINS_MAX_SIZE);

        let url = serve_gzip(move || body.clone().into()).await;
        let validator = mk_validator(real_client(), Arc::new(UnusedResolver));

        let err = validator
            .fetch_and_verify_domain_ownership(&url, "example.com", principal!("aaaaa-aa"))
            .await
            .unwrap_err();

        match err {
            ValidationError::KnownDomainsUnavailable { error, .. } => {
                assert!(error.contains("exceeds"), "{error}");
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    /// Raw-deflates `input` and sync-flushes, so the output ends on a byte boundary
    /// and further blocks can be appended to it
    fn deflate_sync(c: &mut flate2::Compress, input: &[u8]) -> bytes::Bytes {
        let mut out = Vec::with_capacity(input.len() + 1024);
        let before = c.total_in();
        c.compress_vec(input, &mut out, flate2::FlushCompress::Sync)
            .unwrap();
        assert_eq!((c.total_in() - before) as usize, input.len());
        out.into()
    }

    #[tokio::test]
    async fn canister_owner_rejects_endless_gzip_stream_quickly() {
        use bytes::Bytes;
        use futures_util::StreamExt;

        // A gzip stream that never ends: a header, a block listing the domain, then the same
        // block of 1 MiB of newlines forever. All its back-references point at newlines, so
        // repeating it stays valid. Rejecting it requires enforcing the limit while streaming,
        // buffering it first would never finish.
        const GZIP_HEADER: &[u8] = &[0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff];
        let filler = vec![b'\n'; 1024 * 1024];
        let mut c = flate2::Compress::new(flate2::Compression::best(), false);
        let mut first = b"example.com\n".to_vec();
        first.extend_from_slice(&filler);
        let first = deflate_sync(&mut c, &first);
        let block = deflate_sync(&mut c, &filler);

        let url = serve_gzip(move || {
            let head = [Bytes::from_static(GZIP_HEADER), first.clone()];
            let stream = futures_util::stream::iter(head)
                .chain(futures_util::stream::repeat(block.clone()))
                .map(Ok::<_, std::convert::Infallible>);
            axum::body::Body::from_stream(stream)
        })
        .await;
        let validator = mk_validator(real_client(), Arc::new(UnusedResolver));

        let err = tokio::time::timeout(
            Duration::from_secs(10),
            validator.fetch_and_verify_domain_ownership(
                &url,
                "example.com",
                principal!("aaaaa-aa"),
            ),
        )
        .await
        .expect("validation must fail quickly instead of reading the whole body")
        .unwrap_err();

        match err {
            ValidationError::KnownDomainsUnavailable { error, .. } => {
                assert!(error.contains("exceeds"), "{error}");
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    // ---- Validator::new ----

    #[tokio::test]
    async fn new_rejects_root_delegation_domain() {
        let err = Validator::new(
            FQDN::default(),
            vec![fqdn!("icp0.io")],
            DnsOptions::default(),
        )
        .unwrap_err();

        assert!(matches!(err, ValidationError::UnexpectedError(_)));
    }

    #[tokio::test]
    async fn new_rejects_empty_validation_domains() {
        let err = Validator::new(fqdn!("icp2.io"), vec![], DnsOptions::default()).unwrap_err();

        assert!(matches!(err, ValidationError::UnexpectedError(_)));
    }

    #[tokio::test]
    async fn new_succeeds_with_valid_params() {
        Validator::new(
            fqdn!("icp2.io"),
            vec![fqdn!("icp0.io")],
            DnsOptions::default(),
        )
        .unwrap();
    }

    // ---- full validate() / validate_deletion() integration ----

    #[tokio::test]
    async fn validate_succeeds_end_to_end() {
        let canister_id = principal!("qoctq-giaaa-aaaaa-aaaea-cai");

        let resolver = MockResolver::new(move |record_type, name| match (record_type, name) {
            (RecordType::CNAME, "_acme-challenge.example.com.") => Ok(vec![cname_record(
                "_acme-challenge.example.com.",
                "_acme-challenge.example.com.icp2.io.",
            )]),
            (RecordType::TXT, "_acme-challenge.example.com.") => {
                Err(negative_lookup_error(name, record_type))
            }
            (RecordType::TXT, "_canister-id.example.com.") => Ok(vec![txt_record(
                "_canister-id.example.com.",
                "qoctq-giaaa-aaaaa-aaaea-cai",
            )]),
            _ => panic!("unexpected resolve call: {record_type:?} {name}"),
        });

        let client = MockClient::new(|req: &reqwest::Request| {
            assert_eq!(
                req.url().as_str(),
                "https://qoctq-giaaa-aaaaa-aaaea-cai.icp0.io/.well-known/ic-domains"
            );
            Ok(text_response("example.com"))
        });

        let validator = mk_validator(Arc::new(client), Arc::new(resolver));

        let result = validator.validate(&fqdn!("example.com")).await.unwrap();
        assert_eq!(result, canister_id);
    }

    #[tokio::test]
    async fn validate_fails_on_forged_dnssec_positive_answers() {
        let domain = fqdn!("example.com");

        // (Hickory validates, resolver enforces proofs), see `test_forged_dnssec_positive_answer`
        for (validate, enforce) in [(true, true), (false, true), (false, false)] {
            // Unsigned `_acme-challenge` CNAME / TXT and `_canister-id` TXT answers
            let mut resolver = forged_dnssec_resolver(validate).await;
            resolver.set_enforce_dnssec(enforce);
            let validator = mk_validator(Arc::new(UnusedClient), Arc::new(resolver));

            let cname = validator.validate_cname_delegation(&domain).await;
            let txt_challenge = validator.validate_no_txt_challenge(&domain).await;
            let mapping = validator.validate_canister_mapping(&domain).await;

            if enforce {
                assert!(matches!(cname, Err(ValidationError::UnexpectedError(_))));
                assert!(matches!(
                    txt_challenge,
                    Err(ValidationError::UnexpectedError(_))
                ));
                assert!(matches!(mapping, Err(ValidationError::UnexpectedError(_))));
                assert!(matches!(
                    validator.validate(&domain).await,
                    Err(ValidationError::UnexpectedError(_))
                ));
            } else {
                // Without DNSSEC the very same answers are accepted
                cname.unwrap();
                txt_challenge.unwrap();
                assert_eq!(mapping.unwrap(), principal!("qoctq-giaaa-aaaaa-aaaea-cai"));
            }
        }
    }

    #[tokio::test]
    async fn validate_dns_with_cname_chains_kept() {
        // Like the validator's own resolver, keep the CNAME chains in the answers
        let mut resolver = forged_dnssec_resolver(false).await;
        resolver.set_enforce_dnssec(false);
        resolver.set_strip_intermediates(false);
        let validator = mk_validator(Arc::new(UnusedClient), Arc::new(resolver));

        // The ACME challenge's CNAME chain in the same answer, or followed with a second query
        for domain in [fqdn!("example.com"), fqdn!("split.example.com")] {
            validator.validate_cname_delegation(&domain).await.unwrap();
            validator.validate_no_txt_challenge(&domain).await.unwrap();
            let canister_id = validator.validate_canister_mapping(&domain).await.unwrap();
            assert_eq!(canister_id, principal!("qoctq-giaaa-aaaaa-aaaea-cai"));
        }
    }

    #[tokio::test]
    async fn validate_dns_delegated_without_records() {
        /// Checks the domain's DNS when its `_acme-challenge` and `_canister-id` are delegated
        /// by CNAMEs, and there are no TXT records at their targets
        async fn check(
            resolver: Resolver,
            delegation_domain: FQDN,
            domain: &FQDN,
            check_delegation: bool,
        ) {
            let resolver = Arc::new(resolver);
            let validator = Validator {
                client: Arc::new(UnusedClient),
                resolver: resolver.clone(),
                delegation_domain,
                validation_domains: vec![fqdn!("icp0.io")],
                caa_issuers: Vec::new(),
                caa_account_uri: None,
            };

            for name in ["_acme-challenge", "_canister-id"] {
                let name = format!("{name}.{domain}.");
                let err = resolver.resolve(RecordType::TXT, &name).await.unwrap_err();
                assert!(is_error_negative_lookup(&err), "{name}: {err:?}");
            }

            if check_delegation {
                validator.validate_cname_delegation(domain).await.unwrap();
            }
            validator.validate_no_txt_challenge(domain).await.unwrap();
            let mapping = validator.validate_canister_mapping(domain).await;
            assert!(
                matches!(
                    mapping,
                    Err(ValidationError::MissingDnsTxtCanisterId { .. })
                ),
                "{mapping:?}"
            );
            validator.validate_deletion(domain).await.unwrap();
        }

        // Between challenges `_acme-challenge` points to a name without TXT records. The CNAME
        // comes with the target's NODATA in the same answer, or alone and the target is looked
        // up separately: NODATA or NXDOMAIN. Like an answer without the CNAME, this is no record
        // rather than a failure to resolve, with the chain kept or not and the proofs enforced
        // or not. Hickory doesn't validate the unsigned answers here, so with the proofs enforced
        // the (positive) answer to the delegation's CNAME query is rejected.
        for enforce in [true, false] {
            for strip in [false, true] {
                for domain in ["cname-nodata", "split-nodata", "split-nxdomain"] {
                    let mut resolver = forged_dnssec_resolver(false).await;
                    resolver.set_enforce_dnssec(enforce);
                    resolver.set_strip_intermediates(strip);
                    let domain = FQDN::from_ascii_str(&format!("{domain}.example.com")).unwrap();
                    check(resolver, fqdn!("icp2.io"), &domain, !enforce).await;
                }
            }
        }

        // With signed CNAMEs to provably unsigned names, validated by Hickory. The targets
        // have no TXT (NODATA, for `www` also in the CNAME's answer) or don't exist (NXDOMAIN).
        for strip in [false, true] {
            for (domain, delegation_domain) in [
                (fqdn!("example.com"), fqdn!("unsigned.test")),
                (fqdn!("www.example.com"), fqdn!("unsigned.test")),
                (fqdn!("gone.example.com"), fqdn!("nxdomain.unsigned.test")),
            ] {
                let mut resolver = signed_dnssec_resolver().await;
                resolver.set_strip_intermediates(strip);
                check(resolver, delegation_domain, &domain, true).await;
            }
        }
    }

    #[tokio::test]
    async fn validate_fails_fast_on_missing_cname() {
        let resolver =
            MockResolver::new(|record_type, name| Err(negative_lookup_error(name, record_type)));
        let validator = mk_validator(Arc::new(UnusedClient), Arc::new(resolver));

        let err = validator.validate(&fqdn!("example.com")).await.unwrap_err();

        assert!(matches!(err, ValidationError::MissingDnsCname { .. }));
    }

    #[tokio::test]
    async fn validate_deletion_succeeds_when_no_record() {
        let resolver =
            MockResolver::new(|record_type, name| Err(negative_lookup_error(name, record_type)));
        let validator = mk_validator(Arc::new(UnusedClient), Arc::new(resolver));

        validator
            .validate_deletion(&fqdn!("example.com"))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn validate_deletion_fails_when_record_exists() {
        let resolver = MockResolver::new(|_, _| {
            Ok(vec![txt_record(
                "_canister-id.example.com.",
                "qoctq-giaaa-aaaaa-aaaea-cai",
            )])
        });
        let validator = mk_validator(Arc::new(UnusedClient), Arc::new(resolver));

        let err = validator
            .validate_deletion(&fqdn!("example.com"))
            .await
            .unwrap_err();

        assert!(matches!(
            err,
            ValidationError::ExistingDnsTxtCanisterId { .. }
        ));
    }
}
