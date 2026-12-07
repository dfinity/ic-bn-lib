use core::task;
use std::{
    collections::BTreeMap, fmt::Debug, net::IpAddr, pin::Pin, str::FromStr, sync::Arc, task::Poll,
};

use anyhow::Context;
use arc_swap::ArcSwap;
use async_trait::async_trait;
use hickory_proto::rr::{
    RData, Record, RecordType,
    domain::usage::{IN_ADDR_ARPA_127, IP6_ARPA_1, LOCALHOST},
    rdata::CNAME,
};
use hickory_resolver::{
    ResolverBuilder, TokioResolver,
    config::ResolverOpts,
    lookup::Lookup,
    lookup_ip::LookupIp,
    net::{NetError, runtime::TokioRuntimeProvider},
};
use hyper_util::client::legacy::connect::dns::Name as HyperName;
use ic_agent::Agent;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use tokio_util::sync::CancellationToken;
use tower::Service;

use crate::{
    MAINNET_ROOT_SUBNET_ID,
    dns::{DnsError, Options, SocketAddrs},
    tasks::Run,
};

/// Generic trait to resolve a DNS record
#[async_trait]
pub trait Resolves: Send + Sync {
    async fn resolve(&self, record_type: RecordType, name: &str) -> Result<Vec<Record>, NetError>;
    fn flush_cache(&self);
}

/// Cloneable version of `reqwest::dns::resolve``
pub trait CloneableDnsResolver: Resolve + Clone + Debug + 'static {}

/// Trait that satisfies Hyper's DNS resolver constraints
pub trait HyperDnsResolver:
    Service<
        HyperName,
        Response = SocketAddrs,
        Error = DnsError,
        Future = Pin<Box<dyn Future<Output = Result<SocketAddrs, DnsError>> + Send>>,
    >
{
}

/// Cloneable version of `HyperDnsResolver``
pub trait CloneableHyperDnsResolver:
    HyperDnsResolver + Clone + Debug + Send + Sync + 'static
{
}

/// DNS-resolver based on Hickory.
/// The second field tells whether DNSSEC validation is enabled,
/// the third one whether CNAME chains are to be removed from the `Resolves` results.
#[derive(Debug, Clone)]
pub struct Resolver(Arc<TokioResolver>, bool, bool);
impl CloneableDnsResolver for Resolver {}
impl HyperDnsResolver for Resolver {}
impl CloneableHyperDnsResolver for Resolver {}

impl Resolver {
    /// Creates a new resolver with given options.
    /// It must be called in Tokio context.
    pub fn new(o: Options) -> Result<Self, NetError> {
        Self::build(
            TokioResolver::builder_with_config(o.cfg, TokioRuntimeProvider::default()),
            o.opts,
        )
    }

    /// Builds the Hickory resolver with given options.
    pub(crate) fn build(
        builder: ResolverBuilder<TokioRuntimeProvider>,
        mut opts: ResolverOpts,
    ) -> Result<Self, NetError> {
        // Hickory drops the CNAME chain from the answers unless told to preserve it.
        // Always keep it so that its DNSSEC proofs get checked, and drop it later if needed.
        let strip_intermediates = !opts.preserve_intermediates;
        opts.preserve_intermediates = true;

        let resolver = builder.with_options(opts).build()?;
        // Hickory may enable validation by itself (e.g. when a trust anchor is configured),
        // so the effective setting is taken from the built resolver.
        let validate = resolver.options().validate;

        Ok(Self(Arc::new(resolver), validate, strip_intermediates))
    }

    /// Enables or disables the proof checks regardless of Hickory's own validation
    #[cfg(test)]
    pub(crate) const fn set_enforce_dnssec(&mut self, enforce: bool) {
        self.1 = enforce;
    }

    /// With DNSSEC validation enabled, makes sure that every answer record (including CNAMEs)
    /// is proven either `Secure` or `Insecure` (provably unsigned zone).
    /// `Bogus` or `Indeterminate` answers are rejected as resolution errors.
    ///
    /// Names that Hickory answers by itself without querying DNS (localhost, RFC 6761)
    /// carry no proof and are let through.
    fn check_dnssec(&self, lookup: &Lookup) -> Result<(), NetError> {
        let name = lookup.query().name();
        if !self.1
            || LOCALHOST.zone_of(name)
            || IN_ADDR_ARPA_127.zone_of(name)
            || IP6_ARPA_1.zone_of(name)
        {
            return Ok(());
        }

        // Only the RRSIG used for validation carries a proof, the RRset it covers is checked instead
        if let Some(r) = lookup.answers().iter().find(|r| {
            r.record_type() != RecordType::RRSIG && !r.proof.is_secure() && !r.proof.is_insecure()
        }) {
            return Err(NetError::Msg(format!(
                "DNSSEC validation failed for {} {}: {}",
                r.name,
                r.record_type(),
                r.proof
            )));
        }

        Ok(())
    }

    /// Looks up IP addresses for the given name, enforcing the DNSSEC proofs
    async fn lookup_ip(&self, name: &str) -> Result<LookupIp, NetError> {
        let lookup = self.0.lookup_ip(name).await?;

        // IP addresses are returned by Hickory as-is, without querying DNS
        let ip = IpAddr::from_str(name).ok();
        if ip.is_none() || lookup.iter().any(|x| Some(x) != ip) {
            self.check_dnssec(lookup.as_lookup())?;
        }

        if !self.2 {
            return Ok(lookup);
        }

        let records = strip_cname_chain(lookup.as_lookup(), |x| {
            matches!(x, RecordType::A | RecordType::AAAA)
        });
        let query = lookup.query().clone();
        Ok(Lookup::new_with_max_ttl(query, records).into())
    }
}

/// Without `preserve_intermediates` Hickory returns, from an answer with a CNAME chain,
/// only the records of the requested type along the chain. The chain is always preserved
/// for the DNSSEC checks, so the same filtering is done here.
///
/// The lookup's query names the chain's target if Hickory followed it with separate
/// queries, and the A and AAAA lookups are merged, each with its own chain. So the names
/// kept are all those linked by CNAMEs to the start of the chain leading to the query name.
fn strip_cname_chain(lookup: &Lookup, type_matches: impl Fn(RecordType) -> bool) -> Vec<Record> {
    let query = lookup.query();
    let cnames: Vec<_> = lookup
        .answers()
        .iter()
        .filter_map(|r| match &r.data {
            RData::CNAME(CNAME(target)) => Some((&r.name, target)),
            _ => None,
        })
        .collect();

    if cnames.is_empty() {
        return lookup.answers().to_vec();
    }

    // Walk back to the start of the chain (bounded in case of loops)
    let mut start = query.name();
    for _ in 0..cnames.len() {
        match cnames.iter().find(|(_, target)| *target == start) {
            Some((owner, _)) => start = owner,
            None => break,
        }
    }

    // Collect every name reachable from it
    let mut names = vec![start];
    let mut i = 0;
    while i < names.len() {
        for (owner, target) in &cnames {
            if *owner == names[i] && !names.contains(target) {
                names.push(target);
            }
        }
        i += 1;
    }

    lookup
        .answers()
        .iter()
        .filter(|r| {
            r.dns_class == query.query_class()
                && type_matches(r.record_type())
                && names.contains(&&r.name)
        })
        .cloned()
        .collect()
}

impl Default for Resolver {
    fn default() -> Self {
        // SAFETY: the defaults shouldn't fail
        Self::new(Options::default()).unwrap()
    }
}

// Implement resolving for Reqwest
// Clippy being stupid here (lifetimes issue).
#[allow(clippy::needless_collect)]
impl Resolve for Resolver {
    fn resolve(&self, name: Name) -> Resolving {
        let resolver = self.clone();

        Box::pin(async move {
            let lookup = resolver.lookup_ip(name.as_str()).await?;
            let addresses: Vec<IpAddr> = lookup.iter().collect();

            Ok(Box::new(SocketAddrs {
                iter: Box::new(addresses.into_iter()),
            }) as Addrs)
        })
    }
}

#[async_trait]
impl Resolves for Resolver {
    async fn resolve(&self, record_type: RecordType, name: &str) -> Result<Vec<Record>, NetError> {
        let lookup = self.0.lookup(name, record_type).await?;
        self.check_dnssec(&lookup)?;

        // Return as-is if the chain was asked for, or if Hickory does not follow CNAMEs (ANY, CNAME)
        if !self.2 || record_type.is_any() || record_type == RecordType::CNAME {
            return Ok(lookup.answers().to_vec());
        }

        Ok(strip_cname_chain(&lookup, |x| x == record_type))
    }

    fn flush_cache(&self) {
        self.0.clear_cache();
    }
}

// Implement resolving for Hyper
// Clippy being stupid here (lifetimes issue).
#[allow(clippy::needless_collect)]
impl Service<HyperName> for Resolver {
    type Response = SocketAddrs;
    type Error = DnsError;
    #[allow(clippy::type_complexity)]
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut task::Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, name: HyperName) -> Self::Future {
        let resolver = self.clone();

        Box::pin(async move {
            let lookup = resolver.lookup_ip(name.as_str()).await?;
            let addresses: Vec<IpAddr> = lookup.iter().collect();

            Ok(SocketAddrs {
                iter: Box::new(addresses.into_iter()),
            })
        })
    }
}

/// Resolver that always resolves the predefined hostname instead of provided one.
/// Wraps `Resolver`.
#[derive(Debug, Clone)]
pub struct FixedResolver(Resolver, String, HyperName);
impl CloneableDnsResolver for FixedResolver {}
impl HyperDnsResolver for FixedResolver {}
impl CloneableHyperDnsResolver for FixedResolver {}

impl FixedResolver {
    pub fn new(o: Options, name: String) -> Result<Self, DnsError> {
        let resolver = Resolver::new(o)?;
        let hyper_name = HyperName::from_str(&name).context("unable to parse name")?;

        Ok(Self(resolver, name, hyper_name))
    }
}

/// Implement resolving for Reqwest
impl Resolve for FixedResolver {
    fn resolve(&self, _name: Name) -> Resolving {
        // Name cannot be cloned so we have to parse it each time.
        // If new() succeeded then this will always succeed too.
        let name = Name::from_str(&self.1).unwrap();
        reqwest::dns::Resolve::resolve(&self.0, name)
    }
}

/// Implement resolving for Hyper
impl Service<HyperName> for FixedResolver {
    type Response = SocketAddrs;
    type Error = DnsError;
    #[allow(clippy::type_complexity)]
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut task::Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, _name: HyperName) -> Self::Future {
        self.0.call(self.2.clone())
    }
}

/// Resolver that resolves from the provided mappings
#[derive(Debug, Clone)]
pub struct StaticResolver(Arc<BTreeMap<String, Vec<IpAddr>>>);
impl CloneableDnsResolver for StaticResolver {}
impl HyperDnsResolver for StaticResolver {}
impl CloneableHyperDnsResolver for StaticResolver {}

impl StaticResolver {
    pub fn new(items: impl IntoIterator<Item = (String, Vec<IpAddr>)>) -> Self {
        Self(Arc::new(BTreeMap::from_iter(items)))
    }

    pub fn lookup(&self, name: &str) -> Option<Vec<IpAddr>> {
        self.0.get(name).cloned()
    }
}

/// Implement resolving for Reqwest
impl Resolve for StaticResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let addrs = self.lookup(name.as_str()).unwrap_or_default();

        Box::pin(async move {
            Ok(Box::new(SocketAddrs {
                iter: Box::new(addrs.into_iter()),
            }) as Addrs)
        })
    }
}

/// Implement resolving for Hyper
impl Service<HyperName> for StaticResolver {
    type Response = SocketAddrs;
    type Error = DnsError;
    #[allow(clippy::type_complexity)]
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut task::Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, name: HyperName) -> Self::Future {
        let addrs = self.lookup(name.as_str()).unwrap_or_default();

        Box::pin(async move {
            Ok(SocketAddrs {
                iter: Box::new(addrs.into_iter()),
            })
        })
    }
}

/// Resolver that resolves the API BN IPs using the registry.
/// If the registry doesn't contain the requested host - use the normal fallback
/// DNS resolver to look it up.
#[derive(Debug, Clone)]
pub struct ApiBnResolver {
    agent: Agent,
    resolver_static: Arc<ArcSwap<StaticResolver>>,
    resolver_fallback: Resolver,
}
impl CloneableDnsResolver for ApiBnResolver {}
impl HyperDnsResolver for ApiBnResolver {}
impl CloneableHyperDnsResolver for ApiBnResolver {}

impl ApiBnResolver {
    pub fn new(resolver_fallback: Resolver, agent: Agent) -> Self {
        let resolver_static = Arc::new(ArcSwap::new(Arc::new(StaticResolver::new(vec![]))));

        Self {
            agent,
            resolver_static,
            resolver_fallback,
        }
    }

    /// Gets a list of API BN domains and their IP addresses from the registry
    async fn get_api_bns(&self) -> Result<Vec<(String, Vec<IpAddr>)>, DnsError> {
        let api_bns = self
            .agent
            .fetch_api_boundary_nodes_by_subnet_id(MAINNET_ROOT_SUBNET_ID)
            .await
            .context("unable to get API BNs from IC")?;

        let mut r = Vec::with_capacity(api_bns.len());
        for n in api_bns {
            let ipv6 = IpAddr::from_str(&n.ipv6_address)
                .context(format!("unable to parse IPv6 address for {}", n.domain))?;
            let mut addrs = vec![ipv6];

            // See if there's an IPv4 too
            if let Some(v) = n.ipv4_address {
                let ipv4 = IpAddr::from_str(&v)
                    .context(format!("unable to parse IPv4 address for {}", n.domain))?;
                addrs.push(ipv4);
            }

            r.push((n.domain, addrs));
        }

        Ok(r)
    }
}

/// Implement resolving for Reqwest
impl Resolve for ApiBnResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let api_bns = self.resolver_static.load_full().lookup(name.as_str());
        let resolver_fallback = self.resolver_fallback.clone();

        Box::pin(async move {
            let addrs = match api_bns {
                Some(v) => v,
                None => {
                    // Look up using a fallback resolver if nothing was found in the static one
                    resolver_fallback
                        .lookup_ip(name.as_str())
                        .await?
                        .iter()
                        .collect()
                }
            };

            Ok(Box::new(SocketAddrs {
                iter: Box::new(addrs.into_iter()),
            }) as Addrs)
        })
    }
}

/// Implement resolving for Hyper
impl Service<HyperName> for ApiBnResolver {
    type Response = SocketAddrs;
    type Error = DnsError;
    #[allow(clippy::type_complexity)]
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut task::Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, name: HyperName) -> Self::Future {
        let api_bns = self.resolver_static.load_full().lookup(name.as_str());
        let resolver_fallback = self.resolver_fallback.clone();

        Box::pin(async move {
            let addrs = match api_bns {
                Some(v) => v,
                None => {
                    // Look up using a fallback resolver if nothing was found in the static one
                    resolver_fallback
                        .lookup_ip(name.as_str())
                        .await?
                        .iter()
                        .collect()
                }
            };

            Ok(SocketAddrs {
                iter: Box::new(addrs.into_iter()),
            })
        })
    }
}

#[async_trait]
impl Run for ApiBnResolver {
    async fn run(&self, _token: CancellationToken) -> Result<(), anyhow::Error> {
        let api_bns = self.get_api_bns().await?;
        let resolver = StaticResolver::new(api_bns);
        self.resolver_static.store(Arc::new(resolver));

        Ok(())
    }
}

/// Resolver that resolves all hostnames to the single IP address
#[derive(Debug, Clone)]
pub struct SingleResolver(IpAddr);
impl CloneableDnsResolver for SingleResolver {}

impl SingleResolver {
    pub const fn new(addr: IpAddr) -> Self {
        Self(addr)
    }
}

/// Implement resolving for Reqwest
impl Resolve for SingleResolver {
    fn resolve(&self, _name: Name) -> Resolving {
        let addr = self.0;

        Box::pin(async move {
            Ok(Box::new(SocketAddrs {
                iter: Box::new(vec![addr].into_iter()),
            }) as Addrs)
        })
    }
}

#[cfg(test)]
mod test {
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

    use hickory_proto::{
        dnssec::{
            Algorithm, Proof,
            rdata::{DNSSECRData, RRSIG, SigInput},
        },
        op::Query,
        rr::{Name as DnsName, RData, rdata::TXT},
    };

    use crate::dns::{
        Protocol, is_error_negative_lookup,
        test::{forged_dnssec_resolver, signed_dnssec_resolver},
    };

    use super::*;

    fn txt(proof: Proof) -> Record {
        let mut r = Record::from_rdata(
            DnsName::from_ascii("_canister-id.example.com.").unwrap(),
            300,
            RData::TXT(TXT::try_from("foo".to_string()).unwrap()),
        );
        r.proof = proof;
        r
    }

    fn rrsig() -> Record {
        let input = SigInput {
            type_covered: RecordType::TXT,
            algorithm: Algorithm::ED25519,
            num_labels: 3,
            original_ttl: 300,
            sig_expiration: 0.into(),
            sig_inception: 0.into(),
            key_tag: 0,
            signer_name: DnsName::from_ascii("example.com.").unwrap(),
        };

        Record::from_rdata(
            DnsName::from_ascii("_canister-id.example.com.").unwrap(),
            300,
            RData::DNSSEC(DNSSECRData::RRSIG(RRSIG::from_sig(input, vec![]))),
        )
    }

    fn lookup(name: &str, answers: Vec<Record>) -> Lookup {
        let query = Query::query(DnsName::from_ascii(name).unwrap(), RecordType::TXT);
        Lookup::new_with_max_ttl(query, answers)
    }

    #[tokio::test]
    async fn test_check_dnssec() {
        let mut resolver = forged_dnssec_resolver(true).await;
        let name = "_canister-id.example.com.";

        for (proof, ok) in [
            (Proof::Secure, true),
            (Proof::Insecure, true),
            (Proof::Bogus, false),
            (Proof::Indeterminate, false),
        ] {
            // RRSIGs not used for validation carry no proof and must be ignored
            let l = lookup(name, vec![txt(proof), rrsig()]);
            assert_eq!(resolver.check_dnssec(&l).is_ok(), ok, "proof: {proof:?}");

            // Any unproven record must fail the whole lookup
            let l = lookup(name, vec![txt(Proof::Secure), txt(proof)]);
            assert_eq!(resolver.check_dnssec(&l).is_ok(), ok, "proof: {proof:?}");
        }

        // Names answered by Hickory itself have no proof
        let l = lookup("localhost.", vec![txt(Proof::Indeterminate)]);
        assert!(resolver.check_dnssec(&l).is_ok());

        // Without validation the proofs are meaningless
        resolver.1 = false;
        let l = lookup(name, vec![txt(Proof::Indeterminate)]);
        assert!(resolver.check_dnssec(&l).is_ok());
    }

    #[tokio::test]
    async fn test_forged_dnssec_positive_answer() {
        let agent = Agent::builder()
            .with_url("http://127.0.0.1:1")
            .build()
            .unwrap();

        // (Hickory validates, wrapper enforces proofs).
        // With Hickory validating, it already rejects the unsigned answers itself (`DnssecBogus`).
        // Without it the answers come back `Indeterminate`, so only the wrapper check rejects them.
        for (validate, enforce) in [(true, true), (false, true), (false, false)] {
            let mut resolver = forged_dnssec_resolver(validate).await;
            resolver.set_enforce_dnssec(enforce);
            let mut api_bn = ApiBnResolver::new(resolver.clone(), agent.clone());

            let res =
                Resolves::resolve(&resolver, RecordType::TXT, "_canister-id.example.com.").await;
            let res_cname =
                Resolves::resolve(&resolver, RecordType::CNAME, "_acme-challenge.example.com.")
                    .await;
            let res_reqwest =
                Resolve::resolve(&resolver, Name::from_str("example.com.").unwrap()).await;
            let res_hyper = resolver
                .call(HyperName::from_str("example.com.").unwrap())
                .await;
            let res_api_bn_reqwest =
                Resolve::resolve(&api_bn, Name::from_str("example.com.").unwrap()).await;
            let res_api_bn_hyper = api_bn
                .call(HyperName::from_str("example.com.").unwrap())
                .await;

            if enforce {
                let err = res.unwrap_err();
                assert!(!is_error_negative_lookup(&err), "{err:?}");
                let err = res_cname.unwrap_err();
                assert!(!is_error_negative_lookup(&err), "{err:?}");
                assert!(res_reqwest.is_err());
                assert!(res_hyper.is_err());
                assert!(res_api_bn_reqwest.is_err());
                assert!(res_api_bn_hyper.is_err());
            } else {
                assert_eq!(res.unwrap().len(), 1);
                assert_eq!(res_cname.unwrap().len(), 1);
                let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
                assert_eq!(res_reqwest.unwrap().collect::<Vec<_>>(), vec![addr]);
                assert_eq!(res_hyper.unwrap().collect::<Vec<_>>(), vec![addr]);
                assert_eq!(res_api_bn_reqwest.unwrap().collect::<Vec<_>>(), vec![addr]);
                assert_eq!(res_api_bn_hyper.unwrap().collect::<Vec<_>>(), vec![addr]);
            }

            // Names not sent to DNS keep working
            let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
            let res = Resolve::resolve(&resolver, Name::from_str("localhost").unwrap())
                .await
                .unwrap();
            assert!(res.into_iter().any(|x| x == addr));
            let res = resolver.lookup_ip("127.0.0.1").await.unwrap();
            assert_eq!(res.iter().collect::<Vec<_>>(), vec![addr.ip()]);
        }
    }

    #[tokio::test]
    async fn test_cname_chain_unrelated_records_dropped() {
        // A and AAAA chains have different targets, the AAAA one is followed with a second query
        let addrs = vec![
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0),
        ];

        // `preserve_intermediates` is off: only the chain's target records are returned
        let mut resolver = forged_dnssec_resolver(false).await;
        let res = Resolves::resolve(&resolver, RecordType::A, "alias.example.com.")
            .await
            .unwrap();
        assert_eq!(res.len(), 1);
        assert_eq!(res[0].name.to_ascii(), "target.example.com.");
        let res = Resolve::resolve(&resolver, Name::from_str("alias.example.com.").unwrap())
            .await
            .unwrap();
        assert_eq!(res.collect::<Vec<_>>(), addrs);
        let res = resolver
            .call(HyperName::from_str("alias.example.com.").unwrap())
            .await
            .unwrap();
        assert_eq!(res.collect::<Vec<_>>(), addrs);

        // The CNAME-only answer is followed with a second query, whose name the lookup carries
        let name = "_acme-challenge.split.example.com.";
        let res = Resolves::resolve(&resolver, RecordType::TXT, name)
            .await
            .unwrap();
        assert_eq!(res.len(), 1);
        assert_eq!(res[0].record_type(), RecordType::TXT);
        assert_eq!(res[0].name.to_ascii(), format!("{name}icp2.io."));

        // `preserve_intermediates` is on: the answer is returned as-is, like Hickory does
        resolver.2 = false;
        let res = Resolves::resolve(&resolver, RecordType::A, "alias.example.com.")
            .await
            .unwrap();
        assert_eq!(res.len(), 3);
    }

    #[tokio::test]
    async fn test_dnssec_secure_and_insecure_answers() {
        let agent = Agent::builder()
            .with_url("http://127.0.0.1:1")
            .build()
            .unwrap();

        let mut resolver = signed_dnssec_resolver().await;
        // Validation is enabled by Hickory because of the trust anchor
        assert!(resolver.1);
        let mut api_bn = ApiBnResolver::new(resolver.clone(), agent);

        let want = vec![
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0),
        ];
        let sorted = |mut v: Vec<SocketAddr>| {
            v.sort();
            v
        };

        // Signed, signed CNAME chain, provably unsigned
        for name in ["example.com.", "www.example.com.", "unsigned.test."] {
            let res = Resolve::resolve(&resolver, Name::from_str(name).unwrap())
                .await
                .unwrap();
            assert_eq!(sorted(res.collect()), want, "{name}");
            let res = resolver
                .call(HyperName::from_str(name).unwrap())
                .await
                .unwrap();
            assert_eq!(sorted(res.collect()), want, "{name}");
            let res = Resolve::resolve(&api_bn, Name::from_str(name).unwrap())
                .await
                .unwrap();
            assert_eq!(sorted(res.collect()), want, "{name}");
            let res = api_bn
                .call(HyperName::from_str(name).unwrap())
                .await
                .unwrap();
            assert_eq!(sorted(res.collect()), want, "{name}");
        }

        let proofs = |records: Vec<Record>| {
            records
                .into_iter()
                .filter(|x| x.record_type() != RecordType::RRSIG)
                .map(|x| (x.record_type(), x.proof))
                .collect::<Vec<_>>()
        };

        let res = Resolves::resolve(&resolver, RecordType::TXT, "example.com.")
            .await
            .unwrap();
        assert_eq!(proofs(res), vec![(RecordType::TXT, Proof::Secure)]);

        // The CNAME chain is not returned, as `preserve_intermediates` is off,
        // but it is still checked: the second lookup is served from the cache
        for _ in 0..2 {
            let res = Resolves::resolve(&resolver, RecordType::A, "www.example.com.")
                .await
                .unwrap();
            assert_eq!(proofs(res), vec![(RecordType::A, Proof::Secure)]);

            let mut lookup = resolver
                .0
                .lookup("www.example.com.", RecordType::A)
                .await
                .unwrap();
            assert_eq!(
                proofs(lookup.answers().to_vec()),
                vec![
                    (RecordType::CNAME, Proof::Secure),
                    (RecordType::A, Proof::Secure)
                ]
            );
            assert!(resolver.check_dnssec(&lookup).is_ok());

            // An unproven alias in front of a valid target is rejected
            let mut message = lookup.message().clone();
            message
                .answers
                .iter_mut()
                .filter(|x| x.record_type() == RecordType::CNAME)
                .for_each(|x| x.proof = Proof::Indeterminate);
            lookup = Lookup::new_with_max_ttl(lookup.query().clone(), message.answers);
            assert!(resolver.check_dnssec(&lookup).is_err());
        }

        let res = Resolves::resolve(&resolver, RecordType::A, "unsigned.test.")
            .await
            .unwrap();
        assert_eq!(proofs(res), vec![(RecordType::A, Proof::Insecure)]);

        // An unproven CNAME-only answer fails even though its `Secure` target is cached
        let name = "forged.example.com.";
        let err = Resolves::resolve(&resolver, RecordType::A, name)
            .await
            .unwrap_err();
        assert!(!is_error_negative_lookup(&err));
        assert!(
            Resolve::resolve(&resolver, Name::from_str(name).unwrap())
                .await
                .is_err()
        );
    }

    #[test]
    fn test_dns_protocol() {
        assert_eq!(Protocol::from_str("clear").unwrap(), Protocol::Clear(53));
        assert_eq!(Protocol::from_str("tls").unwrap(), Protocol::Tls(853));
        assert_eq!(Protocol::from_str("https").unwrap(), Protocol::Https(443));

        assert_eq!(
            Protocol::from_str("clear:8053").unwrap(),
            Protocol::Clear(8053)
        );
        assert_eq!(Protocol::from_str("tls:8853").unwrap(), Protocol::Tls(8853));
        assert_eq!(
            Protocol::from_str("https:8443").unwrap(),
            Protocol::Https(8443)
        );

        assert!(Protocol::from_str("clear:").is_err(),);
        assert!(Protocol::from_str("clear:x").is_err(),);
        assert!(Protocol::from_str("clear:-1").is_err(),);
        assert!(Protocol::from_str("clear:65537").is_err(),);
    }

    #[tokio::test]
    async fn test_single_resolver() {
        let addr = IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4));
        let resolver = SingleResolver::new(addr);

        let mut res = resolver
            .resolve(Name::from_str("foo.bar").unwrap())
            .await
            .unwrap();
        assert_eq!(res.next(), Some(SocketAddr::new(addr, 0)));
    }
}
