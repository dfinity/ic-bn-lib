use core::task;
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fmt::Debug,
    net::IpAddr,
    pin::Pin,
    str::FromStr,
    sync::Arc,
    task::Poll,
};

use anyhow::Context;
use arc_swap::ArcSwap;
use async_trait::async_trait;
use hickory_proto::rr::{
    DNSClass, Name as DnsName, RData, Record, RecordType,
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

/// Most CNAME records accepted in one answer. Real chains are a few hops long and recursive
/// resolvers give up on them after about ten, while `lookup_ip()` merges the A and AAAA
/// answers, each with its own copy of the chain.
const MAX_CNAMES: usize = 32;

/// DNS-resolver based on Hickory.
///
/// The second field tells whether DNSSEC validation is enabled,
/// the third one whether CNAME chains are to be removed from the `Resolves` results,
/// the fourth one holds the domains that relative names are also looked up under.
#[derive(Debug, Clone)]
pub struct Resolver(Arc<TokioResolver>, bool, bool, Arc<[DnsName]>);
impl CloneableDnsResolver for Resolver {}
impl HyperDnsResolver for Resolver {}
impl CloneableHyperDnsResolver for Resolver {}

impl Resolver {
    /// Creates a new resolver with given options.
    /// It must be called in Tokio context.
    pub fn new(o: Options) -> Result<Self, NetError> {
        let search = o.cfg.domain().into_iter().chain(o.cfg.search());
        let search = search.cloned().collect();

        Self::build(
            TokioResolver::builder_with_config(o.cfg, TokioRuntimeProvider::default()),
            o.opts,
            search,
        )
    }

    /// Builds the Hickory resolver with given options.
    /// `search` are the domains that the builder's config looks up relative names under.
    pub(crate) fn build(
        builder: ResolverBuilder<TokioRuntimeProvider>,
        mut opts: ResolverOpts,
        search: Vec<DnsName>,
    ) -> Result<Self, NetError> {
        // Hickory drops the CNAME chain from the answers unless told to preserve it.
        // Always keep it so that its DNSSEC proofs get checked, and drop it later if needed.
        let strip_intermediates = !opts.preserve_intermediates;
        opts.preserve_intermediates = true;

        let resolver = builder.with_options(opts).build()?;
        // Hickory may enable validation by itself (e.g. when a trust anchor is configured),
        // so the effective setting is taken from the built resolver.
        let validate = resolver.options().validate;

        Ok(Self(
            Arc::new(resolver),
            validate,
            strip_intermediates,
            search.into(),
        ))
    }

    /// Enables or disables the proof checks regardless of Hickory's own validation
    #[cfg(test)]
    pub(crate) const fn set_enforce_dnssec(&mut self, enforce: bool) {
        self.1 = enforce;
    }

    /// Sets whether CNAME chains are removed from the `Resolves` results
    #[cfg(test)]
    pub(crate) const fn set_strip_intermediates(&mut self, strip: bool) {
        self.2 = strip;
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

    /// Returns the names that Hickory may send to DNS for the requested one: the name itself
    /// if it is fully qualified, otherwise also the name under each search domain.
    fn requested_names(&self, name: &str) -> Vec<DnsName> {
        let Ok(mut name) = DnsName::from_utf8(name) else {
            return vec![];
        };
        if name.is_fqdn() {
            return vec![name];
        }

        let mut names: Vec<_> = self
            .3
            .iter()
            .filter_map(|x| name.clone().append_domain(x).ok())
            .collect();
        name.set_fqdn(true);
        names.push(name);
        names
    }

    /// Returns the answer records that belong to the requested `name`: those owned by it or by
    /// a name reached from it by following the answer's CNAMEs forward. Hickory hands over the
    /// upstream answer as-is, and `check_dnssec()` only checks each record's own proof, so any
    /// other record may have been added upstream, e.g. an alias of the name from another zone
    /// along with data at that alias.
    ///
    /// The requested name anchors the chain, not the lookup's query: that names the chain's
    /// target when Hickory followed it with separate queries, and is taken from the response.
    /// The CNAMEs leading there are kept in the answer, and the A and AAAA lookups are merged,
    /// each with its own chain. When Hickory serves the target from its cache instead, the CNAMEs
    /// are missing, so neither the link nor its proof can be checked, and the lookup fails.
    ///
    /// A relative name is looked up under each search domain in turn, and the answer is for one
    /// of them: the one whose chain leads to the lookup's query. As the query comes from the
    /// response, records at the other names mean that it may not be the one Hickory sent, so
    /// the answer is rejected rather than trusting the query to pick between them.
    ///
    /// The records of the types that `answers_query` matches are the answer to the query, and the
    /// lookup fails without any. With `strip` only these are returned, the way Hickory does
    /// without `preserve_intermediates`.
    fn owned_records(
        &self,
        lookup: &Lookup,
        name: &str,
        answers_query: impl Fn(RecordType) -> bool,
        strip: bool,
    ) -> Result<Vec<Record>, NetError> {
        let names = self.requested_names(name);
        let cnames = Cnames::new(lookup.answers())?;

        let chain = if let [anchor] = names.as_slice() {
            cnames.chain([anchor])
        } else {
            // A relative name: anchor on the single name it was looked up as, see above
            let query = lookup.query().name();
            let mut chains = names
                .iter()
                .map(|x| cnames.chain([x]))
                .filter(|x| x.contains(query));
            let chain = chains.next().unwrap_or_default();

            let other_names = |r: &Record| names.contains(&r.name) && !chain.contains(&r.name);
            if chains.next().is_some() || lookup.answers().iter().any(other_names) {
                return Err(NetError::Msg(format!(
                    "unable to tell which name {name} was looked up as"
                )));
            }

            chain
        };

        let records: Vec<_> = lookup
            .answers()
            .iter()
            .filter(|r| {
                // All our queries are of IN class
                r.dns_class == DNSClass::IN
                    && chain.contains(&r.name)
                    && (!strip || answers_query(r.record_type()))
            })
            .cloned()
            .collect();

        // Not a negative answer: that needs a proof of its own
        if !records.iter().any(|r| answers_query(r.record_type())) {
            return Err(NetError::Msg(format!(
                "no records owned by {name} in the answer"
            )));
        }

        Ok(records)
    }

    /// Looks up IP addresses for the given name, enforcing the DNSSEC proofs
    async fn lookup_ip(&self, name: &str) -> Result<LookupIp, NetError> {
        let lookup = self.0.lookup_ip(name).await?;

        // IP addresses are returned by Hickory as-is, without querying DNS
        let ip = IpAddr::from_str(name).ok();
        if ip.is_some() && lookup.iter().all(|x| Some(x) == ip) {
            return Ok(lookup);
        }

        self.check_dnssec(lookup.as_lookup())?;
        let records = self.owned_records(
            lookup.as_lookup(),
            name,
            |x| matches!(x, RecordType::A | RecordType::AAAA),
            self.2,
        )?;
        let query = lookup.query().clone();
        Ok(Lookup::new_with_max_ttl(query, records).into())
    }
}

/// The CNAME targets of an answer by owner.
///
/// The records come from upstream, and a hostile answer may hold thousands of CNAMEs, e.g.
/// many targets for one name or a long chain. So answers with more than `MAX_CNAMES` of them
/// are rejected, and the chains are walked in linear time.
struct Cnames<'a>(HashMap<&'a DnsName, Vec<&'a DnsName>>);

impl<'a> Cnames<'a> {
    fn new(records: &'a [Record]) -> Result<Self, NetError> {
        let cnames = records.iter().filter_map(|r| match &r.data {
            RData::CNAME(CNAME(target)) => Some((r, target)),
            _ => None,
        });

        // A name has a single CNAME in one answer, but the merged A and AAAA answers may have two
        let mut targets = HashMap::<_, Vec<_>>::new();
        for (i, (r, target)) in cnames.enumerate() {
            if i == MAX_CNAMES {
                return Err(NetError::Msg(format!(
                    "answer has more than {MAX_CNAMES} CNAME records"
                )));
            }

            if r.dns_class == DNSClass::IN {
                targets.entry(&r.name).or_default().push(target);
            }
        }

        Ok(Self(targets))
    }

    /// Returns the names reached from `anchors` by following the CNAMEs forward,
    /// the anchors included
    fn chain(&self, anchors: impl IntoIterator<Item = &'a DnsName>) -> HashSet<&'a DnsName> {
        // Every name is expanded once, so loops end and each CNAME is followed at most once
        let mut chain: HashSet<_> = anchors.into_iter().collect();
        let mut queue: Vec<_> = chain.iter().copied().collect();
        while let Some(name) = queue.pop() {
            for &target in self.0.get(name).into_iter().flatten() {
                if chain.insert(target) {
                    queue.push(target);
                }
            }
        }

        chain
    }
}

/// Returns the names reached from `anchors` by following the CNAMEs among `records` forward,
/// the anchors included. Answers with more than `MAX_CNAMES` CNAMEs are rejected.
pub(crate) fn cname_chain<'a>(
    records: &'a [Record],
    anchors: &'a [DnsName],
) -> Result<HashSet<&'a DnsName>, NetError> {
    Ok(Cnames::new(records)?.chain(anchors))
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

        // Keep the chain if it was asked for, or if Hickory does not follow CNAMEs (ANY, CNAME)
        let strip = self.2 && !record_type.is_any() && record_type != RecordType::CNAME;
        self.owned_records(
            &lookup,
            name,
            |x| record_type.is_any() || x == record_type,
            strip,
        )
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
        test::{
            forged_dnssec_resolver, forged_dnssec_resolver_with_search, signed_dnssec_resolver,
        },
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

        // `preserve_intermediates` is on: the chain is kept, but the unrelated record is not
        resolver.2 = false;
        let res = Resolves::resolve(&resolver, RecordType::A, "alias.example.com.")
            .await
            .unwrap();
        let res: Vec<_> = res
            .into_iter()
            .map(|x| (x.name.to_ascii(), x.record_type()))
            .collect();
        assert_eq!(
            res,
            vec![
                ("alias.example.com.".into(), RecordType::CNAME),
                ("target.example.com.".into(), RecordType::A),
            ]
        );
    }

    #[tokio::test]
    async fn test_foreign_owner_records_dropped() {
        let agent = Agent::builder()
            .with_url("http://127.0.0.1:1")
            .build()
            .unwrap();

        let mut resolver = signed_dnssec_resolver().await;
        let mut api_bn = ApiBnResolver::new(resolver.clone(), agent);
        let name = "injected.example.com.";

        // The signed answer comes with a CNAME from a provably unsigned name to the queried one
        // and a record at that name, all of which pass the DNSSEC check on their own proofs
        let lookup = resolver.0.lookup(name, RecordType::TXT).await.unwrap();
        assert!(resolver.check_dnssec(&lookup).is_ok());
        let foreign = |x: &Record| x.name.to_ascii() == "unsigned.test.";
        assert_eq!(lookup.answers().iter().filter(|x| foreign(x)).count(), 2);
        assert!(
            lookup
                .answers()
                .iter()
                .filter(|x| foreign(x))
                .all(|x| x.proof == Proof::Insecure)
        );

        let owners = |records: Vec<Record>| {
            records
                .into_iter()
                .map(|x| (x.name.to_ascii(), x.record_type(), x.data.to_string()))
                .collect::<Vec<_>>()
        };
        let want_txt = vec![(
            name.to_string(),
            RecordType::TXT,
            "qoctq-giaaa-aaaaa-aaaea-cai".to_string(),
        )];
        let want_addrs = vec![
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0),
        ];
        let sorted = |mut v: Vec<SocketAddr>| {
            v.sort();
            v
        };

        // Fully qualified and relative
        for name in [name, name.trim_end_matches('.')] {
            let res = Resolves::resolve(&resolver, RecordType::TXT, name)
                .await
                .unwrap();
            assert_eq!(owners(res), want_txt, "{name}");

            let res = Resolve::resolve(&resolver, Name::from_str(name).unwrap())
                .await
                .unwrap();
            assert_eq!(sorted(res.collect()), want_addrs, "{name}");
            let res = resolver
                .call(HyperName::from_str(name).unwrap())
                .await
                .unwrap();
            assert_eq!(sorted(res.collect()), want_addrs, "{name}");
            let res = Resolve::resolve(&api_bn, Name::from_str(name).unwrap())
                .await
                .unwrap();
            assert_eq!(sorted(res.collect()), want_addrs, "{name}");
            let res = api_bn
                .call(HyperName::from_str(name).unwrap())
                .await
                .unwrap();
            assert_eq!(sorted(res.collect()), want_addrs, "{name}");
        }

        // The chain asked for doesn't bring the foreign records back
        resolver.2 = false;
        let res = Resolves::resolve(&resolver, RecordType::TXT, name)
            .await
            .unwrap();
        assert!(!res.iter().any(foreign));
        assert_eq!(
            res.iter().map(|x| x.record_type()).collect::<Vec<_>>(),
            vec![RecordType::TXT, RecordType::RRSIG]
        );
        let res = Resolve::resolve(&resolver, Name::from_str(name).unwrap())
            .await
            .unwrap();
        assert_eq!(sorted(res.collect()), want_addrs);
    }

    #[tokio::test]
    async fn test_foreign_owner_only_answer_fails() {
        // Hickory itself rejects a signed name's answer without records at that name
        let resolver = signed_dnssec_resolver().await;
        let err = Resolves::resolve(&resolver, RecordType::TXT, "foreign.example.com.")
            .await
            .unwrap_err();
        assert!(!is_error_negative_lookup(&err), "{err:?}");

        // Whatever Hickory accepts, records only at other owners are no answer,
        // nor a proof that there are no records
        let resolver = forged_dnssec_resolver(true).await;
        let name = "_canister-id.example.com.";
        let other = DnsName::from_ascii("_canister-id.evil.com.").unwrap();
        let at_other = |mut r: Record| {
            r.name = other.clone();
            r
        };
        let alias = Record::from_rdata(
            other.clone(),
            300,
            RData::CNAME(CNAME(DnsName::from_ascii(name).unwrap())),
        );
        let answers = vec![alias, at_other(txt(Proof::Secure)), at_other(rrsig())];

        for (record_type, strip) in [
            (RecordType::TXT, true),
            (RecordType::TXT, false),
            (RecordType::CNAME, false),
            (RecordType::ANY, false),
        ] {
            let l = lookup(name, answers.clone());
            let err = resolver
                .owned_records(
                    &l,
                    name,
                    |x| record_type.is_any() || x == record_type,
                    strip,
                )
                .unwrap_err();
            assert!(!is_error_negative_lookup(&err), "{record_type}: {err:?}");
        }

        let a = Record::from_rdata(other.clone(), 300, RData::A(Ipv4Addr::LOCALHOST.into()));
        let l = lookup(name, vec![a]);
        let ip = |x| matches!(x, RecordType::A | RecordType::AAAA);
        let err = resolver.owned_records(&l, name, ip, true).unwrap_err();
        assert!(!is_error_negative_lookup(&err), "{err:?}");
    }

    #[tokio::test]
    async fn test_owned_records() {
        fn owned(
            resolver: &Resolver,
            l: &Lookup,
            name: &str,
            answers_query: impl Fn(RecordType) -> bool,
            strip: bool,
        ) -> Vec<(String, RecordType)> {
            resolver
                .owned_records(l, name, answers_query, strip)
                .unwrap()
                .into_iter()
                .map(|x| (x.name.to_ascii(), x.record_type()))
                .collect()
        }

        let resolver = forged_dnssec_resolver(true).await;
        let n = |x: &str| DnsName::from_ascii(x).unwrap();
        let cname = |owner: &str, target: &str| {
            Record::from_rdata(n(owner), 300, RData::CNAME(CNAME(n(target))))
        };
        let a = |owner: &str, ip: [u8; 4]| {
            Record::from_rdata(n(owner), 300, RData::A(Ipv4Addr::from(ip).into()))
        };
        let aaaa = |owner: &str| {
            Record::from_rdata(n(owner), 300, RData::AAAA(Ipv6Addr::LOCALHOST.into()))
        };
        let pair = |name: &str, rt| (name.to_string(), rt);
        let is_a = |x| x == RecordType::A;
        let is_ip = |x| matches!(x, RecordType::A | RecordType::AAAA);

        // An alias of the queried name from elsewhere, and records there
        let injected = vec![
            cname("evil.test.", "www.example.com."),
            a("evil.test.", [10, 0, 0, 1]),
            a("other.test.", [10, 0, 0, 2]),
        ];

        // Without CNAMEs from the queried name, in any order
        for answers in [
            [
                vec![a("www.example.com.", [127, 0, 0, 1])],
                injected.clone(),
            ]
            .concat(),
            [
                injected.clone(),
                vec![a("www.example.com.", [127, 0, 0, 1])],
            ]
            .concat(),
        ] {
            let l = lookup("www.example.com.", answers);
            for strip in [true, false] {
                assert_eq!(
                    owned(&resolver, &l, "www.example.com.", is_a, strip),
                    vec![pair("www.example.com.", RecordType::A)]
                );
            }
        }

        // With merged A and AAAA answers, each with its own chain from the queried name
        let answers = [
            vec![
                cname("www.example.com.", "a.cdn.test."),
                cname("a.cdn.test.", "b.cdn.test."),
                a("b.cdn.test.", [127, 0, 0, 1]),
                cname("www.example.com.", "c.cdn.test."),
                aaaa("c.cdn.test."),
            ],
            injected.clone(),
        ]
        .concat();
        let l = lookup("www.example.com.", answers.clone());
        assert_eq!(
            owned(&resolver, &l, "www.example.com", is_ip, true),
            vec![
                pair("b.cdn.test.", RecordType::A),
                pair("c.cdn.test.", RecordType::AAAA),
            ]
        );
        assert_eq!(
            owned(&resolver, &l, "www.example.com", is_ip, false),
            vec![
                pair("www.example.com.", RecordType::CNAME),
                pair("a.cdn.test.", RecordType::CNAME),
                pair("b.cdn.test.", RecordType::A),
                pair("www.example.com.", RecordType::CNAME),
                pair("c.cdn.test.", RecordType::AAAA),
            ]
        );

        // The chain's target was queried separately, so the lookup's query names it,
        // but the requested name still anchors the chain
        let l = lookup("b.cdn.test.", answers);
        assert_eq!(
            owned(&resolver, &l, "www.example.com.", is_a, true),
            vec![pair("b.cdn.test.", RecordType::A)]
        );
        // The query's name is not trusted on its own
        assert!(
            resolver
                .owned_records(&l, "other.example.com.", is_a, true)
                .is_err()
        );

        // CNAME and ANY queries keep everything owned along the chain, and nothing else
        let answers = [
            vec![
                cname("www.example.com.", "a.cdn.test."),
                a("a.cdn.test.", [127, 0, 0, 1]),
            ],
            injected,
        ]
        .concat();
        let l = lookup("www.example.com.", answers);
        for rt in [RecordType::CNAME, RecordType::ANY] {
            assert_eq!(
                owned(
                    &resolver,
                    &l,
                    "www.example.com.",
                    |x| rt.is_any() || x == rt,
                    false
                ),
                vec![
                    pair("www.example.com.", RecordType::CNAME),
                    pair("a.cdn.test.", RecordType::A),
                ]
            );
        }

        // CNAME loops end
        let l = lookup(
            "www.example.com.",
            vec![
                cname("www.example.com.", "a.cdn.test."),
                cname("a.cdn.test.", "www.example.com."),
            ],
        );
        assert!(
            resolver
                .owned_records(&l, "www.example.com.", is_a, true)
                .is_err()
        );
    }

    #[tokio::test]
    async fn test_owned_records_relative_names() {
        let n = |x: &str| DnsName::from_ascii(x).unwrap();
        let mut resolver = forged_dnssec_resolver(true).await;
        resolver.3 = vec![n("corp.test."), n("example.com.")].into();
        let cname = |owner: &str, target: &str| {
            Record::from_rdata(n(owner), 300, RData::CNAME(CNAME(n(target))))
        };
        let a =
            |owner: &str| Record::from_rdata(n(owner), 300, RData::A(Ipv4Addr::LOCALHOST.into()));
        let is_a = |x| x == RecordType::A;
        // `www` is looked up as `www.corp.test.`, `www.example.com.` and `www.`
        let owned = |query: &str, answers: Vec<Record>| {
            let l = lookup(query, answers);
            resolver
                .owned_records(&l, "www", is_a, true)
                .map(|x| x.into_iter().map(|x| x.name.to_ascii()).collect::<Vec<_>>())
        };
        let rejected = |res: Result<Vec<String>, NetError>| {
            let err = res.unwrap_err();
            assert!(!is_error_negative_lookup(&err), "{err:?}");
        };

        // Only the name it was looked up as anchors the chain, records elsewhere are dropped
        let res = owned(
            "www.example.com.",
            vec![a("www.example.com."), a("www.other.test.")],
        );
        assert_eq!(res.unwrap(), vec!["www.example.com."]);
        let res = owned(
            "www.corp.test.",
            vec![a("www.corp.test."), a("www.other.test.")],
        );
        assert_eq!(res.unwrap(), vec!["www.corp.test."]);

        // Records at another name it may be looked up as, without a CNAME leading there from the
        // one queried, or with one from there to it. The lookup's query comes from the response,
        // so it doesn't get to pick the one to keep: the answer is rejected.
        rejected(owned(
            "www.example.com.",
            vec![a("www.example.com."), a("www.corp.test.")],
        ));
        rejected(owned(
            "www.example.com.",
            vec![
                cname("www.corp.test.", "www.example.com."),
                a("www.corp.test."),
                a("www.example.com."),
            ],
        ));
        rejected(owned("www.corp.test.", vec![a("www.example.com.")]));

        // A CNAME from the name queried to another one it may be looked up as is followed
        let res = owned(
            "www.example.com.",
            vec![
                cname("www.example.com.", "www.corp.test."),
                a("www.corp.test."),
            ],
        );
        assert_eq!(res.unwrap(), vec!["www.corp.test."]);

        // The chain's target was queried separately, so the lookup's query names it: anchor on
        // the one name whose chain leads there
        let res = owned(
            "a.cdn.test.",
            vec![cname("www.example.com.", "a.cdn.test."), a("a.cdn.test.")],
        );
        assert_eq!(res.unwrap(), vec!["a.cdn.test."]);
        rejected(owned(
            "a.cdn.test.",
            vec![
                cname("www.example.com.", "a.cdn.test."),
                cname("www.corp.test.", "a.cdn.test."),
                a("a.cdn.test."),
            ],
        ));
        rejected(owned("a.cdn.test.", vec![a("a.cdn.test.")]));

        // Fully qualified names are looked up as they are
        let l = lookup("www.example.com.", vec![a("www.example.com.")]);
        assert!(resolver.owned_records(&l, "www.", is_a, true).is_err());
    }

    #[tokio::test]
    async fn test_relative_name_follow_up() {
        // `alias` is looked up as `alias.example.com.` first. Its A chain comes in one answer,
        // with an unrelated record, its AAAA chain is followed with a second query.
        let mut resolver =
            forged_dnssec_resolver_with_search(false, &["example.com.", "other.test."]).await;
        let addrs = vec![
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0),
        ];

        let res = Resolve::resolve(&resolver, Name::from_str("alias").unwrap())
            .await
            .unwrap();
        assert_eq!(res.collect::<Vec<_>>(), addrs);
        let res = resolver
            .call(HyperName::from_str("alias").unwrap())
            .await
            .unwrap();
        assert_eq!(res.collect::<Vec<_>>(), addrs);

        for (record_type, owner) in [
            (RecordType::A, "target.example.com."),
            (RecordType::AAAA, "target6.example.com."),
        ] {
            let res = Resolves::resolve(&resolver, record_type, "alias")
                .await
                .unwrap();
            let res: Vec<_> = res.into_iter().map(|x| x.name.to_ascii()).collect();
            assert_eq!(res, vec![owner], "{record_type}");
        }
    }

    #[tokio::test]
    async fn test_hostile_cname_answers() {
        let resolver = forged_dnssec_resolver(true).await;
        let name = "_canister-id.example.com.";
        let n = |x: &str| DnsName::from_ascii(x).unwrap();
        let j = |i: usize| n(&format!("j{i}.example.com."));
        let cname = |owner: DnsName, target: DnsName| {
            Record::from_rdata(owner, 300, RData::CNAME(CNAME(target)))
        };
        let txt_at = |owner: DnsName| {
            let mut r = txt(Proof::Secure);
            r.name = owner;
            r
        };

        // Thousands of CNAMEs: many targets for the queried name, a long chain from it, and a
        // long chain leading to it (the worst case for walking the chain back)
        const N: usize = 5000;
        let many_targets: Vec<_> = (0..N).map(|i| cname(n(name), j(i))).collect();
        let forward: Vec<_> = std::iter::once(cname(n(name), j(0)))
            .chain((1..N).map(|i| cname(j(i - 1), j(i))))
            .chain([txt_at(j(N - 1))])
            .collect();
        let reversed: Vec<_> = (1..N)
            .map(|i| cname(j(i - 1), j(i)))
            .chain([cname(j(N - 1), n(name)), txt(Proof::Secure)])
            .collect();

        for answers in [many_targets, forward, reversed] {
            let l = lookup(name, answers);
            let start = std::time::Instant::now();
            for strip in [true, false] {
                let err = resolver
                    .owned_records(&l, name, |x| x == RecordType::TXT, strip)
                    .unwrap_err();
                assert!(!is_error_negative_lookup(&err), "{err:?}");
            }
            assert!(start.elapsed() < std::time::Duration::from_secs(1));
        }

        // Thousands of other records are dropped in linear time
        let answers: Vec<_> = (0..N)
            .map(|i| txt_at(j(i)))
            .chain([txt(Proof::Secure)])
            .collect();
        let l = lookup(name, answers);
        let start = std::time::Instant::now();
        let res = resolver
            .owned_records(&l, name, |x| x == RecordType::TXT, true)
            .unwrap();
        assert!(start.elapsed() < std::time::Duration::from_secs(1));
        assert_eq!(res, vec![txt(Proof::Secure)]);

        // Up to the limit, e.g. a chain of `MAX_CNAMES / 2` hops in both the A and AAAA answers
        let hops = MAX_CNAMES / 2;
        let chain: Vec<_> = std::iter::once(cname(n(name), j(0)))
            .chain((1..hops).map(|i| cname(j(i - 1), j(i))))
            .collect();
        let a = Record::from_rdata(j(hops - 1), 300, RData::A(Ipv4Addr::LOCALHOST.into()));
        let aaaa = Record::from_rdata(j(hops - 1), 300, RData::AAAA(Ipv6Addr::LOCALHOST.into()));
        let answers = [chain.clone(), vec![a], chain, vec![aaaa]].concat();
        let ip = |x| matches!(x, RecordType::A | RecordType::AAAA);
        let l = lookup(name, answers.clone());
        assert_eq!(resolver.owned_records(&l, name, ip, true).unwrap().len(), 2);

        let l = lookup(name, [answers, vec![cname(j(N), j(N + 1))]].concat());
        assert!(resolver.owned_records(&l, name, ip, true).is_err());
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
