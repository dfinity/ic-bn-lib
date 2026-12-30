pub mod cli;
pub mod resolvers;

use std::{
    fmt::Debug,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    str::FromStr,
    sync::Arc,
};

use anyhow::{Context, anyhow};
use hickory_resolver::{
    config::{
        CLOUDFLARE, ConnectionConfig, GOOGLE, LookupIpStrategy, NameServerConfig, QUAD9,
        ResolveHosts, ResolverConfig, ResolverOpts,
    },
    net::{DnsError as HickoryDnsError, NetError},
};
use strum::EnumString;

use crate::dns::cli::DnsCli;

/// Default DNS servers
pub const DEFAULT_RESOLVERS: &[IpAddr] = &[
    IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), // Cloudflare 1.1.1.1
    IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), // Google 8.8.8.8
    IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)), // Quad9 9.9.9.9
    IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111)), // Cloudflare 1.1.1.1
    IpAddr::V6(Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888)), // Google 8.8.8.8
    IpAddr::V6(Ipv6Addr::new(0x2620, 0x00fe, 0, 0, 0, 0, 0, 0x00fe)), // Quad9 9.9.9.9
];

/// Copycat of `hickory_resolver::config::LookupIpStrategy` but with `FromStr` derived for CLI
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, EnumString)]
#[strum(serialize_all = "snake_case")]
pub enum LookupStrategy {
    /// Only query for A (Ipv4) records
    Ipv4Only,
    /// Only query for AAAA (Ipv6) records
    Ipv6Only,
    /// Query for A and AAAA in parallel
    #[default]
    Ipv4AndIpv6,
    /// Query for Ipv6 if that fails, query for Ipv4
    Ipv6ThenIpv4,
    /// Query for Ipv4 if that fails, query for Ipv6
    Ipv4ThenIpv6,
}

impl From<LookupStrategy> for LookupIpStrategy {
    fn from(value: LookupStrategy) -> Self {
        match value {
            LookupStrategy::Ipv4Only => Self::Ipv4Only,
            LookupStrategy::Ipv6Only => Self::Ipv6Only,
            LookupStrategy::Ipv4AndIpv6 => Self::Ipv4AndIpv6,
            LookupStrategy::Ipv6ThenIpv4 => Self::Ipv6thenIpv4,
            LookupStrategy::Ipv4ThenIpv6 => Self::Ipv4thenIpv6,
        }
    }
}

/// DNS protocol
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Protocol {
    Clear(u16),
    Tls(u16),
    Https(u16),
}

impl FromStr for Protocol {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let mut iter = s.split(":");
        let (proto, port) = (iter.next().unwrap(), iter.next());
        let port = if let Some(v) = port {
            Some(v.parse::<u16>().context("unable to parse port")?)
        } else {
            None
        };

        match proto {
            "clear" => Ok(Self::Clear(port.unwrap_or(53))),
            "tls" => Ok(Self::Tls(port.unwrap_or(853))),
            "https" => Ok(Self::Https(port.unwrap_or(443))),
            _ => Err(anyhow!("unknown DNS protocol: {proto}")),
        }
    }
}

/// DNS resolver options
#[derive(Debug, Clone)]
pub struct Options {
    pub opts: ResolverOpts,
    pub cfg: ResolverConfig,
}

impl Options {
    /// Creates simple options with cleartext resolving using the given IPs and port
    pub fn simple(addrs: &[IpAddr], port: u16) -> Self {
        let mut opts = ResolverOpts::default();
        opts.use_hosts_file = ResolveHosts::Never;
        opts.preserve_intermediates = false;
        opts.try_tcp_on_error = true;

        let connections = vec![
            {
                let mut cfg = ConnectionConfig::udp();
                cfg.port = port;
                cfg
            },
            {
                let mut cfg = ConnectionConfig::tcp();
                cfg.port = port;
                cfg
            },
        ];

        let name_servers = addrs
            .iter()
            .map(|x| NameServerConfig::new(*x, true, connections.clone()))
            .collect();
        let cfg = ResolverConfig::from_parts(None, vec![], name_servers);

        Self { opts, cfg }
    }
}

impl Default for Options {
    fn default() -> Self {
        // A bit hacky way of using Clap CLI defaults as defaults here
        use clap::Parser;
        #[derive(clap::Parser)]
        struct Cli {
            #[command(flatten)]
            dns: DnsCli,
        }
        let cli = Cli::parse_from([""]);

        Self::from(&cli.dns)
    }
}

/// Iterator over DNS lookup results
pub struct SocketAddrs {
    pub iter: Box<dyn Iterator<Item = IpAddr> + Send>,
}

impl Iterator for SocketAddrs {
    type Item = SocketAddr;

    fn next(&mut self) -> Option<Self::Item> {
        self.iter.next().map(|ip_addr| SocketAddr::new(ip_addr, 0))
    }
}

impl From<&DnsCli> for Options {
    fn from(c: &DnsCli) -> Self {
        Self {
            opts: ResolverOpts::from(c),
            cfg: ResolverConfig::from(c),
        }
    }
}

impl From<&DnsCli> for ResolverOpts {
    fn from(c: &DnsCli) -> Self {
        let mut opts = Self::default();
        opts.cache_size = c.dns_cache_size;
        opts.timeout = c.dns_timeout;
        opts.attempts = c.dns_attempts;
        opts.ip_strategy = c.dns_lookup_strategy.into();
        opts.use_hosts_file = ResolveHosts::Never;
        opts.preserve_intermediates = false;
        opts.validate = !c.dns_dnssec_disabled;
        opts.try_tcp_on_error = true;

        opts
    }
}

/// Returns the TLS name of the given DNS server if it is one of the main servers of Cloudflare,
/// Google or Quad9 (as Hickory lists them)
fn known_tls_name(ip: &IpAddr) -> Option<&'static str> {
    [CLOUDFLARE, GOOGLE, QUAD9]
        .into_iter()
        .find(|x| x.ips.contains(ip))
        .map(|x| x.server_name)
}

impl From<&DnsCli> for ResolverConfig {
    fn from(c: &DnsCli) -> Self {
        let mut cfg = Self::default();

        for srv in &c.dns_servers {
            // The server's certificate is verified against this name
            let tls_name: Arc<str> = Some(c.dns_tls_name.as_str())
                .filter(|x| !x.is_empty())
                .or_else(|| known_tls_name(srv))
                .map_or_else(|| Arc::from(srv.to_string()), Arc::from);

            let connections = match c.dns_protocol {
                Protocol::Clear(port) => vec![
                    {
                        let mut cfg = ConnectionConfig::udp();
                        cfg.port = port;
                        cfg
                    },
                    {
                        let mut cfg = ConnectionConfig::tcp();
                        cfg.port = port;
                        cfg
                    },
                ],
                Protocol::Tls(port) => vec![{
                    let mut cfg = ConnectionConfig::tls(tls_name);
                    cfg.port = port;
                    cfg
                }],
                Protocol::Https(port) => vec![{
                    let mut cfg = ConnectionConfig::https(tls_name, None);
                    cfg.port = port;
                    cfg
                }],
            };

            let name_server = NameServerConfig::new(*srv, true, connections);
            cfg.add_name_server(name_server);
        }

        cfg
    }
}

#[derive(thiserror::Error, Debug)]
pub enum DnsError {
    #[error("Resolver error: {0}")]
    Resolver(#[from] NetError),
    #[error("{0}")]
    Other(#[from] anyhow::Error),
}

/// Checks if given Hickory error means there was a negative lookup.
///
/// A DNSSEC denial of existence counts only if it was proven `Insecure` (the zone is
/// provably unsigned). `Bogus` or `Indeterminate` proofs (e.g. a forged or stripped
/// denial in a signed zone) are treated as resolution failures.
pub fn is_error_negative_lookup(e: &NetError) -> bool {
    e.is_no_records_found()
        || e.is_nx_domain()
        || matches!(e, NetError::Dns(HickoryDnsError::Nsec { proof, .. }) if proof.is_insecure())
}

#[cfg(test)]
pub(crate) mod test {
    use std::pin::Pin;

    use futures::{Stream, stream};
    use hickory_resolver::{
        net::{DnsHandle, dnssec::DnssecDnsHandle, runtime::TokioRuntimeProvider},
        proto::{
            dnssec::Proof,
            op::{DnsRequest, DnsResponse, Message, Query, ResponseCode},
            rr::{Name, RData, Record, RecordType, rdata::SOA},
        },
    };

    use super::*;

    /// Upstream that answers every query with an unsigned NXDOMAIN (SOA only, no
    /// NSEC/NSEC3/RRSIG), i.e. what a forged or stripped denial looks like.
    #[derive(Clone)]
    struct ForgedDenialUpstream;

    impl DnsHandle for ForgedDenialUpstream {
        type Response = Pin<Box<dyn Stream<Item = Result<DnsResponse, NetError>> + Send>>;
        type Runtime = TokioRuntimeProvider;

        fn send(&self, request: DnsRequest) -> Self::Response {
            let mut msg = Message::error_msg(
                request.metadata.id,
                request.metadata.op_code,
                ResponseCode::NXDomain,
            );
            msg.queries = request.queries.clone();
            let zone = request.queries[0].name().base_name();
            msg.add_authority(Record::from_rdata(
                zone.clone(),
                300,
                RData::SOA(SOA::new(zone.clone(), zone, 1, 3600, 600, 86400, 300)),
            ));

            Box::pin(stream::once(async move {
                Ok(DnsResponse::from_message(msg).unwrap())
            }))
        }
    }

    /// Returns the error a DNSSEC-validating resolver produces for a negative answer
    /// whose denial-of-existence proof is missing.
    pub async fn forged_dnssec_denial(name: &str, record_type: RecordType) -> NetError {
        let handle = DnssecDnsHandle::new(ForgedDenialUpstream);
        let query = Query::query(Name::from_ascii(name).unwrap(), record_type);
        let mut responses = handle.lookup(query, Default::default());
        futures::StreamExt::next(&mut responses)
            .await
            .unwrap()
            .unwrap_err()
    }

    /// Spawns a local upstream that answers with unsigned (no RRSIG) positive records,
    /// i.e. what forged answers for names under a signed zone look like, and returns a
    /// `Resolver` that uses it.
    ///
    /// - CNAME `N` -> `N.icp2.io.`
    /// - TXT `_acme-challenge.split.example.com.` -> only CNAME `N.icp2.io.`
    /// - TXT `N` with a `cname-nodata`, `split-nodata` or `split-nxdomain` label (e.g.
    ///   `_acme-challenge.split-nodata.example.com.`) -> CNAME `N.icp2.io.` without TXT:
    ///   with the target's NODATA in the same answer, or alone and then NODATA or NXDOMAIN
    /// - TXT `_acme-challenge.*` -> CNAME `N.icp2.io.` + TXT there
    /// - TXT `N` -> canister ID
    /// - A `N` -> 127.0.0.1
    /// - A `alias.example.com.` -> CNAME `target.example.com.` + A there + unrelated A
    /// - AAAA `alias.example.com.` -> only CNAME `target6.example.com.`
    /// - AAAA `target6.example.com.` -> ::1
    /// - anything else (NS, DS, DNSKEY...) -> empty NOERROR
    pub async fn forged_dnssec_resolver(validate: bool) -> resolvers::Resolver {
        forged_dnssec_resolver_with_search(validate, &[]).await
    }

    /// Same as `forged_dnssec_resolver()`, with relative names also looked up under `search`
    pub async fn forged_dnssec_resolver_with_search(
        validate: bool,
        search: &[&str],
    ) -> resolvers::Resolver {
        use hickory_resolver::proto::rr::rdata::{A, AAAA, CNAME, TXT};

        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = socket.local_addr().unwrap().port();

        tokio::spawn(async move {
            let mut buf = vec![0; 4096];

            loop {
                let Ok((n, peer)) = socket.recv_from(&mut buf).await else {
                    return;
                };
                let Ok(request) = Message::from_vec(&buf[..n]) else {
                    continue;
                };
                let Some(query) = request.queries.first().cloned() else {
                    continue;
                };

                let mut response = Message::response(request.metadata.id, request.metadata.op_code);
                response.metadata.recursion_desired = request.metadata.recursion_desired;
                response.metadata.recursion_available = true;
                response.queries = request.queries.clone();

                let name = query.name().clone();
                let target = Name::from_ascii(format!("{name}icp2.io.")).unwrap();
                let txt = |n: Name, v: &str| {
                    Record::from_rdata(n, 300, RData::TXT(TXT::try_from(v.to_string()).unwrap()))
                };
                let label = |x: &str| name.iter().any(|l| l == x.as_bytes());
                let delegated = ["cname-nodata", "split-nodata", "split-nxdomain"]
                    .into_iter()
                    .any(label);
                let zone = Name::from_ascii("icp2.io.").unwrap();
                let soa = Record::from_rdata(
                    zone.clone(),
                    300,
                    RData::SOA(SOA::new(zone.clone(), zone, 1, 3600, 600, 86400, 300)),
                );

                match query.query_type() {
                    RecordType::CNAME => response.answers.push(Record::from_rdata(
                        name,
                        300,
                        RData::CNAME(CNAME(target)),
                    )),
                    RecordType::TXT if delegated && name.to_ascii().ends_with("icp2.io.") => {
                        if label("split-nxdomain") {
                            response.metadata.response_code = ResponseCode::NXDomain;
                        }
                        response.authorities.push(soa);
                    }
                    RecordType::TXT if delegated => {
                        response.answers.push(Record::from_rdata(
                            name.clone(),
                            300,
                            RData::CNAME(CNAME(target)),
                        ));
                        if label("cname-nodata") {
                            response.authorities.push(soa);
                        }
                    }
                    RecordType::TXT if name.to_ascii() == "_acme-challenge.split.example.com." => {
                        response.answers.push(Record::from_rdata(
                            name,
                            300,
                            RData::CNAME(CNAME(target)),
                        ));
                    }
                    RecordType::TXT
                        if name.to_ascii().starts_with("_acme-challenge.")
                            && !name.to_ascii().ends_with("icp2.io.") =>
                    {
                        response.answers.push(Record::from_rdata(
                            name,
                            300,
                            RData::CNAME(CNAME(target.clone())),
                        ));
                        response.answers.push(txt(target, "token"));
                    }
                    RecordType::TXT => response
                        .answers
                        .push(txt(name, "qoctq-giaaa-aaaaa-aaaea-cai")),
                    RecordType::A if name.to_ascii() == "alias.example.com." => {
                        let target = Name::from_ascii("target.example.com.").unwrap();
                        let unrelated = Name::from_ascii("unrelated.example.com.").unwrap();
                        response.answers.push(Record::from_rdata(
                            name,
                            300,
                            RData::CNAME(CNAME(target.clone())),
                        ));
                        response.answers.push(Record::from_rdata(
                            target,
                            300,
                            RData::A(A::new(127, 0, 0, 1)),
                        ));
                        response.answers.push(Record::from_rdata(
                            unrelated,
                            300,
                            RData::A(A::new(10, 0, 0, 1)),
                        ));
                    }
                    RecordType::A => response.answers.push(Record::from_rdata(
                        name,
                        300,
                        RData::A(A::new(127, 0, 0, 1)),
                    )),
                    RecordType::AAAA if name.to_ascii() == "alias.example.com." => {
                        let target = Name::from_ascii("target6.example.com.").unwrap();
                        response.answers.push(Record::from_rdata(
                            name,
                            300,
                            RData::CNAME(CNAME(target)),
                        ));
                    }
                    RecordType::AAAA if name.to_ascii() == "target6.example.com." => {
                        response.answers.push(Record::from_rdata(
                            name,
                            300,
                            RData::AAAA(AAAA::new(0, 0, 0, 0, 0, 0, 0, 1)),
                        ));
                    }
                    _ => {}
                }

                socket.send_to(&response.to_vec().unwrap(), peer).await.ok();
            }
        });

        let mut opts = Options::simple(&[IpAddr::V4(Ipv4Addr::LOCALHOST)], port);
        opts.opts.validate = validate;
        opts.opts.ip_strategy = LookupIpStrategy::Ipv4AndIpv6;
        for x in search {
            opts.cfg.add_search(Name::from_ascii(x).unwrap());
        }
        resolvers::Resolver::new(opts).unwrap()
    }

    /// Spawns a local upstream serving a zone signed by a test root key and returns a
    /// `Resolver` that trusts that key. Validation is enabled only through the trust
    /// anchor (`opts.validate` is left `false`). Otherwise the options are the production
    /// ones: the default A+AAAA strategy, CNAME chains not preserved, caching on.
    ///
    /// - `example.com.` A/AAAA/TXT: signed (`Secure`)
    /// - `www.example.com.`: signed CNAME to `example.com.`
    /// - `forged.example.com.` A/AAAA: only an unsigned CNAME to `example.com.` (`Bogus`)
    /// - `unsigned.test.` A/AAAA: unsigned, delegation provably without DS (`Insecure`)
    /// - `injected.example.com.` A/AAAA/TXT: signed, along with an unsigned CNAME to it from
    ///   `unsigned.test.` and a record of the same type there (`Insecure`)
    /// - `foreign.example.com.` TXT: only a record at `unsigned.test.` (`Insecure`)
    /// - `_acme-challenge` and `_canister-id` of `example.com.`, `www.example.com.` and
    ///   `gone.example.com.` CNAME/TXT: signed CNAME `N` -> `N.unsigned.test.` (`gone`:
    ///   `N.nxdomain.unsigned.test.`) without TXT there. The TXT answers have only the CNAME,
    ///   `www`'s along with the target's NODATA.
    /// - anything under `nxdomain.unsigned.test.`: NXDOMAIN
    pub async fn signed_dnssec_resolver() -> resolvers::Resolver {
        use std::{
            collections::HashMap,
            time::{SystemTime, UNIX_EPOCH},
        };

        use hickory_resolver::{
            TokioResolver,
            proto::{
                dnssec::{
                    Algorithm, SigningKey, TBS, TrustAnchors,
                    crypto::Ed25519SigningKey,
                    rdata::{DNSKEY, DNSSECRData, NSEC, RRSIG, SigInput},
                },
                rr::{
                    DNSClass,
                    rdata::{A, AAAA, CNAME, NS, TXT},
                },
            },
        };

        let key =
            Ed25519SigningKey::from_pkcs8(&Ed25519SigningKey::generate_pkcs8().unwrap()).unwrap();
        let public_key = key.to_public_key().unwrap();
        let mut trust_anchors = TrustAnchors::empty();
        trust_anchors.insert(&public_key);
        let dnskey = DNSKEY::from_key(&public_key);
        let key_tag = dnskey.calculate_key_tag().unwrap();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as u32;

        let rr = |name: &str, rdata: RData| {
            Record::from_rdata(Name::from_ascii(name).unwrap(), 300, rdata)
        };

        // Returns the RRset together with its RRSIG made by the root key
        let sign = |records: Vec<Record>| -> Vec<Record> {
            let first = &records[0];
            let input = SigInput {
                type_covered: first.record_type(),
                algorithm: Algorithm::ED25519,
                num_labels: first.name.num_labels(),
                original_ttl: first.ttl,
                sig_expiration: (now + 3600).into(),
                sig_inception: (now - 3600).into(),
                key_tag,
                signer_name: Name::root(),
            };
            let tbs = TBS::from_input(&first.name, DNSClass::IN, &input, records.iter()).unwrap();
            let sig = key.sign(&tbs).unwrap();
            let rrsig = Record::from_rdata(
                first.name.clone(),
                first.ttl,
                RData::DNSSEC(DNSSECRData::RRSIG(RRSIG::from_sig(input, sig))),
            );
            records.into_iter().chain([rrsig]).collect()
        };

        let soa = sign(vec![rr(
            ".",
            RData::SOA(SOA::new(
                Name::root(),
                Name::root(),
                1,
                3600,
                600,
                86400,
                300,
            )),
        )]);
        let a = sign(vec![rr("example.com.", RData::A(A::new(127, 0, 0, 1)))]);
        let aaaa = sign(vec![rr(
            "example.com.",
            RData::AAAA(AAAA::new(0, 0, 0, 0, 0, 0, 0, 1)),
        )]);
        let cname = sign(vec![rr(
            "www.example.com.",
            RData::CNAME(CNAME(Name::from_ascii("example.com.").unwrap())),
        )]);
        let forged = rr(
            "forged.example.com.",
            RData::CNAME(CNAME(Name::from_ascii("example.com.").unwrap())),
        );
        // Records at the provably unsigned `unsigned.test.` that an attacker appends to the
        // signed answers for `injected.example.com.`: an alias to the queried name and data there
        let injected = |rdata: RData| {
            vec![
                rr(
                    "unsigned.test.",
                    RData::CNAME(CNAME(Name::from_ascii("injected.example.com.").unwrap())),
                ),
                rr("unsigned.test.", rdata),
            ]
        };
        // Signed CNAMEs to provably unsigned names without TXT:
        // (domain, the targets' zone, whether the TXT answer has the target's NODATA)
        let delegations = [
            ("example.com.", "unsigned.test.", false),
            ("www.example.com.", "unsigned.test.", true),
            ("gone.example.com.", "nxdomain.unsigned.test.", false),
        ];
        let unsigned_soa = rr(
            "unsigned.test.",
            RData::SOA(SOA::new(
                Name::from_ascii("unsigned.test.").unwrap(),
                Name::from_ascii("unsigned.test.").unwrap(),
                1,
                3600,
                600,
                86400,
                300,
            )),
        );
        let delegations = delegations
            .into_iter()
            .flat_map(|(domain, zone, nodata)| {
                ["_acme-challenge", "_canister-id"].map(|x| (format!("{x}.{domain}"), zone, nodata))
            })
            .flat_map(|(name, zone, nodata)| {
                let target = Name::from_ascii(format!("{name}{zone}")).unwrap();
                let cname = sign(vec![rr(&name, RData::CNAME(CNAME(target)))]);
                let authorities = if nodata {
                    vec![unsigned_soa.clone()]
                } else {
                    vec![]
                };
                let name = Name::from_ascii(&name).unwrap();
                [
                    ((name.clone(), RecordType::CNAME), (cname.clone(), vec![])),
                    ((name, RecordType::TXT), (cname, authorities)),
                ]
            });
        // Proves that `unsigned.test.` is a delegation (NS) without DS
        let nsec = sign(vec![rr(
            "unsigned.test.",
            RData::DNSSEC(DNSSECRData::NSEC(NSEC::new_cover_self(
                Name::root(),
                [RecordType::NS],
            ))),
        )]);

        // (name, type) -> (answers, authorities)
        let zone = HashMap::from([
            (
                (".", RecordType::DNSKEY),
                (
                    sign(vec![rr(".", RData::DNSSEC(DNSSECRData::DNSKEY(dnskey)))]),
                    vec![],
                ),
            ),
            (("example.com.", RecordType::A), (a.clone(), vec![])),
            (("example.com.", RecordType::AAAA), (aaaa.clone(), vec![])),
            (
                ("example.com.", RecordType::TXT),
                (
                    sign(vec![rr(
                        "example.com.",
                        RData::TXT(
                            TXT::try_from("qoctq-giaaa-aaaaa-aaaea-cai".to_string()).unwrap(),
                        ),
                    )]),
                    vec![],
                ),
            ),
            (
                ("www.example.com.", RecordType::CNAME),
                (cname.clone(), vec![]),
            ),
            // Unsigned CNAME-only answers pointing to the signed target
            (
                ("forged.example.com.", RecordType::A),
                (vec![forged.clone()], vec![]),
            ),
            (
                ("forged.example.com.", RecordType::AAAA),
                (vec![forged], vec![]),
            ),
            (
                ("www.example.com.", RecordType::A),
                ([cname.clone(), a].concat(), vec![]),
            ),
            (
                ("www.example.com.", RecordType::AAAA),
                ([cname, aaaa].concat(), vec![]),
            ),
            (
                ("injected.example.com.", RecordType::A),
                (
                    [
                        sign(vec![rr(
                            "injected.example.com.",
                            RData::A(A::new(127, 0, 0, 1)),
                        )]),
                        injected(RData::A(A::new(10, 0, 0, 1))),
                    ]
                    .concat(),
                    vec![],
                ),
            ),
            (
                ("injected.example.com.", RecordType::AAAA),
                (
                    [
                        sign(vec![rr(
                            "injected.example.com.",
                            RData::AAAA(AAAA::new(0, 0, 0, 0, 0, 0, 0, 1)),
                        )]),
                        injected(RData::AAAA(AAAA::new(0, 0, 0, 0, 0, 0, 0, 2))),
                    ]
                    .concat(),
                    vec![],
                ),
            ),
            (
                ("injected.example.com.", RecordType::TXT),
                (
                    [
                        sign(vec![rr(
                            "injected.example.com.",
                            RData::TXT(
                                TXT::try_from("qoctq-giaaa-aaaaa-aaaea-cai".to_string()).unwrap(),
                            ),
                        )]),
                        injected(RData::TXT(TXT::try_from("aaaaa-aa".to_string()).unwrap())),
                    ]
                    .concat(),
                    vec![],
                ),
            ),
            // Only a record at another (provably unsigned) owner
            (
                ("foreign.example.com.", RecordType::TXT),
                (
                    vec![rr(
                        "unsigned.test.",
                        RData::TXT(TXT::try_from("aaaaa-aa".to_string()).unwrap()),
                    )],
                    vec![],
                ),
            ),
            (
                ("unsigned.test.", RecordType::A),
                (
                    vec![rr("unsigned.test.", RData::A(A::new(127, 0, 0, 1)))],
                    vec![],
                ),
            ),
            (
                ("unsigned.test.", RecordType::AAAA),
                (
                    vec![rr(
                        "unsigned.test.",
                        RData::AAAA(AAAA::new(0, 0, 0, 0, 0, 0, 0, 1)),
                    )],
                    vec![],
                ),
            ),
            (
                ("unsigned.test.", RecordType::NS),
                (
                    vec![rr(
                        "unsigned.test.",
                        RData::NS(NS(Name::from_ascii("ns.unsigned.test.").unwrap())),
                    )],
                    vec![],
                ),
            ),
            (
                ("unsigned.test.", RecordType::DS),
                (vec![], [nsec, soa.clone()].concat()),
            ),
        ]);
        let zone: HashMap<_, _> = zone
            .into_iter()
            .map(|((name, rtype), v)| ((Name::from_ascii(name).unwrap(), rtype), v))
            .chain(delegations)
            .collect();

        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = socket.local_addr().unwrap().port();

        tokio::spawn(async move {
            let mut buf = vec![0; 4096];

            loop {
                let Ok((n, peer)) = socket.recv_from(&mut buf).await else {
                    return;
                };
                let Ok(request) = Message::from_vec(&buf[..n]) else {
                    continue;
                };
                let Some(query) = request.queries.first().cloned() else {
                    continue;
                };

                let mut response = Message::response(request.metadata.id, request.metadata.op_code);
                response.metadata.recursion_desired = request.metadata.recursion_desired;
                response.metadata.recursion_available = true;
                response.queries = request.queries.clone();

                let key = (query.name().to_lowercase(), query.query_type());
                if let Some((answers, authorities)) = zone.get(&key) {
                    response.answers = answers.clone();
                    response.authorities = authorities.clone();
                } else {
                    let nxdomain = Name::from_ascii("nxdomain.unsigned.test.").unwrap();
                    if nxdomain.zone_of(query.name()) {
                        response.metadata.response_code = ResponseCode::NXDomain;
                    }
                    response.authorities = soa.clone();
                }

                socket.send_to(&response.to_vec().unwrap(), peer).await.ok();
            }
        });

        let o = Options::simple(&[IpAddr::V4(Ipv4Addr::LOCALHOST)], port);
        let mut opts = o.opts;
        opts.validate = false;
        opts.ip_strategy = LookupStrategy::default().into();

        let builder = TokioResolver::builder_with_config(o.cfg, TokioRuntimeProvider::default())
            .with_trust_anchor(Arc::new(trust_anchors));

        resolvers::Resolver::build(builder, opts, vec![]).unwrap()
    }

    #[tokio::test]
    async fn test_forged_dnssec_denial_is_not_negative_lookup() {
        let err = forged_dnssec_denial("_canister-id.example.com.", RecordType::TXT).await;
        assert!(
            matches!(&err, NetError::Dns(HickoryDnsError::Nsec { proof, .. }) if !proof.is_secure() && !proof.is_insecure()),
            "unexpected error: {err:?}"
        );
        assert!(!is_error_negative_lookup(&err));
    }

    #[tokio::test]
    async fn test_nsec_negative_lookup_depends_on_proof() {
        let err = forged_dnssec_denial("_canister-id.example.com.", RecordType::TXT).await;

        for (want_proof, want_negative) in [
            (Proof::Insecure, true),
            (Proof::Bogus, false),
            (Proof::Indeterminate, false),
        ] {
            let mut err = err.clone();
            let NetError::Dns(HickoryDnsError::Nsec { proof, .. }) = &mut err else {
                panic!("unexpected error: {err:?}");
            };
            *proof = want_proof;

            assert_eq!(
                is_error_negative_lookup(&err),
                want_negative,
                "proof: {want_proof:?}"
            );
        }
    }

    #[test]
    fn test_protocol_from_str_defaults() {
        assert_eq!(Protocol::from_str("clear").unwrap(), Protocol::Clear(53));
        assert_eq!(Protocol::from_str("tls").unwrap(), Protocol::Tls(853));
        assert_eq!(Protocol::from_str("https").unwrap(), Protocol::Https(443));
    }

    #[test]
    fn test_protocol_from_str_custom_port() {
        assert_eq!(
            Protocol::from_str("clear:5353").unwrap(),
            Protocol::Clear(5353)
        );
        assert_eq!(Protocol::from_str("tls:8853").unwrap(), Protocol::Tls(8853));
        assert_eq!(
            Protocol::from_str("https:8443").unwrap(),
            Protocol::Https(8443)
        );
    }

    #[test]
    fn test_protocol_from_str_unknown_protocol() {
        assert!(Protocol::from_str("quic").is_err());
    }

    #[test]
    fn test_protocol_from_str_invalid_port() {
        assert!(Protocol::from_str("clear:notaport").is_err());
    }

    #[test]
    fn test_lookup_strategy_conversion() {
        assert_eq!(
            LookupIpStrategy::from(LookupStrategy::Ipv4Only),
            LookupIpStrategy::Ipv4Only
        );
        assert_eq!(
            LookupIpStrategy::from(LookupStrategy::Ipv6Only),
            LookupIpStrategy::Ipv6Only
        );
        assert_eq!(
            LookupIpStrategy::from(LookupStrategy::Ipv4AndIpv6),
            LookupIpStrategy::Ipv4AndIpv6
        );
        assert_eq!(
            LookupIpStrategy::from(LookupStrategy::Ipv6ThenIpv4),
            LookupIpStrategy::Ipv6thenIpv4
        );
        assert_eq!(
            LookupIpStrategy::from(LookupStrategy::Ipv4ThenIpv6),
            LookupIpStrategy::Ipv4thenIpv6
        );
    }

    #[test]
    fn test_socket_addrs_iterator() {
        let mut addrs = SocketAddrs {
            iter: Box::new(vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))].into_iter()),
        };

        assert_eq!(
            addrs.next(),
            Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 0))
        );
        assert_eq!(addrs.next(), None);
    }
}
