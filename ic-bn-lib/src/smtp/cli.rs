use std::{net::SocketAddr, path::PathBuf, time::Duration};

use anyhow::anyhow;
use clap::Args;
use fqdn::FQDN;
use url::Url;

use crate::{
    parse_duration, parse_size,
    smtp::{
        ic::upload::IcSmtpUploadConfig,
        inbound::{
            MAX_DKIM_SIGNATURE_SIZE, MAX_VERIFIED_DKIM_SIGNATURES, SessionConfig,
            default_network_lookups, default_prefix_lookups, default_slow_lookups, network_share,
            prefix_share,
        },
    },
};

/// SMTP Server CLI
#[derive(Args, Clone, Debug, Eq, PartialEq)]
pub struct SmtpServerCli {
    /// Where to listen for SMTP connections.
    /// If specified - the SMTP feature is enabled.
    #[clap(env, long, requires = "smtp_server_hostname")]
    pub smtp_server_listen: Option<SocketAddr>,

    /// SMTP server hostname to use in greeting messages etc.
    /// Required if `smtp_server_listen` is specified.
    #[clap(env, long, requires = "smtp_server_listen")]
    pub smtp_server_hostname: Option<String>,

    /// Base domain to execute IC HTTP queries.
    /// Used when resolving SMTP canisters mapping.
    #[clap(env, long, default_value = "icp0.io")]
    pub smtp_server_ic_base_domain: String,

    /// Domains that mail is accepted for when it's addressed to a canister id
    /// right below them, e.g. `<canister id>.icp0.io`. The base domain is always
    /// one of them. Mail for other domains is accepted for known custom domains only.
    #[clap(
        env,
        long,
        value_delimiter = ',',
        default_value = "icp0.io,ic0.app,raw.icp0.io,raw.ic0.app"
    )]
    pub smtp_server_ic_recipient_domains: Vec<FQDN>,

    /// How long to wait before sending greeting banner.
    /// This helps identify spammy clients that don't follow the protocol -
    /// if they send us anything before the banner - they get disconnected.
    #[clap(env, long, default_value = "2s", value_parser = parse_duration)]
    pub smtp_server_greeting_delay: Duration,

    /// Maximum number of recipient per message
    #[clap(env, long, default_value = "10")]
    pub smtp_server_max_recipients: usize,

    /// Maximum number of messages per single SMTP session
    #[clap(env, long, default_value = "5")]
    pub smtp_server_max_messages_per_session: usize,

    /// Maximum number of errors per single SMTP session
    #[clap(env, long, default_value = "5")]
    pub smtp_server_max_errors_per_session: usize,

    /// Maximum number of messages refused (failed verification or delivery,
    /// too big) per single SMTP session. Once reached, the session is closed.
    #[clap(env, long, default_value = "3")]
    pub smtp_server_max_failed_messages_per_session: usize,

    /// Maximum message size: the header block and the body together.
    /// `smtp_server_max_session_data` must be at least this value.
    #[clap(env, long, default_value = "1950KB", value_parser = parse_size)]
    pub smtp_server_max_message_size: u64,

    /// How much data can be ingested during a single SMTP session
    #[clap(env, long, default_value = "50MB", value_parser = parse_size)]
    pub smtp_server_max_session_data: u64,

    /// Maximum time that the session is allowed to be open
    #[clap(env, long, default_value = "2m", value_parser = parse_duration)]
    pub smtp_server_max_session_duration: Duration,

    /// Timeout for each SMTP client I/O operation: reads (how long to keep idle session open),
    /// reply writes (how long to wait for a slow-reading client), STARTTLS handshake and shutdown
    #[clap(env, long, default_value = "30s", value_parser = parse_duration)]
    pub smtp_server_timeout: Duration,

    /// How many SMTP sessions may be open at once. Connections past that are
    /// refused with a `421` reply, before anything is set up for them.
    #[clap(env, long, default_value = "500")]
    pub smtp_server_max_sessions: usize,

    /// How many SMTP sessions the clients of one IPv6 /32 may have open at once,
    /// across all of their networks. A sender can have hundreds of the /48s of one,
    /// this keeps it from taking all of the sessions. IPv4 networks aren't grouped
    /// further. At least the per-network limit and lower than the global one. By
    /// default a quarter of the global one, or the per-network one if that's more.
    #[clap(env, long)]
    pub smtp_server_max_prefix_sessions: Option<usize>,

    /// How many SMTP sessions the clients of one network (an IPv4 /24 or an IPv6 /48)
    /// may have open at once. A sender with many addresses often has a whole network,
    /// this keeps it from taking all of the sessions. At least the per-client limit
    /// and lower than the global one. By default an eighth of the global one, or the
    /// per-client one if that's more.
    #[clap(env, long)]
    pub smtp_server_max_network_sessions: Option<usize>,

    /// How many SMTP sessions a single client (an IPv4 address or an IPv6 /64) may
    /// have open at once. Must be lower than the global one, so that a client can't
    /// take all of them.
    #[clap(env, long, default_value = "20")]
    pub smtp_server_max_client_sessions: usize,

    /// How long resolving a recipient (`RCPT TO`) may take, waiting for a lookup
    /// slot (see below) included: at most the session TTL left. Past it the recipient
    /// gets a temporary error. Should leave room for the lookup of the canister's
    /// SMTP canister (5s at most) and the queries to it, and a quarter of it for
    /// the queries alone (the capability query takes 2s at most), see below.
    #[clap(env, long, default_value = "10s", value_parser = parse_duration)]
    pub smtp_server_recipient_lookup_timeout: Duration,

    /// How many recipient lookups (`RCPT TO`: an HTTP request, canister queries) may
    /// be in flight at once, across all SMTP sessions. The sender picks the recipients:
    /// this keeps their lookups from taking over the outbound capacity. When they're
    /// all taken, the next free one goes to a lookup of the network (see below) that
    /// has the fewest. Slow lookups (that take more than a quarter of the timeout
    /// above, and those of a network that had one in the last 12 timeouts) hold at
    /// most three quarters of them: one that gets slow past that is given up.
    /// Each can have two canister queries in flight through the IC Agent: if it has
    /// a concurrency limit of its own, it should be well above twice this plus the
    /// delivery calls, or the lookups and the deliveries are queued behind each other.
    #[clap(env, long, default_value = "64")]
    pub smtp_server_max_recipient_lookups: usize,

    /// How many recipient lookups the SMTP clients of one IPv6 /32 may have in flight
    /// at once, across all of their sessions and networks. A sender can have hundreds
    /// of the /48s of one, this keeps it from taking all of the lookups. IPv4 networks
    /// aren't grouped further. At least the per-network limit and lower than the
    /// global one. By default a quarter of the global one, or the per-network one if
    /// that's more.
    #[clap(env, long)]
    pub smtp_server_max_prefix_recipient_lookups: Option<usize>,

    /// How many recipient lookups the SMTP clients of one network (an IPv4 /24 or an
    /// IPv6 /48) may have in flight at once, across all of their sessions. At least
    /// the per-client limit and lower than the global one. By default an eighth of the
    /// global one, or the per-client one if that's more.
    #[clap(env, long)]
    pub smtp_server_max_network_recipient_lookups: Option<usize>,

    /// How many recipient lookups a single SMTP client (an IPv4 address or an IPv6 /64)
    /// may have in flight at once, across all of its sessions. Must be lower than
    /// the global one, so that a client can't take all of them.
    #[clap(env, long, default_value = "4")]
    pub smtp_server_max_client_recipient_lookups: usize,

    /// For how long to cache Canister SMTP mappings
    #[clap(env, long, default_value = "10m", value_parser = parse_duration)]
    pub smtp_server_canister_cache_ttl: Duration,

    /// Maximum number of Canister SMTP mappings to keep in cache
    #[clap(env, long, default_value = "100k", value_parser = parse_size)]
    pub smtp_server_canister_cache_capacity: u64,

    /// The target subnet's `max_ingress_bytes_per_message`.
    /// 2MB is the safe default.
    #[clap(env, long, default_value = "2MB", value_parser = parse_size)]
    pub smtp_server_ic_max_ingress_size: u64,

    /// Body bytes per chunk for the IC chunked upload protocol.
    /// May be lowered by the measured Candid overhead of the first chunk,
    /// which carries the headers.
    #[clap(env, long, default_value = "1MB", value_parser = parse_size)]
    pub smtp_server_ic_upload_chunk_size: u64,

    /// How many payload bytes may be in flight to one destination canister.
    /// Upload concurrency is derived from this.
    #[clap(env, long, default_value = "2MB", value_parser = parse_size)]
    pub smtp_server_ic_max_inflight_bytes: u64,

    /// Ceiling on chunk uploads in flight across all sessions and destinations.
    /// Also how many single-call deliveries may be in flight besides, whatever
    /// their size: up to twice this many delivery calls in all. When they're all
    /// taken, the next free one goes to a call of the IPv6 /32 or IPv4 network
    /// (see below) that has the fewest, and of its network that has the fewest.
    /// If the IC Agent has a concurrency limit of its own, it should be well above
    /// twice this: commit & status calls and recipient lookups go through it too,
    /// and would be queued behind the deliveries.
    #[clap(env, long, default_value = "16")]
    pub smtp_server_ic_upload_global_concurrency: usize,

    /// Ceiling on chunk uploads in flight to a single destination canister,
    /// across all sessions. Should be lower than the global one, so that a canister
    /// that stalls its uploads can't take all of the upload capacity. Also how
    /// many single-call deliveries may be in flight to a canister, whatever their size.
    #[clap(env, long, default_value = "4")]
    pub smtp_server_ic_upload_canister_concurrency: usize,

    /// Ceiling on chunk uploads in flight (or waiting for the other limits) for
    /// a single SMTP client - an IPv4 address or an IPv6 /64 - across all of its
    /// sessions and destination canisters. Must be lower than the global one,
    /// so that a client can't take all of the upload capacity with canisters
    /// that stall its uploads. Also how many single-call deliveries a client may
    /// have in flight (or waiting), whatever their size.
    #[clap(env, long, default_value = "4")]
    pub smtp_server_ic_upload_client_concurrency: usize,

    /// Ceiling on chunk uploads in flight for all the SMTP clients of one network
    /// (an IPv4 /24 or an IPv6 /48) together. Also how many single-call deliveries
    /// they may have in flight. A sender with many addresses often has a whole
    /// network, this keeps it from taking all of the capacity. Unlike the per-client
    /// one, it counts only the calls in flight: those waiting for a canister at its
    /// ceiling don't hold up the network's others. At least the per-client one and
    /// lower than the global one. By default an eighth of the global one, or the
    /// per-client one if that's more.
    #[clap(env, long)]
    pub smtp_server_ic_upload_network_concurrency: Option<usize>,

    /// Ceiling on chunk uploads in flight for all the SMTP clients of one IPv6 /32
    /// together, across all of their networks. Also how many single-call deliveries
    /// they may have in flight. A sender can have hundreds of the /48s of one, this
    /// keeps it from taking all of the capacity. IPv4 networks aren't grouped
    /// further. Like the per-network one, it counts only the calls in flight. At
    /// least the per-network one and lower than the global one. By default a
    /// quarter of the global one, or the per-network one if that's more.
    #[clap(env, long)]
    pub smtp_server_ic_upload_prefix_concurrency: Option<usize>,

    /// For how long a canister is refused deliveries (single-call & chunked)
    /// after a delivery call to it ran into the call timeout, or its calls took
    /// as much time beyond a quarter of the call timeout in total. If, at any time
    /// while such a call was made, one network (an IPv4 /24 or an IPv6 /48) had
    /// most of the deliveries making calls to the canister, and more than one,
    /// only that network's deliveries to it are refused: the canister may have
    /// been slow under its load. Zero disables it.
    #[clap(env, long, default_value = "5m", value_parser = parse_duration)]
    pub smtp_server_ic_upload_stall_penalty: Duration,

    /// How many times to retry a single chunk that failed transiently.
    #[clap(env, long, default_value = "2")]
    pub smtp_server_ic_upload_chunk_retries: usize,

    /// Timeout for a single call delivering to a canister (single-shot, chunk, commit etc).
    /// Must be lower than the delivery timeout.
    #[clap(env, long, default_value = "20s", value_parser = parse_duration)]
    pub smtp_server_ic_upload_call_timeout: Duration,

    /// Timeout for delivering one message to all of its destinations,
    /// including every chunk, the commit and any retries.
    #[clap(env, long, default_value = "90s", value_parser = parse_duration)]
    pub smtp_server_ic_delivery_timeout: Duration,

    /// For how long to cache canister SMTP capabilities
    #[clap(env, long, default_value = "10m", value_parser = parse_duration)]
    pub smtp_server_ic_capabilities_cache_ttl: Duration,

    /// Path to the IC identity certificate file.
    /// If specified - the SMTP server will use this identity for the IC requests,
    /// anonymous identity will be used otherwise.
    #[clap(env, long)]
    pub smtp_server_ic_identity: Option<PathBuf>,

    /// Whether to enforce usage of STARTTLS.
    /// Be advised that it's effectively against standards/RFCs to do that.
    #[clap(env, long)]
    pub smtp_server_tls_required: bool,

    /// Whether to verify client's EHLO hostname.
    /// Checks that it's an FQDN & that an A/AAAA record exists.
    #[clap(env, long)]
    pub smtp_server_verify_ehlo_hostname: bool,

    /// Whether to verify reverse IP of SMTP clients.
    /// The IP needs to have a PTR record present.
    #[clap(env, long)]
    pub smtp_server_verify_reverse_ip: bool,

    /// Whether to apply stricter rules to the reverse IP of SMTP clients.
    /// The PTR record should resolve back to the client's IP.
    /// This also maps permanent validation errors to the permanent SMTP failures (5xx).
    #[clap(env, long)]
    pub smtp_server_verify_reverse_ip_strict: bool,

    /// Whether to verify the sender's domain (check it's an FQDN and look up MX records)
    #[clap(env, long)]
    pub smtp_server_verify_sender_domain: bool,

    /// Whether to verify the SPF records
    #[clap(env, long)]
    pub smtp_server_verify_spf: bool,

    /// Whether to verify the DKIM signatures
    #[clap(env, long)]
    pub smtp_server_verify_dkim: bool,

    /// Whether to require all DKIM signatures in the message to be valid.
    /// If disabled - at least one valid signature is enough to pass the DKIM
    /// validation.
    #[clap(env, long)]
    pub smtp_server_verify_dkim_strict: bool,

    /// Messages with more header fields than this are refused, whether
    /// DKIM verification is enabled or not. IC delivery applies it to the fields
    /// as its parser sees them, and also refuses messages with more than 10000
    /// header lines, whatever this is set to.
    #[clap(env, long, default_value = "1000")]
    pub smtp_server_max_headers: usize,

    /// Messages with more signature headers (`DKIM-Signature`, `ARC-Seal` etc)
    /// than this are refused rather than DKIM-verified, since each one costs
    /// a DNS lookup and a public-key operation.
    /// At most 16: `mail-auth` doesn't verify the signatures past that many.
    #[clap(env, long, default_value = "16")]
    pub smtp_server_verify_dkim_max_signatures: usize,

    /// Messages with a larger `DKIM-Signature` header (name and line endings
    /// included) are refused rather than DKIM-verified, since the work for a
    /// signature grows with its size (the header names it lists) times the
    /// number of header fields. Real ones are well under 2KB. At most 64KB.
    #[clap(env, long, default_value = "8KB", value_parser = parse_size)]
    pub smtp_server_verify_dkim_max_signature_size: u64,

    /// How long DKIM verification of a single message may take
    #[clap(env, long, default_value = "30s", value_parser = parse_duration)]
    pub smtp_server_verify_dkim_timeout: Duration,

    /// How many DKIM DNS lookups may be in flight at once, across all SMTP sessions.
    /// The sender picks the names and so how long they take: this keeps them from
    /// taking over the resolver. When they're all taken, the next free one goes
    /// to a lookup of the network (see below) that has the fewest.
    #[clap(env, long, default_value = "256")]
    pub smtp_server_verify_dkim_max_lookups: usize,

    /// How many of the global DKIM DNS lookups slow ones may have in flight at once:
    /// those that take more than a quarter of the lookup time limit, and all the
    /// lookups of a network (see below) that had one in the last 12 lookup time
    /// limits. The others are kept for quick lookups, however many networks the
    /// slow ones come from, and a lookup that gets slow when there are that many
    /// slow ones already is given up. At least 1 and at most the global limit.
    /// By default three quarters of the global one, rounded down (a global limit
    /// over 1 always keeps at least one for quick lookups).
    #[clap(env, long)]
    pub smtp_server_verify_dkim_max_slow_lookups: Option<usize>,

    /// How many DKIM DNS lookups the SMTP clients of one IPv6 /32 may have in flight
    /// at once, across all of their sessions and networks. A sender can have hundreds
    /// of the /48s of one, this keeps it from taking all of the lookups. IPv4
    /// networks aren't grouped further. At least the per-network limit and lower
    /// than the global one. By default a quarter of the global one, or the
    /// per-network one if that's more.
    #[clap(env, long)]
    pub smtp_server_verify_dkim_max_prefix_lookups: Option<usize>,

    /// How many DKIM DNS lookups the SMTP clients of one network (an IPv4 /24 or an
    /// IPv6 /48) may have in flight at once, across all of their sessions. A sender
    /// with many addresses often has a whole network, this keeps it from taking all
    /// of the lookups. At least the per-client limit and lower than the global one.
    /// By default an eighth of the global one, or the per-client one if that's more.
    #[clap(env, long)]
    pub smtp_server_verify_dkim_max_network_lookups: Option<usize>,

    /// How many DKIM DNS lookups a single SMTP client (an IPv4 address or an IPv6 /64)
    /// may have in flight at once, across all of its sessions. Must be lower than
    /// the global one, so that a client can't take all of them.
    #[clap(env, long, default_value = "8")]
    pub smtp_server_verify_dkim_max_client_lookups: usize,

    /// How long a single DKIM DNS lookup may take, and so hold one of the global
    /// lookup slots. The sender picks the names, and the lookups of other messages
    /// may be waiting for the slot: at most a quarter of
    /// `smtp_server_verify_dkim_timeout`, so that they still get their turn.
    /// By default a sixth of it, at most 5s.
    #[clap(env, long, value_parser = parse_duration)]
    pub smtp_server_verify_dkim_lookup_timeout: Option<Duration>,

    /// Setting this enables logging of SMTP sessions/messages/errors to Vector using native protocol.
    /// The rest of the options are used from LOG_VECTOR_* parameters.
    #[clap(env, long)]
    pub smtp_server_vector_url: Option<Url>,

    /// SMTP Vector username
    #[clap(env, long)]
    pub smtp_server_vector_user: Option<String>,

    /// SMTP Vector password
    #[clap(env, long)]
    pub smtp_server_vector_pass: Option<String>,
}

impl TryFrom<&SmtpServerCli> for SessionConfig {
    type Error = anyhow::Error;

    fn try_from(v: &SmtpServerCli) -> Result<Self, Self::Error> {
        let Some(hostname) = &v.smtp_server_hostname else {
            return Err(anyhow!("`smtp_server_hostname` is required"));
        };

        // A misconfiguration has to fail at boot rather than at the last byte of
        // a transfer that was already accepted.
        if v.smtp_server_max_message_size > v.smtp_server_max_session_data {
            return Err(anyhow!(
                "`smtp_server_max_message_size` ({}) must not exceed \
                 `smtp_server_max_session_data` ({}): a single message of the \
                 advertised maximum size would abort the session mid-transfer",
                v.smtp_server_max_message_size,
                v.smtp_server_max_session_data
            ));
        }

        let [
            max_sessions,
            max_prefix_sessions,
            max_network_sessions,
            max_client_sessions,
        ] = limits(
            "sessions",
            v.smtp_server_max_sessions,
            v.smtp_server_max_prefix_sessions,
            v.smtp_server_max_network_sessions,
            v.smtp_server_max_client_sessions,
        )?;

        let [
            max_rcpt_lookups,
            max_prefix_rcpt_lookups,
            max_network_rcpt_lookups,
            max_client_rcpt_lookups,
        ] = limits(
            "recipient_lookups",
            v.smtp_server_max_recipient_lookups,
            v.smtp_server_max_prefix_recipient_lookups,
            v.smtp_server_max_network_recipient_lookups,
            v.smtp_server_max_client_recipient_lookups,
        )?;

        if v.smtp_server_recipient_lookup_timeout.is_zero() {
            return Err(anyhow!(
                "`smtp_server_recipient_lookup_timeout` must be above zero"
            ));
        }

        let max_lookups = v.smtp_server_verify_dkim_max_lookups;
        let max_client_lookups = v.smtp_server_verify_dkim_max_client_lookups;
        if max_lookups == 0 || max_client_lookups == 0 {
            return Err(anyhow!(
                "`smtp_server_verify_dkim_max_lookups` and \
                 `smtp_server_verify_dkim_max_client_lookups` must be at least 1"
            ));
        }

        if max_client_lookups >= max_lookups {
            return Err(anyhow!(
                "`smtp_server_verify_dkim_max_client_lookups` ({max_client_lookups}) must be \
                 lower than `smtp_server_verify_dkim_max_lookups` ({max_lookups}), so that a \
                 client can't take all of the lookups"
            ));
        }

        let max_network_lookups = v
            .smtp_server_verify_dkim_max_network_lookups
            .unwrap_or_else(|| default_network_lookups(max_lookups, max_client_lookups));
        if max_network_lookups < max_client_lookups || max_network_lookups >= max_lookups {
            return Err(anyhow!(
                "`smtp_server_verify_dkim_max_network_lookups` ({max_network_lookups}) must be \
                 at least `smtp_server_verify_dkim_max_client_lookups` ({max_client_lookups}) \
                 and lower than `smtp_server_verify_dkim_max_lookups` ({max_lookups}), so that \
                 a network can't take all of the lookups"
            ));
        }

        let max_prefix_lookups = v
            .smtp_server_verify_dkim_max_prefix_lookups
            .unwrap_or_else(|| default_prefix_lookups(max_lookups, max_network_lookups));
        if max_prefix_lookups < max_network_lookups || max_prefix_lookups >= max_lookups {
            return Err(anyhow!(
                "`smtp_server_verify_dkim_max_prefix_lookups` ({max_prefix_lookups}) must be \
                 at least `smtp_server_verify_dkim_max_network_lookups` ({max_network_lookups}) \
                 and lower than `smtp_server_verify_dkim_max_lookups` ({max_lookups}), so that \
                 an IPv6 /32 can't take all of the lookups"
            ));
        }

        let max_slow_lookups = v
            .smtp_server_verify_dkim_max_slow_lookups
            .unwrap_or_else(|| default_slow_lookups(max_lookups));
        if max_slow_lookups == 0 || max_slow_lookups > max_lookups {
            return Err(anyhow!(
                "`smtp_server_verify_dkim_max_slow_lookups` ({max_slow_lookups}) must be at \
                 least 1 and at most `smtp_server_verify_dkim_max_lookups` ({max_lookups})"
            ));
        }

        if let Some(lookup_timeout) = v.smtp_server_verify_dkim_lookup_timeout
            && (lookup_timeout.is_zero() || lookup_timeout > v.smtp_server_verify_dkim_timeout / 4)
        {
            return Err(anyhow!(
                "`smtp_server_verify_dkim_lookup_timeout` ({lookup_timeout:?}) must be above \
                 zero and at most a quarter of `smtp_server_verify_dkim_timeout` ({:?}), so \
                 that a lookup waiting for slots held by stalled ones still gets its turn",
                v.smtp_server_verify_dkim_timeout
            ));
        }

        if v.smtp_server_verify_dkim_max_signatures > MAX_VERIFIED_DKIM_SIGNATURES {
            return Err(anyhow!(
                "`smtp_server_verify_dkim_max_signatures` ({}) must not exceed \
                 {MAX_VERIFIED_DKIM_SIGNATURES}: `mail-auth` doesn't verify the \
                 signatures past that many",
                v.smtp_server_verify_dkim_max_signatures
            ));
        }

        if v.smtp_server_verify_dkim_max_signature_size > MAX_DKIM_SIGNATURE_SIZE as u64 {
            return Err(anyhow!(
                "`smtp_server_verify_dkim_max_signature_size` ({}) must not exceed \
                 {MAX_DKIM_SIGNATURE_SIZE}: the work of verifying a signature grows with its size",
                v.smtp_server_verify_dkim_max_signature_size
            ));
        }

        let mut cfg = Self::new(hostname, v.smtp_server_max_message_size as usize);
        cfg.greeting_delay = Some(v.smtp_server_greeting_delay);

        cfg.max_errors = v.smtp_server_max_errors_per_session;
        cfg.max_failed_messages = v.smtp_server_max_failed_messages_per_session;
        cfg.max_messages_per_session = v.smtp_server_max_messages_per_session;
        cfg.max_recipients = v.smtp_server_max_recipients;
        cfg.max_session_data = v.smtp_server_max_session_data as usize;
        cfg.max_session_duration = v.smtp_server_max_session_duration;
        cfg.max_headers = v.smtp_server_max_headers;

        cfg.timeout = v.smtp_server_timeout;

        cfg.max_sessions = max_sessions;
        cfg.max_prefix_sessions = max_prefix_sessions;
        cfg.max_network_sessions = max_network_sessions;
        cfg.max_client_sessions = max_client_sessions;
        cfg.recipient_lookup_timeout = v.smtp_server_recipient_lookup_timeout;
        cfg.set_recipient_lookup_limits(
            max_rcpt_lookups,
            max_network_rcpt_lookups,
            max_client_rcpt_lookups,
        );
        cfg.set_recipient_prefix_lookups(max_prefix_rcpt_lookups);

        cfg.verify_ehlo_hostname = v.smtp_server_verify_ehlo_hostname;
        cfg.verify_reverse_ip = v.smtp_server_verify_reverse_ip;
        cfg.verify_reverse_ip_strict = v.smtp_server_verify_reverse_ip_strict;
        cfg.verify_sender_domain = v.smtp_server_verify_sender_domain;
        cfg.verify_spf = v.smtp_server_verify_spf;
        cfg.verify_dkim = v.smtp_server_verify_dkim;
        cfg.verify_dkim_strict = v.smtp_server_verify_dkim_strict;
        cfg.verify_dkim_max_signatures = v.smtp_server_verify_dkim_max_signatures;
        cfg.verify_dkim_max_signature_size = v.smtp_server_verify_dkim_max_signature_size as usize;
        cfg.verify_dkim_timeout = v.smtp_server_verify_dkim_timeout;
        cfg.verify_dkim_lookup_timeout = v.smtp_server_verify_dkim_lookup_timeout;
        cfg.set_verify_dkim_lookup_limits(max_lookups, max_network_lookups, max_client_lookups);
        cfg.set_verify_dkim_prefix_lookups(max_prefix_lookups);
        cfg.set_verify_dkim_slow_lookups(max_slow_lookups);

        Ok(cfg)
    }
}

/// Checks a global, per-IPv6 /32, per-network & per-client limit of something
/// (`smtp_server_max_{what}` & co): each must be lower than the one before (the
/// per-/32 one at least the per-network one), so that a client, a network or the
/// holder of a /32 can't take all of it. The per-/32 one defaults to `prefix_share()`,
/// the per-network one to `network_share()`.
fn limits(
    what: &str,
    max: usize,
    max_per_prefix: Option<usize>,
    max_per_network: Option<usize>,
    max_per_client: usize,
) -> Result<[usize; 4], anyhow::Error> {
    let (global, prefix, network, client) = (
        format!("smtp_server_max_{what}"),
        format!("smtp_server_max_prefix_{what}"),
        format!("smtp_server_max_network_{what}"),
        format!("smtp_server_max_client_{what}"),
    );

    if max == 0 || max_per_client == 0 {
        return Err(anyhow!("`{global}` and `{client}` must be at least 1"));
    }

    if max_per_client >= max {
        return Err(anyhow!(
            "`{client}` ({max_per_client}) must be lower than `{global}` ({max}), so that \
             a client can't take all of them"
        ));
    }

    let max_per_network = max_per_network.unwrap_or_else(|| network_share(max, max_per_client));
    if max_per_network < max_per_client || max_per_network >= max {
        return Err(anyhow!(
            "`{network}` ({max_per_network}) must be at least `{client}` ({max_per_client}) \
             and lower than `{global}` ({max}), so that a network can't take all of them"
        ));
    }

    let max_per_prefix = max_per_prefix.unwrap_or_else(|| prefix_share(max, max_per_network));
    if max_per_prefix < max_per_network || max_per_prefix >= max {
        return Err(anyhow!(
            "`{prefix}` ({max_per_prefix}) must be at least `{network}` ({max_per_network}) \
             and lower than `{global}` ({max}), so that an IPv6 /32 can't take all of them"
        ));
    }

    Ok([max, max_per_prefix, max_per_network, max_per_client])
}

impl TryFrom<&SmtpServerCli> for IcSmtpUploadConfig {
    type Error = anyhow::Error;

    fn try_from(v: &SmtpServerCli) -> Result<Self, Self::Error> {
        let max_ingress_size = v.smtp_server_ic_max_ingress_size as usize;
        let chunk_size = v.smtp_server_ic_upload_chunk_size as usize;

        if v.smtp_server_ic_upload_global_concurrency == 0 {
            return Err(anyhow!(
                "`smtp_server_ic_upload_global_concurrency` must be at least 1"
            ));
        }

        if v.smtp_server_ic_upload_canister_concurrency == 0 {
            return Err(anyhow!(
                "`smtp_server_ic_upload_canister_concurrency` must be at least 1"
            ));
        }

        if v.smtp_server_ic_upload_client_concurrency == 0 {
            return Err(anyhow!(
                "`smtp_server_ic_upload_client_concurrency` must be at least 1"
            ));
        }

        let (global, client) = (
            v.smtp_server_ic_upload_global_concurrency,
            v.smtp_server_ic_upload_client_concurrency,
        );
        if client >= global {
            return Err(anyhow!(
                "`smtp_server_ic_upload_client_concurrency` ({client}) must be lower than \
                 `smtp_server_ic_upload_global_concurrency` ({global}), so that a client \
                 can't take all of the capacity"
            ));
        }

        // Checked once defaulted, as the default is a share of the others
        let network_concurrency = v
            .smtp_server_ic_upload_network_concurrency
            .unwrap_or_else(|| network_share(global, client));
        if network_concurrency < client || network_concurrency >= global {
            return Err(anyhow!(
                "`smtp_server_ic_upload_network_concurrency` ({network_concurrency}) must be at \
                 least `smtp_server_ic_upload_client_concurrency` ({client}) and lower than \
                 `smtp_server_ic_upload_global_concurrency` ({global}), so that a network \
                 can't take all of the capacity"
            ));
        }

        let prefix_concurrency = v
            .smtp_server_ic_upload_prefix_concurrency
            .unwrap_or_else(|| prefix_share(global, network_concurrency));
        if prefix_concurrency < network_concurrency || prefix_concurrency >= global {
            return Err(anyhow!(
                "`smtp_server_ic_upload_prefix_concurrency` ({prefix_concurrency}) must be at \
                 least `smtp_server_ic_upload_network_concurrency` ({network_concurrency}) and \
                 lower than `smtp_server_ic_upload_global_concurrency` ({global}), so that an \
                 IPv6 /32 can't take all of the capacity"
            ));
        }

        if v.smtp_server_ic_upload_call_timeout >= v.smtp_server_ic_delivery_timeout {
            return Err(anyhow!(
                "`smtp_server_ic_upload_call_timeout` ({:?}) must be lower than \
                 `smtp_server_ic_delivery_timeout` ({:?})",
                v.smtp_server_ic_upload_call_timeout,
                v.smtp_server_ic_delivery_timeout
            ));
        }

        // How much of a chunk is actually payload is worked out per message from
        // the measured Candid overhead, but zero isn't good
        if chunk_size == 0 {
            return Err(anyhow!(
                "`smtp_server_ic_upload_chunk_size` must be at least 1"
            ));
        }

        Ok(Self {
            max_ingress_size,
            chunk_size,
            max_inflight_bytes: v.smtp_server_ic_max_inflight_bytes as usize,
            global_concurrency: v.smtp_server_ic_upload_global_concurrency,
            canister_concurrency: v.smtp_server_ic_upload_canister_concurrency,
            client_concurrency: v.smtp_server_ic_upload_client_concurrency,
            network_concurrency,
            prefix_concurrency,
            stall_penalty: v.smtp_server_ic_upload_stall_penalty,
            chunk_retries: v.smtp_server_ic_upload_chunk_retries,
            call_timeout: v.smtp_server_ic_upload_call_timeout,
            delivery_timeout: v.smtp_server_ic_delivery_timeout,
            capabilities_cache_ttl: v.smtp_server_ic_capabilities_cache_ttl,
            max_headers: v.smtp_server_max_headers,
        })
    }
}

#[cfg(test)]
mod test {
    use std::str::FromStr;

    use clap::{CommandFactory, Parser};

    use super::*;

    #[derive(Parser)]
    struct Cli {
        #[command(flatten)]
        smtp: SmtpServerCli,
    }

    fn parse(args: &[&str]) -> SmtpServerCli {
        let mut v = vec!["test"];
        v.extend_from_slice(args);
        Cli::try_parse_from(v).unwrap().smtp
    }

    fn try_parse(args: &[&str]) -> Result<SmtpServerCli, clap::Error> {
        let mut v = vec!["test"];
        v.extend_from_slice(args);
        Cli::try_parse_from(v).map(|x| x.smtp)
    }

    #[test]
    fn test_cli_definition_is_valid() {
        // Catches e.g. a `requires` pointing at a non-existent argument id
        Cli::command().debug_assert();
    }

    #[test]
    fn test_defaults() {
        let c = parse(&[]);

        assert_eq!(c.smtp_server_listen, None);
        assert_eq!(c.smtp_server_hostname, None);
        assert_eq!(c.smtp_server_ic_base_domain, "icp0.io");
        assert_eq!(c.smtp_server_greeting_delay, Duration::from_secs(2));
        assert_eq!(c.smtp_server_max_recipients, 10);
        assert_eq!(c.smtp_server_max_messages_per_session, 5);
        assert_eq!(c.smtp_server_max_errors_per_session, 5);
        // Sizes are parsed with binary multipliers
        assert_eq!(c.smtp_server_max_message_size, 1950 * 1024);
        assert_eq!(c.smtp_server_max_session_data, 50 * 1024 * 1024);
        assert_eq!(c.smtp_server_max_session_duration, Duration::from_secs(120));
        assert_eq!(c.smtp_server_timeout, Duration::from_secs(30));
        assert_eq!(c.smtp_server_canister_cache_ttl, Duration::from_secs(600));
        assert_eq!(c.smtp_server_canister_cache_capacity, 100 * 1024);

        assert!(!c.smtp_server_tls_required);
        assert!(!c.smtp_server_verify_ehlo_hostname);
        assert!(!c.smtp_server_verify_reverse_ip);
        assert!(!c.smtp_server_verify_reverse_ip_strict);
        assert!(!c.smtp_server_verify_sender_domain);
        assert!(!c.smtp_server_verify_spf);
        assert!(!c.smtp_server_verify_dkim);
        assert!(!c.smtp_server_verify_dkim_strict);

        assert_eq!(c.smtp_server_vector_url, None);
        assert_eq!(c.smtp_server_vector_user, None);
        assert_eq!(c.smtp_server_vector_pass, None);

        // Parsing the same (empty) args twice yields an equal struct
        assert_eq!(c, parse(&[]));
    }

    #[test]
    fn test_listen_requires_hostname() {
        // Both of these are mutually required
        assert!(try_parse(&["--smtp-server-listen", "127.0.0.1:2525"]).is_err());
        assert!(try_parse(&["--smtp-server-hostname", "mx.foo.bar"]).is_err());

        let c = parse(&[
            "--smtp-server-listen",
            "127.0.0.1:2525",
            "--smtp-server-hostname",
            "mx.foo.bar",
        ]);
        assert_eq!(
            c.smtp_server_listen,
            Some("127.0.0.1:2525".parse().unwrap())
        );
        assert_eq!(c.smtp_server_hostname.as_deref(), Some("mx.foo.bar"));
    }

    #[test]
    fn test_explicit_values() {
        let c = parse(&[
            "--smtp-server-listen",
            "[::1]:1025",
            "--smtp-server-hostname",
            "mx.example.com",
            "--smtp-server-ic-base-domain",
            "ic0.app",
            "--smtp-server-greeting-delay",
            "500ms",
            "--smtp-server-max-recipients",
            "1",
            "--smtp-server-max-messages-per-session",
            "0",
            "--smtp-server-max-errors-per-session",
            "100",
            "--smtp-server-max-message-size",
            "1KB",
            "--smtp-server-max-session-data",
            "3MB",
            "--smtp-server-max-session-duration",
            "1h30m",
            "--smtp-server-timeout",
            "1s",
            "--smtp-server-canister-cache-ttl",
            "0s",
            "--smtp-server-canister-cache-capacity",
            "4096",
            "--smtp-server-tls-required",
            "--smtp-server-verify-ehlo-hostname",
            "--smtp-server-verify-reverse-ip",
            "--smtp-server-verify-reverse-ip-strict",
            "--smtp-server-verify-sender-domain",
            "--smtp-server-verify-spf",
            "--smtp-server-verify-dkim",
            "--smtp-server-verify-dkim-strict",
            "--smtp-server-vector-url",
            "http://127.0.0.1:9999/vector",
            "--smtp-server-vector-user",
            "user",
            "--smtp-server-vector-pass",
            "pass",
        ]);

        assert_eq!(c.smtp_server_listen, Some("[::1]:1025".parse().unwrap()));
        assert_eq!(c.smtp_server_hostname.as_deref(), Some("mx.example.com"));
        assert_eq!(c.smtp_server_ic_base_domain, "ic0.app");
        assert_eq!(c.smtp_server_greeting_delay, Duration::from_millis(500));
        assert_eq!(c.smtp_server_max_recipients, 1);
        assert_eq!(c.smtp_server_max_messages_per_session, 0);
        assert_eq!(c.smtp_server_max_errors_per_session, 100);
        assert_eq!(c.smtp_server_max_message_size, 1024);
        assert_eq!(c.smtp_server_max_session_data, 3 * 1024 * 1024);
        assert_eq!(
            c.smtp_server_max_session_duration,
            Duration::from_secs(5400)
        );
        assert_eq!(c.smtp_server_timeout, Duration::from_secs(1));
        assert_eq!(c.smtp_server_canister_cache_ttl, Duration::ZERO);
        assert_eq!(c.smtp_server_canister_cache_capacity, 4096);

        assert!(c.smtp_server_tls_required);
        assert!(c.smtp_server_verify_ehlo_hostname);
        assert!(c.smtp_server_verify_reverse_ip);
        assert!(c.smtp_server_verify_reverse_ip_strict);
        assert!(c.smtp_server_verify_sender_domain);
        assert!(c.smtp_server_verify_spf);
        assert!(c.smtp_server_verify_dkim);
        assert!(c.smtp_server_verify_dkim_strict);

        assert_eq!(
            c.smtp_server_vector_url,
            Some(Url::parse("http://127.0.0.1:9999/vector").unwrap())
        );
        assert_eq!(c.smtp_server_vector_user.as_deref(), Some("user"));
        assert_eq!(c.smtp_server_vector_pass.as_deref(), Some("pass"));

        assert_ne!(c, parse(&[]));
    }

    #[test]
    fn test_invalid_values() {
        // Not a socket address (missing port)
        assert!(
            try_parse(&[
                "--smtp-server-listen",
                "127.0.0.1",
                "--smtp-server-hostname",
                "mx",
            ])
            .is_err()
        );
        // Not a duration
        assert!(try_parse(&["--smtp-server-timeout", "soon"]).is_err());
        assert!(try_parse(&["--smtp-server-timeout", "30"]).is_err());
        // Not a size
        assert!(try_parse(&["--smtp-server-max-message-size", "big"]).is_err());
        // Not a number
        assert!(try_parse(&["--smtp-server-max-recipients", "-1"]).is_err());
        // Not a URL
        assert!(try_parse(&["--smtp-server-vector-url", "not a url"]).is_err());
        // Flags take no value
        assert!(try_parse(&["--smtp-server-verify-spf", "true"]).is_err());
        // Unknown argument
        assert!(try_parse(&["--smtp-server-nonexistent"]).is_err());
    }

    #[test]
    fn test_session_config_requires_hostname() {
        let cli = parse(&[]);
        let Err(err) = SessionConfig::try_from(&cli) else {
            panic!("SessionConfig must not be built without a hostname");
        };
        assert_eq!(err.to_string(), "`smtp_server_hostname` is required");
    }

    #[test]
    fn test_session_config_mapping() {
        let cli = parse(&[
            "--smtp-server-listen",
            "127.0.0.1:2525",
            "--smtp-server-hostname",
            "mx.example.com",
            "--smtp-server-greeting-delay",
            "3s",
            "--smtp-server-max-recipients",
            "7",
            "--smtp-server-max-messages-per-session",
            "8",
            "--smtp-server-max-errors-per-session",
            "9",
            "--smtp-server-max-message-size",
            "512KB",
            // Deliberately different from the message size so that mixing the
            // two options up is caught, but still above it - a session cap
            // below the per-message cap is rejected at startup.
            "--smtp-server-max-session-data",
            "1MB",
            "--smtp-server-max-session-duration",
            "42s",
            "--smtp-server-timeout",
            "11s",
            "--smtp-server-max-headers",
            "77",
            "--smtp-server-verify-ehlo-hostname",
            "--smtp-server-verify-spf",
            "--smtp-server-verify-dkim-strict",
            "--smtp-server-verify-dkim-max-signatures",
            "3",
            "--smtp-server-verify-dkim-timeout",
            "4s",
        ]);

        let cfg = SessionConfig::try_from(&cli).unwrap();

        assert_eq!(cfg.greeting_delay, Some(Duration::from_secs(3)));
        assert_eq!(cfg.max_recipients, 7);
        assert_eq!(cfg.max_messages_per_session, 8);
        assert_eq!(cfg.max_errors, 9);
        assert_eq!(cfg.max_session_data, 1024 * 1024);
        assert_eq!(cfg.max_session_duration, Duration::from_secs(42));
        assert_eq!(cfg.timeout, Duration::from_secs(11));
        assert_eq!(cfg.max_headers, 77);

        assert!(cfg.verify_ehlo_hostname);
        assert!(cfg.verify_spf);
        assert!(cfg.verify_dkim_strict);
        assert_eq!(cfg.verify_dkim_max_signatures, 3);
        assert_eq!(cfg.verify_dkim_timeout, Duration::from_secs(4));
        // Not requested - must stay off
        assert!(!cfg.verify_reverse_ip);
        assert!(!cfg.verify_reverse_ip_strict);
        assert!(!cfg.verify_sender_domain);
        assert!(!cfg.verify_dkim);

        // Not wired through the CLI - keeps the `SessionConfig::new()` default
        assert_eq!(cfg.max_received_headers, 50);
        // TLS mode is set up elsewhere (needs a cert resolver)
        assert!(!cfg.tls_mode.enabled());
    }

    #[test]
    fn test_upload_defaults() {
        let c = parse(&[]);

        assert_eq!(c.smtp_server_ic_max_ingress_size, 2 * 1024 * 1024);
        assert_eq!(c.smtp_server_ic_upload_chunk_size, 1024 * 1024);
        assert_eq!(c.smtp_server_ic_max_inflight_bytes, 2 * 1024 * 1024);
        assert_eq!(c.smtp_server_ic_upload_global_concurrency, 16);
        assert_eq!(c.smtp_server_ic_upload_canister_concurrency, 4);
        assert_eq!(c.smtp_server_ic_upload_chunk_retries, 2);
        assert_eq!(
            c.smtp_server_ic_upload_call_timeout,
            Duration::from_secs(20)
        );
        assert_eq!(c.smtp_server_ic_delivery_timeout, Duration::from_secs(90));
        assert_eq!(
            c.smtp_server_ic_capabilities_cache_ttl,
            Duration::from_secs(600)
        );

        // The shipped defaults must be usable as-is
        let cfg = IcSmtpUploadConfig::try_from(&c).unwrap();
        assert_eq!(cfg, IcSmtpUploadConfig::default());
        assert_eq!(c.smtp_server_ic_upload_network_concurrency, None);
        assert_eq!(cfg.network_concurrency, 4);
        assert_eq!(c.smtp_server_ic_upload_prefix_concurrency, None);
        assert_eq!(cfg.prefix_concurrency, 4);
    }

    #[test]
    fn test_upload_config_mapping() {
        let cli = parse(&[
            "--smtp-server-ic-max-ingress-size",
            "3MB",
            "--smtp-server-ic-upload-chunk-size",
            "512KB",
            "--smtp-server-ic-max-inflight-bytes",
            "4MB",
            "--smtp-server-ic-upload-global-concurrency",
            "8",
            "--smtp-server-ic-upload-canister-concurrency",
            "3",
            "--smtp-server-ic-upload-chunk-retries",
            "5",
            "--smtp-server-ic-upload-call-timeout",
            "15s",
            "--smtp-server-ic-delivery-timeout",
            "45s",
            "--smtp-server-ic-capabilities-cache-ttl",
            "1m",
        ]);

        let cfg = IcSmtpUploadConfig::try_from(&cli).unwrap();
        assert_eq!(cfg.max_ingress_size, 3 * 1024 * 1024);
        assert_eq!(cfg.chunk_size, 512 * 1024);
        assert_eq!(cfg.max_inflight_bytes, 4 * 1024 * 1024);
        assert_eq!(cfg.global_concurrency, 8);
        assert_eq!(cfg.canister_concurrency, 3);
        assert_eq!(cfg.chunk_retries, 5);
        assert_eq!(cfg.call_timeout, Duration::from_secs(15));
        assert_eq!(cfg.delivery_timeout, Duration::from_secs(45));
        assert_eq!(cfg.capabilities_cache_ttl, Duration::from_secs(60));

        // 4 MiB in flight over 512 KiB chunks
        assert_eq!(cfg.concurrency(cfg.chunk_size), 8);
    }

    /// A session cap below the per-message cap means every maximum-size message
    /// aborts mid-transfer, so it must not start.
    #[test]
    fn test_session_data_below_message_size_is_rejected() {
        let cli = parse(&[
            "--smtp-server-listen",
            "127.0.0.1:2525",
            "--smtp-server-hostname",
            "mx.example.com",
            "--smtp-server-max-message-size",
            "10MB",
            "--smtp-server-max-session-data",
            "1MB",
        ]);

        // `SessionConfig` has no `Debug`, so `unwrap_err` is unavailable here
        let Err(e) = SessionConfig::try_from(&cli) else {
            panic!("expected a session-data validation error");
        };
        let err = e.to_string();
        assert!(err.contains("max_session_data"), "{err}");

        // Equal is fine - exactly one maximum-size message fits
        let cli = parse(&[
            "--smtp-server-listen",
            "127.0.0.1:2525",
            "--smtp-server-hostname",
            "mx.example.com",
            "--smtp-server-max-message-size",
            "1MB",
            "--smtp-server-max-session-data",
            "1MB",
        ]);
        assert!(SessionConfig::try_from(&cli).is_ok());
    }

    /// How much of a chunk is payload is decided per message from the measured
    /// Candid overhead, so the only thing left to reject here is a zero, which
    /// `plan_chunks` would otherwise round up to a 1-byte chunk.
    #[test]
    fn test_zero_chunk_size_is_rejected() {
        let cli = parse(&["--smtp-server-ic-upload-chunk-size", "0"]);
        let err = IcSmtpUploadConfig::try_from(&cli).unwrap_err().to_string();
        assert!(err.contains("upload_chunk_size"), "{err}");

        // A chunk larger than the ingress budget is fine - the per-message
        // measurement clamps it down.
        let cli = parse(&[
            "--smtp-server-ic-upload-chunk-size",
            "8MB",
            "--smtp-server-ic-max-ingress-size",
            "2MB",
        ]);
        assert!(IcSmtpUploadConfig::try_from(&cli).is_ok());
    }

    #[test]
    fn test_zero_global_concurrency_is_rejected() {
        let cli = parse(&["--smtp-server-ic-upload-global-concurrency", "0"]);
        assert!(IcSmtpUploadConfig::try_from(&cli).is_err());
    }

    #[test]
    fn test_zero_canister_concurrency_is_rejected() {
        let cli = parse(&["--smtp-server-ic-upload-canister-concurrency", "0"]);
        assert!(IcSmtpUploadConfig::try_from(&cli).is_err());
    }

    #[test]
    fn test_zero_client_concurrency_is_rejected() {
        let cli = parse(&["--smtp-server-ic-upload-client-concurrency", "0"]);
        let err = IcSmtpUploadConfig::try_from(&cli).unwrap_err().to_string();
        assert!(err.contains("client_concurrency"), "{err}");
    }

    /// The delivery limit of a network is at least the client's and below the
    /// global one, by default an eighth of the global one or the client's, which
    /// is below the global one as well
    #[test]
    fn test_upload_network_concurrency() {
        let cfg = |args: &[&str]| IcSmtpUploadConfig::try_from(&parse(args));

        let v = cfg(&["--smtp-server-ic-upload-network-concurrency", "8"]).unwrap();
        assert_eq!(v.network_concurrency, 8);
        let v = cfg(&[
            "--smtp-server-ic-upload-global-concurrency",
            "64",
            "--smtp-server-ic-upload-client-concurrency",
            "2",
        ])
        .unwrap();
        assert_eq!(v.network_concurrency, 8);

        // Refused by the network's own check: the default /32 limit (16) would be
        // refused next for 16, and its error names the network's as well
        for n in ["3", "16"] {
            let err = cfg(&["--smtp-server-ic-upload-network-concurrency", n])
                .unwrap_err()
                .to_string();
            assert!(
                err.starts_with("`smtp_server_ic_upload_network_concurrency`"),
                "{n}: {err}"
            );
        }

        // The client's one must be lower than the global one, or by default the
        // network's would be all of them
        for global in ["4", "3"] {
            let err = cfg(&["--smtp-server-ic-upload-global-concurrency", global])
                .unwrap_err()
                .to_string();
            assert!(
                err.starts_with("`smtp_server_ic_upload_client_concurrency`"),
                "{err}"
            );
        }

        // By default the network's is the client's one then
        let v = cfg(&[
            "--smtp-server-ic-upload-global-concurrency",
            "4",
            "--smtp-server-ic-upload-client-concurrency",
            "3",
        ])
        .unwrap();
        assert_eq!(v.network_concurrency, 3);
    }

    /// The upload limit of an IPv6 /32 must be at least the network's and lower
    /// than the global one, by default a quarter of the global one or the
    /// network's, which is below the global one as well
    #[test]
    fn test_upload_prefix_concurrency() {
        let cfg = |args: &[&str]| IcSmtpUploadConfig::try_from(&parse(args));

        let v = cfg(&["--smtp-server-ic-upload-prefix-concurrency", "8"]).unwrap();
        assert_eq!(v.prefix_concurrency, 8);
        let v = cfg(&["--smtp-server-ic-upload-global-concurrency", "64"]).unwrap();
        assert_eq!((v.network_concurrency, v.prefix_concurrency), (8, 16));

        // By default the network's, if that's more than a quarter
        let v = cfg(&["--smtp-server-ic-upload-network-concurrency", "6"]).unwrap();
        assert_eq!(v.prefix_concurrency, 6);

        for (network, prefix) in [("4", "3"), ("4", "16"), ("6", "5")] {
            let err = cfg(&[
                "--smtp-server-ic-upload-network-concurrency",
                network,
                "--smtp-server-ic-upload-prefix-concurrency",
                prefix,
            ])
            .unwrap_err()
            .to_string();
            assert!(
                err.starts_with("`smtp_server_ic_upload_prefix_concurrency`"),
                "{network} {prefix}: {err}"
            );
        }
    }

    /// The limits on what a single client or session can make the server do
    #[test]
    fn test_client_limits_mapping() {
        let base = [
            "--smtp-server-hostname",
            "mx",
            "--smtp-server-listen",
            "[::1]:25",
        ];

        // Defaults
        let cli = parse(&base);
        assert_eq!(cli.smtp_server_max_failed_messages_per_session, 3);
        assert_eq!(cli.smtp_server_ic_upload_client_concurrency, 4);
        assert_eq!(
            cli.smtp_server_ic_upload_stall_penalty,
            Duration::from_secs(300)
        );
        let cfg = SessionConfig::try_from(&cli).unwrap();
        assert_eq!(
            cfg.max_failed_messages,
            SessionConfig::new("mx", 1).max_failed_messages
        );

        let mut args = base.to_vec();
        args.extend([
            "--smtp-server-max-failed-messages-per-session",
            "7",
            "--smtp-server-ic-upload-client-concurrency",
            "3",
            "--smtp-server-ic-upload-stall-penalty",
            "90s",
        ]);
        let cli = parse(&args);
        assert_eq!(
            SessionConfig::try_from(&cli).unwrap().max_failed_messages,
            7
        );
        let cfg = IcSmtpUploadConfig::try_from(&cli).unwrap();
        assert_eq!(cfg.client_concurrency, 3);
        assert_eq!(cfg.stall_penalty, Duration::from_secs(90));

        // The penalty can be turned off
        let cli = parse(&["--smtp-server-ic-upload-stall-penalty", "0s"]);
        let cfg = IcSmtpUploadConfig::try_from(&cli).unwrap();
        assert_eq!(cfg.stall_penalty, Duration::ZERO);
    }

    /// The limits on DKIM lookups in flight
    #[test]
    fn test_dkim_lookup_limits_mapping() {
        let base = [
            "--smtp-server-hostname",
            "mx",
            "--smtp-server-listen",
            "[::1]:25",
        ];

        let cli = parse(&base);
        assert_eq!(cli.smtp_server_verify_dkim_max_lookups, 256);
        assert_eq!(cli.smtp_server_verify_dkim_max_client_lookups, 8);
        let cfg = SessionConfig::try_from(&cli).unwrap();
        assert_eq!(cfg.verify_dkim_lookups.available_permits(), 256);
        assert_eq!(cfg.verify_dkim_client_lookups.permits, 8);

        let mut args = base.to_vec();
        args.extend([
            "--smtp-server-verify-dkim-max-lookups",
            "20",
            "--smtp-server-verify-dkim-max-client-lookups",
            "3",
        ]);
        let cfg = SessionConfig::try_from(&parse(&args)).unwrap();
        assert_eq!(cfg.verify_dkim_lookups.available_permits(), 20);
        assert_eq!(cfg.verify_dkim_client_lookups.permits, 3);

        for opt in [
            "--smtp-server-verify-dkim-max-lookups",
            "--smtp-server-verify-dkim-max-client-lookups",
        ] {
            let mut args = base.to_vec();
            args.extend([opt, "0"]);
            assert!(SessionConfig::try_from(&parse(&args)).is_err(), "{opt}");
        }
    }

    /// The limit of a network of clients is an eighth of the global one by
    /// default, and each limit must be lower than the one above it
    #[test]
    fn test_dkim_network_lookup_limits() {
        let base = [
            "--smtp-server-hostname",
            "mx",
            "--smtp-server-listen",
            "[::1]:25",
        ];
        let args = |extra: &[&'static str]| {
            let mut args = base.to_vec();
            args.extend_from_slice(extra);
            parse(&args)
        };

        assert_eq!(args(&[]).smtp_server_verify_dkim_max_network_lookups, None);
        let cfg = SessionConfig::try_from(&args(&[])).unwrap();
        assert_eq!(cfg.verify_dkim_network_lookups.permits, 32);

        // Never below the client limit
        let cfg = SessionConfig::try_from(&args(&[
            "--smtp-server-verify-dkim-max-lookups",
            "20",
            "--smtp-server-verify-dkim-max-client-lookups",
            "3",
        ]))
        .unwrap();
        assert_eq!(cfg.verify_dkim_network_lookups.permits, 3);

        let cfg = SessionConfig::try_from(&args(&[
            "--smtp-server-verify-dkim-max-network-lookups",
            "100",
        ]))
        .unwrap();
        assert_eq!(cfg.verify_dkim_lookups.available_permits(), 256);
        assert_eq!(cfg.verify_dkim_network_lookups.permits, 100);
        assert_eq!(cfg.verify_dkim_client_lookups.permits, 8);

        for (max, network, client, ok) in [
            ("8", "8", "8", false),
            ("8", "16", "16", false),
            ("8", "7", "8", false),
            ("8", "7", "7", true),
            ("256", "256", "8", false),
            ("256", "300", "8", false),
            ("256", "255", "8", true),
            ("256", "7", "8", false),
            ("256", "8", "8", true),
        ] {
            let cli = args(&[
                "--smtp-server-verify-dkim-max-lookups",
                max,
                "--smtp-server-verify-dkim-max-network-lookups",
                network,
                "--smtp-server-verify-dkim-max-client-lookups",
                client,
            ]);
            let res = SessionConfig::try_from(&cli);
            assert_eq!(res.is_ok(), ok, "{max} {network} {client}");
        }

        // Without the network limit, the client one still has to be lower
        for (max, client) in [("8", "8"), ("8", "9"), ("1", "1")] {
            let cli = args(&[
                "--smtp-server-verify-dkim-max-lookups",
                max,
                "--smtp-server-verify-dkim-max-client-lookups",
                client,
            ]);
            let Err(e) = SessionConfig::try_from(&cli) else {
                panic!("{max} {client}");
            };
            assert!(e.to_string().contains("must be lower than"), "{e}");
        }
    }

    /// The limit of an IPv6 /32 is a quarter of the global one by default, or the
    /// network one if that's more, and slow lookups may hold three quarters of all
    /// of them. The /32 one must be between the network one and the global one.
    #[test]
    fn test_dkim_prefix_and_slow_lookup_limits() {
        let base = [
            "--smtp-server-hostname",
            "mx",
            "--smtp-server-listen",
            "[::1]:25",
        ];
        let args = |extra: &[&'static str]| {
            let mut args = base.to_vec();
            args.extend_from_slice(extra);
            parse(&args)
        };

        let cli = args(&[]);
        assert_eq!(cli.smtp_server_verify_dkim_max_prefix_lookups, None);
        assert_eq!(cli.smtp_server_verify_dkim_max_slow_lookups, None);
        let cfg = SessionConfig::try_from(&cli).unwrap();
        assert_eq!(cfg.verify_dkim_lookups.max_per_prefix(), 64);
        assert_eq!(cfg.verify_dkim_lookups.slots(), 256);
        assert_eq!(cfg.verify_dkim_lookups.max_slow(), 192);

        // Never below the network limit
        let cfg = SessionConfig::try_from(&args(&[
            "--smtp-server-verify-dkim-max-lookups",
            "40",
            "--smtp-server-verify-dkim-max-network-lookups",
            "20",
        ]))
        .unwrap();
        assert_eq!(cfg.verify_dkim_lookups.max_per_prefix(), 20);
        assert_eq!(cfg.verify_dkim_lookups.max_slow(), 30);

        // At least one slot is kept for quick lookups, however few there are
        for (max, max_slow) in [("2", 1), ("3", 2), ("4", 3), ("5", 3)] {
            let cfg = SessionConfig::try_from(&args(&[
                "--smtp-server-verify-dkim-max-lookups",
                max,
                "--smtp-server-verify-dkim-max-client-lookups",
                "1",
            ]))
            .unwrap();
            assert_eq!(cfg.verify_dkim_lookups.max_slow(), max_slow, "{max}");
        }

        let cfg = SessionConfig::try_from(&args(&[
            "--smtp-server-verify-dkim-max-prefix-lookups",
            "100",
            "--smtp-server-verify-dkim-max-slow-lookups",
            "256",
        ]))
        .unwrap();
        assert_eq!(cfg.verify_dkim_lookups.max_per_prefix(), 100);
        assert_eq!(cfg.verify_dkim_network_lookups.permits, 32);
        assert_eq!(cfg.verify_dkim_lookups.slots(), 256);
        assert_eq!(cfg.verify_dkim_lookups.max_slow(), 256);

        for (prefix, slow, ok) in [
            ("32", "192", true),
            ("31", "192", false),
            ("255", "192", true),
            ("256", "192", false),
            ("64", "1", true),
            ("64", "0", false),
            ("64", "257", false),
        ] {
            let cli = args(&[
                "--smtp-server-verify-dkim-max-prefix-lookups",
                prefix,
                "--smtp-server-verify-dkim-max-slow-lookups",
                slow,
            ]);
            let res = SessionConfig::try_from(&cli);
            assert_eq!(res.is_ok(), ok, "{prefix} {slow}");
        }
    }

    /// DKIM signatures up to 8KB are verified by default, at most 64KB
    #[test]
    fn test_dkim_max_signature_size() {
        let base = [
            "--smtp-server-hostname",
            "mx",
            "--smtp-server-listen",
            "[::1]:25",
        ];
        let args = |extra: &[&'static str]| {
            let mut args = base.to_vec();
            args.extend_from_slice(extra);
            parse(&args)
        };

        let cli = args(&[]);
        assert_eq!(cli.smtp_server_verify_dkim_max_signature_size, 8 * 1024);
        let cfg = SessionConfig::try_from(&cli).unwrap();
        assert_eq!(cfg.verify_dkim_max_signature_size, 8 * 1024);

        let cli = args(&["--smtp-server-verify-dkim-max-signature-size", "64KB"]);
        let cfg = SessionConfig::try_from(&cli).unwrap();
        assert_eq!(cfg.verify_dkim_max_signature_size, MAX_DKIM_SIGNATURE_SIZE);

        let cli = args(&["--smtp-server-verify-dkim-max-signature-size", "65537"]);
        let Err(e) = SessionConfig::try_from(&cli) else {
            panic!("expected a signature size validation error");
        };
        assert!(
            e.to_string()
                .contains("smtp_server_verify_dkim_max_signature_size"),
            "{e}"
        );
    }

    /// The lookup time limit is at most a quarter of the DKIM timeout
    #[test]
    fn test_dkim_lookup_timeout() {
        let base = [
            "--smtp-server-hostname",
            "mx",
            "--smtp-server-listen",
            "[::1]:25",
        ];
        let args = |extra: &[&'static str]| {
            let mut args = base.to_vec();
            args.extend_from_slice(extra);
            parse(&args)
        };

        let cli = args(&[]);
        assert_eq!(cli.smtp_server_verify_dkim_lookup_timeout, None);
        let cfg = SessionConfig::try_from(&cli).unwrap();
        assert_eq!(cfg.verify_dkim_lookup_timeout, None);
        assert_eq!(cfg.dkim_lookup_timeout(), Duration::from_secs(5));

        // Follows a shorter DKIM timeout
        let cfg =
            SessionConfig::try_from(&args(&["--smtp-server-verify-dkim-timeout", "6s"])).unwrap();
        assert_eq!(cfg.dkim_lookup_timeout(), Duration::from_secs(1));

        let cfg = SessionConfig::try_from(&args(&[
            "--smtp-server-verify-dkim-lookup-timeout",
            "7500ms",
        ]))
        .unwrap();
        assert_eq!(
            cfg.verify_dkim_lookup_timeout,
            Some(Duration::from_millis(7500))
        );
        assert_eq!(cfg.dkim_lookup_timeout(), Duration::from_millis(7500));

        for (lookup_timeout, timeout) in [("0s", "30s"), ("7501ms", "30s"), ("2s", "7s")] {
            let cli = args(&[
                "--smtp-server-verify-dkim-lookup-timeout",
                lookup_timeout,
                "--smtp-server-verify-dkim-timeout",
                timeout,
            ]);
            let Err(e) = SessionConfig::try_from(&cli) else {
                panic!("{lookup_timeout} {timeout}");
            };
            assert!(e.to_string().contains("lookup_timeout"), "{e}");
        }
    }

    /// No more signatures can be allowed than `mail-auth` verifies
    #[test]
    fn test_dkim_max_signatures_capped() {
        let args = |max: &'static str| {
            parse(&[
                "--smtp-server-hostname",
                "mx",
                "--smtp-server-listen",
                "[::1]:25",
                "--smtp-server-verify-dkim-max-signatures",
                max,
            ])
        };

        let cfg = SessionConfig::try_from(&args("16")).unwrap();
        assert_eq!(cfg.verify_dkim_max_signatures, 16);

        let cli = args("17");
        let err = SessionConfig::try_from(&cli).err().unwrap().to_string();
        assert!(err.contains("must not exceed 16"), "{err}");
    }

    /// A call timeout that isn't below the delivery one doesn't bound anything
    #[test]
    fn test_call_timeout_not_below_delivery_timeout_is_rejected() {
        for call_timeout in ["90s", "2m"] {
            let cli = parse(&["--smtp-server-ic-upload-call-timeout", call_timeout]);
            assert!(
                IcSmtpUploadConfig::try_from(&cli).is_err(),
                "{call_timeout}"
            );
        }

        let cli = parse(&["--smtp-server-ic-upload-call-timeout", "89s"]);
        assert!(IcSmtpUploadConfig::try_from(&cli).is_ok());
    }

    #[test]
    fn test_session_config_mapping_defaults() {
        let cli = parse(&[
            "--smtp-server-listen",
            "127.0.0.1:2525",
            "--smtp-server-hostname",
            "mx.example.com",
        ]);
        let cfg = SessionConfig::try_from(&cli).unwrap();

        // The CLI always sets an explicit greeting delay, even the default one
        assert_eq!(cfg.greeting_delay, Some(Duration::from_secs(2)));
        assert_eq!(cfg.max_recipients, 10);
        assert_eq!(cfg.max_session_data, 50 * 1024 * 1024);
        assert_eq!(cfg.max_session_duration, Duration::from_secs(120));
        assert_eq!(cfg.timeout, Duration::from_secs(30));
        assert_eq!(cfg.max_headers, 1000);
        assert_eq!(cfg.verify_dkim_max_signatures, 16);
        assert_eq!(cfg.verify_dkim_timeout, Duration::from_secs(30));
    }
    /// `SessionConfig`'s `max_message_size` field is private and `SessionConfig`
    /// has no `Debug`, so the only way to observe that the CLI actually wires
    /// `--smtp-server-max-message-size` into it is the `SIZE` capability that a
    /// session advertises in its EHLO response.
    #[tokio::test]
    async fn test_session_config_max_message_size_is_advertised() {
        use prometheus::Registry;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpStream;
        use tokio_util::sync::CancellationToken;

        use crate::{
            network::{ListenerOpts, listener::listen_tcp},
            smtp::{Metrics, server::Server},
        };

        let cli = parse(&[
            "--smtp-server-listen",
            "127.0.0.1:2525",
            "--smtp-server-hostname",
            "mx.example.com",
            "--smtp-server-max-message-size",
            "12KB",
            // Deliberately different from the message size so that mixing the
            // two options up is caught
            "--smtp-server-max-session-data",
            "7MB",
            "--smtp-server-greeting-delay",
            "0s",
        ]);
        assert_eq!(cli.smtp_server_max_message_size, 12 * 1024);
        assert_eq!(cli.smtp_server_max_session_data, 7 * 1024 * 1024);

        let cfg = SessionConfig::try_from(&cli).unwrap();

        let listener = listen_tcp("127.0.0.1:0".parse().unwrap(), ListenerOpts::default()).unwrap();
        let addr = listener.local_addr().unwrap();
        let server =
            Server::new_with_listener(listener, cfg, Metrics::new(&Registry::new())).unwrap();

        let token = CancellationToken::new();
        let handle = tokio::spawn({
            let token = token.child_token();
            async move { server.serve(token).await }
        });

        let mut stream = TcpStream::connect(addr).await.unwrap();
        let mut buf = [0; 4096];

        let n = stream.read(&mut buf).await.unwrap();
        let greeting = String::from_utf8_lossy(&buf[..n]).to_string();
        assert!(
            greeting.starts_with("220 mx.example.com"),
            "hostname must come from the CLI, got: {greeting:?}"
        );

        stream
            .write_all(b"EHLO client.example.com\r\n")
            .await
            .unwrap();

        // The EHLO reply is multi-line; the last line starts with "250 "
        let mut reply = String::new();
        loop {
            let n = stream.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            reply.push_str(&String::from_utf8_lossy(&buf[..n]));
            if reply.lines().any(|x| x.starts_with("250 ")) {
                break;
            }
        }

        assert!(
            reply.contains("SIZE 12288"),
            "EHLO must advertise the CLI's max message size (12288), got:\n{reply}"
        );
        assert!(
            !reply.contains("7340032"),
            "max_session_data must not be advertised as SIZE, got:\n{reply}"
        );

        token.cancel();
        handle.await.unwrap().unwrap();
    }

    const HOSTNAME: [&str; 4] = [
        "--smtp-server-listen",
        "127.0.0.1:2525",
        "--smtp-server-hostname",
        "mx.example.com",
    ];

    fn session_config(args: &[&str]) -> Result<SessionConfig, anyhow::Error> {
        let mut v = HOSTNAME.to_vec();
        v.extend_from_slice(args);
        SessionConfig::try_from(&parse(&v))
    }

    #[test]
    fn test_session_and_recipient_lookup_limits() {
        let c = parse(&[]);
        assert_eq!(c.smtp_server_max_sessions, 500);
        assert_eq!(c.smtp_server_max_prefix_sessions, None);
        assert_eq!(c.smtp_server_max_network_sessions, None);
        assert_eq!(c.smtp_server_max_client_sessions, 20);
        assert_eq!(
            c.smtp_server_recipient_lookup_timeout,
            Duration::from_secs(10)
        );
        assert_eq!(c.smtp_server_max_recipient_lookups, 64);
        assert_eq!(c.smtp_server_max_prefix_recipient_lookups, None);
        assert_eq!(c.smtp_server_max_network_recipient_lookups, None);
        assert_eq!(c.smtp_server_max_client_recipient_lookups, 4);

        // The defaults are the config's own
        let cfg = session_config(&[]).unwrap();
        let default = SessionConfig::new("mx.example.com", 1024);
        assert_eq!(cfg.max_sessions, default.max_sessions);
        assert_eq!(cfg.max_prefix_sessions, 125);
        assert_eq!(cfg.max_prefix_sessions, default.max_prefix_sessions);
        assert_eq!(cfg.max_network_sessions, 62);
        assert_eq!(cfg.max_network_sessions, default.max_network_sessions);
        assert_eq!(cfg.max_client_sessions, default.max_client_sessions);
        assert_eq!(
            cfg.recipient_lookup_timeout,
            default.recipient_lookup_timeout
        );
        assert_eq!(cfg.recipient_lookups.available_permits(), 64);
        assert_eq!(cfg.recipient_lookups.max_slow(), 48);
        assert_eq!(cfg.recipient_lookups.max_per_prefix(), 16);
        assert_eq!(
            default.recipient_lookups.max_per_prefix(),
            cfg.recipient_lookups.max_per_prefix()
        );
        assert_eq!(cfg.recipient_network_lookups.permits, 8);
        assert_eq!(
            default.recipient_network_lookups.permits,
            cfg.recipient_network_lookups.permits
        );
        assert_eq!(cfg.recipient_client_lookups.permits, 4);
        assert_eq!(
            default.recipient_client_lookups.permits,
            cfg.recipient_client_lookups.permits
        );

        let cfg = session_config(&[
            "--smtp-server-max-sessions",
            "100",
            "--smtp-server-max-prefix-sessions",
            "40",
            "--smtp-server-max-network-sessions",
            "30",
            "--smtp-server-max-client-sessions",
            "5",
            "--smtp-server-recipient-lookup-timeout",
            "3s",
            "--smtp-server-max-recipient-lookups",
            "16",
            "--smtp-server-max-prefix-recipient-lookups",
            "10",
            "--smtp-server-max-network-recipient-lookups",
            "6",
            "--smtp-server-max-client-recipient-lookups",
            "2",
        ])
        .unwrap();
        assert_eq!(cfg.max_sessions, 100);
        assert_eq!(cfg.max_prefix_sessions, 40);
        assert_eq!(cfg.max_network_sessions, 30);
        assert_eq!(cfg.max_client_sessions, 5);
        assert_eq!(cfg.recipient_lookup_timeout, Duration::from_secs(3));
        assert_eq!(cfg.recipient_lookups.available_permits(), 16);
        assert_eq!(cfg.recipient_lookups.max_slow(), 12);
        assert_eq!(cfg.recipient_lookups.max_per_prefix(), 10);
        assert_eq!(cfg.recipient_network_lookups.permits, 6);
        assert_eq!(cfg.recipient_client_lookups.permits, 2);

        // The network ones default to an eighth of the global ones, at least the
        // client's, the /32 ones to a quarter, at least the network's
        let cfg = session_config(&[
            "--smtp-server-max-sessions",
            "100",
            "--smtp-server-max-client-sessions",
            "20",
        ])
        .unwrap();
        assert_eq!(cfg.max_network_sessions, 20);
        assert_eq!(cfg.max_prefix_sessions, 25);
        let cfg = session_config(&["--smtp-server-max-network-sessions", "200"]).unwrap();
        assert_eq!(cfg.max_prefix_sessions, 200);

        // A client, a network or a /32 can't take all of them, none can be zero
        for args in [
            &["--smtp-server-max-sessions", "0"][..],
            &["--smtp-server-max-client-sessions", "0"],
            &["--smtp-server-max-client-sessions", "500"],
            &["--smtp-server-max-network-sessions", "500"],
            &["--smtp-server-max-network-sessions", "19"],
            &["--smtp-server-max-prefix-sessions", "500"],
            &["--smtp-server-max-prefix-sessions", "61"],
            &["--smtp-server-max-recipient-lookups", "0"],
            &["--smtp-server-max-client-recipient-lookups", "64"],
            &["--smtp-server-max-network-recipient-lookups", "64"],
            &["--smtp-server-max-network-recipient-lookups", "3"],
            &["--smtp-server-max-prefix-recipient-lookups", "64"],
            &["--smtp-server-max-prefix-recipient-lookups", "7"],
            &["--smtp-server-recipient-lookup-timeout", "0s"],
        ] {
            let Err(e) = session_config(args) else {
                panic!("{args:?} must be refused");
            };
            let err = e.to_string();
            let option = args[0].trim_start_matches("--").replace('-', "_");
            assert!(err.contains(&option), "{args:?}: {err}");
        }
    }

    #[test]
    fn test_recipient_domains() {
        let c = parse(&[]);
        assert_eq!(
            c.smtp_server_ic_recipient_domains,
            crate::smtp::ic::delivery_agent::DEFAULT_RECIPIENT_DOMAINS
                .iter()
                .map(|x| FQDN::from_str(x).unwrap())
                .collect::<Vec<_>>()
        );

        let c = parse(&[
            "--smtp-server-ic-recipient-domains",
            "foo.example,Bar.example",
        ]);
        assert_eq!(
            c.smtp_server_ic_recipient_domains,
            vec![
                FQDN::from_str("foo.example").unwrap(),
                FQDN::from_str("bar.example").unwrap()
            ]
        );
        assert!(try_parse(&["--smtp-server-ic-recipient-domains", "not a domain"]).is_err());
    }
}
