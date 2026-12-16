mod dkim;
pub mod ehlo;
mod headers;
pub mod mail_from;
pub mod manager;
pub mod rcpt_to;
pub mod session;

use std::{
    fmt::{self, Display},
    io,
    net::IpAddr,
    sync::Arc,
    time::Duration,
};

use ahash::AHashSet;
use anyhow::Context;
use bytes::Bytes;
use fqdn::FQDN;
use hickory_resolver::net::NetError;
use mail_auth::MessageAuthenticator;
use rustls::ServerConfig;
use serde_with::SerializeDisplay;
use smtp_proto::{
    EXT_8BIT_MIME, EXT_CHUNKING, EXT_ENHANCED_STATUS_CODES, EXT_PIPELINING, EXT_SIZE,
    EXT_SMTP_UTF8, EXT_START_TLS, EhloResponse, Error as SmtpError, Request,
    request::receiver::{
        BdatReceiver, DataReceiver, DummyDataReceiver, DummyLineReceiver, RequestReceiver,
    },
};
use strum::{Display, IntoStaticStr};
use tokio::{io::AsyncWriteExt, sync::Semaphore};
use tokio_util::time::FutureExt;
use uuid::Uuid;

use crate::{
    network::{AsyncReadWrite, TlsInfo},
    smtp::{
        DeliversMail, DummyDeliveryAgent, DummyRecipientResolver, EmailMessage, KeyedPermits,
        MessageError, Metrics, ProtocolError, ReceivesSmtpNotifications, ResolvesRecipient,
        SessionCounters, SessionMeta, address::EmailAddress,
    },
};
use dkim::LookupSlots;
pub(crate) use dkim::{network_key, prefix_key};

pub(crate) const MAX_REPLY_LEN: usize = 256;

/// The most `DKIM-Signature` fields of a message that `mail-auth` verifies.
///
/// It ignores the ones after that, so a message with more signatures than this
/// is refused, whatever `verify_dkim_max_signatures` is set to: none of its
/// signatures goes unchecked.
pub const MAX_VERIFIED_DKIM_SIGNATURES: usize = 16;

/// The largest `DKIM-Signature` field that may be verified, whatever
/// `verify_dkim_max_signature_size` is set to: the work of verifying a signature
/// grows with its size times the number of header fields.
pub const MAX_DKIM_SIGNATURE_SIZE: usize = 64 * 1024;

/// The most a single DKIM lookup takes by default, see
/// `SessionConfig::verify_dkim_lookup_timeout`. A resolver attempt's timeout.
pub const DEFAULT_DKIM_LOOKUP_TIMEOUT: Duration = Duration::from_secs(5);

/// How many DKIM lookups the clients of a network may have in flight by default,
/// out of `max`: an eighth, or as many as a client if that's more
pub(crate) fn default_network_lookups(max: usize, max_per_client: usize) -> usize {
    (max / 8).max(max_per_client)
}

/// How many DKIM lookups the clients of an IPv6 /32 may have in flight by default,
/// out of `max`: a quarter, or as many as a network if that's more
pub(crate) fn default_prefix_lookups(max: usize, max_per_network: usize) -> usize {
    (max / 4).max(max_per_network)
}

/// How many of the `max` DKIM lookup slots slow lookups may hold by default:
/// three quarters, the rest (a quarter, rounded up) is kept for the quick ones.
/// All of them only if there's just one.
pub(crate) const fn default_slow_lookups(max: usize) -> usize {
    if max > 1 { max - max.div_ceil(4) } else { max }
}

/// How much of something (sessions, recipient lookups in flight) the clients
/// of a network may have by default, out of `max`: an eighth, or as much as a
/// client if that's more
pub(crate) fn network_share(max: usize, max_per_client: usize) -> usize {
    (max / 8).max(max_per_client)
}

/// How much of something (sessions, recipient lookups in flight) the clients
/// of an IPv6 /32 may have by default, out of `max`: a quarter, or as much as a
/// network if that's more
pub(crate) fn prefix_share(max: usize, max_per_network: usize) -> usize {
    (max / 4).max(max_per_network)
}

/// How many sessions may be open at once by default: by all clients, see
/// `SessionConfig::max_sessions`, and by each client
pub const DEFAULT_MAX_SESSIONS: usize = 500;
pub const DEFAULT_MAX_CLIENT_SESSIONS: usize = 20;

/// How long resolving a recipient may take by default, see
/// `SessionConfig::recipient_lookup_timeout`. Leaves room for the lookup of the
/// destination's SMTP canister (5s at most) and the queries to it.
pub const DEFAULT_RECIPIENT_LOOKUP_TIMEOUT: Duration = Duration::from_secs(10);

/// How many recipient lookups may be in flight at once by default: by all
/// sessions, see `SessionConfig::set_recipient_lookup_limits()`, and by each client
pub const DEFAULT_MAX_RECIPIENT_LOOKUPS: usize = 64;
pub const DEFAULT_MAX_CLIENT_RECIPIENT_LOOKUPS: usize = 4;

/// Error that leads to session termination.
/// The only "expected" error is `Quit` that is caused by the client QUIT
/// command.
#[derive(thiserror::Error, Debug, IntoStaticStr, SerializeDisplay)]
#[strum(serialize_all = "snake_case")]
pub enum SessionError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("Fmt error: {0}")]
    Fmt(#[from] fmt::Error),
    #[error("Dns error: {0}")]
    Dns(#[from] NetError),
    #[error("Timed out")]
    Timeout,
    #[error("TLS handshake failed: {0}")]
    TlsHandshakeFailed(String),
    #[error("{0}")]
    SmtpError(#[from] SmtpError),
    #[error("Session terminated by client (QUIT)")]
    Quit,
    #[error("Client is sending before greeting")]
    SendsBeforeGreeting,
    #[error("Too many messages per session")]
    TooManyMessagesPerSession,
    #[error("Session transfer quota ({0} bytes) was exceeded")]
    TransferQuotaExceeded(usize),
    #[error("Session TTL ({0}s) was exceeded")]
    TtlExceeded(u64),
    #[error("Too many errors")]
    TooManyErrors,
    #[error("Too many failed messages")]
    TooManyFailedMessages,
    #[error("{0}")]
    Other(#[from] anyhow::Error),
}

/// Indicates if a session needs to be upgraded to TLS
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionUpgrade {
    No,
    StartTls,
}

pub type SessionResult<T> = Result<T, SessionError>;

/// Session TLS mode
#[derive(Clone, Debug)]
pub enum SessionTlsMode {
    Disabled,
    Allowed(Arc<ServerConfig>),
    Required(Arc<ServerConfig>),
}

impl SessionTlsMode {
    pub const fn enabled(&self) -> bool {
        matches!(self, Self::Allowed(_) | Self::Required(_))
    }

    pub const fn required(&self) -> bool {
        matches!(self, Self::Required(_))
    }
}

/// SMTP session config
#[derive(Clone)]
pub struct SessionConfig {
    hostname: String,
    greeting: Bytes,
    helo: Bytes,
    ehlo: Bytes,
    ehlo_tls: Bytes,

    max_message_size: usize,

    pub max_recipients: usize,
    pub max_session_duration: Duration,
    pub max_session_data: usize,
    pub max_errors: usize,
    pub max_messages_per_session: usize,
    /// How many messages a session can have refused (failed verification or
    /// delivery, too big) before it is closed
    pub max_failed_messages: usize,
    pub max_received_headers: usize,
    /// A message with more header fields than this is refused.
    /// Bounds the work & memory of handling (parsing, delivering) a message
    /// made of very many tiny header fields.
    pub max_headers: usize,

    /// How many sessions may be open at once: by all clients, by those of each
    /// IPv6 /32, by those of each network (IPv4 /24 or IPv6 /48) and by each
    /// client (IPv4 address or IPv6 /64). The server refuses the connections past
    /// that with a `421` reply, before setting anything up for them. Each should
    /// be lower than the one before (the one of a /32 at least that of a network),
    /// so that a client, a network or the holder of a /32 can't take all of them.
    pub max_sessions: usize,
    pub max_prefix_sessions: usize,
    pub max_network_sessions: usize,
    pub max_client_sessions: usize,

    /// How long resolving a recipient (RCPT TO) may take, waiting for a lookup
    /// slot included. It is cut short by the session TTL too.
    pub recipient_lookup_timeout: Duration,
    /// Limits on how many recipient lookups are in flight at once: by all sessions
    /// sharing this config (and how many of those slow ones and those of each
    /// IPv6 /32 may hold), by those of each network (IPv4 /24 or IPv6 /48) and by
    /// those of each client (IPv4 address or IPv6 /64). The sender picks the
    /// recipients, and so the lookups that resolving them makes (an HTTP request,
    /// canister queries) and how long they take.
    pub(crate) recipient_lookups: Arc<LookupSlots>,
    pub(crate) recipient_network_lookups: Arc<KeyedPermits<IpAddr>>,
    pub(crate) recipient_client_lookups: Arc<KeyedPermits<IpAddr>>,

    pub verify_ehlo_hostname: bool,
    pub verify_sender_domain: bool,
    pub verify_reverse_ip: bool,
    pub verify_reverse_ip_strict: bool,
    pub verify_spf: bool,
    pub verify_dkim: bool,
    pub verify_dkim_strict: bool,
    /// DKIM verification work grows with the number of signatures (a DNS lookup
    /// and a public-key operation each) and the number of header fields they cover.
    /// A message with more header fields than this is refused instead of being verified.
    pub verify_dkim_max_headers: usize,
    /// A message with more signature fields (`DKIM-Signature`, `ARC-Seal` etc)
    /// than this is refused instead of being verified.
    /// Values above [`MAX_VERIFIED_DKIM_SIGNATURES`] act as that.
    pub verify_dkim_max_signatures: usize,
    /// A message with a `DKIM-Signature` field larger than this (in bytes, name
    /// and line endings included) is refused instead of being verified: the work
    /// grows with the size of a signature (the names in its `h=` tag) times the
    /// number of header fields. Values above [`MAX_DKIM_SIGNATURE_SIZE`] act as that.
    pub verify_dkim_max_signature_size: usize,
    /// How long verifying the DKIM signatures of one message may take.
    /// It is cut short by the session TTL too.
    pub verify_dkim_timeout: Duration,
    /// How long a single DKIM lookup may take, and so hold one of the lookup
    /// slots that all sessions share: the sender picks the names, and lookups of
    /// other messages may be waiting for the slot. `None` is a sixth of
    /// `verify_dkim_timeout`, at most [`DEFAULT_DKIM_LOOKUP_TIMEOUT`].
    pub verify_dkim_lookup_timeout: Option<Duration>,
    /// Limits how many messages have their DKIM verification work (parsing,
    /// hashing, public-key operations) run at once by all sessions sharing this
    /// config. The DNS lookups are made without a permit.
    verify_dkim_permits: Arc<Semaphore>,
    /// Limits how many of the steps of that work are handed to blocking threads
    /// and not yet taken by one: twice as many as `verify_dkim_permits`. A step
    /// that nobody waits for anymore gives its permit back right away, but stays
    /// queued until a thread takes it (and skips it), so these bound the queue
    /// while the blocking threads are all busy.
    verify_dkim_queue: Arc<Semaphore>,
    /// Limits on how many DKIM lookups are in flight at once: by all sessions sharing
    /// this config (and how many of those slow ones and those of each IPv6 /32 may
    /// hold), by those of each network (IPv4 /24 or IPv6 /48) and by those of
    /// each client (IPv4 address or IPv6 /64).
    /// The sender picks the names, so it decides how long they take.
    pub(crate) verify_dkim_lookups: Arc<LookupSlots>,
    pub(crate) verify_dkim_network_lookups: Arc<KeyedPermits<IpAddr>>,
    pub(crate) verify_dkim_client_lookups: Arc<KeyedPermits<IpAddr>>,
    pub greeting_delay: Option<Duration>,

    pub timeout: Duration,
    pub tls_mode: SessionTlsMode,

    pub authenticator: Arc<MessageAuthenticator>,
    pub recipient_resolver: Arc<dyn ResolvesRecipient>,
    pub delivery_agent: Arc<dyn DeliversMail>,
    pub notifications_handler: Option<Arc<dyn ReceivesSmtpNotifications>>,

    /// Skips the message verification, so that tests can send bare bodies
    #[cfg(test)]
    skip_verification: bool,
}

impl SessionConfig {
    /// Largest message this server advertises in EHLO and accepts in DATA.
    pub const fn max_message_size(&self) -> usize {
        self.max_message_size
    }

    pub fn new(hostname: &str, max_message_size: usize) -> Self {
        let greeting = Bytes::from(format!("220 {hostname} ESMTP IC SMTP Gateway\r\n"));
        let helo = Bytes::from(format!("250 {hostname} you had me at HELO\r\n"));
        let (ehlo, ehlo_tls) = Self::generate_ehlo(hostname, max_message_size);
        let verify_dkim_concurrency = std::thread::available_parallelism().map_or(4, |x| x.get());
        let default_network_sessions =
            network_share(DEFAULT_MAX_SESSIONS, DEFAULT_MAX_CLIENT_SESSIONS);
        let default_network_recipient_lookups = network_share(
            DEFAULT_MAX_RECIPIENT_LOOKUPS,
            DEFAULT_MAX_CLIENT_RECIPIENT_LOOKUPS,
        );

        Self {
            hostname: hostname.into(),
            greeting,
            helo,
            ehlo,
            ehlo_tls,

            max_message_size,
            max_recipients: 5,
            max_session_duration: Duration::from_secs(600),
            max_session_data: 50 * 1024 * 1024,
            max_errors: 5,
            max_messages_per_session: 5,
            max_failed_messages: 3,
            max_received_headers: 50,
            max_headers: 1000,

            max_sessions: DEFAULT_MAX_SESSIONS,
            max_prefix_sessions: prefix_share(DEFAULT_MAX_SESSIONS, default_network_sessions),
            max_network_sessions: default_network_sessions,
            max_client_sessions: DEFAULT_MAX_CLIENT_SESSIONS,

            recipient_lookup_timeout: DEFAULT_RECIPIENT_LOOKUP_TIMEOUT,
            recipient_lookups: Arc::new(
                LookupSlots::new(DEFAULT_MAX_RECIPIENT_LOOKUPS).with_max_per_prefix(prefix_share(
                    DEFAULT_MAX_RECIPIENT_LOOKUPS,
                    default_network_recipient_lookups,
                )),
            ),
            recipient_network_lookups: Arc::new(KeyedPermits::new(
                default_network_recipient_lookups,
            )),
            recipient_client_lookups: Arc::new(KeyedPermits::new(
                DEFAULT_MAX_CLIENT_RECIPIENT_LOOKUPS,
            )),

            verify_ehlo_hostname: false,
            verify_reverse_ip: false,
            verify_reverse_ip_strict: false,
            verify_sender_domain: false,
            verify_spf: false,
            verify_dkim: false,
            verify_dkim_strict: false,
            verify_dkim_max_headers: 1000,
            verify_dkim_max_signatures: MAX_VERIFIED_DKIM_SIGNATURES,
            verify_dkim_max_signature_size: 8 * 1024,
            verify_dkim_timeout: Duration::from_secs(30),
            verify_dkim_lookup_timeout: None,
            verify_dkim_permits: Arc::new(Semaphore::new(verify_dkim_concurrency)),
            verify_dkim_queue: Arc::new(Semaphore::new(2 * verify_dkim_concurrency)),
            verify_dkim_lookups: Arc::new(
                LookupSlots::new(256).with_max_per_prefix(default_prefix_lookups(
                    256,
                    default_network_lookups(256, 8),
                )),
            ),
            verify_dkim_network_lookups: Arc::new(KeyedPermits::new(default_network_lookups(
                256, 8,
            ))),
            verify_dkim_client_lookups: Arc::new(KeyedPermits::new(8)),

            greeting_delay: None,
            timeout: Duration::from_secs(30),

            tls_mode: SessionTlsMode::Disabled,

            // SAFETY: this never fails
            authenticator: Arc::new(MessageAuthenticator::new_cloudflare().unwrap()),
            recipient_resolver: Arc::new(DummyRecipientResolver),
            delivery_agent: Arc::new(DummyDeliveryAgent),
            notifications_handler: None,

            #[cfg(test)]
            skip_verification: true,
        }
    }

    /// The hostname that the server presents itself with
    pub(crate) fn hostname(&self) -> &str {
        &self.hostname
    }

    /// Sets how many recipient lookups may be in flight at once: by all sessions
    /// sharing this config, by those of each network (IPv4 /24 or IPv6 /48) and by
    /// those of each client (IPv4 address or IPv6 /64). Each should be lower than
    /// the one before, so that a client or a network can't take all of them.
    ///
    /// When all of them are taken, the next free one goes to a lookup of the
    /// network holding the fewest, those of networks with slow lookups last. Slow
    /// lookups (those that take more than a quarter of `recipient_lookup_timeout`,
    /// and all of those of a network that had one in the last 12 of them) hold at
    /// most three quarters of them, the others are kept for quick ones. A lookup
    /// that gets slow when slow ones hold that many is given up.
    ///
    /// The limit of each IPv6 /32 is set to its default, see
    /// [`Self::set_recipient_prefix_lookups`] for changing it afterwards.
    ///
    /// A lookup of the IC delivery agent can have two queries in flight through
    /// its IC Agent, whose own limit must leave room for them, see
    /// `IcSmtpDeliveryAgent::new_with_agent()`.
    pub fn set_recipient_lookup_limits(
        &mut self,
        max: usize,
        max_per_network: usize,
        max_per_client: usize,
    ) {
        self.recipient_lookups =
            Arc::new(LookupSlots::new(max).with_max_per_prefix(prefix_share(max, max_per_network)));
        self.recipient_network_lookups = Arc::new(KeyedPermits::new(max_per_network));
        self.recipient_client_lookups = Arc::new(KeyedPermits::new(max_per_client));
    }

    /// Sets how many recipient lookups the clients of an IPv6 /32 may have in flight
    /// at once, across all of their networks (by default a quarter of all of them,
    /// or as many as a network if that's more). Its holder has tens of thousands of
    /// /48s, so this keeps it from taking all of them. IPv4 networks aren't grouped
    /// further. It should be at least the limit of a network and lower than the
    /// global one.
    ///
    /// It's a share of the global slots: the lookups that wait for one hold none
    /// of it, and when one of the /32's frees up, its networks get their turns the
    /// same way as for the global ones.
    pub fn set_recipient_prefix_lookups(&mut self, max_per_prefix: usize) {
        let slots = &self.recipient_lookups;
        self.recipient_lookups = Arc::new(
            LookupSlots::new(slots.slots())
                .with_max_slow(slots.max_slow())
                .with_max_per_prefix(max_per_prefix),
        );
    }

    /// Sets how many messages may have their DKIM verification work run at once by
    /// all sessions sharing this config. It runs on blocking threads, by default as
    /// many as there are CPUs.
    pub fn set_verify_dkim_concurrency(&mut self, n: usize) {
        let n = n.max(1);
        self.verify_dkim_permits = Arc::new(Semaphore::new(n));
        self.verify_dkim_queue = Arc::new(Semaphore::new(2 * n));
    }

    /// Sets how many DKIM lookups may be in flight at once: by all sessions sharing
    /// this config (256 by default), and by those of each client (8 by default).
    /// The latter should be lower, so that a client can't take all of them.
    /// Those of each network get an eighth of all of them, or as many as a client
    /// if that's more, see [`Self::set_verify_dkim_lookup_limits`].
    pub fn set_verify_dkim_lookups(&mut self, max: usize, max_per_client: usize) {
        self.set_verify_dkim_lookup_limits(
            max,
            default_network_lookups(max, max_per_client),
            max_per_client,
        );
    }

    /// Sets how many DKIM lookups may be in flight at once: by all sessions sharing
    /// this config, by those of each network (IPv4 /24 or IPv6 /48: a sender with
    /// many addresses often has a whole one) and by those of each client (IPv4
    /// address or IPv6 /64). Each should be lower than the one before, so that a
    /// client or a network can't take all of them.
    ///
    /// When all of them are taken, the next free one goes to a lookup of the
    /// network holding the fewest, those of networks with slow lookups last.
    ///
    /// The limits of each IPv6 /32 and of the slow lookups are set to their
    /// defaults, see [`Self::set_verify_dkim_prefix_lookups`] and
    /// [`Self::set_verify_dkim_slow_lookups`] for changing them afterwards.
    pub fn set_verify_dkim_lookup_limits(
        &mut self,
        max: usize,
        max_per_network: usize,
        max_per_client: usize,
    ) {
        self.verify_dkim_lookups = Arc::new(
            LookupSlots::new(max).with_max_per_prefix(default_prefix_lookups(max, max_per_network)),
        );
        self.verify_dkim_network_lookups = Arc::new(KeyedPermits::new(max_per_network));
        self.verify_dkim_client_lookups = Arc::new(KeyedPermits::new(max_per_client));
    }

    /// Sets how many DKIM lookups the clients of an IPv6 /32 may have in flight at
    /// once, across all of their networks (by default a quarter of all of them, or
    /// as many as a network if that's more). Its holder has tens of thousands of /48s,
    /// so this keeps it from taking all of them. IPv4 networks aren't grouped further.
    /// It should be at least the limit of a network and lower than the global one.
    ///
    /// It's a share of the global slots: the lookups that wait for one hold none
    /// of it, and when one of the /32's frees up, its networks get their turns the
    /// same way as for the global ones.
    pub fn set_verify_dkim_prefix_lookups(&mut self, max_per_prefix: usize) {
        let slots = &self.verify_dkim_lookups;
        self.verify_dkim_lookups = Arc::new(
            LookupSlots::new(slots.slots())
                .with_max_slow(slots.max_slow())
                .with_max_per_prefix(max_per_prefix),
        );
    }

    /// Sets how many of the global DKIM lookup slots may be held by slow lookups
    /// (by default three quarters of them, rounded down): the ones that take longer
    /// than a quarter of the lookup time limit, and all of those of a network that
    /// had such a lookup in the last 12 lookup time limits. The others are kept for
    /// quick lookups, however many networks the slow ones come from. A lookup that
    /// gets slow when that many slots are held by slow ones already is given up.
    pub fn set_verify_dkim_slow_lookups(&mut self, max_slow: usize) {
        let slots = &self.verify_dkim_lookups;
        self.verify_dkim_lookups = Arc::new(
            LookupSlots::new(slots.slots())
                .with_max_slow(max_slow)
                .with_max_per_prefix(slots.max_per_prefix()),
        );
    }

    /// How long a single DKIM lookup may take, see `verify_dkim_lookup_timeout`
    pub(crate) fn dkim_lookup_timeout(&self) -> Duration {
        self.verify_dkim_lookup_timeout
            .unwrap_or_else(|| (self.verify_dkim_timeout / 6).min(DEFAULT_DKIM_LOOKUP_TIMEOUT))
    }

    /// Generates all required HELO/EHLO bodies in advance
    fn generate_ehlo(hostname: &str, max_message_size: usize) -> (Bytes, Bytes) {
        let mut response = EhloResponse::new(hostname);
        response.capabilities = EXT_ENHANCED_STATUS_CODES
            | EXT_8BIT_MIME
            | EXT_SMTP_UTF8
            | EXT_CHUNKING
            | EXT_SIZE
            | EXT_PIPELINING;
        response.size = max_message_size;

        // EHLO w/o STARTTLS
        let mut ehlo = Vec::new();
        response.write(&mut ehlo).ok();

        // EHLO with STARTTLS
        let mut ehlo_tls = Vec::new();
        response.capabilities |= EXT_START_TLS;
        response.write(&mut ehlo_tls).ok();

        (Bytes::from(ehlo), Bytes::from(ehlo_tls))
    }
}

/// SMTP session state
#[derive(Display)]
pub enum SessionState {
    /// Need to send greeting
    Greeting,
    /// Default - command/response
    Request(RequestReceiver),
    /// ASCII data reception
    Data(DataReceiver),
    /// Binary data reception
    Bdat(BdatReceiver),
    /// Too long request received - blackhole
    RequestTooLarge(DummyLineReceiver),
    /// Too large data received - blackhole
    DataTooLarge(DummyDataReceiver),
    /// Dummy
    None,
}

impl Default for SessionState {
    fn default() -> Self {
        Self::Request(RequestReceiver::default())
    }
}

/// SMTP dynamic session data
#[derive(Clone, Debug)]
pub struct SessionData {
    message_id: Uuid,
    last_error: Option<ProtocolError>,
    reverse_ip_verified: bool,
    ehlo_hostname: Option<FQDN>,
    mail_from: Option<EmailAddress>,
    rcpt_to: Vec<EmailAddress>,
    /// The addresses in `rcpt_to`, to tell whether one is there without a scan of
    /// the envelope, which an expansion can make big. Changed along with it.
    rcpt_to_set: AHashSet<EmailAddress>,
    message: Vec<u8>,
    /// Message size the sender declared with `MAIL FROM ... SIZE=` command, if any.
    /// Needed so that RCPT TO can refuse the transfer for a recipient that cannot
    /// take a message this large, before any of the body is even sent.
    declared_size: Option<usize>,
    /// Destination of the recipients of the transaction, if the resolver tells
    /// them apart: see `ResolvesRecipient::recipient_destination()`
    destination: Option<String>,
}

impl Default for SessionData {
    fn default() -> Self {
        Self {
            #[cfg(not(test))]
            message_id: Uuid::now_v7(),
            #[cfg(test)]
            message_id: Uuid::nil(),
            last_error: None,
            reverse_ip_verified: false,
            ehlo_hostname: None,
            mail_from: None,
            rcpt_to: vec![],
            rcpt_to_set: AHashSet::new(),
            message: vec![],
            declared_size: None,
            destination: None,
        }
    }
}

/// SMTP Session
pub struct Session<S: AsyncReadWrite> {
    id: Uuid,
    remote_ip: IpAddr,
    stream: S,
    state: SessionState,
    data: SessionData,
    counters: SessionCounters,
    /// Errors of the session that aren't the client's, see `report_temporary_error()`
    temporary_errors: usize,
    cfg: Arc<SessionConfig>,
    tls_info: Option<TlsInfo>,
    labels: [&'static str; 2],
    metrics: Metrics,
}

impl<S: AsyncReadWrite> Display for Session<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "SMTP/Session({}{})",
            self.remote_ip,
            if self.tls_info.is_some() { "/TLS" } else { "" }
        )?;

        if let Some(v) = &self.data.ehlo_hostname {
            write!(f, "({v})")?;
        }

        Ok(())
    }
}

impl<S: AsyncReadWrite> Session<S> {
    pub fn new(remote_ip: IpAddr, stream: S, cfg: Arc<SessionConfig>, metrics: Metrics) -> Self {
        let ip_family = if remote_ip.is_ipv4() { "v4" } else { "v6" };

        Self {
            #[cfg(not(test))]
            id: Uuid::now_v7(),
            #[cfg(test)]
            id: Uuid::nil(),
            remote_ip,
            stream,
            state: SessionState::Greeting,
            data: SessionData::default(),
            counters: SessionCounters::new(),
            temporary_errors: 0,
            cfg,
            tls_info: None,
            labels: [ip_family, ""],
            metrics,
        }
    }

    /// How long a single I/O operation with the client may take:
    /// the idle timeout, but never past the end of the session TTL.
    /// Applies to writes too, so a client that stops reading can't stall the session.
    fn io_timeout(&self) -> Duration {
        self.cfg.timeout.min(self.ttl_left())
    }

    /// Time left until the session TTL is over
    fn ttl_left(&self) -> Duration {
        self.cfg
            .max_session_duration
            .saturating_sub(self.counters.started.elapsed())
    }

    /// Closes the connection
    pub async fn shutdown(&mut self) -> SessionResult<()> {
        // Shutting down TLS writes close_notify, so it's bounded like any other write
        let timeout = self.io_timeout().min(Duration::from_secs(10));
        self.stream
            .shutdown()
            .timeout(timeout)
            .await
            .context("shutdown timed out")?
            .context("shutdown failed")?;

        Ok(())
    }

    /// Reports an error of the client, which counts towards `SessionConfig::max_errors`
    fn set_error(&mut self, error: ProtocolError) {
        self.counters.errors += 1;
        self.report_error(error, true);
    }

    /// Reports an error that isn't the client's, e.g. a temporary failure of a
    /// lookup, without counting it towards `SessionConfig::max_errors`: a session
    /// may have any number of them. Each is counted in the metrics, but only the
    /// first `max_errors` (at least one) of a session are notified, as many as the
    /// client's errors that end one: so a session can't queue up any number of
    /// notifications.
    fn report_temporary_error(&mut self, error: ProtocolError) {
        self.temporary_errors += 1;
        let notify = self.temporary_errors <= self.cfg.max_errors.max(1);
        self.report_error(error, notify);
    }

    /// Reports an error in the metrics, and to the notifications handler if `notify`
    fn report_error(&mut self, error: ProtocolError, notify: bool) {
        let error_lbl: &'static str = (&error).into();
        self.metrics
            .protocol_errors
            .with_label_values(&[self.labels[0], self.labels[1], error_lbl])
            .inc();

        self.data.last_error = Some(error.clone());

        if notify && let Some(v) = self.cfg.notifications_handler.clone() {
            let meta = self.meta();
            tokio::spawn(async move { v.notify_protocol_error(meta, error).await });
        }
    }

    fn notify_message(
        &self,
        msg: Arc<EmailMessage>,
        error: Option<MessageError>,
        latency: Duration,
    ) {
        self.metrics
            .message_size
            .with_label_values(&self.labels)
            .observe(msg.body.len() as f64);

        let error_lbl: &'static str = error.as_ref().map_or("", |x| x.into());
        self.metrics
            .messages
            .with_label_values(&[self.labels[0], self.labels[1], error_lbl])
            .inc();

        if let Some(v) = self.cfg.notifications_handler.clone() {
            let meta = self.meta();
            tokio::spawn(async move {
                v.notify_message(meta, msg, latency, error).await;
            });
        };
    }

    fn meta(&self) -> SessionMeta {
        SessionMeta {
            id: self.id,
            message_id: self.data.message_id,
            remote_ip: self.remote_ip,
            tls_info: self.tls_info.clone(),
            counters: self.counters.clone(),
            last_error: self.data.last_error.clone(),
            ehlo_hostname: self.data.ehlo_hostname.clone(),
            mail_from: self.data.mail_from.clone(),
            rcpt_to: self.data.rcpt_to.clone(),
            destination: self.data.destination.clone(),
        }
    }
}

/// Hand-made implementation of IntoStaticStr for an SMTP request
const fn request_str<T>(req: &Request<T>) -> &'static str {
    match req {
        Request::Bdat { .. } => "BDAT",
        Request::Data => "DATA",
        Request::Ehlo { .. } => "EHLO",
        Request::Helo { .. } => "HELO",
        Request::Help { .. } => "HELP",
        Request::Mail { .. } => "MAIL",
        Request::Rcpt { .. } => "RCPT",
        Request::Noop { .. } => "NOOP",
        Request::Quit => "QUIT",
        Request::Rset => "RSET",
        Request::StartTls => "STARTTLS",
        Request::Atrn { .. } => "ATRN",
        Request::Auth { .. } => "AUTH",
        Request::Burl { .. } => "BURL",
        Request::Etrn { .. } => "ETRN",
        Request::Expn { .. } => "EXPN",
        Request::Lhlo { .. } => "LHLO",
        Request::Vrfy { .. } => "VRFY",
    }
}

#[cfg(test)]
mod tests;
