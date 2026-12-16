use std::{borrow::Cow, fmt::Write as _, iter, pin::pin, str::FromStr};

use ahash::AHashSet;
use smtp_proto::{
    RCPT_NOTIFY_DELAY, RCPT_NOTIFY_FAILURE, RCPT_NOTIFY_NEVER, RCPT_NOTIFY_SUCCESS, RcptTo,
};
use tokio::time::timeout;
use tracing::{debug, info};

use crate::{
    network::AsyncReadWrite,
    smtp::{
        ProtocolError, RecipientPolicy, RecipientResolveError,
        address::EmailAddress,
        client_key,
        inbound::{MAX_REPLY_LEN, Session, SessionResult, network_key},
    },
    truncate,
};

impl<S: AsyncReadWrite> Session<S> {
    /// Handles RCPT TO command
    pub async fn handle_rcpt_to(&mut self, to: RcptTo<Cow<'_, str>>) -> SessionResult<()> {
        let Some(mail_from) = &self.data.mail_from else {
            self.set_error(ProtocolError::InvalidSequenceOfCommands(
                "RCPT TO before MAIL FROM".into(),
            ));
            return self
                .reply("503", "5.5.1", "MAIL FROM is required first.")
                .await;
        };

        // Check if DSN-related stuff was requested
        if (to.flags
            & (RCPT_NOTIFY_DELAY | RCPT_NOTIFY_NEVER | RCPT_NOTIFY_SUCCESS | RCPT_NOTIFY_FAILURE))
            != 0
            || to.orcpt.is_some()
        {
            return self.ext_unsupported("DSN").await;
        }

        let Ok(address) = EmailAddress::from_str(&to.address) else {
            info!("{self}: {}: incorrect address", to.address);
            self.set_error(ProtocolError::RecipientValidationFailed(format!(
                "Incorrect address: {}",
                to.address
            )));
            return self.reply("550", "5.1.2", "Incorrect address.").await;
        };

        if self.data.rcpt_to.contains(&address) {
            return self.reply("250", "2.1.5", "OK").await;
        }

        // A transaction carries the recipients of one destination only, so that
        // what each destination does with the message decides the reply for its
        // own recipients only. Those of the others are deferred: the sending MTA
        // sends them in a transaction of their own (RFC 5321 section 4.5.3.1.10).
        // Not an error of the client, and decided without any lookup if the
        // destination is known without one (else after the lookup, below).
        let destination = self.cfg.recipient_resolver.recipient_destination(&address);
        if let Some(new) = self.other_destination(destination.as_deref()) {
            return self.defer_recipient(&to.address, &new).await;
        }

        // A full envelope defers the recipient to another transaction, as above,
        // and isn't an error of the client either: a sender that pipelines sends
        // all of its recipients before it sees any reply, and the session must
        // get to DATA for those that were accepted. It isn't resolved first, so
        // the recipients past the limit cost no lookup: that defers an alias of
        // an accepted recipient, and one whose destination isn't known yet, too.
        // Logged at debug level only, as the deferral above: nothing bounds how
        // many of them a session gets but its deadline.
        if self.data.rcpt_to.len() >= self.cfg.max_recipients {
            debug!(
                "{self}: {}: too many recipients: {} >= {}",
                to.address,
                self.data.rcpt_to.len(),
                self.cfg.max_recipients
            );
            return self.reply("455", "4.5.3", "Too many recipients.").await;
        }

        match self.lookup_recipient(mail_from, &address).await {
            Ok((v, max_size)) => {
                debug!("{self}: {}: recipient resolved: {v}", to.address);

                // What goes into the envelope: a rewrite or an expansion has other
                // addresses than the one asked for. And the destination that the
                // lookup accepted the recipient for, if it names one.
                let (rcpts, accepted_for) = match v {
                    RecipientPolicy::Accept => (vec![address.clone()], None),
                    RecipientPolicy::AcceptFor(destination) => {
                        (vec![address.clone()], Some(destination))
                    }
                    RecipientPolicy::Rewrite(new_address) => (vec![new_address], None),
                    RecipientPolicy::Expand(additional_addresses) => (
                        iter::once(address.clone())
                            .chain(additional_addresses)
                            .collect(),
                        None,
                    ),
                };

                // Their destination may have become known (a new custom domain) or
                // changed while it was resolved: it's the one they're accepted for.
                // Unlike separate recipients, those of an expansion can't be sent
                // in separate transactions by the sender: they must have one.
                let Some(known) = self.destination_of(&rcpts) else {
                    info!("{self}: {}: expands to several destinations", to.address);
                    self.set_error(ProtocolError::RecipientValidationFailed(format!(
                        "{} expands to several destinations",
                        to.address
                    )));
                    return self
                        .reply("550", "5.5.3", "Recipient expands to several destinations.")
                        .await;
                };
                let destination = accepted_for.or(known).or(destination);
                if let Some(new) = self.other_destination(destination.as_deref()) {
                    return self.defer_recipient(&to.address, &new).await;
                }

                // If the sender told us how big the message is, and this
                // recipient's backend cannot take it, fail here rather
                // than after the whole body has been transferred. Other
                // recipients in the same transaction are unaffected.
                if let Some(declared) = self.data.declared_size
                    && let Some(limit) = max_size
                    && declared > limit
                {
                    info!(
                        "{self}: {}: declared size {declared} exceeds recipient limit {limit}",
                        to.address
                    );

                    self.set_error(ProtocolError::MessageTooBig(format!(
                        "{declared} > {limit} for {}",
                        to.address
                    )));

                    return self
                        .reply_with("552", "5.3.4", |buf| {
                            write!(buf, "Recipient accepts at most {limit} bytes.")
                        })
                        .await;
                }

                if self.data.destination.is_none() {
                    self.data.destination = destination;
                }

                // An address that is in the envelope already (an alias of one
                // accepted before, or one listed twice) gets the message once.
                // Checked against a set: an expansion can be big (a mailing list).
                let mut seen: AHashSet<&EmailAddress> = self.data.rcpt_to.iter().collect();
                let new = rcpts.iter().map(|x| seen.insert(x)).collect::<Vec<_>>();
                self.data.rcpt_to.extend(
                    rcpts
                        .into_iter()
                        .zip(new)
                        .filter_map(|(rcpt, new)| new.then_some(rcpt)),
                );
            }

            Err(e) => {
                let error = ProtocolError::RecipientValidationFailed(format!(
                    "Recipient resolution failed: {e:#}",
                ));

                // A temporary failure (no lookup slot in time, a timeout, a busy or
                // changed destination) isn't the client's error, and doesn't count
                // towards those that end the session: as for a full envelope, a
                // sender that pipelines must get to DATA for the accepted recipients.
                // So it's logged at debug level only, as a full envelope is: a
                // failure cached for the destination fails any number of them
                // without a lookup.
                if matches!(e, RecipientResolveError::Temporary(_)) {
                    debug!("{self}: {}: recipient resolution error: {e:#}", to.address);
                    self.report_temporary_error(error);
                } else {
                    info!("{self}: {}: recipient resolution error: {e:#}", to.address);
                    self.set_error(error);
                }

                return match e {
                    RecipientResolveError::UnknownDomain => {
                        self.reply("550", "5.1.1", "Unknown recipient domain.")
                            .await
                    }
                    RecipientResolveError::UnknownRecipient => {
                        self.reply("550", "5.1.2", "Mailbox does not exist.").await
                    }
                    // Truncate the errors so that they don't overflow the reply buffer
                    RecipientResolveError::Temporary(v) => {
                        self.reply_with("451", "4.4.3", |buf| {
                            write!(buf, "Temporary error: {}", truncate(&v, MAX_REPLY_LEN - 32))
                        })
                        .await
                    }
                    RecipientResolveError::Permanent(v) => {
                        self.reply_with("550", "5.1.3", |buf| {
                            write!(buf, "Permanent error: {}", truncate(&v, MAX_REPLY_LEN - 32))
                        })
                        .await
                    }
                };
            }
        }

        self.reply("250", "2.1.5", "OK").await
    }

    /// The destination of the addresses that go into the envelope for a recipient,
    /// if the resolver knows one, or `None` if they have several. Those that it
    /// names none for aren't known to have another: the delivery agent checks
    /// them against the transaction's, see `SessionMeta::destination`.
    fn destination_of(&self, rcpts: &[EmailAddress]) -> Option<Option<String>> {
        let mut destinations = rcpts
            .iter()
            .filter_map(|x| self.cfg.recipient_resolver.recipient_destination(x));

        let first = destinations.next();
        destinations
            .all(|x| Some(&x) == first.as_ref())
            .then_some(first)
    }

    /// The recipient's destination, if it's known and another than the
    /// transaction's
    fn other_destination(&self, destination: Option<&str>) -> Option<String> {
        match (self.data.destination.as_deref(), destination) {
            (Some(current), Some(new)) if current != new => Some(new.to_string()),
            _ => None,
        }
    }

    /// Defers a recipient of another destination than the transaction's: the
    /// sending MTA sends it in a transaction of its own (RFC 5321 section
    /// 4.5.3.1.10). Not an error of the client.
    async fn defer_recipient(&mut self, rcpt: &str, destination: &str) -> SessionResult<()> {
        debug!(
            "{self}: {rcpt}: deferred, destination {destination} is not the transaction's ({})",
            self.data.destination.as_deref().unwrap_or_default()
        );

        self.reply(
            "452",
            "4.5.3",
            "Too many destinations, send to this recipient in another transaction.",
        )
        .await
    }

    /// Resolves the recipient with a lookup slot of the client's own (see
    /// `client_key()`), one of its network's and a global one, of which the
    /// networks of its IPv6 /32 (see `prefix_key()`) hold their share at most.
    /// A lookup that waits for a global slot holds none of that share.
    ///
    /// The sender picks the recipients, and so the lookups that resolving them
    /// makes and how long they take. All of it, waiting for the slots included,
    /// has a deadline that respects the session TTL: past it the recipient gets a
    /// temporary error, and no lookup is made for it if it didn't get the slots.
    ///
    /// A lookup that holds its global slot for more than a quarter of the lookup
    /// timeout is a slow one, see `LookupSlots`: it goes on only if slow lookups
    /// may hold one more slot, so that some are always left for quick ones.
    ///
    /// If the sender declared the message's size, the lookup gets the largest that
    /// the recipient's destination takes too (see
    /// `ResolvesRecipient::recipient_max_message_size_for()`), as part of it.
    async fn lookup_recipient(
        &self,
        from: &EmailAddress,
        rcpt: &EmailAddress,
    ) -> Result<(RecipientPolicy, Option<usize>), RecipientResolveError> {
        let network = network_key(self.remote_ip);
        let client_slots = self
            .cfg
            .recipient_client_lookups
            .semaphore(client_key(self.remote_ip));
        let network_slots = self.cfg.recipient_network_lookups.semaphore(network);
        let lookup_timeout = self.cfg.recipient_lookup_timeout;
        let temporary = |v: &str| RecipientResolveError::Temporary(v.into());

        let mut resolving = false;
        let res = timeout(lookup_timeout.min(self.ttl_left()), async {
            let _client_slot = client_slots.acquire().await;
            let _network_slot = network_slots.acquire().await;
            let Some(mut slot) = self.cfg.recipient_lookups.acquire(network).await else {
                return Err(temporary(NO_LOOKUP_SLOT));
            };

            resolving = true;
            let resolver = &self.cfg.recipient_resolver;
            let mut lookup = pin!(async {
                let policy = resolver.resolve_recipient(from, rcpt).await?;
                if self.data.declared_size.is_none() {
                    return Ok((policy, None));
                }

                // The limit of the destination that it's accepted for, if named
                let destination = match &policy {
                    RecipientPolicy::AcceptFor(v) => Some(v.as_str()),
                    _ => None,
                };
                let max_size = resolver
                    .recipient_max_message_size_for(rcpt, destination)
                    .await;
                Ok((policy, max_size))
            });

            // A slow one goes on only if slow ones may hold one more slot. Its
            // network is a slow one for a while: it comes after the others.
            match timeout(lookup_timeout / 4, &mut lookup).await {
                Ok(v) => v,
                Err(_) if slot.stalled(lookup_timeout.saturating_mul(12)) => lookup.await,
                Err(_) => Err(temporary(
                    "too many slow recipient lookups in progress, try again later",
                )),
            }
        })
        .await;

        res.unwrap_or_else(|_| {
            Err(temporary(if resolving {
                "recipient lookup timed out, try again later"
            } else {
                NO_LOOKUP_SLOT
            }))
        })
    }
}

/// Error of a recipient that got no lookup slot
const NO_LOOKUP_SLOT: &str = "too many recipient lookups in progress, try again later";

#[cfg(test)]
mod test {
    use std::{
        net::IpAddr,
        sync::{
            Arc, Mutex,
            atomic::{AtomicUsize, Ordering},
        },
        time::Duration,
    };

    use async_trait::async_trait;
    use smtp_proto::{RCPT_CONNEG, RCPT_RRVS_REJECT};

    use crate::{
        email,
        smtp::{
            ResolvesRecipient,
            inbound::{
                DEFAULT_RECIPIENT_LOOKUP_TIMEOUT, SessionConfig,
                mail_from::test::{
                    Capture, mail_from, new_session, session_with_ehlo, session_with_ehlo_ip,
                    test_config,
                },
            },
        },
    };

    use super::*;

    /// What the stub resolver should answer with
    #[derive(Debug, Clone)]
    enum Outcome {
        Accept,
        Rewrite(EmailAddress),
        Expand(Vec<EmailAddress>),
        UnknownDomain,
        UnknownRecipient,
        Temporary(String),
        Permanent(String),
    }

    #[derive(Debug)]
    struct StubRecipientResolver {
        outcome: Outcome,
        seen: Mutex<Vec<String>>,
        calls: AtomicUsize,
    }

    impl StubRecipientResolver {
        fn new(outcome: Outcome) -> Arc<Self> {
            Arc::new(Self {
                outcome,
                seen: Mutex::new(vec![]),
                calls: AtomicUsize::new(0),
            })
        }

        fn calls(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }

        fn seen(&self) -> Vec<String> {
            self.seen.lock().unwrap().clone()
        }
    }

    #[async_trait]
    impl ResolvesRecipient for StubRecipientResolver {
        async fn resolve_recipient(
            &self,
            from: &EmailAddress,
            rcpt: &EmailAddress,
        ) -> Result<RecipientPolicy, RecipientResolveError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.seen.lock().unwrap().push(format!("{from} -> {rcpt}"));

            match &self.outcome {
                Outcome::Accept => Ok(RecipientPolicy::Accept),
                Outcome::Rewrite(v) => Ok(RecipientPolicy::Rewrite(v.clone())),
                Outcome::Expand(v) => Ok(RecipientPolicy::Expand(v.clone())),
                Outcome::UnknownDomain => Err(RecipientResolveError::UnknownDomain),
                Outcome::UnknownRecipient => Err(RecipientResolveError::UnknownRecipient),
                Outcome::Temporary(v) => Err(RecipientResolveError::Temporary(v.clone())),
                Outcome::Permanent(v) => Err(RecipientResolveError::Permanent(v.clone())),
            }
        }
    }

    /// Bare `RCPT TO:<address>` without any ESMTP parameters
    fn rcpt_to(address: &str) -> RcptTo<Cow<'_, str>> {
        RcptTo {
            address: Cow::Borrowed(address),
            ..Default::default()
        }
    }

    /// Session that already accepted `MAIL FROM:<sender@example.com>`
    async fn session_ready(
        outcome: Outcome,
        max_recipients: usize,
    ) -> (Session<Capture>, Capture, Arc<StubRecipientResolver>) {
        let resolver = StubRecipientResolver::new(outcome);

        let mut cfg = test_config();
        cfg.max_recipients = max_recipients;
        cfg.recipient_resolver = resolver.clone();

        let (mut session, out) = session_with_ehlo(cfg);
        session
            .handle_mail_from(mail_from("sender@example.com"))
            .await
            .unwrap();
        assert_eq!(out.take(), "250 2.1.0 OK\r\n");

        (session, out, resolver)
    }

    #[tokio::test]
    async fn test_rcpt_to_before_mail_from() {
        let (mut session, out) = session_with_ehlo(test_config());
        session
            .handle_rcpt_to(rcpt_to("a@example.com"))
            .await
            .unwrap();

        assert_eq!(out.take(), "503 5.5.1 MAIL FROM is required first.\r\n");
        assert!(session.data.rcpt_to.is_empty());
        assert_eq!(session.counters.errors, 1);
        assert!(matches!(
            session.data.last_error,
            Some(ProtocolError::InvalidSequenceOfCommands(ref v)) if v == "RCPT TO before MAIL FROM"
        ));
    }

    /// Even before EHLO the missing MAIL FROM is what's reported
    #[tokio::test]
    async fn test_rcpt_to_before_ehlo() {
        let (mut session, out) = new_session(test_config());
        session
            .handle_rcpt_to(rcpt_to("a@example.com"))
            .await
            .unwrap();

        assert_eq!(out.take(), "503 5.5.1 MAIL FROM is required first.\r\n");
    }

    #[tokio::test]
    async fn test_rcpt_to_dsn_unsupported() {
        for flags in [
            RCPT_NOTIFY_SUCCESS,
            RCPT_NOTIFY_FAILURE,
            RCPT_NOTIFY_DELAY,
            RCPT_NOTIFY_NEVER,
            RCPT_NOTIFY_SUCCESS | RCPT_NOTIFY_DELAY,
        ] {
            let (mut session, out, resolver) = session_ready(Outcome::Accept, 5).await;
            let mut to = rcpt_to("a@example.com");
            to.flags = flags;

            session.handle_rcpt_to(to).await.unwrap();
            assert_eq!(
                out.take(),
                "501 5.5.4 DSN extension is not supported.\r\n",
                "flags={flags}"
            );
            assert!(session.data.rcpt_to.is_empty());
            assert_eq!(resolver.calls(), 0);
        }

        // ORCPT belongs to DSN as well
        let (mut session, out, resolver) = session_ready(Outcome::Accept, 5).await;
        let mut to = rcpt_to("a@example.com");
        to.orcpt = Some(Cow::Borrowed("a@example.com"));
        session.handle_rcpt_to(to).await.unwrap();
        assert_eq!(out.take(), "501 5.5.4 DSN extension is not supported.\r\n");
        assert_eq!(resolver.calls(), 0);
    }

    /// RRVS/CONNEG flags sit outside the rejected DSN mask & must not trip it
    #[tokio::test]
    async fn test_rcpt_to_non_dsn_flags_are_ignored() {
        let (mut session, out, _) = session_ready(Outcome::Accept, 5).await;
        let mut to = rcpt_to("a@example.com");
        to.flags = RCPT_RRVS_REJECT | RCPT_CONNEG;
        to.rrvs = 1_577_836_800;

        session.handle_rcpt_to(to).await.unwrap();
        assert_eq!(out.take(), "250 2.1.5 OK\r\n");
        assert_eq!(session.data.rcpt_to.len(), 1);
    }

    #[tokio::test]
    async fn test_rcpt_to_invalid_address() {
        for address in ["", "nodomain", "a@", "a@b c", "a@foo..bar"] {
            let (mut session, out, resolver) = session_ready(Outcome::Accept, 5).await;
            session.handle_rcpt_to(rcpt_to(address)).await.unwrap();

            assert_eq!(
                out.take(),
                "550 5.1.2 Incorrect address.\r\n",
                "address={address:?}"
            );
            assert!(session.data.rcpt_to.is_empty());
            assert_eq!(resolver.calls(), 0);
            assert!(matches!(
                session.data.last_error,
                Some(ProtocolError::RecipientValidationFailed(ref v))
                    if v == &format!("Incorrect address: {address}")
            ));
        }
    }

    #[tokio::test]
    async fn test_rcpt_to_passes_the_sender_to_the_resolver() {
        let (mut session, out, resolver) = session_ready(Outcome::Accept, 5).await;
        session
            .handle_rcpt_to(rcpt_to("a@example.com"))
            .await
            .unwrap();

        assert_eq!(out.take(), "250 2.1.5 OK\r\n");
        assert_eq!(resolver.seen(), ["sender@example.com -> a@example.com"]);
        assert_eq!(
            session
                .data
                .rcpt_to
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            ["a@example.com"]
        );
    }

    #[tokio::test]
    async fn test_rcpt_to_deduplicates() {
        let (mut session, out, resolver) = session_ready(Outcome::Accept, 5).await;

        session
            .handle_rcpt_to(rcpt_to("a@example.com"))
            .await
            .unwrap();
        assert_eq!(out.take(), "250 2.1.5 OK\r\n");

        // The domain is compared case-insensitively, so this is the same recipient
        session
            .handle_rcpt_to(rcpt_to("a@EXAMPLE.COM"))
            .await
            .unwrap();
        assert_eq!(out.take(), "250 2.1.5 OK\r\n");
        assert_eq!(session.data.rcpt_to.len(), 1);
        assert_eq!(resolver.calls(), 1);

        // ...but the local part is case-sensitive, so this one is new
        session
            .handle_rcpt_to(rcpt_to("A@example.com"))
            .await
            .unwrap();
        assert_eq!(out.take(), "250 2.1.5 OK\r\n");
        assert_eq!(session.data.rcpt_to.len(), 2);
        assert_eq!(resolver.calls(), 2);
    }

    #[tokio::test]
    async fn test_rcpt_to_max_recipients() {
        let (mut session, out, resolver) = session_ready(Outcome::Accept, 2).await;

        for address in ["a@example.com", "b@example.com"] {
            session.handle_rcpt_to(rcpt_to(address)).await.unwrap();
            assert_eq!(out.take(), "250 2.1.5 OK\r\n");
        }

        session
            .handle_rcpt_to(rcpt_to("c@example.com"))
            .await
            .unwrap();
        assert_eq!(out.take(), "455 4.5.3 Too many recipients.\r\n");
        assert_eq!(session.data.rcpt_to.len(), 2);
        // The rejected recipient never reaches the resolver, and it isn't an
        // error of the client
        assert_eq!(resolver.calls(), 2);
        assert_eq!(session.counters.errors, 0);
        assert!(session.data.last_error.is_none());

        // An already-accepted recipient is still fine at the limit,
        // because the duplicate check runs before the limit check
        session
            .handle_rcpt_to(rcpt_to("a@example.com"))
            .await
            .unwrap();
        assert_eq!(out.take(), "250 2.1.5 OK\r\n");
        assert_eq!(session.data.rcpt_to.len(), 2);
    }

    #[tokio::test]
    async fn test_rcpt_to_max_recipients_zero_rejects_everything() {
        let (mut session, out, resolver) = session_ready(Outcome::Accept, 0).await;
        session
            .handle_rcpt_to(rcpt_to("a@example.com"))
            .await
            .unwrap();

        assert_eq!(out.take(), "455 4.5.3 Too many recipients.\r\n");
        assert!(session.data.rcpt_to.is_empty());
        assert_eq!(resolver.calls(), 0);
    }

    #[tokio::test]
    async fn test_rcpt_to_resolver_errors() {
        for (outcome, expected) in [
            (
                Outcome::UnknownDomain,
                "550 5.1.1 Unknown recipient domain.\r\n",
            ),
            (
                Outcome::UnknownRecipient,
                "550 5.1.2 Mailbox does not exist.\r\n",
            ),
            (
                Outcome::Temporary("backend is busy".into()),
                "451 4.4.3 Temporary error: backend is busy\r\n",
            ),
            (
                Outcome::Permanent("mailbox is closed".into()),
                "550 5.1.3 Permanent error: mailbox is closed\r\n",
            ),
        ] {
            let (mut session, out, _) = session_ready(outcome.clone(), 5).await;
            session
                .handle_rcpt_to(rcpt_to("a@example.com"))
                .await
                .unwrap();

            assert_eq!(out.take(), expected, "outcome={outcome:?}");
            assert!(session.data.rcpt_to.is_empty());
            assert!(matches!(
                session.data.last_error,
                Some(ProtocolError::RecipientValidationFailed(_))
            ));
            // Only a temporary failure isn't an error of the client
            let temporary = matches!(outcome, Outcome::Temporary(_));
            assert_eq!(
                session.counters.errors,
                usize::from(!temporary),
                "{outcome:?}"
            );
        }
    }

    /// Resolver-supplied text is truncated so that it can't overflow the reply buffer
    #[tokio::test]
    async fn test_rcpt_to_resolver_error_is_truncated() {
        let (mut session, out, _) = session_ready(Outcome::Temporary("x".repeat(1000)), 5).await;
        session
            .handle_rcpt_to(rcpt_to("a@example.com"))
            .await
            .unwrap();

        let reply = out.take();
        assert!(
            reply.len() <= MAX_REPLY_LEN,
            "reply is {} bytes",
            reply.len()
        );
        assert!(reply.ends_with("\r\n"));
        assert_eq!(
            reply,
            format!(
                "451 4.4.3 Temporary error: {}\r\n",
                "x".repeat(MAX_REPLY_LEN - 32)
            )
        );
    }

    /// Truncation happens on a char boundary, not a byte one
    #[tokio::test]
    async fn test_rcpt_to_resolver_error_truncated_on_char_boundary() {
        let (mut session, out, _) = session_ready(Outcome::Permanent("€".repeat(500)), 5).await;
        session
            .handle_rcpt_to(rcpt_to("a@example.com"))
            .await
            .unwrap();

        // 224 bytes hold 74 whole 3-byte chars, the 75th would be cut in half
        assert_eq!(
            out.take(),
            format!("550 5.1.3 Permanent error: {}\r\n", "€".repeat(74))
        );
    }

    #[tokio::test]
    async fn test_rcpt_to_rewrite_replaces_the_recipient() {
        let (mut session, out, _) =
            session_ready(Outcome::Rewrite("new@example.com".try_into().unwrap()), 5).await;
        session
            .handle_rcpt_to(rcpt_to("old@example.com"))
            .await
            .unwrap();

        assert_eq!(out.take(), "250 2.1.5 OK\r\n");
        assert_eq!(
            session
                .data
                .rcpt_to
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            ["new@example.com"]
        );
    }

    /// `Expand` keeps the original recipient and appends the extra ones,
    /// which can push the list past `max_recipients`
    #[tokio::test]
    async fn test_rcpt_to_expand_can_exceed_max_recipients() {
        let (mut session, out, _) = session_ready(
            Outcome::Expand(vec![
                "b@example.com".try_into().unwrap(),
                "c@example.com".try_into().unwrap(),
            ]),
            1,
        )
        .await;
        session
            .handle_rcpt_to(rcpt_to("list@example.com"))
            .await
            .unwrap();

        assert_eq!(out.take(), "250 2.1.5 OK\r\n");
        assert_eq!(
            session
                .data
                .rcpt_to
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            ["list@example.com", "b@example.com", "c@example.com"]
        );
    }

    /// Parses a raw command line into the `RcptTo` the handler receives
    fn parse_rcpt(line: &str) -> RcptTo<Cow<'_, str>> {
        let mut iter = line.as_bytes().iter();
        match smtp_proto::Request::parse(&mut iter) {
            Ok(smtp_proto::Request::Rcpt { to }) => to,
            _ => panic!("{line:?} must parse as RCPT TO"),
        }
    }

    fn recipients(session: &Session<Capture>) -> Vec<String> {
        session
            .data
            .rcpt_to
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    /// The null forward path is not a thing - `RCPT TO:<>` parses into an empty
    /// address and is refused
    #[tokio::test]
    async fn test_rcpt_to_null_forward_path_is_rejected() {
        let to = parse_rcpt("RCPT TO:<>\r\n");
        assert_eq!(to.address, "");

        let (mut session, out, resolver) = session_ready(Outcome::Accept, 5).await;
        session.handle_rcpt_to(to).await.unwrap();

        assert_eq!(out.take(), "550 5.1.2 Incorrect address.\r\n");
        assert!(session.data.rcpt_to.is_empty());
        assert_eq!(resolver.calls(), 0);
    }

    /// Control characters, non-ASCII mailboxes & RFC 5321 address literals are all
    /// refused, a bare IP as the domain is not
    #[tokio::test]
    async fn test_rcpt_to_address_edge_cases() {
        for (address, expected) in [
            ("a\rb@example.com", "550 5.1.2 Incorrect address.\r\n"),
            ("a\nb@example.com", "550 5.1.2 Incorrect address.\r\n"),
            ("üser@example.com", "550 5.1.2 Incorrect address.\r\n"),
            ("a@[1.2.3.4]", "550 5.1.2 Incorrect address.\r\n"),
            ("a@example.com..", "550 5.1.2 Incorrect address.\r\n"),
            ("a@1.2.3.4", "250 2.1.5 OK\r\n"),
            // Single-label domains are fine for a recipient, unlike for a sender
            ("a@localhost", "250 2.1.5 OK\r\n"),
            // The rightmost @ is the separator
            ("a@b@example.com", "250 2.1.5 OK\r\n"),
        ] {
            let (mut session, out, _) = session_ready(Outcome::Accept, 5).await;
            session.handle_rcpt_to(rcpt_to(address)).await.unwrap();
            assert_eq!(out.take(), expected, "address={address:?}");
        }
    }

    /// There's no length cap on the recipient, and a huge one must not overflow
    /// the fixed-size reply buffer
    #[tokio::test]
    async fn test_rcpt_to_oversized_address_is_accepted() {
        let address = format!("{}@{}com", "l".repeat(1000), "xxxxxxxxx.".repeat(26));
        assert!(address.len() > MAX_REPLY_LEN);

        let (mut session, out, resolver) = session_ready(Outcome::Accept, 5).await;
        session.handle_rcpt_to(rcpt_to(&address)).await.unwrap();

        assert_eq!(out.take(), "250 2.1.5 OK\r\n");
        assert_eq!(resolver.calls(), 1);
        assert_eq!(session.data.rcpt_to.len(), 1);
    }

    /// The DSN check runs before the address is even parsed
    #[tokio::test]
    async fn test_rcpt_to_dsn_check_precedes_address_validation() {
        let (mut session, out, resolver) = session_ready(Outcome::Accept, 5).await;
        let mut to = rcpt_to("this-is-not-an-address");
        to.flags = RCPT_NOTIFY_NEVER;

        session.handle_rcpt_to(to).await.unwrap();
        assert_eq!(out.take(), "501 5.5.4 DSN extension is not supported.\r\n");
        assert_eq!(resolver.calls(), 0);
        // Unsupported extensions aren't counted as protocol errors
        assert_eq!(session.counters.errors, 0);
    }

    /// ...and the missing MAIL FROM beats even that
    #[tokio::test]
    async fn test_rcpt_to_sequence_check_precedes_dsn() {
        let (mut session, out) = session_with_ehlo(test_config());
        let mut to = rcpt_to("a@example.com");
        to.flags = RCPT_NOTIFY_SUCCESS;

        session.handle_rcpt_to(to).await.unwrap();
        assert_eq!(out.take(), "503 5.5.1 MAIL FROM is required first.\r\n");
    }

    /// The DSN parameters as they actually arrive off the wire
    #[tokio::test]
    async fn test_rcpt_to_dsn_parameters_from_the_wire() {
        for line in [
            "RCPT TO:<a@example.com> NOTIFY=SUCCESS,FAILURE\r\n",
            "RCPT TO:<a@example.com> NOTIFY=NEVER\r\n",
            "RCPT TO:<a@example.com> ORCPT=rfc822;b@example.com\r\n",
        ] {
            let (mut session, out, resolver) = session_ready(Outcome::Accept, 5).await;
            session.handle_rcpt_to(parse_rcpt(line)).await.unwrap();

            assert_eq!(
                out.take(),
                "501 5.5.4 DSN extension is not supported.\r\n",
                "line={line:?}"
            );
            assert_eq!(resolver.calls(), 0);
        }

        // Unknown parameters don't even parse, so the handler never sees them
        let mut iter = "RCPT TO:<a@example.com> FOO=BAR\r\n".as_bytes().iter();
        assert!(smtp_proto::Request::parse(&mut iter).is_err());

        // A plain RCPT TO goes through
        let (mut session, out, _) = session_ready(Outcome::Accept, 5).await;
        session
            .handle_rcpt_to(parse_rcpt("RCPT TO:<a@example.com>\r\n"))
            .await
            .unwrap();
        assert_eq!(out.take(), "250 2.1.5 OK\r\n");
    }

    /// The address that a `Rewrite` puts into the envelope is checked for
    /// duplicates after the resolution: two aliases resolving to one mailbox
    /// yield one entry, so the mailbox gets one copy.
    #[tokio::test]
    async fn test_rcpt_to_rewrite_is_added_once() {
        let (mut session, out, resolver) =
            session_ready(Outcome::Rewrite("new@example.com".try_into().unwrap()), 5).await;

        for address in ["a@example.com", "b@example.com"] {
            session.handle_rcpt_to(rcpt_to(address)).await.unwrap();
            assert_eq!(out.take(), "250 2.1.5 OK\r\n");
        }

        assert_eq!(resolver.calls(), 2);
        assert_eq!(recipients(&session), ["new@example.com"]);

        // The dedup check looks at the *rewritten* list, so repeating the original
        // address still reaches the resolver
        session
            .handle_rcpt_to(rcpt_to("a@example.com"))
            .await
            .unwrap();
        assert_eq!(out.take(), "250 2.1.5 OK\r\n");
        assert_eq!(resolver.calls(), 3);
        assert_eq!(session.data.rcpt_to.len(), 1);
    }

    /// An empty expansion list leaves just the original recipient
    #[tokio::test]
    async fn test_rcpt_to_expand_with_an_empty_list() {
        let (mut session, out, _) = session_ready(Outcome::Expand(vec![]), 5).await;
        session
            .handle_rcpt_to(rcpt_to("list@example.com"))
            .await
            .unwrap();

        assert_eq!(out.take(), "250 2.1.5 OK\r\n");
        assert_eq!(recipients(&session), ["list@example.com"]);
    }

    /// Expanded addresses count towards the limit for every *later* recipient
    #[tokio::test]
    async fn test_rcpt_to_expanded_addresses_count_towards_the_limit() {
        let (mut session, out, resolver) = session_ready(
            Outcome::Expand(vec![
                "b@example.com".try_into().unwrap(),
                "c@example.com".try_into().unwrap(),
            ]),
            3,
        )
        .await;

        session
            .handle_rcpt_to(rcpt_to("list@example.com"))
            .await
            .unwrap();
        assert_eq!(out.take(), "250 2.1.5 OK\r\n");
        assert_eq!(session.data.rcpt_to.len(), 3);

        session
            .handle_rcpt_to(rcpt_to("d@example.com"))
            .await
            .unwrap();
        assert_eq!(out.take(), "455 4.5.3 Too many recipients.\r\n");
        assert_eq!(resolver.calls(), 1);
        assert_eq!(session.counters.errors, 0);

        // An address that the expansion already added is a duplicate, so it's
        // accepted even though the list is full
        session
            .handle_rcpt_to(rcpt_to("c@example.com"))
            .await
            .unwrap();
        assert_eq!(out.take(), "250 2.1.5 OK\r\n");
        assert_eq!(session.data.rcpt_to.len(), 3);
        assert_eq!(resolver.calls(), 1);
    }

    /// An expansion's addresses go into the envelope in their order, once each:
    /// those listed twice, and those that are in the envelope already, aren't
    /// added again
    #[tokio::test]
    async fn test_rcpt_to_expansion_is_added_once_in_order() {
        let (mut session, out, _) = session_ready(
            Outcome::Expand(vec![
                email!("b@example.com"),
                email!("a@example.com"),
                email!("c@example.com"),
                email!("b@example.com"),
            ]),
            10,
        )
        .await;

        for address in ["a@example.com", "list@example.com"] {
            session.handle_rcpt_to(rcpt_to(address)).await.unwrap();
            assert_eq!(out.take(), "250 2.1.5 OK\r\n");
        }

        assert_eq!(
            recipients(&session),
            [
                "a@example.com",
                "b@example.com",
                "c@example.com",
                "list@example.com"
            ]
        );
    }

    /// Recipients past a full envelope are deferred without a lookup, also an
    /// alias of an accepted one and one whose destination isn't known: none of
    /// them is an error of the client, so they don't end the session
    #[tokio::test]
    async fn test_rcpt_to_full_envelope_is_not_an_error() {
        let mut cfg = test_config();
        cfg.max_recipients = 1;
        cfg.max_errors = 2;
        cfg.recipient_resolver = Arc::new(AliasResolver);
        let (mut session, out) = session_with_ehlo(cfg);
        ready(&mut session, &out).await;

        session
            .handle_rcpt_to(rcpt_to("x@two.example"))
            .await
            .unwrap();
        assert_eq!(out.take(), "250 2.1.5 OK\r\n");

        for rcpt in ["alias@one.example", "y@two.example", "alias@one.example"] {
            session.handle_rcpt_to(rcpt_to(rcpt)).await.unwrap();
            assert_eq!(out.take(), "455 4.5.3 Too many recipients.\r\n", "{rcpt}");
        }

        assert_eq!(session.data.rcpt_to, vec![email!("x@two.example")]);
        assert_eq!(session.counters.errors, 0);
    }

    /// `MAX_REPLY_LEN - 32` bytes of resolver text still fit verbatim
    #[tokio::test]
    async fn test_rcpt_to_resolver_error_truncation_boundary() {
        let limit = MAX_REPLY_LEN - 32;

        for (len, expected_len) in [(limit - 1, limit - 1), (limit, limit), (limit + 1, limit)] {
            let (mut session, out, _) = session_ready(Outcome::Temporary("x".repeat(len)), 5).await;
            session
                .handle_rcpt_to(rcpt_to("a@example.com"))
                .await
                .unwrap();

            let reply = out.take();
            assert_eq!(
                reply,
                format!(
                    "451 4.4.3 Temporary error: {}\r\n",
                    "x".repeat(expected_len)
                ),
                "len={len}"
            );
            assert!(reply.len() <= MAX_REPLY_LEN, "len={len}");
        }
    }

    /// The resolver's message can relay remote text (e.g. a canister's reply), so
    /// it must never be able to end the reply line early & forge another reply:
    /// CR, LF and any other control character become a space.
    #[tokio::test]
    async fn test_rcpt_to_resolver_error_text_cannot_inject_replies() {
        let evil = "boom\r\n250 hacked\n250\rok\0\x1b[0m\u{85}";

        for (outcome, prefix) in [
            (
                Outcome::Permanent(evil.into()),
                "550 5.1.3 Permanent error: ",
            ),
            (
                Outcome::Temporary(evil.into()),
                "451 4.4.3 Temporary error: ",
            ),
        ] {
            let (mut session, out, _) = session_ready(outcome, 5).await;
            session
                .handle_rcpt_to(rcpt_to("a@example.com"))
                .await
                .unwrap();

            let reply = out.take();
            assert_eq!(reply, format!("{prefix}boom  250 hacked 250 ok  [0m \r\n"));
            // Exactly one line, no control characters except the final CRLF
            assert_eq!(reply.matches('\n').count(), 1, "{reply:?}");
            assert_eq!(reply.matches('\r').count(), 1, "{reply:?}");
            assert!(
                !reply.trim_end_matches("\r\n").chars().any(char::is_control),
                "{reply:?}"
            );
        }
    }

    /// The recipient list survives a rejected recipient untouched
    #[tokio::test]
    async fn test_rcpt_to_rejection_does_not_disturb_the_list() {
        let (mut session, out, _) = session_ready(Outcome::Accept, 5).await;
        session
            .handle_rcpt_to(rcpt_to("a@example.com"))
            .await
            .unwrap();
        assert_eq!(out.take(), "250 2.1.5 OK\r\n");

        // Swap the resolver for a rejecting one & try another recipient
        let mut cfg = test_config();
        cfg.max_recipients = 5;
        cfg.recipient_resolver = StubRecipientResolver::new(Outcome::UnknownRecipient);
        session.cfg = Arc::new(cfg);

        session
            .handle_rcpt_to(rcpt_to("b@example.com"))
            .await
            .unwrap();
        assert_eq!(out.take(), "550 5.1.2 Mailbox does not exist.\r\n");
        assert_eq!(recipients(&session), ["a@example.com"]);
    }

    /// Resolver that accepts everyone but caps how much each recipient can take.
    /// It overrides only `recipient_max_message_size()`, as resolvers written
    /// before `recipient_max_message_size_for()` do: its limits apply all the same.
    #[derive(Debug)]
    struct SizeLimitedResolver {
        limits: Vec<(String, Option<usize>)>,
        size_calls: AtomicUsize,
    }

    impl SizeLimitedResolver {
        fn new(limits: &[(&str, Option<usize>)]) -> Arc<Self> {
            Arc::new(Self {
                limits: limits.iter().map(|(a, l)| ((*a).to_string(), *l)).collect(),
                size_calls: AtomicUsize::new(0),
            })
        }
    }

    #[async_trait]
    impl ResolvesRecipient for SizeLimitedResolver {
        async fn resolve_recipient(
            &self,
            _from: &EmailAddress,
            _rcpt: &EmailAddress,
        ) -> Result<RecipientPolicy, RecipientResolveError> {
            Ok(RecipientPolicy::Accept)
        }

        async fn recipient_max_message_size(&self, rcpt: &EmailAddress) -> Option<usize> {
            self.size_calls.fetch_add(1, Ordering::SeqCst);
            self.limits
                .iter()
                .find(|(a, _)| *a == rcpt.to_string())
                .and_then(|(_, l)| *l)
        }
    }

    async fn session_with_declared_size(
        resolver: Arc<dyn ResolvesRecipient>,
        size: usize,
    ) -> (Session<Capture>, Capture) {
        let mut cfg = test_config();
        cfg.max_recipients = 10;
        cfg.recipient_resolver = resolver;

        let (mut session, out) = session_with_ehlo(cfg);

        let mut from = mail_from("sender@example.com");
        from.size = size;
        session.handle_mail_from(from).await.unwrap();
        assert_eq!(out.take(), "250 2.1.0 OK\r\n");

        (session, out)
    }

    /// A recipient whose backend cannot take the declared size is refused with
    /// 552 - and only that recipient. The rest of the transaction proceeds, which
    /// is exactly what RFC 1870 provides a per-recipient 552 for.
    #[tokio::test]
    async fn test_rcpt_to_per_recipient_size_limit() {
        let resolver = SizeLimitedResolver::new(&[
            ("small@example.com", Some(100)),
            ("big@example.com", Some(500)),
            ("unknown@example.com", None),
        ]);
        let (mut session, out) = session_with_declared_size(resolver.clone(), 300).await;

        // Too big for this one
        session
            .handle_rcpt_to(rcpt_to("small@example.com"))
            .await
            .unwrap();
        assert_eq!(
            out.take(),
            "552 5.3.4 Recipient accepts at most 100 bytes.\r\n"
        );
        assert!(session.data.rcpt_to.is_empty());
        assert!(matches!(
            session.data.last_error,
            Some(ProtocolError::MessageTooBig(_))
        ));

        // Fine for this one
        session
            .handle_rcpt_to(rcpt_to("big@example.com"))
            .await
            .unwrap();
        assert_eq!(out.take(), "250 2.1.5 OK\r\n");

        // Unknown limit means nothing is enforced
        session
            .handle_rcpt_to(rcpt_to("unknown@example.com"))
            .await
            .unwrap();
        assert_eq!(out.take(), "250 2.1.5 OK\r\n");

        assert_eq!(
            session
                .data
                .rcpt_to
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            vec!["big@example.com", "unknown@example.com"]
        );
    }

    /// Without a declared SIZE there is nothing to compare against, so the hook
    /// must not even be consulted.
    #[tokio::test]
    async fn test_rcpt_to_size_limit_not_checked_without_declared_size() {
        let resolver = SizeLimitedResolver::new(&[("small@example.com", Some(1))]);
        let (mut session, out) = session_with_declared_size(resolver.clone(), 0).await;

        session
            .handle_rcpt_to(rcpt_to("small@example.com"))
            .await
            .unwrap();

        assert_eq!(out.take(), "250 2.1.5 OK\r\n");
        assert_eq!(resolver.size_calls.load(Ordering::SeqCst), 0);
        assert_eq!(session.data.rcpt_to.len(), 1);
    }

    /// Exactly at the limit is accepted.
    #[tokio::test]
    async fn test_rcpt_to_size_limit_boundary() {
        let resolver = SizeLimitedResolver::new(&[("a@example.com", Some(200))]);
        let (mut session, out) = session_with_declared_size(resolver.clone(), 200).await;

        session
            .handle_rcpt_to(rcpt_to("a@example.com"))
            .await
            .unwrap();
        assert_eq!(out.take(), "250 2.1.5 OK\r\n");

        let (mut session, out) = session_with_declared_size(resolver, 201).await;
        session
            .handle_rcpt_to(rcpt_to("a@example.com"))
            .await
            .unwrap();
        assert_eq!(
            out.take(),
            "552 5.3.4 Recipient accepts at most 200 bytes.\r\n"
        );
    }

    /// Accepts every recipient for destination `a`, although `recipient_destination()`
    /// names `b` by then (as a cache would whose entry was looked up again meanwhile).
    /// The largest message that `a` takes is 1000 bytes, that `b` or an unnamed one
    /// takes 100. With `hang`, the size limit is never answered.
    #[derive(Debug, Default)]
    struct MovedResolver {
        hang: bool,
        destinations: Mutex<Vec<Option<String>>>,
    }

    #[async_trait]
    impl ResolvesRecipient for MovedResolver {
        async fn resolve_recipient(
            &self,
            _from: &EmailAddress,
            _rcpt: &EmailAddress,
        ) -> Result<RecipientPolicy, RecipientResolveError> {
            Ok(RecipientPolicy::AcceptFor("a".into()))
        }

        async fn recipient_max_message_size_for(
            &self,
            _rcpt: &EmailAddress,
            destination: Option<&str>,
        ) -> Option<usize> {
            self.destinations
                .lock()
                .unwrap()
                .push(destination.map(ToString::to_string));
            if self.hang {
                std::future::pending::<()>().await;
            }

            Some(if destination == Some("a") { 1000 } else { 100 })
        }

        fn recipient_destination(&self, _rcpt: &EmailAddress) -> Option<String> {
            Some("b".into())
        }
    }

    /// The size limit is the one of the destination that the lookup accepted the
    /// recipient for, which the message goes to or none: not another one's that
    /// the resolver names by then
    #[tokio::test]
    async fn test_rcpt_to_size_limit_of_the_accepting_destination() {
        let resolver = Arc::new(MovedResolver::default());
        let (mut session, out) = session_with_declared_size(resolver.clone(), 500).await;

        session
            .handle_rcpt_to(rcpt_to("a@example.com"))
            .await
            .unwrap();
        assert_eq!(out.take(), "250 2.1.5 OK\r\n");
        assert_eq!(session.data.destination.as_deref(), Some("a"));
        assert_eq!(
            *resolver.destinations.lock().unwrap(),
            vec![Some("a".to_string())]
        );
    }

    /// Getting the size limit is part of the recipient's lookup: it has its deadline
    #[tokio::test(start_paused = true)]
    async fn test_rcpt_to_size_limit_has_the_lookup_deadline() {
        let resolver = Arc::new(MovedResolver {
            hang: true,
            ..Default::default()
        });
        let (mut session, out) = session_with_declared_size(resolver.clone(), 500).await;

        let start = tokio::time::Instant::now();
        session
            .handle_rcpt_to(rcpt_to("a@example.com"))
            .await
            .unwrap();
        assert_eq!(start.elapsed(), session.cfg.recipient_lookup_timeout);
        assert_eq!(
            out.take(),
            "451 4.4.3 Temporary error: recipient lookup timed out, try again later\r\n"
        );
        assert!(session.data.rcpt_to.is_empty());
        assert_eq!(resolver.destinations.lock().unwrap().len(), 1);
    }

    /// Accepts every recipient, after a while for those of `slow.example`, and
    /// never for those of `stall.example`. The destination of a recipient is its
    /// domain.
    #[derive(Debug, Default)]
    struct DomainResolver {
        calls: Mutex<Vec<String>>,
    }

    impl DomainResolver {
        fn calls(&self) -> Vec<String> {
            self.calls.lock().unwrap().clone()
        }
    }

    #[async_trait]
    impl ResolvesRecipient for DomainResolver {
        async fn resolve_recipient(
            &self,
            _from: &EmailAddress,
            rcpt: &EmailAddress,
        ) -> Result<RecipientPolicy, RecipientResolveError> {
            self.calls.lock().unwrap().push(rcpt.to_string());

            match rcpt.domain().to_string().as_str() {
                "stall.example" => std::future::pending().await,
                "slow.example" => tokio::time::sleep(Duration::from_secs(1)).await,
                _ => {}
            }

            Ok(RecipientPolicy::Accept)
        }

        fn recipient_destination(&self, rcpt: &EmailAddress) -> Option<String> {
            Some(rcpt.domain().to_string())
        }
    }

    fn domain_config(resolver: &Arc<DomainResolver>) -> SessionConfig {
        let mut cfg = test_config();
        cfg.max_recipients = 10;
        cfg.recipient_resolver = resolver.clone();
        cfg
    }

    async fn ready(session: &mut Session<Capture>, out: &Capture) {
        session
            .handle_mail_from(mail_from("sender@example.com"))
            .await
            .unwrap();
        assert_eq!(out.take(), "250 2.1.0 OK\r\n");
    }

    const DEFERRED: &str =
        "452 4.5.3 Too many destinations, send to this recipient in another transaction.\r\n";

    /// A transaction carries the recipients of one destination: those of the
    /// others are deferred without a lookup, and without counting as an error
    /// of the client. The next transaction can be for any destination.
    #[tokio::test]
    async fn test_rcpt_to_defers_other_destinations() {
        let resolver = Arc::new(DomainResolver::default());
        let (mut session, out) = session_with_ehlo(domain_config(&resolver));
        ready(&mut session, &out).await;

        for (rcpt, reply) in [
            ("a@one.example", "250 2.1.5 OK\r\n"),
            ("b@two.example", DEFERRED),
            ("c@one.example", "250 2.1.5 OK\r\n"),
            ("d@three.example", DEFERRED),
            ("b@two.example", DEFERRED),
        ] {
            session.handle_rcpt_to(rcpt_to(rcpt)).await.unwrap();
            assert_eq!(out.take(), reply, "{rcpt}");
        }

        assert_eq!(
            session.data.rcpt_to,
            vec![email!("a@one.example"), email!("c@one.example")]
        );
        assert_eq!(resolver.calls(), vec!["a@one.example", "c@one.example"]);
        assert_eq!(session.counters.errors, 0);

        // The next transaction is for any destination
        session.reset_message();
        ready(&mut session, &out).await;

        for (rcpt, reply) in [
            ("b@two.example", "250 2.1.5 OK\r\n"),
            ("a@one.example", DEFERRED),
        ] {
            session.handle_rcpt_to(rcpt_to(rcpt)).await.unwrap();
            assert_eq!(out.take(), reply, "{rcpt}");
        }
        assert_eq!(session.data.rcpt_to, vec![email!("b@two.example")]);
    }

    /// Accepts every recipient. Its destination (its domain) is known only once
    /// it's resolved: like a custom domain that became known meanwhile.
    #[derive(Debug, Default)]
    struct LateDomainResolver(Mutex<Vec<String>>);

    #[async_trait]
    impl ResolvesRecipient for LateDomainResolver {
        async fn resolve_recipient(
            &self,
            _from: &EmailAddress,
            rcpt: &EmailAddress,
        ) -> Result<RecipientPolicy, RecipientResolveError> {
            self.0.lock().unwrap().push(rcpt.domain().to_string());
            Ok(RecipientPolicy::Accept)
        }

        fn recipient_destination(&self, rcpt: &EmailAddress) -> Option<String> {
            let domain = rcpt.domain().to_string();
            self.0.lock().unwrap().contains(&domain).then_some(domain)
        }
    }

    /// A recipient whose destination became known while it was resolved goes
    /// to that destination: it's the transaction's if it's the first, else the
    /// recipient is deferred, after the lookup
    #[tokio::test]
    async fn test_rcpt_to_destination_known_after_the_lookup() {
        let resolver = Arc::new(LateDomainResolver::default());
        let mut cfg = test_config();
        cfg.max_recipients = 10;
        cfg.recipient_resolver = resolver.clone();
        let (mut session, out) = session_with_ehlo(cfg);
        ready(&mut session, &out).await;

        for (rcpt, reply) in [
            ("a@one.example", "250 2.1.5 OK\r\n"),
            ("b@two.example", DEFERRED),
            ("c@one.example", "250 2.1.5 OK\r\n"),
            ("d@three.example", DEFERRED),
        ] {
            session.handle_rcpt_to(rcpt_to(rcpt)).await.unwrap();
            assert_eq!(out.take(), reply, "{rcpt}");
        }

        assert_eq!(session.data.destination.as_deref(), Some("one.example"));
        assert_eq!(
            session.data.rcpt_to,
            vec![email!("a@one.example"), email!("c@one.example")]
        );
        assert_eq!(session.counters.errors, 0);
    }

    /// Accepts every recipient for the destination that its lookup names: `b` for
    /// those of `other.example`, `a` for the others. The destinations aren't
    /// known before the lookups, as an SMTP canister shared by several canisters.
    #[derive(Debug, Default)]
    struct SharedDestinationResolver(AtomicUsize);

    #[async_trait]
    impl ResolvesRecipient for SharedDestinationResolver {
        async fn resolve_recipient(
            &self,
            _from: &EmailAddress,
            rcpt: &EmailAddress,
        ) -> Result<RecipientPolicy, RecipientResolveError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            let destination = match rcpt.domain().to_string().as_str() {
                "other.example" => "b",
                _ => "a",
            };
            Ok(RecipientPolicy::AcceptFor(destination.into()))
        }
    }

    /// The destination that a lookup accepted a recipient for is the recipient's:
    /// recipients of several domains can share one, and one of another is deferred
    #[tokio::test]
    async fn test_rcpt_to_destination_named_by_the_lookup() {
        let resolver = Arc::new(SharedDestinationResolver::default());
        let mut cfg = test_config();
        cfg.max_recipients = 10;
        cfg.recipient_resolver = resolver.clone();
        let (mut session, out) = session_with_ehlo(cfg);
        ready(&mut session, &out).await;

        for (rcpt, reply) in [
            ("a@one.example", "250 2.1.5 OK\r\n"),
            ("b@other.example", DEFERRED),
            ("c@two.example", "250 2.1.5 OK\r\n"),
        ] {
            session.handle_rcpt_to(rcpt_to(rcpt)).await.unwrap();
            assert_eq!(out.take(), reply, "{rcpt}");
        }

        assert_eq!(session.data.destination.as_deref(), Some("a"));
        assert_eq!(
            session.data.rcpt_to,
            vec![email!("a@one.example"), email!("c@two.example")]
        );
        assert_eq!(resolver.0.load(Ordering::SeqCst), 3);
        assert_eq!(session.counters.errors, 0);
    }

    /// Rewrites `alias@one.example` to `x@two.example`, expands `list@one.example`
    /// with `y@one.example` and `mixed@one.example` with `z@two.example`, accepts
    /// the others. The destination of a recipient is its domain, but that of the
    /// alias isn't known before it's resolved.
    #[derive(Debug)]
    struct AliasResolver;

    #[async_trait]
    impl ResolvesRecipient for AliasResolver {
        async fn resolve_recipient(
            &self,
            _from: &EmailAddress,
            rcpt: &EmailAddress,
        ) -> Result<RecipientPolicy, RecipientResolveError> {
            Ok(match rcpt.to_string().as_str() {
                "alias@one.example" => RecipientPolicy::Rewrite(email!("x@two.example")),
                "list@one.example" => RecipientPolicy::Expand(vec![email!("y@one.example")]),
                "mixed@one.example" => RecipientPolicy::Expand(vec![email!("z@two.example")]),
                _ => RecipientPolicy::Accept,
            })
        }

        fn recipient_destination(&self, rcpt: &EmailAddress) -> Option<String> {
            (rcpt.to_string().as_str() != "alias@one.example").then(|| rcpt.domain().to_string())
        }
    }

    /// The destination of a recipient is that of the addresses that go into the
    /// envelope for it: of a rewritten one the new address's, and those of an
    /// expansion must have one. One that is in the envelope already isn't added
    /// again.
    #[tokio::test]
    async fn test_rcpt_to_destination_of_rewrites_and_expansions() {
        let mut cfg = test_config();
        cfg.max_recipients = 10;
        cfg.recipient_resolver = Arc::new(AliasResolver);
        let (mut session, out) = session_with_ehlo(cfg);

        for (rcpts, destination, envelope) in [
            (
                vec![
                    ("alias@one.example", "250 2.1.5 OK\r\n"),
                    ("c@one.example", DEFERRED),
                    ("d@two.example", "250 2.1.5 OK\r\n"),
                ],
                "two.example",
                vec![email!("x@two.example"), email!("d@two.example")],
            ),
            (
                vec![
                    ("a@one.example", "250 2.1.5 OK\r\n"),
                    ("alias@one.example", DEFERRED),
                    ("list@one.example", "250 2.1.5 OK\r\n"),
                    (
                        "mixed@one.example",
                        "550 5.5.3 Recipient expands to several destinations.\r\n",
                    ),
                ],
                "one.example",
                vec![
                    email!("a@one.example"),
                    email!("list@one.example"),
                    email!("y@one.example"),
                ],
            ),
            (
                vec![
                    ("x@two.example", "250 2.1.5 OK\r\n"),
                    ("alias@one.example", "250 2.1.5 OK\r\n"),
                    ("y@one.example", DEFERRED),
                ],
                "two.example",
                vec![email!("x@two.example")],
            ),
        ] {
            session.reset_message();
            ready(&mut session, &out).await;
            for (rcpt, reply) in rcpts {
                session.handle_rcpt_to(rcpt_to(rcpt)).await.unwrap();
                assert_eq!(out.take(), reply, "{rcpt}");
            }

            assert_eq!(session.data.destination.as_deref(), Some(destination));
            assert_eq!(session.data.rcpt_to, envelope);
        }
        assert_eq!(session.counters.errors, 1);
    }

    /// Resolving a recipient has a deadline, which the session TTL cuts short
    #[tokio::test(start_paused = true)]
    async fn test_rcpt_to_lookup_deadline() {
        for (timeout, ttl, expect) in [
            (
                Duration::from_secs(10),
                Duration::from_secs(600),
                Duration::from_secs(10),
            ),
            (
                Duration::from_secs(10),
                Duration::from_secs(3),
                Duration::from_secs(3),
            ),
        ] {
            let resolver = Arc::new(DomainResolver::default());
            let mut cfg = domain_config(&resolver);
            cfg.recipient_lookup_timeout = timeout;
            cfg.max_session_duration = ttl;
            let (mut session, out) = session_with_ehlo(cfg);
            ready(&mut session, &out).await;

            let start = tokio::time::Instant::now();
            session
                .handle_rcpt_to(rcpt_to("a@stall.example"))
                .await
                .unwrap();
            let elapsed = start.elapsed();

            assert!(
                elapsed <= expect && elapsed > expect - Duration::from_secs(1),
                "{elapsed:?}"
            );
            assert_eq!(
                out.take(),
                "451 4.4.3 Temporary error: recipient lookup timed out, try again later\r\n"
            );
            assert!(session.data.rcpt_to.is_empty());
            // A temporary failure, not an error of the client
            assert_eq!(session.counters.errors, 0);
            assert!(matches!(
                session.data.last_error,
                Some(ProtocolError::RecipientValidationFailed(_))
            ));
        }
    }

    /// The recipient lookups in flight are bounded per client, per network and
    /// globally. Lookups that don't get a slot by the deadline aren't made: the
    /// recipient gets a temporary error. Another network's lookups go on.
    #[tokio::test(start_paused = true)]
    async fn test_rcpt_to_lookup_slots() {
        let resolver = Arc::new(DomainResolver::default());
        let mut cfg = domain_config(&resolver);
        cfg.set_recipient_lookup_limits(4, 3, 2);

        let session = |ip: [u8; 4], rcpt: String| {
            let (mut session, out) = session_with_ehlo_ip(cfg.clone(), IpAddr::from(ip));
            tokio::spawn(async move {
                ready(&mut session, &out).await;
                session.handle_rcpt_to(rcpt_to(&rcpt)).await.unwrap();
                out.take()
            })
        };
        let settle = || tokio::time::sleep(Duration::from_millis(10));

        // Lookups of one client, then of others of the network, that never finish
        let mut stalled = vec![];
        for i in 0..5 {
            stalled.push(session([10, 0, 0, 1], format!("a{i}@stall.example")));
        }
        settle().await;
        assert_eq!(resolver.calls().len(), 2);

        for i in 0..5 {
            stalled.push(session([10, 0, 0, 2 + i], format!("b{i}@stall.example")));
        }
        settle().await;
        assert_eq!(resolver.calls().len(), 3);

        // Another network gets the global slot left meanwhile
        let other = session([10, 0, 1, 1], "c@slow.example".into());
        settle().await;
        assert_eq!(resolver.calls().len(), 4);
        assert_eq!(other.await.unwrap(), "250 2.1.5 OK\r\n");

        // At the deadline the lookups that never got a slot weren't made
        let mut replies = vec![];
        for v in stalled {
            replies.push(v.await.unwrap());
        }
        let count = |x: &str| replies.iter().filter(|v| v.contains(x)).count();
        let timed_out = count("451 4.4.3 Temporary error: recipient lookup timed out");
        let no_slot = count("451 4.4.3 Temporary error: too many recipient lookups");
        assert_eq!(timed_out + no_slot, 10, "{replies:?}");
        assert_eq!(resolver.calls().len(), 1 + timed_out);
    }

    /// Spawns a session from `ip` that sends `RCPT TO:<rcpt>`, for the reply
    fn spawn_rcpt_to(
        cfg: &SessionConfig,
        ip: IpAddr,
        rcpt: String,
    ) -> tokio::task::JoinHandle<String> {
        let (mut session, out) = session_with_ehlo_ip(cfg.clone(), ip);
        tokio::spawn(async move {
            ready(&mut session, &out).await;
            session.handle_rcpt_to(rcpt_to(&rcpt)).await.unwrap();
            out.take()
        })
    }

    /// The clients of the /48s of one IPv6 /32 share its lookup slots, so its
    /// holder can't take all of them: a client of another /32 is still served
    #[tokio::test(start_paused = true)]
    async fn test_rcpt_to_lookup_slots_per_ipv6_prefix() {
        let resolver = Arc::new(DomainResolver::default());
        let mut cfg = domain_config(&resolver);
        cfg.set_recipient_lookup_limits(16, 2, 1);
        assert_eq!(cfg.recipient_lookups.max_per_prefix(), 4);
        let settle = || tokio::time::sleep(Duration::from_millis(10));

        let mut stalled = vec![];
        for i in 1..=8 {
            let ip = format!("2001:db8:{i}::1").parse().unwrap();
            stalled.push(spawn_rcpt_to(&cfg, ip, format!("a{i}@stall.example")));
        }
        settle().await;
        assert_eq!(resolver.calls().len(), 4);

        let other = spawn_rcpt_to(&cfg, "2001:db9::1".parse().unwrap(), "b@x.example".into());
        assert_eq!(other.await.unwrap(), "250 2.1.5 OK\r\n");

        // Configurable on its own
        let resolver = Arc::new(DomainResolver::default());
        let mut cfg = domain_config(&resolver);
        cfg.set_recipient_lookup_limits(16, 2, 1);
        cfg.set_recipient_prefix_lookups(2);
        assert_eq!(cfg.recipient_lookups.max_per_prefix(), 2);
        assert_eq!(cfg.recipient_lookups.max_slow(), 12);
        for i in 1..=8 {
            let ip = format!("2001:db8:{i}::1").parse().unwrap();
            stalled.push(spawn_rcpt_to(&cfg, ip, format!("a{i}@stall.example")));
        }
        settle().await;
        assert_eq!(resolver.calls().len(), 2);

        for v in stalled {
            assert!(v.await.unwrap().starts_with("451 4.4.3"));
        }
    }

    /// The lookups that wait for a global slot hold none of their /32's share:
    /// those of its slow networks, waiting while slow lookups hold all the slots
    /// they may, don't keep a quick lookup of another of its networks from one of
    /// the slots that are free
    #[tokio::test(start_paused = true)]
    async fn test_waiting_rcpt_lookups_hold_no_prefix_share() {
        let resolver = Arc::new(DomainResolver::default());
        let mut cfg = domain_config(&resolver);
        cfg.set_recipient_lookup_limits(8, 1, 1);
        assert_eq!(cfg.recipient_lookups.max_per_prefix(), 2);
        assert_eq!(cfg.recipient_lookups.max_slow(), 6);
        let ip = |v: &str| v.parse::<IpAddr>().unwrap();

        // Two /48s of a /32 are slow ones: their lookups ran into the deadline
        let slow = [ip("2001:db8:1::1"), ip("2001:db8:2::1")];
        for v in slow.map(|x| spawn_rcpt_to(&cfg, x, "a@stall.example".into())) {
            assert!(v.await.unwrap().contains("recipient lookup timed out"));
        }
        for v in slow {
            assert!(cfg.recipient_lookups.is_slow(network_key(v)));
        }

        // Slow lookups of other networks hold all the slots they may
        let mut stalled = vec![];
        for i in 0..6 {
            let ip = IpAddr::from([10, 0, i, 1]);
            stalled.push(spawn_rcpt_to(&cfg, ip, format!("b{i}@stall.example")));
        }
        tokio::time::sleep(DEFAULT_RECIPIENT_LOOKUP_TIMEOUT / 4 + Duration::from_millis(10)).await;
        assert_eq!(cfg.recipient_lookups.slow(), 6);

        // The slow /48s' lookups wait for one of those to free up
        let waiting = slow.map(|x| spawn_rcpt_to(&cfg, x, "c@x.example".into()));
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert_eq!(cfg.recipient_lookups.waiting(), 2);
        assert_eq!(cfg.recipient_lookups.available_permits(), 2);

        // Another /48 of the /32 gets a free one right away
        let start = tokio::time::Instant::now();
        let quick = spawn_rcpt_to(&cfg, ip("2001:db8:3::1"), "d@x.example".into());
        assert_eq!(quick.await.unwrap(), "250 2.1.5 OK\r\n");
        assert!(
            start.elapsed() < Duration::from_secs(1),
            "{:?}",
            start.elapsed()
        );

        for v in stalled {
            assert!(v.await.unwrap().starts_with("451 4.4.3"));
        }
        for v in waiting {
            assert_eq!(v.await.unwrap(), "250 2.1.5 OK\r\n");
        }
    }

    /// Lookups that hold their slots for long hold at most three quarters of them
    /// (the default): one that gets slow when as many are held is given up, so a
    /// quick one gets a slot right away, whatever networks the slow ones come from
    #[tokio::test(start_paused = true)]
    async fn test_slow_rcpt_lookups_leave_slots_for_quick_ones() {
        let resolver = Arc::new(DomainResolver::default());
        let mut cfg = domain_config(&resolver);
        cfg.set_recipient_lookup_limits(4, 1, 1);
        assert_eq!(cfg.recipient_lookups.max_slow(), 3);
        let start = tokio::time::Instant::now();

        // Each from a network of its own, so that only the global slots are shared
        let mut stalled = vec![];
        for i in 0..4 {
            let ip = IpAddr::from([10, 0, i, 1]);
            stalled.push(spawn_rcpt_to(&cfg, ip, format!("a{i}@stall.example")));
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert_eq!(resolver.calls().len(), 4);
        assert_eq!(cfg.recipient_lookups.available_permits(), 0);

        // Past a quarter of the timeout, one of them is given up
        tokio::time::sleep(DEFAULT_RECIPIENT_LOOKUP_TIMEOUT / 4).await;
        assert_eq!(cfg.recipient_lookups.slow(), 3);

        let quick = spawn_rcpt_to(&cfg, IpAddr::from([10, 0, 9, 1]), "b@x.example".into());
        assert_eq!(quick.await.unwrap(), "250 2.1.5 OK\r\n");
        assert!(start.elapsed() < DEFAULT_RECIPIENT_LOOKUP_TIMEOUT / 2);

        let mut replies = vec![];
        for v in stalled {
            replies.push(v.await.unwrap());
        }
        let count = |x: &str| replies.iter().filter(|v| v.contains(x)).count();
        assert_eq!(
            count("451 4.4.3 Temporary error: too many slow recipient lookups"),
            1,
            "{replies:?}"
        );
        assert_eq!(
            count("451 4.4.3 Temporary error: recipient lookup timed out"),
            3,
            "{replies:?}"
        );
    }
}
