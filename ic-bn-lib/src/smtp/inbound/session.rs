use std::{
    borrow::Cow,
    fmt::{self, Write as _},
    io::Write as _,
    net::IpAddr,
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, Instant},
};

use arrayvec::ArrayString;
use bytes::Bytes;
use mail_auth::DkimResult;
use sha2::{Digest, Sha256};
use smtp_proto::{
    Error as SmtpError, Request,
    request::receiver::{BdatReceiver, DataReceiver, DummyDataReceiver, DummyLineReceiver},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    select,
    sync::{OwnedSemaphorePermit, Semaphore},
    time::{Instant as TokioInstant, timeout_at},
};
use tokio_util::{sync::CancellationToken, time::FutureExt};
use tracing::{debug, info};
use uuid::Uuid;

use crate::{
    network::AsyncReadWrite,
    smtp::{
        DeliveryError, EmailMessage, MessageError, ProtocolError,
        address::EmailAddress,
        client_key,
        inbound::{
            MAX_DKIM_SIGNATURE_SIZE, MAX_REPLY_LEN, MAX_VERIFIED_DKIM_SIGNATURES, Session,
            SessionError, SessionResult, SessionState, SessionUpgrade, dkim, headers::HeaderStats,
            request_str,
        },
    },
    truncate,
};

impl<S: AsyncReadWrite> Session<S> {
    /// Writes given bytes to the session & flushes the buffer
    pub async fn write(&mut self, bytes: &[u8]) -> SessionResult<()> {
        // Once the TTL is over the timeout is zero, but the write is still
        // attempted once, so the final reply goes out if the socket has room.
        let timeout = self.io_timeout();
        let stream = &mut self.stream;
        async {
            stream.write_all(bytes).await?;
            stream.flush().await
        }
        .timeout(timeout)
        .await
        .map_err(|_| SessionError::Timeout)??;

        self.metrics
            .bytes_tx
            .with_label_values(&self.labels)
            .inc_by(bytes.len() as u64);
        self.counters.bytes_tx += bytes.len();

        Ok(())
    }

    /// Replies with given codes & message.
    ///
    /// It accepts replies up to `MAX_REPLY_LEN` long since it uses
    /// a stack array to avoid heap allocation for performance reasons.
    /// If ever this module would need more - increase the constant.
    pub(crate) async fn reply(&mut self, code: &str, ext: &str, msg: &str) -> SessionResult<()> {
        self.metrics
            .replies
            .with_label_values(&[self.labels[0], self.labels[1], code, ext])
            .inc();

        let len = code.len() + ext.len() + msg.len() + 4;
        assert!(
            len <= MAX_REPLY_LEN,
            "Reply longer than supported - increase MAX_REPLY_LEN"
        );

        let mut buf = [0; MAX_REPLY_LEN];
        write!(&mut buf[..], "{code} {ext} {msg}\r\n").ok();
        debug!("-> {code} {ext} {msg}");
        self.write(&buf[..len]).await
    }

    /// Replies with given codes & message.
    /// It takes a closure that should write a message to a buffer.
    /// Like reply() it accepts replies up to `MAX_REPLY_LEN`, a longer message is cut.
    ///
    /// The message can carry text from remote parties (resolver & delivery agent errors,
    /// DNS records), so it is always sent as exactly one line: control characters
    /// are replaced with spaces. Otherwise a CR/LF would end the reply early and
    /// whatever follows would pass for replies to the client's next commands.
    pub(crate) async fn reply_with(
        &mut self,
        code: &str,
        ext: &str,
        msg_fn: impl FnOnce(&mut ArrayString<MAX_REPLY_LEN>) -> fmt::Result,
    ) -> SessionResult<()> {
        self.metrics
            .replies
            .with_label_values(&[self.labels[0], self.labels[1], code, ext])
            .inc();

        // An error means that the closure overflowed the buffer.
        // The reply has to be sent anyway, so go on with what fits.
        let mut msg = ArrayString::<MAX_REPLY_LEN>::new();
        let _ = msg_fn(&mut msg);

        let mut buf = ArrayString::<MAX_REPLY_LEN>::new();
        write!(&mut buf, "{code} {ext} ")?;

        // Leave room for the CRLF
        let room = MAX_REPLY_LEN - 2;
        for c in msg.chars() {
            let c = if c.is_control() { ' ' } else { c };
            if buf.len() + c.len_utf8() > room {
                break;
            }
            buf.push(c);
        }
        // Only an absurdly long code/ext could leave no room for the CRLF
        while buf.len() > room {
            buf.pop();
        }

        debug!("-> {buf}");
        buf.push_str("\r\n");
        self.write(buf.as_bytes()).await
    }

    pub(crate) async fn ext_unsupported(&mut self, ext: &str) -> SessionResult<()> {
        self.reply_with("501", "5.5.4", |buf| {
            write!(buf, "{ext} extension is not supported.")
        })
        .await
    }

    /// Rejects a message body that is too large.
    ///
    /// The client considers the mail transaction over after this reply, so it is
    /// reset: otherwise its sender, recipients & body bytes would carry over
    /// into the next message sent on this connection.
    pub(crate) async fn message_too_big(&mut self) -> SessionResult<()> {
        self.set_error(ProtocolError::MessageTooBig(format!(
            "{} > {}",
            self.data.message.len(),
            self.cfg.max_message_size
        )));
        self.counters.messages_failed += 1;
        self.reset_message();
        self.reply_message_too_big().await
    }

    pub(crate) async fn reply_message_too_big(&mut self) -> SessionResult<()> {
        let max_size = self.cfg.max_message_size;
        self.reply_with("552", "5.3.4", |buf| {
            write!(buf, "Message too big, we accept up to {max_size} bytes.",)
        })
        .await
    }

    /// Sends greeting message
    async fn greeting(&mut self) -> SessionResult<()> {
        // If we have greeting delay configured - try to read from the stream for up to this duration.
        // The client needs to wait silently until we send our greeting.
        // If something comes in - then the client isn't respecting the protocol,
        // we consider him malicious and drop the connection.
        if let Some(v) = self.cfg.greeting_delay {
            // Don't wait past the session TTL: if it's over, the banner write is
            // tried once & the read loop then closes the session with the TTL reply.
            let delay = v.min(self.ttl_left());
            let mut buf = [0; 256];
            match self.stream.read(&mut buf).timeout(delay).await {
                // Zero-length read means that the client has closed the connection
                Ok(Ok(0)) => {
                    return Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof).into());
                }
                Ok(Ok(bytes_read)) => {
                    self.metrics
                        .bytes_rx
                        .with_label_values(&self.labels)
                        .inc_by(bytes_read as u64);

                    self.reply(
                        "501",
                        "5.7.1",
                        "Client sent command before greeting banner.",
                    )
                    .await?;
                    return Err(SessionError::SendsBeforeGreeting);
                }
                Ok(Err(e)) => return Err(e.into()),
                Err(_) => {}
            }
        }

        self.write(&self.cfg.greeting.clone()).await
    }

    async fn handle_error(&mut self, error: SmtpError) -> SessionResult<()> {
        self.set_error(ProtocolError::SmtpError(error.to_string()));

        let (code, ext, msg) = match error {
            SmtpError::UnknownCommand | SmtpError::InvalidResponse { .. } => {
                ("500", "5.5.1", "Invalid command.")
            }
            SmtpError::InvalidSenderAddress => ("501", "5.1.8", "Bad sender's system address."),
            SmtpError::InvalidRecipientAddress => {
                ("501", "5.1.3", "Bad destination mailbox address syntax.")
            }
            SmtpError::SyntaxError { syntax } => {
                return self
                    .reply_with("501", "5.5.2", |buf| {
                        write!(buf, "Syntax error, expected: {syntax}")
                    })
                    .await;
            }
            SmtpError::InvalidParameter { param } => {
                return self
                    .reply_with("501", "5.5.4", |buf| {
                        write!(buf, "Invalid parameter {param:?}.")
                    })
                    .await;
            }
            SmtpError::UnsupportedParameter { param } => {
                return self
                    .reply_with("504", "5.5.4", |buf| {
                        write!(buf, "Unsupported parameter {param:?}.")
                    })
                    .await;
            }
            // These are handled one level above
            SmtpError::ResponseTooLong | SmtpError::NeedsMoreData { .. } => unreachable!(),
        };

        self.reply(code, ext, msg).await
    }

    async fn handle_request(&mut self, req: Request<Cow<'_, str>>) -> SessionResult<()> {
        match req {
            Request::Ehlo { host } => {
                debug!("{self}: <- EHLO {host}");
                self.handle_ehlo(&host, true).await?;
            }
            Request::Helo { host } => {
                debug!("{self}: <- HELO {host}");
                self.handle_ehlo(&host, false).await?;
            }
            Request::Mail { from } => {
                debug!("{self}: <- MAIL FROM: {}", from.address);
                self.handle_mail_from(from).await?;
            }
            Request::Rcpt { to } => {
                debug!("{self}: <- RCPT TO: {}", to.address);
                self.handle_rcpt_to(to).await?;
            }
            Request::Rset => {
                debug!("{self}: <- RSET");
                self.reset_message();
                self.reply("250", "2.0.0", "OK").await?;
            }
            Request::Quit => {
                debug!("{self}: <- QUIT");
                self.reply("221", "2.0.0", "Bye.").await?;
                return Err(SessionError::Quit);
            }
            Request::Noop { .. } => {
                debug!("{self}: <- NOOP");
                self.reply("250", "2.0.0", "OK").await?;
            }
            _ => {
                self.set_error(ProtocolError::SmtpError("Command not implemented".into()));
                self.reply("502", "5.5.1", "Command not implemented.")
                    .await?;
            }
        }

        Ok(())
    }

    /// Ends the session if it has been open for too long or has made too many errors
    async fn check_session_limits(&mut self) -> SessionResult<()> {
        if self.counters.started.elapsed() > self.cfg.max_session_duration {
            self.reply("421", "4.3.2", "Session open for too long.")
                .await?;
            return Err(SessionError::TtlExceeded(
                self.cfg.max_session_duration.as_secs(),
            ));
        }

        // `max_errors` is how many errors a session can make:
        // once it is reached, no further command is run.
        if self.counters.errors > 0 && self.counters.errors >= self.cfg.max_errors {
            self.reply("452", "4.3.2", "Too many errors.").await?;
            return Err(SessionError::TooManyErrors);
        }

        // Verifying & delivering a message can be costly even when it fails,
        // so a session gets to fail only a few of them
        if self.counters.messages_failed > 0
            && self.counters.messages_failed >= self.cfg.max_failed_messages
        {
            self.reply("421", "4.3.2", "Too many failed messages.")
                .await?;
            return Err(SessionError::TooManyFailedMessages);
        }

        Ok(())
    }

    /// Main SMTP state machine
    async fn ingest(&mut self, bytes: &[u8]) -> SessionResult<SessionUpgrade> {
        self.counters.bytes_rx += bytes.len();

        self.metrics
            .bytes_rx
            .with_label_values(&self.labels)
            .inc_by(bytes.len() as u64);

        // Check if we are over session transfer quota
        if self.counters.bytes_rx > self.cfg.max_session_data {
            self.reply("452", "4.7.28", "Session transfer quota exceeded.")
                .await?;
            return Err(SessionError::TransferQuotaExceeded(
                self.cfg.max_session_data,
            ));
        }

        let mut iter = bytes.iter();
        // We can't take mutable ref to self.state & self at the same time,
        // so we extract state temporarily.
        let mut state = std::mem::replace(&mut self.state, SessionState::None);

        loop {
            // A single read can carry any number of pipelined commands,
            // so the limits are checked before each of them.
            self.check_session_limits().await?;

            match &mut state {
                SessionState::Greeting => {
                    // This is handled separately
                    unreachable!();
                }
                SessionState::Request(rx) => {
                    match rx.ingest(&mut iter) {
                        Ok(request) => {
                            self.metrics
                                .commands
                                .with_label_values(&[
                                    self.labels[0],
                                    self.labels[1],
                                    request_str(&request),
                                ])
                                .inc();
                            self.counters.commands += 1;

                            match request {
                                // ASCII data
                                Request::Data => {
                                    debug!("{self}: <- DATA");
                                    if self.can_accept_message().await? {
                                        self.write(
                                            b"354 Start mail input; end with <CRLF>.<CRLF>\r\n",
                                        )
                                        .await?;
                                        self.data.message = Vec::with_capacity(1024);
                                        state = SessionState::Data(DataReceiver::new());
                                        continue;
                                    }
                                }
                                // Binary data
                                Request::Bdat {
                                    chunk_size,
                                    is_last,
                                } => {
                                    debug!("{self}: <- BDAT");
                                    // Check if we will be past max message limit with this chunk.
                                    // `chunk_size` is client-controlled, so the sum must not overflow.
                                    state = if self
                                        .data
                                        .message
                                        .len()
                                        .checked_add(chunk_size)
                                        .is_none_or(|v| v > self.cfg.max_message_size)
                                    {
                                        SessionState::DataTooLarge(DummyDataReceiver::new_bdat(
                                            chunk_size,
                                        ))
                                    } else {
                                        // Preallocate the needed capacity for the chunk if need be
                                        let free =
                                            self.data.message.capacity() - self.data.message.len();
                                        if free < chunk_size {
                                            self.data.message.reserve(chunk_size - free);
                                        }

                                        SessionState::Bdat(BdatReceiver::new(chunk_size, is_last))
                                    }
                                }
                                Request::StartTls => {
                                    debug!("{self}: <- STARTTLS");
                                    if self.tls_info.is_some() {
                                        self.set_error(ProtocolError::InvalidSequenceOfCommands(
                                            "STARTTLS inside STARTTLS".into(),
                                        ));
                                        self.reply("504", "5.7.4", "Already in TLS mode.").await?;
                                    } else if !self.cfg.tls_mode.enabled() {
                                        self.set_error(ProtocolError::InvalidSequenceOfCommands(
                                            "STARTTLS without TLS enabled".into(),
                                        ));
                                        self.reply("502", "5.7.0", "TLS not available.").await?;
                                    } else {
                                        self.reply("220", "2.0.0", "Ready to start TLS.").await?;
                                        self.state = state;
                                        return Ok(SessionUpgrade::StartTls);
                                    }
                                }
                                other_request => {
                                    self.handle_request(other_request).await?;
                                }
                            }
                        }
                        Err(SmtpError::ResponseTooLong) => {
                            state = SessionState::RequestTooLarge(DummyLineReceiver::default());
                            continue;
                        }
                        // In case of NeedsMoreData error we just leave
                        // and wait for new data to be ingested
                        Err(SmtpError::NeedsMoreData { .. }) => break,

                        // Handle other errors separately
                        Err(e) => {
                            self.handle_error(e).await?;
                        }
                    }
                }
                SessionState::Data(rx) => {
                    // Check if the message already exceeds allowed size
                    if self.data.message.len() + iter.len() > self.cfg.max_message_size {
                        state = SessionState::DataTooLarge(DummyDataReceiver::new_data(rx));
                        continue;
                    } else if rx.ingest(&mut iter, &mut self.data.message) {
                        // The message is fully received, time to queue
                        self.queue_message().await?;
                        state = SessionState::default();
                    } else {
                        // No end-of-message marker found yet
                        break;
                    }
                }
                SessionState::Bdat(rx) => {
                    if rx.ingest(&mut iter, &mut self.data.message) {
                        if self.can_accept_message().await? {
                            if rx.is_last {
                                self.queue_message().await?;
                            } else {
                                self.reply("250", "2.6.0", "Chunk accepted.").await?;
                            }
                        } else {
                            // The client considers the transaction over after a rejected chunk
                            self.reset_message();
                        }
                        state = SessionState::default();
                    } else {
                        // Still some bytes left in the chunk
                        break;
                    }
                }
                SessionState::RequestTooLarge(rx) => {
                    // If line-feed found - issue error, otherwise keep ingesting
                    if rx.ingest(&mut iter) {
                        self.set_error(ProtocolError::SmtpError("Line is too long".into()));
                        self.reply("554", "5.3.4", "Line is too long.").await?;
                        state = SessionState::default();
                    } else {
                        // No line-feed found yet
                        break;
                    }
                }
                SessionState::DataTooLarge(rx) => {
                    // If end-of-message marker found - issue error, otherwise keep ingesting
                    if rx.ingest(&mut iter) {
                        self.message_too_big().await?;
                        state = SessionState::default();
                    } else {
                        // No end-of-message marker found yet
                        break;
                    }
                }
                SessionState::None => unreachable!(),
            }
        }
        self.state = state;

        Ok(SessionUpgrade::No)
    }

    /// Drives the session forward
    pub async fn handle(
        &mut self,
        shutdown_token: CancellationToken,
    ) -> SessionResult<SessionUpgrade> {
        let mut buf = vec![0; 8192];

        if matches!(self.state, SessionState::Greeting) {
            self.greeting().await?;
            self.state = SessionState::default();
        }

        loop {
            let timeout = self.io_timeout();
            select! {
                // Read from the client with a timeout
                res = self.stream.read(&mut buf).timeout(timeout) => {
                    match res {
                        // Zero-length read means that the client has closed the connection
                        Ok(Ok(0)) => {
                            return Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof).into());
                        }
                        Ok(Ok(bytes_read)) => {
                            let upgrade = self.ingest(&buf[..bytes_read]).await?;
                            if matches!(upgrade, SessionUpgrade::StartTls) {
                                return Ok(upgrade);
                            }
                        }
                        Ok(Err(e)) => {
                            return Err(e.into());
                        }
                        Err(_) => {
                            if self.counters.started.elapsed() >= self.cfg.max_session_duration {
                                self.reply("421", "4.3.2", "Session open for too long.").await?;
                                return Err(SessionError::TtlExceeded(
                                    self.cfg.max_session_duration.as_secs(),
                                ));
                            }

                            self.reply("221", "2.0.0", "Disconnecting due to inactivity.").await?;
                            return Err(SessionError::Timeout);
                        }
                    }
                },

                () = shutdown_token.cancelled() => {
                    break;
                }
            }
        }

        Ok(SessionUpgrade::No)
    }

    /// Verifies the message.
    ///
    /// The message is untrusted input of up to `max_message_size`, so the work
    /// done for every message is a single linear pass over its header block.
    /// Anything heavier (DKIM) is opt-in, bounded & runs off the async workers.
    async fn verify_message(&mut self, msg: &EmailMessage) -> SessionResult<Option<MessageError>> {
        #[cfg(test)]
        if self.cfg.skip_verification {
            return Ok(None);
        }

        let headers = HeaderStats::scan(&msg.body);

        if headers.fields == 0 {
            info!(
                "{self}: {} -> {:?}: message parsing failed",
                msg.mail_from, msg.rcpt_to
            );
            self.reply("550", "5.7.7", "Failed to parse the message")
                .await?;
            return Ok(Some(MessageError::ParsingFailed));
        }

        // Before the 'Received' check: that refusal is temporary, this one isn't
        if headers.fields > self.cfg.max_headers {
            info!(
                "{self}: {} -> {:?}: message verification failed: too many header fields ({}, max {})",
                msg.mail_from, msg.rcpt_to, headers.fields, self.cfg.max_headers
            );
            self.reply("552", "5.3.4", "Too many header fields.")
                .await?;
            return Ok(Some(MessageError::TooManyHeaders));
        }

        if headers.received > self.cfg.max_received_headers {
            info!(
                "{self}: {} -> {:?}: message verification failed: too many 'Received' headers",
                msg.mail_from, msg.rcpt_to
            );
            self.reply(
                "450",
                "4.4.6",
                "Too many 'Received' headers. Possible loop detected.",
            )
            .await?;
            return Ok(Some(MessageError::TooManyReceivedHeaders));
        }

        if self.cfg.verify_dkim {
            return self.verify_dkim(msg, &headers).await;
        }

        Ok(None)
    }

    /// Verifies the DKIM signatures of the message
    async fn verify_dkim(
        &mut self,
        msg: &EmailMessage,
        headers: &HeaderStats,
    ) -> SessionResult<Option<MessageError>> {
        // The work grows with the number of signatures (a DNS lookup & a public-key
        // operation each) and of the header fields they cover - refuse to start
        // on a message that has unusually many of them.
        // `mail-auth` ignores the signatures past its own limit, so a message with
        // more is refused whatever the configured limit: else in strict mode a bad
        // signature among them would go unchecked & the message would pass.
        let max_signatures = self
            .cfg
            .verify_dkim_max_signatures
            .min(MAX_VERIFIED_DKIM_SIGNATURES);

        if headers.fields > self.cfg.verify_dkim_max_headers || headers.signatures > max_signatures
        {
            let error = format!(
                "too many header fields ({}, max {}) or signatures ({}, max {max_signatures}) to verify",
                headers.fields, self.cfg.verify_dkim_max_headers, headers.signatures,
            );

            info!(
                "{self}: {} -> {:?}: DKIM verification refused: {error}",
                msg.mail_from, msg.rcpt_to
            );
            self.reply("550", "5.7.20", "Too many headers or signatures to verify.")
                .await?;
            return Ok(Some(MessageError::DkimValidationFailed(error)));
        }

        // The work for a signature also grows with its size (the names in its
        // `h=` tag, each compared with every header field) - refuse to start on
        // a message with an unusually large one, real ones are well under 2KB.
        let max_signature_size = self
            .cfg
            .verify_dkim_max_signature_size
            .min(MAX_DKIM_SIGNATURE_SIZE);

        if headers.max_dkim_signature > max_signature_size {
            let error = format!(
                "signature too large to verify ({} bytes, max {max_signature_size})",
                headers.max_dkim_signature
            );

            info!(
                "{self}: {} -> {:?}: DKIM verification refused: {error}",
                msg.mail_from, msg.rcpt_to
            );
            self.reply("550", "5.7.20", "Signature too large to verify.")
                .await?;
            return Ok(Some(MessageError::DkimValidationFailed(error)));
        }

        let results = match self.run_dkim_verification(msg.body.clone()).await {
            Ok(v) => v,
            Err(error) => {
                info!(
                    "{self}: {} -> {:?}: DKIM verification temporary failure: {error}",
                    msg.mail_from, msg.rcpt_to
                );
                self.reply("451", "4.7.20", "DKIM validation temporary failure.")
                    .await?;
                return Ok(Some(MessageError::DkimValidationFailed(error.into())));
            }
        };

        let signatures_passed = results
            .iter()
            .filter(|x| matches!(x, DkimResult::Pass | DkimResult::None))
            .count();

        // Strict: Check that *all* signatures have passed validation (or there are none)
        // else: Check if *any* of the signatures have passed validation (or there are none)
        let is_valid = if self.cfg.verify_dkim_strict {
            signatures_passed == results.len()
        } else {
            signatures_passed != 0 || results.is_empty()
        };

        if !is_valid {
            // Get first validation error (if any)
            let error = results
                .iter()
                .find_map(|x| match x {
                    DkimResult::Fail(e) | DkimResult::PermError(e) | DkimResult::TempError(e) => {
                        Some(e.to_string())
                    }
                    _ => None,
                })
                .unwrap_or_default();

            if results
                .iter()
                .any(|x| matches!(x, DkimResult::TempError(_)))
            {
                // If any of the signatures that failed with a temporary error - return temporary SMTP error code
                info!(
                    "{self}: {} -> {:?}: DKIM verification temporary failure: {error}",
                    msg.mail_from, msg.rcpt_to
                );
                self.reply("451", "4.7.20", "DKIM validation temporary failure.")
                    .await?;
            } else {
                // Otherwise permanent
                info!(
                    "{self}: {} -> {:?}: DKIM verification failure: {error}",
                    msg.mail_from, msg.rcpt_to
                );
                self.reply("550", "5.7.20", "DKIM validation failed.")
                    .await?;
            }

            return Ok(Some(MessageError::DkimValidationFailed(error)));
        }

        if signatures_passed > 0 {
            debug!(
                "{self}: {} -> {:?}: DKIM validation succeeded ({signatures_passed}/{} signatures passed)",
                msg.mail_from,
                msg.rcpt_to,
                results.len()
            );
        } else {
            debug!(
                "{self}: {} -> {:?}: No DKIM signatures found",
                msg.mail_from, msg.rcpt_to,
            );
        }

        Ok(None)
    }

    /// Parses the message & verifies its DKIM signatures.
    ///
    /// The DNS lookups are of names from the message, so the sender decides how
    /// long they take: they are made first, by the session itself, within limits
    /// of their own (globally, per network & per client, and in time). Then the
    /// parsing & verifying, which hash the message, run on a blocking thread (the
    /// async workers may be shared with other services, e.g. HTTP) with the lookup
    /// results only. The permits limit how many of those run at once, they are never
    /// held while waiting on the network. The whole thing has a deadline that also
    /// respects the session TTL.
    async fn run_dkim_verification(&self, body: Bytes) -> Result<Vec<DkimResult>, &'static str> {
        let permits = self.cfg.verify_dkim_permits.clone();
        let queue = self.cfg.verify_dkim_queue.clone();
        let authenticator = self.cfg.authenticator.clone();
        let network = dkim::network_key(self.remote_ip);
        let limits = dkim::LookupLimits {
            client: self
                .cfg
                .verify_dkim_client_lookups
                .semaphore(client_key(self.remote_ip)),
            client_limit: self.cfg.verify_dkim_client_lookups.permits,
            network: self.cfg.verify_dkim_network_lookups.semaphore(network),
            network_key: network,
            global: self.cfg.verify_dkim_lookups.clone(),
            lookup_timeout: self.cfg.dkim_lookup_timeout(),
        };

        // One deadline for everything: waiting for the permits, the lookups, parsing & verifying
        let timeout = self.cfg.verify_dkim_timeout.min(self.ttl_left());
        let now = TokioInstant::now();
        let deadline = now
            .checked_add(timeout)
            // Only an absurd timeout would overflow, a day is as good as forever then
            .unwrap_or_else(|| now + Duration::from_secs(86400));

        timeout_at(deadline, async move {
            let lookups = run_with_permit(&permits, &queue, {
                let body = body.clone();
                move || dkim::lookups(&body)
            })
            .await?;

            // Only now, the permit may have taken a while: a third of the time left
            // is kept for verifying whatever the lookups come up with, the slow ones
            // only fail their own signatures
            let now = TokioInstant::now();
            let left = deadline.saturating_duration_since(now);
            let lookups_deadline = now + (left - left / 3);

            let records = dkim::prefetch(&authenticator, lookups, &limits, lookups_deadline).await;

            run_with_permit(&permits, &queue, move || {
                dkim::verify(&authenticator, &body, &records)
            })
            .await?
        })
        .await
        .map_err(|_| "verification timed out")?
    }

    async fn queue_message(&mut self) -> SessionResult<()> {
        let message_size = self.data.message.len();
        let start = Instant::now();

        // SAFETY: Code makes sure these are all Some().
        // It's better to panic in tests if they are not.
        let mail_from = self.data.mail_from.take().unwrap();
        let rcpt_to = std::mem::take(&mut self.data.rcpt_to);
        let body = Bytes::from(std::mem::take(&mut self.data.message));

        // The same message gets the same id when the sender sends it again, e.g.
        // after a temporary error: the destination can then tell that it got it
        // already, if it did. The meta of the delivery & the notifications get it too.
        let id = message_id(self.remote_ip, &mail_from, &rcpt_to, &body);
        self.data.message_id = id;

        let msg = Arc::new(EmailMessage {
            id,
            mail_from,
            rcpt_to,
            body,
        });

        // Run configured verification steps on the message body
        if let Some(e) = self.verify_message(&msg).await? {
            self.notify_message(msg.clone(), Some(e), start.elapsed());
            self.counters.messages_failed += 1;
            self.reset_message();
            return Ok(());
        }

        // Deliver the message.
        // Message cloning is rather lightweight (body is Bytes)
        if let Err(e) = self
            .cfg
            .delivery_agent
            .deliver_mail(self.meta(), msg.clone())
            .await
        {
            info!(
                "{self}: {} -> {:?}: message delivery failed: {e:#}",
                msg.mail_from, msg.rcpt_to
            );

            self.notify_message(
                msg.clone(),
                Some(MessageError::DeliveryFailed(e.clone())),
                start.elapsed(),
            );
            self.counters.messages_failed += 1;
            self.reset_message();

            // Truncate the errors so that they don't overflow the reply buffer
            return match e {
                DeliveryError::Permanent(v) => {
                    self.reply_with("550", "5.5.0", |buf| {
                        write!(
                            buf,
                            "Permanent delivery error: {}",
                            truncate(&v, MAX_REPLY_LEN - 40)
                        )
                    })
                    .await
                }
                DeliveryError::Temporary(v) => {
                    self.reply_with("450", "4.5.0", |buf| {
                        write!(
                            buf,
                            "Temporary delivery error: {}",
                            truncate(&v, MAX_REPLY_LEN - 40)
                        )
                    })
                    .await
                }
            };
        }

        self.notify_message(msg.clone(), None, start.elapsed());

        info!(
            "{self}: {} -> {:?}: message ({message_size} bytes) queued with id {id}",
            msg.mail_from, msg.rcpt_to
        );
        self.reply_with("250", "2.0.0", |buf| {
            write!(buf, "Message ({message_size} bytes) queued with id {id}")
        })
        .await?;

        self.counters.messages_queued += 1;
        self.reset_message();
        Ok(())
    }

    async fn can_accept_message(&mut self) -> SessionResult<bool> {
        if self.counters.messages_queued >= self.cfg.max_messages_per_session {
            self.reply(
                "452",
                "4.4.5",
                "Maximum number of messages per session exceeded.",
            )
            .await?;
            return Err(SessionError::TooManyMessagesPerSession);
        } else if self.data.rcpt_to.is_empty() {
            self.set_error(ProtocolError::InvalidSequenceOfCommands(
                "DATA before RCPT TO".into(),
            ));
            self.reply("503", "5.5.1", "RCPT TO is required first.")
                .await?;
            return Ok(false);
        }

        Ok(true)
    }

    /// Resets the mail transaction (sender, recipients, body etc) to its initial state
    pub(crate) fn reset_message(&mut self) {
        #[cfg(not(test))]
        {
            self.data.message_id = Uuid::now_v7();
        }
        #[cfg(test)]
        {
            self.data.message_id = Uuid::nil();
        }

        self.data.mail_from = None;
        self.data.rcpt_to.clear();
        // Release the memory too, it could have been reserved for a large chunk
        self.data.message = Vec::new();
        self.data.declared_size = None;
        self.data.destination = None;
    }
}

/// Id of a message: the same for the same message sent by the same client
/// again, so that it can serve the destination as an idempotency key.
///
/// Derived from the message as received (the sender, the recipients in any
/// order, the body) and the client (see `client_key()`): another client sending
/// the same message gets another id, so it can't have the destination take its
/// message for one it already got from someone else. A UUID (version 8), as
/// the ids used to be.
pub(crate) fn message_id(
    remote_ip: IpAddr,
    mail_from: &EmailAddress,
    rcpt_to: &[EmailAddress],
    body: &[u8],
) -> Uuid {
    // Every part with its length, so that the parts can't run into each other
    fn update(hash: &mut Sha256, part: &[u8]) {
        hash.update((part.len() as u64).to_be_bytes());
        hash.update(part);
    }

    let mut rcpts = rcpt_to.iter().map(ToString::to_string).collect::<Vec<_>>();
    rcpts.sort_unstable();
    rcpts.dedup();

    let mut hash = Sha256::new();
    update(&mut hash, b"ic-bn-lib/smtp/message-id/v1");
    let client = match client_key(remote_ip) {
        IpAddr::V4(v) => v.to_ipv6_mapped(),
        IpAddr::V6(v) => v,
    };
    update(&mut hash, &client.octets());
    update(&mut hash, mail_from.to_string().as_bytes());
    hash.update((rcpts.len() as u64).to_be_bytes());
    for rcpt in &rcpts {
        update(&mut hash, rcpt.as_bytes());
    }
    update(&mut hash, body);

    let digest = hash.finalize();
    let mut bytes = [0; 16];
    bytes.copy_from_slice(&digest[..16]);
    uuid::Builder::from_custom_bytes(bytes).into_uuid()
}

/// Runs CPU-bound verification work on a blocking thread once a permit is free.
///
/// Once the work started, the permit is held until it's really over, even if
/// nobody waits for its result anymore: the work never waits on anything, so
/// that's soon. The limits on the messages that are verified bound it (see
/// `verify_dkim()`): at the default ones, a fraction of a second for the worst
/// message. Before it started, it may wait for a blocking thread, which other
/// work can hold up: if nobody waits for it anymore (e.g. its deadline passed),
/// its permit is released right away, and so is `f` with what it holds (e.g.
/// the message), and the work is skipped. So the permits also bound the
/// messages that wait for a blocking thread.
///
/// What's left of such work, an empty task, stays queued until a blocking thread
/// takes it. Each piece of work handed to the blocking threads holds a slot of
/// `queue` until a thread takes it, so that those slots bound the tasks queued
/// while the threads are all busy: without one, work waits for it (within the
/// caller's deadline) instead of being queued.
async fn run_with_permit<T: Send + 'static, F: FnOnce() -> T + Send + 'static>(
    permits: &Arc<Semaphore>,
    queue: &Arc<Semaphore>,
    f: F,
) -> Result<T, &'static str> {
    // The work takes the permit & itself when it starts, the guard when nobody waits anymore
    let unstarted = Unstarted(Arc::new(Mutex::new(Some((
        permits
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| "verifier is shut down")?,
        f,
    )))));
    let slot = unstarted.0.clone();
    let queued = queue
        .clone()
        .acquire_owned()
        .await
        .map_err(|_| "verifier is shut down")?;
    let res = tokio::task::spawn_blocking(move || {
        // Taken by a thread: released whether the work runs or not
        drop(queued);
        let (_permit, f) = slot.lock().unwrap_or_else(PoisonError::into_inner).take()?;
        Some(f())
    })
    .await;

    match res {
        Ok(Some(v)) => Ok(v),
        // Not possible: the guard is only dropped below
        Ok(None) => Err("verification cancelled"),
        Err(_) => Err("verifier failed"),
    }
}

/// The permit of work on a blocking thread and the work itself, until the work
/// takes them when it starts. Releases both if it's dropped first: then the work
/// won't run.
struct Unstarted<F>(Arc<Mutex<Option<(OwnedSemaphorePermit, F)>>>);

impl<F> Drop for Unstarted<F> {
    fn drop(&mut self) {
        let unstarted = self.0.lock().unwrap_or_else(PoisonError::into_inner).take();
        drop(unstarted);
    }
}

#[cfg(test)]
mod test {
    use std::{
        net::{IpAddr, Ipv4Addr, Ipv6Addr},
        time::Duration,
    };

    use base64::Engine;
    use hickory_proto::rr::{Name, RData, Record, RecordType, rdata::TXT};
    use hickory_resolver::config::{
        ConnectionConfig, NameServerConfig, ResolveHosts, ResolverConfig, ResolverOpts,
    };
    use mail_auth::{
        AuthenticatedMessage, MessageAuthenticator,
        crypto::{Ed25519Key, HashAlgorithm},
        dkim::DkimSigner,
        headers::HeaderWriter,
        signer::Ready,
    };
    use sha2::{Digest, Sha256};
    use tokio::{sync::OwnedSemaphorePermit, task::JoinHandle};

    use super::*;
    use crate::{
        email,
        smtp::inbound::{
            SessionConfig, default_slow_lookups,
            dkim::base32,
            mail_from::test::{Capture, dns, new_session, new_session_ip, test_config},
        },
    };

    fn verify_config() -> SessionConfig {
        let mut cfg = test_config();
        cfg.skip_verification = false;
        cfg
    }

    /// Takes all the DKIM verification permits, so a verification can't start
    async fn block_verification(cfg: &mut SessionConfig) -> OwnedSemaphorePermit {
        cfg.set_verify_dkim_concurrency(1);
        cfg.verify_dkim_permits
            .clone()
            .acquire_owned()
            .await
            .unwrap()
    }

    fn message(body: impl Into<Bytes>) -> EmailMessage {
        EmailMessage {
            id: Uuid::nil(),
            mail_from: email!("a@b.c"),
            rcpt_to: vec![email!("d@e.f")],
            body: body.into(),
        }
    }

    async fn verify(
        session: &mut Session<Capture>,
        body: impl Into<Bytes>,
    ) -> Option<MessageError> {
        session.verify_message(&message(body)).await.unwrap()
    }

    /// Header block with `n` signatures, each with its own `l=`
    fn signed_message(n: usize, body_len: usize) -> Vec<u8> {
        let mut msg = b"From: a@b.c\r\nSubject: test\r\n".to_vec();
        for i in 0..n {
            msg.extend_from_slice(
                format!("ARC-Message-Signature: i=1; a=rsa-sha256; c=relaxed/relaxed; d=b.c; s=s; h=from; l={i}; bh=AAAA; b=AAAA\r\n").as_bytes(),
            );
        }
        msg.extend_from_slice(b"\r\n");
        msg.extend(std::iter::repeat_n(b'a', body_len));
        msg
    }

    #[tokio::test]
    async fn test_verify_message_parsing_failed() {
        let (mut session, out) = new_session(verify_config());

        for body in [&b""[..], b"foobarmessage\r\n", b"\r\nbody\r\n"] {
            assert!(matches!(
                verify(&mut session, body).await,
                Some(MessageError::ParsingFailed)
            ));
            assert_eq!(
                Capture::take(&out),
                "550 5.7.7 Failed to parse the message\r\n"
            );
        }
    }

    #[tokio::test]
    async fn test_verify_message_received_headers() {
        let (mut session, out) = new_session(verify_config());

        let body = "Received: x\r\n".repeat(50) + "\r\nbody";
        assert!(verify(&mut session, body).await.is_none());
        assert_eq!(Capture::take(&out), "");

        // Also when the names have whitespace in them, the way the verifier takes them
        for name in ["Received", "Received ", "RECEIVED\t", "received \t "] {
            let body = format!("{name}: x\r\n").repeat(51) + "\r\nbody";
            assert!(matches!(
                verify(&mut session, body).await,
                Some(MessageError::TooManyReceivedHeaders)
            ));
            assert_eq!(
                Capture::take(&out),
                "450 4.4.6 Too many 'Received' headers. Possible loop detected.\r\n"
            );
        }
    }

    /// Too many header fields are refused before delivery, with DKIM verification off too
    #[tokio::test]
    async fn test_verify_message_max_headers() {
        let (mut session, out) = new_session(verify_config());

        let body = "From: a@b.c\r\n".to_string() + &"a:\r\n".repeat(999) + "\r\nbody";
        assert!(verify(&mut session, body).await.is_none());
        assert_eq!(Capture::take(&out), "");

        // A message of the maximum size made of minimal header fields
        let body = "From: a@b.c\r\n".to_string() + &"a:\r\n".repeat(500_000) + "\r\nbody";
        assert!(matches!(
            verify(&mut session, body).await,
            Some(MessageError::TooManyHeaders)
        ));
        assert_eq!(Capture::take(&out), "552 5.3.4 Too many header fields.\r\n");

        // Permanently, also when there are too many 'Received' ones among them
        let body = "Received: x\r\n".repeat(1001) + "\r\nbody";
        assert!(matches!(
            verify(&mut session, body).await,
            Some(MessageError::TooManyHeaders)
        ));
        assert_eq!(Capture::take(&out), "552 5.3.4 Too many header fields.\r\n");
    }

    /// With DKIM verification off nothing is done with the signatures at all,
    /// however many there are
    #[tokio::test]
    async fn test_verify_message_ignores_signatures_without_dkim() {
        let mut cfg = verify_config();
        // Not what this test is about
        cfg.max_headers = usize::MAX;
        let (mut session, out) = new_session(cfg);

        let start = Instant::now();
        assert!(
            verify(&mut session, signed_message(20_000, 1024 * 1024))
                .await
                .is_none()
        );
        assert_eq!(Capture::take(&out), "");
        // Way more than a linear pass needs, even in a debug build
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "{:?}",
            start.elapsed()
        );
    }

    /// A message with too many signatures or headers isn't handed to the verifier
    #[tokio::test]
    async fn test_verify_dkim_limits() {
        let mut cfg = verify_config();
        cfg.verify_dkim = true;
        // So that the DKIM limit is the one that is hit
        cfg.max_headers = usize::MAX;
        // Any verification that gets started times out
        cfg.verify_dkim_timeout = Duration::from_millis(50);
        let _permit = block_verification(&mut cfg).await;
        let (mut session, out) = new_session(cfg);

        let refused = "550 5.7.20 Too many headers or signatures to verify.\r\n";

        // Signatures
        let res = verify(&mut session, signed_message(17, 100)).await;
        assert!(
            matches!(&res, Some(MessageError::DkimValidationFailed(v)) if v.contains("signatures (17, max 16)")),
            "{res:?}"
        );
        assert_eq!(Capture::take(&out), refused);

        // Signatures with whitespace in the name count too
        let body = "DKIM-Signature : v=1; a=rsa-sha256; d=b.c; s=s; h=from; bh=AAAA; b=AAAA\r\n"
            .repeat(17)
            + "\r\nbody";
        let res = verify(&mut session, body).await;
        assert!(
            matches!(&res, Some(MessageError::DkimValidationFailed(v)) if v.contains("signatures (17, max 16)")),
            "{res:?}"
        );
        assert_eq!(Capture::take(&out), refused);

        // Headers
        let body = "X-Foo: x\r\n".repeat(1001) + "\r\nbody";
        let res = verify(&mut session, body).await;
        assert!(
            matches!(&res, Some(MessageError::DkimValidationFailed(v)) if v.contains("header fields (1001, max 1000)")),
            "{res:?}"
        );
        assert_eq!(Capture::take(&out), refused);

        // Under the limits the verification is started (and times out)
        let res = verify(&mut session, signed_message(16, 100)).await;
        assert!(
            matches!(&res, Some(MessageError::DkimValidationFailed(v)) if v == "verification timed out"),
            "{res:?}"
        );
        assert_eq!(
            Capture::take(&out),
            "451 4.7.20 DKIM validation temporary failure.\r\n"
        );
    }

    /// A message with a `DKIM-Signature` field larger than the limit isn't handed
    /// to the verifier, however the field is folded or its name spelled
    #[tokio::test]
    async fn test_verify_dkim_signature_size_limit() {
        let mut cfg = verify_config();
        cfg.verify_dkim = true;
        cfg.verify_dkim_max_signature_size = 300;
        // Any verification that gets started times out
        cfg.verify_dkim_timeout = Duration::from_millis(50);
        let _permit = block_verification(&mut cfg).await;
        let (mut session, out) = new_session(cfg);

        // A field of `len` bytes, line endings included, listing many names
        let field = |name: &str, len: usize| {
            let head =
                format!("{name}: v=1; a=rsa-sha256; d=b.c; s=s; bh=AAAA; b=AAAA;\r\n\th=from");
            let names = ":x".chars().cycle().take(len - head.len() - 2);
            head + &names.collect::<String>() + "\r\n"
        };
        let message = |fields: &[String]| fields.concat() + "From: a@b.c\r\n\r\nbody";
        assert_eq!(field("DKIM-Signature", 301).len(), 301);

        for msg in [
            message(&[field("DKIM-Signature", 301)]),
            message(&[field("dkim-signature ", 301)]),
            message(&[field("DKIM-Signature\n ", 301)]),
            message(&[field("DKIM-Signature", 300), field("DKIM-Signature", 1000)]),
        ] {
            let res = verify(&mut session, msg.clone()).await;
            assert!(
                matches!(&res, Some(MessageError::DkimValidationFailed(v)) if v.starts_with("signature too large to verify (")),
                "{res:?} {msg:?}"
            );
            assert_eq!(
                Capture::take(&out),
                "550 5.7.20 Signature too large to verify.\r\n"
            );
        }

        // Under the limit the verification is started (and times out), whatever
        // the size of other signatures
        let other = "x".repeat(1000);
        for msg in [
            message(&[field("DKIM-Signature", 300), field("DKIM-Signature", 300)]),
            message(&[
                field("DKIM-Signature", 300),
                format!("ARC-Message-Signature: h={other}\r\nDKIM2-Signature: {other}\r\n"),
            ]),
        ] {
            let res = verify(&mut session, msg).await;
            assert!(
                matches!(&res, Some(MessageError::DkimValidationFailed(v)) if v == "verification timed out"),
                "{res:?}"
            );
            assert_eq!(
                Capture::take(&out),
                "451 4.7.20 DKIM validation temporary failure.\r\n"
            );
        }
    }

    /// Verifying the worst message that is still verified at the default limits
    /// takes way less than the verification timeout: the permit, held until the
    /// work is over, is never held much past the deadline. (A few seconds at most
    /// in a debug build, well under 0.1s in a release one. It's checked against
    /// half of the timeout, as it's wall-clock time that a loaded machine stretches.)
    ///
    /// The message is as large as may be sent by default, with as many header
    /// fields and signatures as may be verified. Each signature is as large as
    /// may be and lists as many names as `mail-auth` takes (256). For each one
    /// not in the message `mail-auth` goes through all the header fields, whose
    /// names are as long & differ from it only at their end. All the signatures
    /// cover a field with the rest of the message in it, hashed for each one.
    #[tokio::test]
    async fn test_verify_dkim_worst_case() {
        // The default of `smtp_server_max_message_size`
        const MAX_MESSAGE_SIZE: usize = 1950 * 1024;

        let mut cfg = verify_config();
        cfg.verify_dkim = true;
        let fields = cfg.verify_dkim_max_headers.min(cfg.max_headers);
        let signatures = cfg.verify_dkim_max_signatures;
        let max_size = cfg.verify_dkim_max_signature_size;

        let pkcs8 = Ed25519Key::generate_pkcs8().unwrap();
        let key = Ed25519Key::from_pkcs8_der(&pkcs8).unwrap();
        let record = format!(
            "v=DKIM1; k=ed25519; p={}",
            base64::engine::general_purpose::STANDARD.encode(key.public_key())
        );
        let dns = dns::FakeDns::new()
            .txt("s._domainkey.example.com", &record)
            .spawn()
            .await;
        cfg.authenticator = dns.authenticator.clone();

        // `n` names of `len` characters, all alike up to the end
        let names = |len: usize, end: char, n: usize| {
            (0..n)
                .map(|i| format!("{}{end}{i:05}", "x".repeat(len - 6)))
                .collect::<Vec<_>>()
        };
        let signer = |len: usize| {
            DkimSigner::from_key(Ed25519Key::from_pkcs8_der(&pkcs8).unwrap())
                .domain("example.com")
                .selector("s")
                .headers(
                    ["From".to_string(), "Subject".to_string()]
                        .into_iter()
                        .chain(names(len, 'h', 254)),
                )
        };
        let sign = |len: usize, msg: &str| signer(len).sign(msg.as_bytes()).unwrap().to_header();

        // The longest names that the signatures may have
        let len = (8..64)
            .take_while(|&len| sign(len, MSG).len() <= max_size)
            .last()
            .unwrap();
        let signature_len = sign(len, MSG).len();
        assert!(signature_len > max_size - 300, "{signature_len}");

        let mut msg = String::with_capacity(MAX_MESSAGE_SIZE);
        msg.push_str("From: a@example.com\r\n");
        for name in names(len, 'f', fields - signatures - 2) {
            msg.push_str(&name);
            msg.push_str(": x\r\n");
        }
        msg.push_str("Subject:");
        let line = " some words\tof a\t subject  that goes on   and on and on and on\r\n";
        let body = "\r\nbody\r\n";
        while msg.len() + line.len() + body.len() + signatures * signature_len <= MAX_MESSAGE_SIZE {
            msg.push_str(line);
        }
        msg.push_str(body);
        let msg = sign(len, &msg).repeat(signatures) + &msg;

        assert!(msg.len() <= MAX_MESSAGE_SIZE);
        assert!(msg.len() > MAX_MESSAGE_SIZE - 1024);
        let stats = HeaderStats::scan(msg.as_bytes());
        assert_eq!((stats.fields, stats.signatures), (fields, signatures));
        assert!(stats.max_dkim_signature <= max_size);

        let (mut session, out) = new_session(cfg.clone());
        let start = Instant::now();
        let res = session.run_dkim_verification(msg.clone().into()).await;
        let elapsed = start.elapsed();
        assert_eq!(res, Ok(vec![DkimResult::Pass; signatures]));
        assert!(elapsed < cfg.verify_dkim_timeout / 2, "{elapsed:?}");

        // And so it is accepted
        assert!(verify(&mut session, msg).await.is_none());
        assert_eq!(Capture::take(&out), "");
    }

    /// `mail-auth` ignores the signatures past the first `MAX_VERIFIED_DKIM_SIGNATURES`,
    /// so a message with more is refused even if the limit is set higher: in strict
    /// mode a bad signature after the good ones would otherwise let it pass
    #[tokio::test]
    async fn test_verify_dkim_signatures_past_mail_auth_limit() {
        let (good, good_key) = dkim_key("example.com", "good");
        // Same selector, other key: doesn't verify
        let (bad, _) = dkim_key("example.com", "good");
        let dns = dns::FakeDns::new()
            .txt("good._domainkey.example.com", &good_key)
            .spawn()
            .await;

        let mut cfg = verify_config();
        cfg.verify_dkim = true;
        cfg.verify_dkim_strict = true;
        cfg.verify_dkim_max_signatures = MAX_VERIFIED_DKIM_SIGNATURES * 2;
        cfg.authenticator = dns.authenticator.clone();
        let (mut session, out) = new_session(cfg);

        // `sign` puts its signature first
        let sign_good = |mut msg: String| {
            for _ in 0..MAX_VERIFIED_DKIM_SIGNATURES {
                msg = sign(&good, &msg);
            }
            msg
        };

        // As many good ones as get verified: passes
        let msg = sign_good(MSG.to_string());
        assert!(verify(&mut session, msg).await.is_none());
        assert_eq!(Capture::take(&out), "");

        // A bad one after them: refused, not verified with it left out
        let msg = sign_good(sign(&bad, MSG));
        let res = verify(&mut session, msg).await;
        assert!(
            matches!(&res, Some(MessageError::DkimValidationFailed(v)) if v.contains("signatures (17, max 16)")),
            "{res:?}"
        );
        assert_eq!(
            Capture::take(&out),
            "550 5.7.20 Too many headers or signatures to verify.\r\n"
        );
    }

    /// The verification has a deadline, bounded by the session TTL too.
    /// Waiting for the concurrency limit counts against it.
    #[tokio::test]
    async fn test_verify_dkim_deadline() {
        for (timeout, ttl) in [
            (Duration::from_millis(50), Duration::from_secs(600)),
            (Duration::from_secs(600), Duration::from_millis(50)),
        ] {
            let mut cfg = verify_config();
            cfg.verify_dkim = true;
            cfg.verify_dkim_timeout = timeout;
            cfg.max_session_duration = ttl;
            let _permit = block_verification(&mut cfg).await;
            let (mut session, out) = new_session(cfg);

            let start = Instant::now();
            let res = verify(&mut session, signed_message(1, 100)).await;
            assert!(start.elapsed() < Duration::from_secs(5));
            assert!(
                matches!(&res, Some(MessageError::DkimValidationFailed(v)) if v == "verification timed out"),
                "{res:?}"
            );
            assert_eq!(
                Capture::take(&out),
                "451 4.7.20 DKIM validation temporary failure.\r\n"
            );
        }
    }

    /// The deadline stops the verification itself, not just the waiting for it:
    /// slow DNS lookups don't keep the permit, so other messages don't wait for them
    #[tokio::test]
    async fn test_verify_dkim_deadline_releases_the_permit() {
        let bh = base64::engine::general_purpose::STANDARD.encode(Sha256::digest(b"hi\r\n"));

        // Every key lookup goes unanswered: 16 x 250ms of resolver timeouts
        let mut dns = dns::FakeDns::new();
        let mut body = String::new();
        for i in 0..16 {
            dns = dns.answer(
                &format!("s{i}._domainkey.example.com"),
                RecordType::TXT,
                dns::Answer::Drop,
            );
            body += &format!(
                "DKIM-Signature: v=1; a=rsa-sha256; c=simple/simple; d=example.com; \
                 s=s{i}; h=from; bh={bh}; b=AAAA\r\n"
            );
        }
        body += "From: a@b.c\r\n\r\nhi\r\n";
        let dns = dns.spawn().await;

        let mut cfg = verify_config();
        cfg.verify_dkim = true;
        cfg.authenticator = dns.authenticator.clone();
        cfg.verify_dkim_timeout = Duration::from_millis(300);
        cfg.set_verify_dkim_concurrency(1);
        let permits = cfg.verify_dkim_permits.clone();
        let (mut session, out) = new_session(cfg);

        // The lookups that didn't finish in time are temporary failures
        let res = verify(&mut session, body).await;
        assert!(
            matches!(&res, Some(MessageError::DkimValidationFailed(v)) if v.ends_with("not looked up in time")),
            "{res:?}"
        );
        assert_eq!(
            Capture::take(&out),
            "451 4.7.20 DKIM validation temporary failure.\r\n"
        );

        // The permit comes back right after the deadline, not after all the lookups
        assert!(
            tokio::time::timeout(Duration::from_secs(1), permits.acquire_owned())
                .await
                .is_ok(),
            "the timed out verification still holds its permit"
        );
    }

    /// The whole verification, including DNS lookups, works from the blocking thread
    #[tokio::test]
    async fn test_verify_dkim() {
        // Empty zone: no key is found for any signature
        let dns = dns::FakeDns::new().spawn().await;

        let mut cfg = verify_config();
        cfg.verify_dkim = true;
        cfg.authenticator = dns.authenticator.clone();
        cfg.set_verify_dkim_concurrency(1);
        let (mut session, out) = new_session(cfg);

        // No signatures - nothing to verify
        assert!(
            verify(&mut session, "From: a@b.c\r\n\r\nhi\r\n")
                .await
                .is_none()
        );
        assert_eq!(Capture::take(&out), "");

        // A signature with the right body hash, so its key is looked up
        let bh = base64::engine::general_purpose::STANDARD.encode(Sha256::digest(b"hi\r\n"));
        let body = format!(
            "DKIM-Signature: v=1; a=rsa-sha256; c=simple/simple; d=example.com; \
             s=sel; h=from; bh={bh}; b=AAAA\r\nFrom: a@b.c\r\n\r\nhi\r\n"
        );
        let res = verify(&mut session, body).await;
        assert!(
            matches!(&res, Some(MessageError::DkimValidationFailed(v)) if v.contains("DNS record not found")),
            "{res:?}"
        );
        assert_eq!(
            Capture::take(&out),
            "550 5.7.20 DKIM validation failed.\r\n"
        );
    }

    /// A new signing key for `<selector>._domainkey.<domain>` & its DNS record
    fn dkim_key(domain: &str, selector: &str) -> (DkimSigner<Ed25519Key, Ready>, String) {
        let key = Ed25519Key::from_pkcs8_der(&Ed25519Key::generate_pkcs8().unwrap()).unwrap();
        let record = format!(
            "v=DKIM1; k=ed25519; p={}",
            base64::engine::general_purpose::STANDARD.encode(key.public_key())
        );

        let signer = DkimSigner::from_key(key)
            .domain(domain)
            .selector(selector)
            .headers(["From", "Subject"]);

        (signer, record)
    }

    fn sign(signer: &DkimSigner<Ed25519Key, Ready>, msg: &str) -> String {
        format!("{}{msg}", signer.sign(msg.as_bytes()).unwrap().to_header())
    }

    const MSG: &str = "From: a@example.org\r\nSubject: hi\r\n\r\nhello\r\n";

    /// The verification gets the same results as `mail-auth` making the lookups
    /// itself, for all kinds of signatures and lookup outcomes
    #[tokio::test]
    async fn test_verify_dkim_results() {
        let (good, good_key) = dkim_key("example.com", "good");
        let (other, _) = dkim_key("example.com", "good");
        let (missing, _) = dkim_key("example.com", "missing");
        let (stalled, _) = dkim_key("example.com", "stalled");
        let (bad_key, _) = dkim_key("example.com", "bad");
        let (atps, atps_key) = dkim_key("example.net", "atps");
        let atps = atps.atps("example.org");
        let (atps_hashed, atps_hashed_key) = dkim_key("example.net", "atps2");
        let atps_hashed = atps_hashed
            .atps("example.org")
            .atps_hash(HashAlgorithm::Sha256);
        let (reporting, _) = dkim_key("example.com", "missing");
        let reporting = reporting.reporting(true);

        let dns = dns::FakeDns::new()
            .txt("good._domainkey.example.com", &good_key)
            .txt("atps._domainkey.example.net", &atps_key)
            .txt("atps2._domainkey.example.net", &atps_hashed_key)
            .txt("bad._domainkey.example.com", "v=DKIM1; k=foo; p=AAAA")
            .answer(
                "stalled._domainkey.example.com",
                RecordType::TXT,
                dns::Answer::ServFail,
            )
            .txt("example.net._atps.example.org", "v=ATPS1;")
            .txt(
                &format!(
                    "{}._atps.example.org",
                    base32(&Sha256::digest(b"example.net"))
                ),
                "v=ATPS1;",
            )
            .txt("_report._domainkey.example.com", "ra=dmarc; rp=100; rr=all")
            .spawn()
            .await;

        let mut cfg = verify_config();
        cfg.verify_dkim = true;
        cfg.authenticator = dns.authenticator.clone();
        let (session, _) = new_session(cfg);

        let tampered = sign(&good, MSG).replace("hello", "jello");
        for (msg, expect) in [
            (MSG.to_string(), vec![]),
            (sign(&good, MSG), vec![DkimResult::Pass]),
            (sign(&other, MSG), vec![]),
            (tampered, vec![]),
            (sign(&missing, MSG), vec![]),
            (sign(&stalled, MSG), vec![]),
            (sign(&bad_key, MSG), vec![]),
            (sign(&atps, MSG), vec![DkimResult::Pass]),
            (sign(&atps_hashed, MSG), vec![DkimResult::Pass]),
            (
                sign(&atps, &MSG.replace("example.org", "example.info")),
                vec![],
            ),
            (sign(&reporting, MSG), vec![]),
            (sign(&good, &sign(&missing, MSG)), vec![]),
        ] {
            let res = session.run_dkim_verification(msg.clone().into()).await;

            let parsed = AuthenticatedMessage::parse(msg.as_bytes()).unwrap();
            let theirs = session
                .cfg
                .authenticator
                .verify_dkim(&parsed)
                .await
                .into_iter()
                .map(|x| x.result().clone())
                .collect::<Vec<_>>();

            assert_eq!(res.as_ref(), Ok(&theirs), "{msg}");
            // Some of them pin the expected outcome too, so that it's not a pair of failures
            if !expect.is_empty() {
                assert_eq!(theirs, expect, "{msg}");
            }
        }
    }

    /// The DNS lookups don't take a permit, so messages whose lookups never get an
    /// answer, from more sessions than there are permits, don't hold up the
    /// verification of other messages
    #[tokio::test]
    async fn test_stalled_lookups_dont_take_the_permits() {
        let (good, good_key) = dkim_key("example.com", "good");
        let mut dns = dns::FakeDns::new().txt("good._domainkey.example.com", &good_key);

        // Every key lookup goes unanswered: 8 x 250ms of resolver timeouts
        let mut stalling = MSG.to_string();
        for i in 0..8 {
            let (signer, _) = dkim_key("example.com", &format!("s{i}"));
            dns = dns.answer(
                &format!("s{i}._domainkey.example.com"),
                RecordType::TXT,
                dns::Answer::Drop,
            );
            stalling = sign(&signer, &stalling);
        }
        let dns = dns.spawn().await;

        let mut cfg = verify_config();
        cfg.verify_dkim = true;
        cfg.authenticator = dns.authenticator.clone();
        cfg.verify_dkim_timeout = Duration::from_secs(10);
        cfg.set_verify_dkim_concurrency(1);
        let permits = cfg.verify_dkim_permits.clone();

        let stuck = (0..4)
            .map(|_| {
                let (mut session, _) = new_session(cfg.clone());
                let msg = stalling.clone();
                tokio::spawn(async move { verify(&mut session, msg).await })
            })
            .collect::<Vec<_>>();

        // All of them are waiting for their lookups, none for or with the permit
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(permits.available_permits(), 1);
        assert!(stuck.iter().all(|x| !x.is_finished()));

        // Another client: the lookups of each client are limited too
        let start = Instant::now();
        let (mut session, out) = new_session_ip(cfg.clone(), "10.0.0.1".parse().unwrap());
        assert!(verify(&mut session, sign(&good, MSG)).await.is_none());
        assert!(verify(&mut session, MSG).await.is_none());
        assert!(
            start.elapsed() < Duration::from_secs(1),
            "{:?}",
            start.elapsed()
        );
        assert_eq!(Capture::take(&out), "");

        // They do end, with temporary errors
        for v in stuck {
            let res = v.await.unwrap();
            assert!(
                matches!(&res, Some(MessageError::DkimValidationFailed(_))),
                "{res:?}"
            );
        }
    }

    /// A lookup that wasn't made beforehand isn't made with the permit held:
    /// a key record whose name is also the one of a report record, that the
    /// resolver doesn't keep
    #[tokio::test]
    async fn test_verify_dkim_never_waits_with_the_permit() {
        let (signer, key) = dkim_key("example.com", "_report");
        let signer = signer.reporting(true);

        let name = "_report._domainkey.example.com";
        let record = Record::from_rdata(
            Name::from_utf8(name).unwrap(),
            0,
            RData::TXT(TXT::try_from(key).unwrap()),
        );
        let dns = dns::FakeDns::new()
            .answer(name, RecordType::TXT, dns::Answer::Records(vec![record]))
            .spawn()
            .await;

        let mut cfg = verify_config();
        cfg.verify_dkim = true;
        cfg.authenticator = dns.authenticator.clone();
        let (session, _) = new_session(cfg);

        // Doesn't pass, so its report record is looked up too
        let msg = sign(&signer, MSG).replace("hello", "jello");
        assert_eq!(
            session.run_dkim_verification(msg.into()).await,
            Err("verification needs a lookup that was not made beforehand")
        );
    }

    /// An authenticator for the fake DNS server that waits long for its answers
    fn slow_authenticator(dns: &dns::RunningDns) -> Arc<MessageAuthenticator> {
        let mut connection = ConnectionConfig::udp();
        connection.port = dns.addr.port();
        let name_server = NameServerConfig::new(dns.addr.ip(), true, vec![connection]);

        let mut opts = ResolverOpts::default();
        opts.use_hosts_file = ResolveHosts::Never;
        opts.try_tcp_on_error = false;
        opts.validate = false;
        opts.timeout = Duration::from_secs(30);
        opts.attempts = 1;

        Arc::new(
            MessageAuthenticator::new(
                ResolverConfig::from_parts(None, vec![], vec![name_server]),
                opts,
            )
            .unwrap(),
        )
    }

    /// A signature whose key lookup takes long doesn't take the others down with it:
    /// the lookups are cut short in time to verify what they came up with
    #[tokio::test]
    async fn test_slow_lookup_doesnt_fail_other_signatures() {
        let (good, good_key) = dkim_key("example.com", "good");
        let (slow, _) = dkim_key("example.net", "slow");
        let dns = dns::FakeDns::new()
            .txt("good._domainkey.example.com", &good_key)
            .answer(
                "slow._domainkey.example.net",
                RecordType::TXT,
                dns::Answer::Drop,
            )
            .spawn()
            .await;

        let mut cfg = verify_config();
        cfg.verify_dkim = true;
        cfg.authenticator = slow_authenticator(&dns);
        cfg.verify_dkim_timeout = Duration::from_secs(1);

        // A bogus signature (body hash doesn't match) & a valid one whose key
        // isn't to be had, each before a good one
        let bogus = "DKIM-Signature: v=1; a=rsa-sha256; c=simple/simple; d=example.net; \
                     s=slow; h=from; bh=AAAA; b=AAAA\r\n"
            .to_string()
            + &sign(&good, MSG);
        let valid = sign(&slow, &sign(&good, MSG));

        for msg in [&bogus, &valid] {
            let (mut session, out) = new_session(cfg.clone());
            let start = Instant::now();
            assert!(verify(&mut session, msg.clone()).await.is_none(), "{msg}");
            assert!(start.elapsed() < Duration::from_secs(1));
            assert_eq!(Capture::take(&out), "");
        }

        // The one that wasn't looked up in time is a temporary failure,
        // which fails the message in strict mode
        cfg.verify_dkim_strict = true;
        let (mut session, out) = new_session(cfg);
        let res = verify(&mut session, valid).await;
        assert!(
            matches!(&res, Some(MessageError::DkimValidationFailed(v)) if v.ends_with("not looked up in time")),
            "{res:?}"
        );
        assert_eq!(
            Capture::take(&out),
            "451 4.7.20 DKIM validation temporary failure.\r\n"
        );
    }

    /// The lookups in flight are limited for each client too, so one with many
    /// sessions can't take all of them: other clients' lookups are still made
    #[tokio::test]
    async fn test_one_client_cant_take_all_lookup_slots() {
        let (good, good_key) = dkim_key("example.com", "good");
        let mut dns = dns::FakeDns::new().txt("good._domainkey.example.com", &good_key);

        // None of these lookups gets an answer
        let mut stalling = MSG.to_string();
        for i in 0..8 {
            let (signer, _) = dkim_key("example.com", &format!("s{i}"));
            dns = dns.answer(
                &format!("s{i}._domainkey.example.com"),
                RecordType::TXT,
                dns::Answer::Drop,
            );
            stalling = sign(&signer, &stalling);
        }
        let dns = dns.spawn().await;

        let mut cfg = verify_config();
        cfg.verify_dkim = true;
        cfg.authenticator = slow_authenticator(&dns);
        cfg.verify_dkim_timeout = Duration::from_secs(10);
        cfg.set_verify_dkim_lookups(4, 2);
        let slots = cfg.verify_dkim_lookups.clone();

        // Many sessions of one client, from two addresses of its IPv6 /64
        let stuck = (0..6)
            .map(|i| {
                let ip = if i % 2 == 0 {
                    "2001:db8::1"
                } else {
                    "2001:db8::2"
                };
                let (mut session, _) = new_session_ip(cfg.clone(), ip.parse().unwrap());
                let msg = stalling.clone();
                tokio::spawn(async move { verify(&mut session, msg).await })
            })
            .collect::<Vec<_>>();

        // It has only its own share of the lookups in flight
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(slots.available_permits(), 2);

        let start = Instant::now();
        let (mut session, out) = new_session(cfg.clone());
        assert!(verify(&mut session, sign(&good, MSG)).await.is_none());
        assert!(
            start.elapsed() < Duration::from_secs(1),
            "{:?}",
            start.elapsed()
        );
        assert_eq!(Capture::take(&out), "");
        assert_eq!(slots.available_permits(), 2);

        for v in stuck {
            v.abort();
        }
    }

    /// Waits until `f` is true, for at most 5s
    async fn eventually(f: impl Fn() -> bool) -> bool {
        let start = Instant::now();
        while !f() {
            if start.elapsed() > Duration::from_secs(5) {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        true
    }

    /// A sender with many /64s of one /48 and several dozen unrelated clients (each
    /// an IPv4 address of a /24 of its own) keep all the lookup slots that slow
    /// lookups may hold taken with stalled lookups, with many more of them waiting,
    /// for as long as they like. The /48 has no more than its network's share of
    /// them, and a validly signed message from yet another client still gets its
    /// key looked up & is accepted in time: its network isn't a slow one, so it
    /// gets one of the slots kept for the others.
    #[tokio::test]
    async fn test_many_clients_cant_starve_others_of_lookup_slots() {
        let (good, good_key) = dkim_key("example.com", "good");
        let mut dns = dns::FakeDns::new().txt("good._domainkey.example.com", &good_key);

        // None of these lookups gets an answer
        let mut stalling = MSG.to_string();
        for i in 0..8 {
            let (signer, _) = dkim_key("example.net", &format!("s{i}"));
            dns = dns.answer(
                &format!("s{i}._domainkey.example.net"),
                RecordType::TXT,
                dns::Answer::Drop,
            );
            stalling = sign(&signer, &stalling);
        }
        let dns = dns.spawn().await;

        let mut cfg = verify_config();
        cfg.verify_dkim = true;
        // Only the lookup time limit ends the stalled lookups
        cfg.authenticator = slow_authenticator(&dns);
        let lookup_timeout = Duration::from_millis(400);
        cfg.verify_dkim_lookup_timeout = Some(lookup_timeout);
        let (max, max_per_network, max_per_client) = (32, 16, 8);
        cfg.set_verify_dkim_lookup_limits(max, max_per_network, max_per_client);
        let slots = cfg.verify_dkim_lookups.clone();
        let max_slow = default_slow_lookups(max);

        // The same slots: the stalling messages are still waiting for theirs when
        // the good one's deadline (2s for the lookups) is long past
        let mut stalling_cfg = cfg.clone();
        stalling_cfg.verify_dkim_timeout = Duration::from_secs(60);
        cfg.verify_dkim_timeout = Duration::from_secs(3);

        // Each session sends the stalling message over & over
        let attack = |ip: String| {
            let (mut session, _) = new_session_ip(stalling_cfg.clone(), ip.parse().unwrap());
            let msg = stalling.clone();
            tokio::spawn(async move {
                loop {
                    verify(&mut session, msg.clone()).await;
                }
            })
        };

        // Many /64s of one /48: it takes no more than its share
        let mut attackers = (0..64)
            .map(|i| attack(format!("2001:db8:1:{i:x}::1")))
            .collect::<Vec<_>>();
        let network = dkim::network_key("2001:db8:1::1".parse().unwrap());
        assert!(
            eventually(|| {
                let held = slots.held(network);
                held == max_per_network && slots.available_permits() == max - held
            })
            .await
        );

        // Unrelated clients take all of the others that slow lookups may hold &
        // queue up for more. First come, first served, a lookup would wait behind
        // them for more than the 2s it has: each of the stalled ones holds its
        // slot for 400ms.
        attackers.extend((0..32).map(|i| attack(format!("10.0.{i}.1"))));
        assert!(
            eventually(|| {
                let waiting = u32::try_from(slots.waiting() / max).unwrap();
                waiting * lookup_timeout > Duration::from_secs(2)
                    && slots.slow() == max_slow
                    && slots.available_permits() == max - max_slow
            })
            .await
        );
        assert!(slots.held(network) <= max_per_network);

        let start = Instant::now();
        let (mut session, out) = new_session_ip(cfg.clone(), "192.0.2.1".parse().unwrap());
        let res = verify(&mut session, sign(&good, MSG)).await;
        assert!(res.is_none(), "{res:?} after {:?}", start.elapsed());
        assert_eq!(Capture::take(&out), "");
        assert!(
            start.elapsed() < lookup_timeout * 3,
            "{:?}",
            start.elapsed()
        );

        // They're still at it
        assert_eq!(slots.slow(), max_slow);
        assert!(slots.held(network) <= max_per_network);

        for v in attackers {
            v.abort();
        }
    }

    /// A message whose two key lookups never get an answer
    fn stalling_message(dns: dns::FakeDns) -> (String, dns::FakeDns) {
        let mut dns = dns;
        let mut msg = MSG.to_string();
        for i in 0..2 {
            let (signer, _) = dkim_key("example.net", &format!("s{i}"));
            dns = dns.answer(
                &format!("s{i}._domainkey.example.net"),
                RecordType::TXT,
                dns::Answer::Drop,
            );
            msg = sign(&signer, &msg);
        }
        (msg, dns)
    }

    /// Clients that keep sending the message, each over & over in a session
    /// of its own: their lookups are made with the slots of `cfg`
    fn attack(cfg: &SessionConfig, msg: &str, ips: Vec<IpAddr>) -> Vec<JoinHandle<()>> {
        ips.into_iter()
            .map(|ip| {
                let (mut session, _) = new_session_ip(cfg.clone(), ip);
                let msg = msg.to_string();
                tokio::spawn(async move {
                    loop {
                        verify(&mut session, msg.clone()).await;
                    }
                })
            })
            .collect()
    }

    /// As many networks as there are lookup slots, and four times as many, each
    /// keeping one stalled lookup in flight & another one waiting for as long as
    /// they like. Their networks are slow ones, so they hold no more than the slots
    /// slow lookups may: a validly signed message from another network gets its
    /// key looked up & is accepted right away, and so is a burst of them from one
    /// network. Round robin between networks, it would wait for each of them to get
    /// a slot first, up to the lookup time limit for each `max` of them.
    #[tokio::test]
    async fn test_slow_networks_cant_starve_others_of_lookup_slots() {
        let (good, good_key) = dkim_key("example.com", "good");
        let dns = dns::FakeDns::new().txt("good._domainkey.example.com", &good_key);
        let (stalling, dns) = stalling_message(dns);
        let dns = dns.spawn().await;

        let max = 16;
        let max_slow = default_slow_lookups(max);
        let lookup_timeout = Duration::from_millis(400);

        for networks in [max, max * 4] {
            let mut cfg = verify_config();
            cfg.verify_dkim = true;
            // Only the lookup time limit ends the stalled lookups
            cfg.authenticator = slow_authenticator(&dns);
            cfg.verify_dkim_lookup_timeout = Some(lookup_timeout);
            cfg.set_verify_dkim_lookup_limits(max, 4, 2);
            let slots = cfg.verify_dkim_lookups.clone();

            // The same slots: the stalling messages don't give up
            let mut stalling_cfg = cfg.clone();
            stalling_cfg.verify_dkim_timeout = Duration::from_secs(60);
            cfg.verify_dkim_timeout = Duration::from_secs(3);

            let ips = (0..networks)
                .map(|i| IpAddr::V4(Ipv4Addr::new(10, 0, u8::try_from(i).unwrap(), 1)))
                .collect::<Vec<_>>();
            let attackers = attack(&stalling_cfg, &stalling, ips.clone());

            assert!(
                eventually(|| {
                    slots.slow() == max_slow
                        && slots.available_permits() == max - max_slow
                        && slots.waiting() >= networks
                        && ips.iter().all(|x| slots.is_slow(dkim::network_key(*x)))
                })
                .await,
                "{networks}: {} slow, {} free, {} waiting",
                slots.slow(),
                slots.available_permits(),
                slots.waiting()
            );

            let start = Instant::now();
            let (mut session, out) = new_session_ip(cfg.clone(), "192.0.2.1".parse().unwrap());
            let res = verify(&mut session, sign(&good, MSG)).await;
            assert!(
                res.is_none(),
                "{networks}: {res:?} after {:?}",
                start.elapsed()
            );
            assert_eq!(Capture::take(&out), "");
            assert!(
                start.elapsed() < lookup_timeout,
                "{networks}: {:?}",
                start.elapsed()
            );

            // A burst from the sessions of four clients of one network
            let start = Instant::now();
            let burst = (1..=4)
                .map(|i| {
                    let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, i));
                    let (mut session, out) = new_session_ip(cfg.clone(), ip);
                    let msg = sign(&good, MSG);
                    tokio::spawn(async move { (verify(&mut session, msg).await, out) })
                })
                .collect::<Vec<_>>();
            for v in burst {
                let (res, out) = v.await.unwrap();
                assert!(
                    res.is_none(),
                    "{networks}: {res:?} after {:?}",
                    start.elapsed()
                );
                assert_eq!(Capture::take(&out), "");
            }
            assert!(
                start.elapsed() < lookup_timeout,
                "{networks}: {:?}",
                start.elapsed()
            );

            // They're still at it (their lookups that end are replaced, eventually)
            assert!(
                eventually(|| slots.slow() == max_slow && slots.waiting() >= networks).await,
                "{networks}: {} slow, {} waiting",
                slots.slow(),
                slots.waiting()
            );

            for v in attackers {
                v.abort();
            }
        }
    }

    /// Clients in 256 /48s of one IPv6 /32 keep stalled lookups in flight & more
    /// waiting, for as long as they like: together they hold no more than the
    /// prefix's share of the slots, so a lookup of another network gets one
    /// right away, even with no slots kept for quick lookups
    #[tokio::test]
    async fn test_prefix_cant_take_all_lookup_slots() {
        let (good, good_key) = dkim_key("example.com", "good");
        let dns = dns::FakeDns::new().txt("good._domainkey.example.com", &good_key);
        let (stalling, dns) = stalling_message(dns);
        let dns = dns.spawn().await;

        let mut cfg = verify_config();
        cfg.verify_dkim = true;
        cfg.authenticator = slow_authenticator(&dns);
        let lookup_timeout = Duration::from_millis(400);
        cfg.verify_dkim_lookup_timeout = Some(lookup_timeout);
        let max = 32;
        cfg.set_verify_dkim_lookup_limits(max, 2, 2);
        cfg.set_verify_dkim_slow_lookups(max);
        let max_per_prefix = max / 4;
        let slots = cfg.verify_dkim_lookups.clone();

        let mut stalling_cfg = cfg.clone();
        stalling_cfg.verify_dkim_timeout = Duration::from_secs(60);
        cfg.verify_dkim_timeout = Duration::from_secs(3);

        let networks = (0..256)
            .map(|i| IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, i, 0, 0, 0, 0, 1)))
            .collect::<Vec<_>>();
        let attackers = attack(&stalling_cfg, &stalling, networks.clone());
        let held = || {
            networks
                .iter()
                .map(|x| slots.held(dkim::network_key(*x)))
                .sum::<usize>()
        };

        assert!(
            eventually(
                || held() == max_per_prefix && slots.available_permits() == max - max_per_prefix
            )
            .await,
            "{} held, {} free",
            held(),
            slots.available_permits()
        );

        // Their stalled lookups end & others take their place, no more of them
        tokio::time::sleep(lookup_timeout * 2).await;
        assert!(
            eventually(
                || held() == max_per_prefix && slots.available_permits() == max - max_per_prefix
            )
            .await,
            "{} held, {} free",
            held(),
            slots.available_permits()
        );

        let start = Instant::now();
        let (mut session, out) = new_session_ip(cfg.clone(), "2001:db9::1".parse().unwrap());
        let res = verify(&mut session, sign(&good, MSG)).await;
        assert!(res.is_none(), "{res:?} after {:?}", start.elapsed());
        assert_eq!(Capture::take(&out), "");
        assert!(start.elapsed() < lookup_timeout, "{:?}", start.elapsed());

        // They're still at it (their lookups that end are replaced, eventually)
        assert!(
            eventually(|| held() == max_per_prefix).await,
            "{} held",
            held()
        );

        for v in attackers {
            v.abort();
        }
    }

    /// Clients in 64 /48s of one IPv6 /32, and in as many IPv4 networks as there
    /// are lookup slots, keep stalled lookups in flight & more waiting, for as long
    /// as they like: the slow lookups hold all the slots they may, and the /32's
    /// lookups that wait for one of those hold none of the /32's share. So a
    /// validly signed message from another /48 of the /32 still gets its key looked
    /// up & is accepted: its network isn't a slow one, so it gets one of the slots
    /// kept for the others, or the next one of the /32's that frees up. If the
    /// /32's share were taken first come, first served, it would wait behind all
    /// of the stalled lookups for it.
    #[tokio::test]
    async fn test_prefix_cant_block_its_other_networks() {
        let (good, good_key) = dkim_key("example.com", "good");
        let dns = dns::FakeDns::new().txt("good._domainkey.example.com", &good_key);
        let (stalling, dns) = stalling_message(dns);
        let dns = dns.spawn().await;

        let mut cfg = verify_config();
        cfg.verify_dkim = true;
        cfg.authenticator = slow_authenticator(&dns);
        let lookup_timeout = Duration::from_millis(400);
        cfg.verify_dkim_lookup_timeout = Some(lookup_timeout);
        let max = 32;
        cfg.set_verify_dkim_lookup_limits(max, 2, 2);
        let (max_slow, max_per_prefix) = (default_slow_lookups(max), max / 4);
        let slots = cfg.verify_dkim_lookups.clone();
        assert_eq!(slots.max_per_prefix(), max_per_prefix);

        let mut stalling_cfg = cfg.clone();
        stalling_cfg.verify_dkim_timeout = Duration::from_secs(60);
        cfg.verify_dkim_timeout = Duration::from_secs(3);

        let prefix = (0..64)
            .map(|i| IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, i, 0, 0, 0, 0, 1)))
            .collect::<Vec<_>>();
        let others = (0..max)
            .map(|i| IpAddr::V4(Ipv4Addr::new(10, 0, u8::try_from(i).unwrap(), 1)))
            .collect::<Vec<_>>();
        let ips = prefix.iter().chain(&others).copied().collect::<Vec<_>>();
        let attackers = attack(&stalling_cfg, &stalling, ips.clone());
        let held = || {
            prefix
                .iter()
                .map(|x| slots.held(dkim::network_key(*x)))
                .sum::<usize>()
        };

        assert!(
            eventually(|| {
                slots.slow() == max_slow
                    && held() <= max_per_prefix
                    && slots.waiting() >= others.len()
                    && ips.iter().all(|x| slots.is_slow(dkim::network_key(*x)))
            })
            .await,
            "{} slow, {} held by the /32, {} waiting",
            slots.slow(),
            held(),
            slots.waiting()
        );

        let start = Instant::now();
        let ip = "2001:db8:ffff::1".parse().unwrap();
        let (mut session, out) = new_session_ip(cfg.clone(), ip);
        let res = verify(&mut session, sign(&good, MSG)).await;
        assert!(res.is_none(), "{res:?} after {:?}", start.elapsed());
        assert_eq!(Capture::take(&out), "");

        // They're still at it (their lookups that end are replaced, eventually)
        assert!(
            eventually(|| slots.slow() == max_slow && held() <= max_per_prefix).await,
            "{} slow, {} held by the /32",
            slots.slow(),
            held()
        );

        for v in attackers {
            v.abort();
        }
    }

    /// A lookup holds its global slot no longer than the lookup time limit,
    /// even with plenty of time left until the deadline
    #[tokio::test]
    async fn test_lookup_time_limit() {
        let (good, good_key) = dkim_key("example.com", "good");
        let (slow, _) = dkim_key("example.net", "slow");
        let dns = dns::FakeDns::new()
            .txt("good._domainkey.example.com", &good_key)
            .answer(
                "slow._domainkey.example.net",
                RecordType::TXT,
                dns::Answer::Drop,
            )
            .spawn()
            .await;

        let mut cfg = verify_config();
        cfg.verify_dkim = true;
        cfg.authenticator = slow_authenticator(&dns);
        // Way more than the lookup time limit
        cfg.verify_dkim_timeout = Duration::from_secs(30);
        cfg.verify_dkim_lookup_timeout = Some(Duration::from_millis(200));
        let slots = cfg.verify_dkim_lookups.clone();
        let (mut session, out) = new_session(cfg.clone());
        let msg = sign(&slow, &sign(&good, MSG));

        let start = Instant::now();
        let verification = tokio::spawn({
            let msg = msg.clone();
            async move { (verify(&mut session, msg).await, out) }
        });

        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(slots.available_permits(), 255);

        // The good signature passes, the other one is a temporary error
        let (res, out) = verification.await.unwrap();
        assert!(res.is_none(), "{res:?}");
        assert_eq!(Capture::take(&out), "");
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "{:?}",
            start.elapsed()
        );
        assert_eq!(slots.available_permits(), 256);

        cfg.verify_dkim_strict = true;
        let (mut session, out) = new_session(cfg);
        let res = verify(&mut session, msg).await;
        assert!(
            matches!(&res, Some(MessageError::DkimValidationFailed(v)) if v.ends_with("not looked up in time")),
            "{res:?}"
        );
        assert_eq!(
            Capture::take(&out),
            "451 4.7.20 DKIM validation temporary failure.\r\n"
        );
    }

    /// The lookup time limit is a sixth of the DKIM timeout by default, at most 5s
    #[test]
    fn test_lookup_time_limit_default() {
        let mut cfg = verify_config();
        assert_eq!(cfg.dkim_lookup_timeout(), Duration::from_secs(5));
        cfg.verify_dkim_timeout = Duration::from_secs(12);
        assert_eq!(cfg.dkim_lookup_timeout(), Duration::from_secs(2));
        cfg.verify_dkim_lookup_timeout = Some(Duration::from_secs(3));
        assert_eq!(cfg.dkim_lookup_timeout(), Duration::from_secs(3));
    }

    /// Waiting for a lookup slot counts against the verification deadline, and
    /// leaves time for verifying: lookups not made are temporary failures
    #[tokio::test]
    async fn test_waiting_for_a_lookup_slot_is_bounded() {
        let (good, good_key) = dkim_key("example.com", "good");
        let dns = dns::FakeDns::new()
            .txt("good._domainkey.example.com", &good_key)
            .spawn()
            .await;

        let mut cfg = verify_config();
        cfg.verify_dkim = true;
        cfg.authenticator = dns.authenticator.clone();
        cfg.verify_dkim_timeout = Duration::from_millis(300);
        cfg.set_verify_dkim_lookups(1, 1);
        let _slot = cfg
            .verify_dkim_lookups
            .acquire("10.0.0.1".parse().unwrap())
            .await
            .unwrap();
        let (mut session, out) = new_session(cfg);

        let start = Instant::now();
        let res = verify(&mut session, sign(&good, MSG)).await;
        assert!(start.elapsed() < Duration::from_secs(2));
        assert!(
            matches!(&res, Some(MessageError::DkimValidationFailed(v)) if v.ends_with("not looked up in time")),
            "{res:?}"
        );
        assert_eq!(
            Capture::take(&out),
            "451 4.7.20 DKIM validation temporary failure.\r\n"
        );
    }

    /// Stalled lookups, more of them than the client has slots, don't keep the
    /// others of the message from being made: each one has its own time limit,
    /// so that all of them get a turn by the deadline
    #[tokio::test]
    async fn test_stalled_lookups_dont_take_the_client_slots_for_good() {
        let (good, good_key) = dkim_key("example.com", "good");
        let mut dns = dns::FakeDns::new().txt("good._domainkey.example.com", &good_key);

        // Bogus signatures (the body hashes don't match) whose keys never come,
        // all of them before the good one
        let mut msg = sign(&good, MSG);
        let cfg = verify_config();
        let slots = cfg.verify_dkim_client_lookups.permits;
        for i in 0..=slots {
            dns = dns.answer(
                &format!("s{i}._domainkey.example.net"),
                RecordType::TXT,
                dns::Answer::Drop,
            );
            msg = format!(
                "DKIM-Signature: v=1; a=rsa-sha256; c=simple/simple; d=example.net; \
                 s=s{i}; h=from; bh=AAAA; b=AAAA\r\n{msg}"
            );
        }
        let dns = dns.spawn().await;

        let mut cfg = cfg;
        cfg.verify_dkim = true;
        cfg.authenticator = slow_authenticator(&dns);
        cfg.verify_dkim_timeout = Duration::from_millis(1500);
        let (mut session, out) = new_session(cfg);

        let start = Instant::now();
        assert!(verify(&mut session, msg).await.is_none());
        assert!(
            start.elapsed() < Duration::from_millis(1500),
            "{:?}",
            start.elapsed()
        );
        assert_eq!(Capture::take(&out), "");
    }

    /// The time for the lookups is what's left after waiting for the permit to
    /// parse the header block, less what's kept for verifying
    #[tokio::test]
    async fn test_lookups_get_the_time_left_after_the_permit() {
        let (good, good_key) = dkim_key("example.com", "good");
        let dns = dns::FakeDns::new()
            .txt("good._domainkey.example.com", &good_key)
            .spawn()
            .await;

        let mut cfg = verify_config();
        cfg.verify_dkim = true;
        cfg.authenticator = dns.authenticator.clone();
        cfg.verify_dkim_timeout = Duration::from_millis(1500);
        cfg.set_verify_dkim_concurrency(1);
        let held = cfg
            .verify_dkim_permits
            .clone()
            .acquire_owned()
            .await
            .unwrap();
        let (mut session, out) = new_session(cfg);

        let verification =
            tokio::spawn(async move { (verify(&mut session, sign(&good, MSG)).await, out) });

        // Past two thirds of the time, the lookups are still made
        tokio::time::sleep(Duration::from_millis(1150)).await;
        drop(held);

        let (res, out) = verification.await.unwrap();
        assert!(res.is_none(), "{res:?}");
        assert_eq!(Capture::take(&out), "");
    }

    /// Work that waits for a blocking thread, which other work holds, gives its
    /// permit back, and drops what it holds, as soon as nobody waits for it
    /// anymore, and doesn't run then. What's left of it keeps its queue slot until
    /// a thread takes it, so the slots bound the tasks queued meanwhile.
    #[test]
    fn run_with_permit_releases_the_permit_of_work_not_started() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .max_blocking_threads(1)
            .build()
            .unwrap();

        rt.block_on(async {
            // Holds the only blocking thread
            let (release, held) = std::sync::mpsc::channel::<()>();
            let blocker = tokio::task::spawn_blocking(move || held.recv());

            let (permits, queue) = (Arc::new(Semaphore::new(1)), Arc::new(Semaphore::new(2)));
            let ran = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let message = Arc::new(Bytes::from_static(b"message"));
            let work = || {
                let (ran, message) = (ran.clone(), message.clone());
                move || {
                    ran.store(true, std::sync::atomic::Ordering::SeqCst);
                    drop(message);
                }
            };

            for queued in 1..=3 {
                let res = run_with_permit(&permits, &queue, work())
                    .timeout(Duration::from_millis(50))
                    .await;
                assert!(res.is_err(), "{res:?}");

                // The permit is free while the blocking thread is still held, and
                // so is what the work held
                assert_eq!(permits.available_permits(), 1);
                assert_eq!(Arc::strong_count(&message), 1);

                // The task left keeps its queue slot: the third one isn't queued
                assert_eq!(queue.available_permits(), 2 - queued.min(2));
            }

            // And the work doesn't run once the thread is free, which frees the slots
            release.send(()).unwrap();
            blocker.await.unwrap().unwrap();
            tokio::task::spawn_blocking(|| ()).await.unwrap();
            assert!(!ran.load(std::sync::atomic::Ordering::SeqCst));
            assert_eq!(permits.available_permits(), 1);
            assert_eq!(queue.available_permits(), 2);

            // Work that runs gives its result, and its permit and slot back
            let res = run_with_permit(&permits, &queue, || 42).await;
            assert_eq!(res, Ok(42));
            assert_eq!(permits.available_permits(), 1);
            assert_eq!(queue.available_permits(), 2);
        });
    }
}
