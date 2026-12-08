use std::{
    borrow::Cow,
    fmt::{self, Write as _},
    io::Write as _,
    sync::Arc,
    time::{Duration, Instant},
};

use arrayvec::ArrayString;
use bytes::Bytes;
use mail_auth::{AuthenticatedMessage, DkimResult};
use smtp_proto::{
    Error as SmtpError, Request,
    request::receiver::{BdatReceiver, DataReceiver, DummyDataReceiver, DummyLineReceiver},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    runtime::Handle,
    select,
    time::{Instant as TokioInstant, timeout_at},
};
use tokio_util::{sync::CancellationToken, time::FutureExt};
use tracing::{debug, info};
use uuid::Uuid;

use crate::{
    network::AsyncReadWrite,
    smtp::{
        DeliveryError, EmailMessage, MessageError, ProtocolError,
        inbound::{
            MAX_REPLY_LEN, Session, SessionError, SessionResult, SessionState, SessionUpgrade,
            headers::HeaderStats, request_str,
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
        if headers.fields > self.cfg.verify_dkim_max_headers
            || headers.signatures > self.cfg.verify_dkim_max_signatures
        {
            let error = format!(
                "too many header fields ({}, max {}) or signatures ({}, max {}) to verify",
                headers.fields,
                self.cfg.verify_dkim_max_headers,
                headers.signatures,
                self.cfg.verify_dkim_max_signatures
            );

            info!(
                "{self}: {} -> {:?}: DKIM verification refused: {error}",
                msg.mail_from, msg.rcpt_to
            );
            self.reply("550", "5.7.20", "Too many headers or signatures to verify.")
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
    /// Both hash the message, so this runs on a blocking thread: the async workers
    /// may be shared with other services (e.g. HTTP). The number of messages being
    /// verified at once is limited & the whole thing has a deadline that also
    /// respects the session TTL.
    async fn run_dkim_verification(&self, body: Bytes) -> Result<Vec<DkimResult>, &'static str> {
        let permits = self.cfg.verify_dkim_permits.clone();
        let authenticator = self.cfg.authenticator.clone();

        // One deadline for everything: waiting for a permit, parsing & verifying
        let timeout = self.cfg.verify_dkim_timeout.min(self.ttl_left());
        let deadline = TokioInstant::now()
            .checked_add(timeout)
            // Only an absurd timeout would overflow, a day is as good as forever then
            .unwrap_or_else(|| TokioInstant::now() + Duration::from_secs(86400));

        timeout_at(deadline, async move {
            let permit = permits
                .acquire_owned()
                .await
                .map_err(|_| "verifier is shut down")?;

            let handle = Handle::current();
            tokio::task::spawn_blocking(move || {
                // Hold the permit until the verification is really over,
                // even if nobody waits for its result anymore
                let _permit = permit;

                let message = AuthenticatedMessage::parse(&body).ok_or("message parsing failed")?;

                // DNS lookups need the runtime, which is fine to block on from here.
                // Dropping the waiting future above doesn't stop this task, so it gets
                // the same deadline: the lookups (and the permit) must not outlive it.
                let outputs = handle
                    .block_on(timeout_at(deadline, authenticator.verify_dkim(&message)))
                    .map_err(|_| "verification timed out")?;

                Ok(outputs.into_iter().map(|x| x.result().clone()).collect())
            })
            .await
            .map_err(|_| "verifier failed")?
        })
        .await
        .map_err(|_| "verification timed out")?
    }

    async fn queue_message(&mut self) -> SessionResult<()> {
        let message_size = self.data.message.len();
        let id = self.data.message_id;
        let start = Instant::now();

        // SAFETY: Code makes sure these are all Some().
        // It's better to panic in tests if they are not.
        let msg = Arc::new(EmailMessage {
            id,
            mail_from: self.data.mail_from.take().unwrap(),
            rcpt_to: std::mem::take(&mut self.data.rcpt_to),
            body: std::mem::take(&mut self.data.message).into(),
        });

        // Run configured verification steps on the message body
        if let Some(e) = self.verify_message(&msg).await? {
            self.notify_message(msg.clone(), Some(e), start.elapsed());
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
    }
}

#[cfg(test)]
mod test {
    use std::time::Duration;

    use base64::Engine;
    use hickory_proto::rr::RecordType;
    use sha2::{Digest, Sha256};
    use tokio::sync::OwnedSemaphorePermit;

    use super::*;
    use crate::{
        email,
        smtp::inbound::{
            SessionConfig,
            mail_from::test::{Capture, dns, new_session, test_config},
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

        let res = verify(&mut session, body).await;
        assert!(
            matches!(&res, Some(MessageError::DkimValidationFailed(v)) if v == "verification timed out"),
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
}
