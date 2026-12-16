use std::{
    net::SocketAddr,
    str::FromStr,
    sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};

use async_trait::async_trait;
use mail_parser::MessageParser;
use mail_send::{SmtpClientBuilder, mail_builder::MessageBuilder};
use prometheus::Registry;
use rustls::{ClientConfig, ProtocolVersion, pki_types::ServerName};
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;

use crate::{
    email,
    network::{ListenerOpts, listener::listen_tcp},
    smtp::{
        DeliveryError, EmailMessage, MessageError, RecipientPolicy, RecipientResolveError,
        inbound::manager::SessionManager, server::Server,
    },
    tests::{TEST_CERT_1, TEST_KEY_1},
    tls::{resolver::StubResolver, verify::NoopServerCertVerifier},
};

use super::*;

#[derive(Debug, Default)]
pub struct TestDeliveryAgent(Mutex<Option<Arc<EmailMessage>>>, Option<DeliveryError>);

#[async_trait]
impl DeliversMail for TestDeliveryAgent {
    async fn deliver_mail(
        &self,
        _meta: SessionMeta,
        message: Arc<EmailMessage>,
    ) -> Result<(), DeliveryError> {
        if let Some(e) = &self.1 {
            return Err(e.clone());
        }

        *self.0.lock().unwrap() = Some(message);
        Ok(())
    }
}

#[allow(clippy::type_complexity)]
#[derive(Debug, Default)]
pub struct TestNotificationsReceiver {
    msg: Mutex<Option<(SessionMeta, Arc<EmailMessage>, Option<MessageError>)>>,
    sess: Mutex<Option<(SessionMeta, Option<SessionError>)>>,
    proto_error: Mutex<Option<(SessionMeta, ProtocolError)>>,
    proto_errors: AtomicUsize,
}

#[async_trait]
impl ReceivesSmtpNotifications for TestNotificationsReceiver {
    async fn notify_message(
        &self,
        meta: SessionMeta,
        message: Arc<EmailMessage>,
        _latency: Duration,
        error: Option<MessageError>,
    ) {
        *self.msg.lock().unwrap() = Some((meta, message, error));
    }

    async fn notify_protocol_error(&self, meta: SessionMeta, error: ProtocolError) {
        self.proto_errors.fetch_add(1, Ordering::SeqCst);
        *self.proto_error.lock().unwrap() = Some((meta, error));
    }

    async fn notify_session_finish(&self, meta: SessionMeta, error: Option<SessionError>) {
        *self.sess.lock().unwrap() = Some((meta, error));
    }
}

#[derive(Debug)]
pub struct TestRecipientResolver(
    EmailAddress,
    Option<EmailAddress>,
    Option<Vec<EmailAddress>>,
);

#[async_trait]
impl ResolvesRecipient for TestRecipientResolver {
    async fn resolve_recipient(
        &self,
        _from: &EmailAddress,
        rcpt: &EmailAddress,
    ) -> Result<RecipientPolicy, RecipientResolveError> {
        assert_eq!(rcpt, &self.0);
        if let Some(v) = &self.1 {
            return Ok(RecipientPolicy::Rewrite(v.clone()));
        }

        if let Some(v) = &self.2 {
            return Ok(RecipientPolicy::Expand(v.clone()));
        }

        Ok(RecipientPolicy::Accept)
    }
}

fn create_session<S: AsyncReadWrite>(stream: S, greeting_delay: Option<Duration>) -> Session<S> {
    let mut cfg = SessionConfig::new("test", 512);
    cfg.max_errors = 5;
    cfg.greeting_delay = greeting_delay;
    cfg.max_messages_per_session = 3;
    cfg.max_session_data = 8192;
    cfg.max_recipients = 3;

    Session::new(
        IpAddr::from_str("1.1.1.1").unwrap(),
        stream,
        Arc::new(cfg),
        Metrics::new(&Registry::new()),
    )
}

fn create_basic_stream() -> tokio_test::io::Builder {
    let mut builder = tokio_test::io::Builder::new();

    builder.write(b"220 test ESMTP IC SMTP Gateway\r\n")
            .read(b"HELO foo.bar\r\n")
            .write(b"250 test you had me at HELO\r\n")
            .read(b"EHLO foo.bar\r\n")
            .write(b"250-test you had me at EHLO\r\n250-SMTPUTF8\r\n250-SIZE 512\r\n250-PIPELINING\r\n250-ENHANCEDSTATUSCODES\r\n250-CHUNKING\r\n250 8BITMIME\r\n");

    builder
}

fn stream_send_message(b: &mut tokio_test::io::Builder) {
    b.read(b"MAIL FROM:<foo@bar>\r\n")
        .write(b"250 2.1.0 OK\r\n")
        .read(b"RCPT TO:<dead@beef>\r\n")
        .write(b"250 2.1.5 OK\r\n")
        .read(b"DATA\r\n")
        .write(b"354 Start mail input; end with <CRLF>.<CRLF>\r\n")
        .read(b"foobarmessage\r\n.\r\n")
        .write(
            b"250 2.0.0 Message (15 bytes) queued with id 00000000-0000-0000-0000-000000000000\r\n",
        );
}

#[tokio::test]
async fn test_ehlo_required() {
    let stream = tokio_test::io::Builder::new()
        .write(b"220 test ESMTP IC SMTP Gateway\r\n")
        .read(b"MAIL FROM:<a@b>\r\n")
        .write(b"503 5.5.1 Polite people say EHLO first.\r\n")
        .read(b"QUIT\r\n")
        .write(b"221 2.0.0 Bye.\r\n")
        .build();

    let mut session = create_session(stream, None);

    assert!(matches!(
        session.handle(CancellationToken::new()).await.unwrap_err(),
        SessionError::Quit
    ));
}

#[tokio::test]
async fn test_pipelining() {
    let mut builder = create_basic_stream();
    let stream = builder
        .read(b"MAIL FROM:<a@a>\r\nRCPT TO:<a@b>\r\nDATA\r\n")
        .write(b"250 2.1.0 OK\r\n250 2.1.5 OK\r\n354 Start mail input; end with <CRLF>.<CRLF>\r\n")
        .read(b"foobarmessage\r\n.\r\n")
        .write(
            b"250 2.0.0 Message (15 bytes) queued with id 00000000-0000-0000-0000-000000000000\r\n",
        )
        .read(b"QUIT\r\n")
        .write(b"221 2.0.0 Bye.\r\n")
        .build();

    let mut session = create_session(stream, None);

    assert!(matches!(
        session.handle(CancellationToken::new()).await.unwrap_err(),
        SessionError::Quit
    ));
}

#[tokio::test]
async fn test_basic_session() {
    let mut builder = create_basic_stream();
    builder
        .read(b"RCPT TO:<a@a>\r\n")
        .write(b"503 5.5.1 MAIL FROM is required first.\r\n")
        .read(b"MAIL FROM:<a@a>\r\n")
        .write(b"250 2.1.0 OK\r\n")
        .read(b"MAIL FROM:<a@a>\r\n")
        .write(b"503 5.5.1 Multiple MAIL FROM commands are not allowed.\r\n")
        .read(b"DATA\r\n")
        .write(b"503 5.5.1 RCPT TO is required first.\r\n")
        .read(b"RSET\r\n")
        .write(b"250 2.0.0 OK\r\n")
        .read(b"NOOP\r\n")
        .write(b"250 2.0.0 OK\r\n")
        .read(b"FOOB\r\n")
        .write(b"500 5.5.1 Invalid command.\r\n")
        .read(b"HELP\r\n")
        .write(b"502 5.5.1 Command not implemented.\r\n");

    stream_send_message(&mut builder);
    let stream = builder
        .read(b"QUIT\r\n")
        .write(b"221 2.0.0 Bye.\r\n")
        .build();

    let mut session = create_session(stream, None);
    // The session above makes 5 errors, don't let it hit the limit
    Arc::get_mut(&mut session.cfg).unwrap().max_errors = 6;

    assert!(matches!(
        session.handle(CancellationToken::new()).await.unwrap_err(),
        SessionError::Quit
    ));
}

#[tokio::test]
async fn test_client_sends_before_greeting() {
    let stream = tokio_test::io::Builder::new()
        .read(b"EHLO foo.bar\r\n")
        .write(b"501 5.7.1 Client sent command before greeting banner.\r\n")
        .build();

    let mut session = create_session(stream, Some(Duration::from_millis(100)));

    assert!(matches!(
        session.handle(CancellationToken::new()).await.unwrap_err(),
        SessionError::SendsBeforeGreeting
    ));
}

/// A client that pipelines commands & never reads the replies must not stall the session:
/// reply writes are bounded by both the idle timeout & the session TTL
#[tokio::test]
async fn test_client_does_not_read() {
    // (idle timeout, session TTL)
    for (timeout, ttl) in [
        (Duration::from_millis(300), Duration::from_secs(600)),
        (Duration::from_secs(600), Duration::from_millis(300)),
    ] {
        // The replies to these don't fit into the buffer
        let (server, mut client) = duplex(256);
        client.write_all(&b"NOOP\r\n".repeat(40)).await.unwrap();

        let mut session = create_session(server, None);
        let cfg = Arc::get_mut(&mut session.cfg).unwrap();
        cfg.timeout = timeout;
        cfg.max_session_duration = ttl;

        let res = tokio::time::timeout(
            Duration::from_secs(5),
            session.handle(CancellationToken::new()),
        )
        .await
        .expect("session must not outlive its timeout/TTL");
        assert!(matches!(res, Err(SessionError::Timeout)), "{res:?}");
        drop(client);
    }
}

/// An idle session must be closed at the end of its TTL, even if the idle timeout is longer
#[tokio::test]
async fn test_idle_session_ttl() {
    let (server, mut client) = duplex(4096);
    let mut session = create_session(server, None);
    let cfg = Arc::get_mut(&mut session.cfg).unwrap();
    cfg.timeout = Duration::from_secs(600);
    cfg.max_session_duration = Duration::from_millis(300);

    let res = tokio::time::timeout(
        Duration::from_secs(5),
        session.handle(CancellationToken::new()),
    )
    .await
    .expect("session must not outlive its TTL");
    assert!(matches!(res, Err(SessionError::TtlExceeded(_))), "{res:?}");

    drop(session);
    let mut buf = vec![];
    client.read_to_end(&mut buf).await.unwrap();
    assert_eq!(
        buf,
        b"220 test ESMTP IC SMTP Gateway\r\n421 4.3.2 Session open for too long.\r\n"
    );
}

/// The greeting delay must not keep a silent client connected past the session TTL
#[tokio::test]
async fn test_greeting_delay_ttl() {
    let (server, mut client) = duplex(4096);
    let mut session = create_session(server, Some(Duration::from_secs(600)));
    let cfg = Arc::get_mut(&mut session.cfg).unwrap();
    cfg.timeout = Duration::from_secs(600);
    cfg.max_session_duration = Duration::from_millis(300);

    let res = tokio::time::timeout(
        Duration::from_secs(5),
        session.handle(CancellationToken::new()),
    )
    .await
    .expect("greeting delay must not outlive the session TTL");
    assert!(matches!(res, Err(SessionError::TtlExceeded(_))), "{res:?}");

    drop(session);
    let mut buf = vec![];
    client.read_to_end(&mut buf).await.unwrap();
    assert_eq!(
        buf,
        b"220 test ESMTP IC SMTP Gateway\r\n421 4.3.2 Session open for too long.\r\n"
    );
}

#[tokio::test]
async fn test_client_closes_connection() {
    // If the EOF handling regresses the session spins without yielding, so the
    // timeouts below can't fire: let the session TTL bound the test instead
    let ttl = Duration::from_secs(3);

    // Before the banner (during the greeting delay): client half-closes the connection.
    // The 1-byte buffer means that trying to write the banner would block.
    let (server, mut client) = duplex(1);
    client.shutdown().await.unwrap();
    let mut session = create_session(server, Some(Duration::from_secs(1)));
    Arc::get_mut(&mut session.cfg).unwrap().max_session_duration = ttl;
    let res = tokio::time::timeout(
        Duration::from_secs(5),
        session.handle(CancellationToken::new()),
    )
    .await
    .expect("session must finish promptly when the client closes the connection");
    assert!(
        matches!(&res, Err(SessionError::Io(e)) if e.kind() == io::ErrorKind::UnexpectedEof),
        "{res:?}"
    );
    // No banner must have been sent
    drop(session);
    let mut buf = vec![];
    client.read_to_end(&mut buf).await.unwrap();
    assert!(buf.is_empty(), "{buf:?}");

    let streams = [
        // Right after the banner
        tokio_test::io::Builder::new()
            .write(b"220 test ESMTP IC SMTP Gateway\r\n")
            .build(),
        // Between commands
        create_basic_stream().build(),
        // In the middle of DATA
        create_basic_stream()
            .read(b"MAIL FROM:<foo@bar>\r\n")
            .write(b"250 2.1.0 OK\r\n")
            .read(b"RCPT TO:<dead@beef>\r\n")
            .write(b"250 2.1.5 OK\r\n")
            .read(b"DATA\r\n")
            .write(b"354 Start mail input; end with <CRLF>.<CRLF>\r\n")
            .read(b"foobar")
            .build(),
        // In the middle of BDAT
        create_basic_stream()
            .read(b"MAIL FROM:<foo@bar>\r\n")
            .write(b"250 2.1.0 OK\r\n")
            .read(b"RCPT TO:<dead@beef>\r\n")
            .write(b"250 2.1.5 OK\r\n")
            .read(b"BDAT 10\r\n01234")
            .build(),
    ];

    for (i, stream) in streams.into_iter().enumerate() {
        let mut session = create_session(stream, None);
        Arc::get_mut(&mut session.cfg).unwrap().max_session_duration = ttl;

        let res = tokio::time::timeout(
            Duration::from_secs(5),
            session.handle(CancellationToken::new()),
        )
        .await
        .expect("session must finish promptly when the client closes the connection");

        assert!(
            matches!(&res, Err(SessionError::Io(e)) if e.kind() == io::ErrorKind::UnexpectedEof),
            "{i}: {res:?}"
        );
    }
}

#[tokio::test]
async fn test_bdat() {
    let stream = create_basic_stream()
        .read(b"MAIL FROM:<foo@bar>\r\n")
        .write(b"250 2.1.0 OK\r\n")
        .read(b"RCPT TO:<dead@beef>\r\n")
        .write(b"250 2.1.5 OK\r\n")
        .read(b"BDAT 10\r\n")
        .read(b"01234")
        .read(b"56789")
        .write(b"250 2.6.0 Chunk accepted.\r\n")
        .read(b"BDAT 10\r\n")
        .read(b"987")
        .read(b"654")
        .read(b"3210")
        .write(b"250 2.6.0 Chunk accepted.\r\n")
        .read(b"BDAT 10 LAST\r\n")
        .read(b"0123456789")
        .write(
            b"250 2.0.0 Message (30 bytes) queued with id 00000000-0000-0000-0000-000000000000\r\n",
        )
        .read(b"QUIT\r\n")
        .write(b"221 2.0.0 Bye.\r\n")
        .build();

    let agent = Arc::new(TestDeliveryAgent::default());
    let resolver = TestRecipientResolver(
        "dead@beef".try_into().unwrap(),
        Some("bar@baz".try_into().unwrap()),
        None,
    );

    let mut cfg = SessionConfig::new("test", 512);
    cfg.delivery_agent = agent.clone();
    cfg.recipient_resolver = Arc::new(resolver);

    let remote_ip = IpAddr::from_str("1.1.1.1").unwrap();
    let mut session = Session::new(
        remote_ip,
        stream,
        Arc::new(cfg),
        Metrics::new(&Registry::new()),
    );

    assert!(matches!(
        session.handle(CancellationToken::new()).await.unwrap_err(),
        SessionError::Quit
    ));

    // Make sure the agent gets the correct mail
    assert_eq!(
        agent.0.lock().unwrap().clone().unwrap().as_ref(),
        &EmailMessage {
            id: Uuid::nil(),
            mail_from: "foo@bar".try_into().unwrap(),
            rcpt_to: vec!["bar@baz".try_into().unwrap()],
            body: "012345678998765432100123456789".into(),
        }
    );
}

/// A chunk size that overflows when added to the buffered bytes must be rejected, not panic
#[tokio::test]
async fn test_bdat_chunk_size_overflow() {
    let stream = create_basic_stream()
        .read(b"MAIL FROM:<foo@bar>\r\n")
        .write(b"250 2.1.0 OK\r\n")
        .read(b"RCPT TO:<dead@beef>\r\n")
        .write(b"250 2.1.5 OK\r\n")
        .read(b"BDAT 10\r\n0123456789")
        .write(b"250 2.6.0 Chunk accepted.\r\n")
        // The parser rejects exactly `usize::MAX`, so use the largest value it accepts
        .read(format!("BDAT {}\r\n", usize::MAX - 1).as_bytes())
        .build();

    let mut session = create_session(stream, None);
    let res = session.handle(CancellationToken::new()).await;

    // The oversized chunk is being discarded when the client goes away
    assert!(matches!(session.state, SessionState::DataTooLarge(_)));
    assert!(
        matches!(&res, Err(SessionError::Io(e)) if e.kind() == io::ErrorKind::UnexpectedEof),
        "{res:?}"
    );
}

/// BDAT chunks adding up to exactly the limit are accepted, one byte more is rejected
#[tokio::test]
async fn test_bdat_max_message_size() {
    let stream = create_basic_stream()
        .read(b"MAIL FROM:<foo@bar>\r\n")
        .write(b"250 2.1.0 OK\r\n")
        .read(b"RCPT TO:<dead@beef>\r\n")
        .write(b"250 2.1.5 OK\r\n")
        .read(format!("BDAT 500\r\n{}", "1".repeat(500)).as_bytes())
        .write(b"250 2.6.0 Chunk accepted.\r\n")
        .read(format!("BDAT 12 LAST\r\n{}", "1".repeat(12)).as_bytes())
        .write(
            b"250 2.0.0 Message (512 bytes) queued with id 00000000-0000-0000-0000-000000000000\r\n",
        )
        .read(b"MAIL FROM:<foo@bar>\r\n")
        .write(b"250 2.1.0 OK\r\n")
        .read(b"RCPT TO:<dead@beef>\r\n")
        .write(b"250 2.1.5 OK\r\n")
        .read(format!("BDAT 500\r\n{}", "1".repeat(500)).as_bytes())
        .write(b"250 2.6.0 Chunk accepted.\r\n")
        .read(format!("BDAT 13 LAST\r\n{}", "1".repeat(13)).as_bytes())
        .write(b"552 5.3.4 Message too big, we accept up to 512 bytes.\r\n")
        .read(b"QUIT\r\n")
        .write(b"221 2.0.0 Bye.\r\n")
        .build();

    let mut session = create_session(stream, None);

    assert!(matches!(
        session.handle(CancellationToken::new()).await.unwrap_err(),
        SessionError::Quit
    ));
}

#[tokio::test]
async fn test_data() {
    let mut builder = create_basic_stream();
    stream_send_message(&mut builder);

    let stream = builder
        .read(b"QUIT\r\n")
        .write(b"221 2.0.0 Bye.\r\n")
        .build();

    let agent = Arc::new(TestDeliveryAgent::default());
    let resolver = TestRecipientResolver(
        "dead@beef".try_into().unwrap(),
        Some("bar@baz".try_into().unwrap()),
        None,
    );

    let mut cfg = SessionConfig::new("test", 512);
    cfg.delivery_agent = agent.clone();
    cfg.recipient_resolver = Arc::new(resolver);

    let remote_ip = IpAddr::from_str("1.1.1.1").unwrap();
    let mut session = Session::new(
        remote_ip,
        stream,
        Arc::new(cfg),
        Metrics::new(&Registry::new()),
    );

    assert!(matches!(
        session.handle(CancellationToken::new()).await.unwrap_err(),
        SessionError::Quit
    ));

    // Make sure the agent gets the correct mail
    assert_eq!(
        agent.0.lock().unwrap().clone().unwrap().as_ref(),
        &EmailMessage {
            id: Uuid::nil(),
            mail_from: email!("foo@bar"),
            rcpt_to: vec![email!("bar@baz")],
            body: "foobarmessage\r\n".into(),
        }
    )
}

#[tokio::test]
async fn test_expand() {
    let mut builder = create_basic_stream();
    stream_send_message(&mut builder);

    let stream = builder
        .read(b"QUIT\r\n")
        .write(b"221 2.0.0 Bye.\r\n")
        .build();

    let agent = Arc::new(TestDeliveryAgent::default());
    let resolver = TestRecipientResolver(
        "dead@beef".try_into().unwrap(),
        None,
        Some(vec![
            "dead@dead".try_into().unwrap(),
            "bar@bax".try_into().unwrap(),
        ]),
    );

    let mut cfg = SessionConfig::new("test", 512);
    cfg.delivery_agent = agent.clone();
    cfg.recipient_resolver = Arc::new(resolver);

    let remote_ip = IpAddr::from_str("1.1.1.1").unwrap();
    let mut session = Session::new(
        remote_ip,
        stream,
        Arc::new(cfg),
        Metrics::new(&Registry::new()),
    );

    assert!(matches!(
        session.handle(CancellationToken::new()).await.unwrap_err(),
        SessionError::Quit
    ));

    // Make sure the agent gets the correct mail
    assert_eq!(
        agent.0.lock().unwrap().clone().unwrap().as_ref(),
        &EmailMessage {
            id: Uuid::nil(),
            mail_from: email!("foo@bar"),
            rcpt_to: vec![email!("dead@beef"), email!("dead@dead"), email!("bar@bax"),],
            body: "foobarmessage\r\n".into(),
        }
    )
}

/// Expands `list@x` into 1000 addresses, accepts any other recipient
#[derive(Debug, Default)]
struct ListResolver(AtomicUsize);

#[async_trait]
impl ResolvesRecipient for ListResolver {
    async fn resolve_recipient(
        &self,
        _from: &EmailAddress,
        rcpt: &EmailAddress,
    ) -> Result<RecipientPolicy, RecipientResolveError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        if rcpt.local() != "list" {
            return Ok(RecipientPolicy::Accept);
        }

        Ok(RecipientPolicy::Expand(
            (0..1000).map(|i| email!(&format!("m{i}@x"))).collect(),
        ))
    }
}

/// Keeps the recipients of every message
#[derive(Debug, Default)]
struct RecordingDeliveryAgent(Mutex<Vec<Vec<EmailAddress>>>);

#[async_trait]
impl DeliversMail for RecordingDeliveryAgent {
    async fn deliver_mail(
        &self,
        _meta: SessionMeta,
        message: Arc<EmailMessage>,
    ) -> Result<(), DeliveryError> {
        self.0.lock().unwrap().push(message.rcpt_to.clone());
        Ok(())
    }
}

/// The addresses of an expansion are duplicates for the rest of their transaction
/// only, past a full envelope too: once the message is queued or RSET, they're
/// looked up & accepted in the next one as any other recipient
#[tokio::test]
async fn test_expanded_recipients_are_duplicates_in_their_transaction_only() {
    let mut builder = create_basic_stream();
    builder
        .read(b"MAIL FROM:<foo@bar>\r\n")
        .write(b"250 2.1.0 OK\r\n")
        .read(b"RCPT TO:<list@x>\r\n")
        .write(b"250 2.1.5 OK\r\n")
        .read(b"RCPT TO:<m5@x>\r\n")
        .write(b"250 2.1.5 OK\r\n")
        .read(b"RCPT TO:<new@x>\r\n")
        .write(b"455 4.5.3 Too many recipients.\r\n")
        .read(b"DATA\r\n")
        .write(b"354 Start mail input; end with <CRLF>.<CRLF>\r\n")
        .read(b"foobarmessage\r\n.\r\n")
        .write(&queued(15))
        .read(b"MAIL FROM:<foo@bar>\r\n")
        .write(b"250 2.1.0 OK\r\n")
        .read(b"RCPT TO:<m5@x>\r\n")
        .write(b"250 2.1.5 OK\r\n")
        .read(b"DATA\r\n")
        .write(b"354 Start mail input; end with <CRLF>.<CRLF>\r\n")
        .read(b"foobarmessage\r\n.\r\n")
        .write(&queued(15))
        .read(b"MAIL FROM:<foo@bar>\r\n")
        .write(b"250 2.1.0 OK\r\n")
        .read(b"RCPT TO:<list@x>\r\n")
        .write(b"250 2.1.5 OK\r\n")
        .read(b"RSET\r\n")
        .write(b"250 2.0.0 OK\r\n")
        .read(b"MAIL FROM:<foo@bar>\r\n")
        .write(b"250 2.1.0 OK\r\n")
        .read(b"RCPT TO:<m7@x>\r\n")
        .write(b"250 2.1.5 OK\r\n")
        .read(b"DATA\r\n")
        .write(b"354 Start mail input; end with <CRLF>.<CRLF>\r\n")
        .read(b"foobarmessage\r\n.\r\n")
        .write(&queued(15));
    let stream = builder
        .read(b"QUIT\r\n")
        .write(b"221 2.0.0 Bye.\r\n")
        .build();

    let agent = Arc::new(RecordingDeliveryAgent::default());
    let resolver = Arc::new(ListResolver::default());
    let mut session = create_session(stream, None);
    let cfg = Arc::get_mut(&mut session.cfg).unwrap();
    cfg.delivery_agent = agent.clone();
    cfg.recipient_resolver = resolver.clone();

    assert!(matches!(
        session.handle(CancellationToken::new()).await.unwrap_err(),
        SessionError::Quit
    ));

    let messages = agent.0.lock().unwrap().clone();
    assert_eq!(messages.len(), 3);
    assert_eq!(messages[0].len(), 1001);
    assert_eq!(messages[0][0], email!("list@x"));
    assert_eq!(messages[1], vec![email!("m5@x")]);
    assert_eq!(messages[2], vec![email!("m7@x")]);
    // The list twice, m5 in the second transaction & m7: no lookup for the
    // duplicate, nor for the recipient past the full envelope
    assert_eq!(resolver.0.load(Ordering::SeqCst), 4);
    assert_eq!(session.counters.errors, 0);
}

#[tokio::test]
async fn test_max_recipients() {
    let stream = create_basic_stream()
        .read(b"MAIL FROM:<foo@bar>\r\n")
        .write(b"250 2.1.0 OK\r\n")
        .read(b"RCPT TO:<a@b>\r\n")
        .write(b"250 2.1.5 OK\r\n")
        .read(b"RCPT TO:<c@d>\r\n")
        .write(b"250 2.1.5 OK\r\n")
        .read(b"RCPT TO:<c@d>\r\n")
        .write(b"250 2.1.5 OK\r\n")
        .read(b"RCPT TO:<d@e>\r\n")
        .write(b"250 2.1.5 OK\r\n")
        .read(b"RCPT TO:<e@f>\r\n")
        .write(b"455 4.5.3 Too many recipients.\r\n")
        .read(b"QUIT\r\n")
        .write(b"221 2.0.0 Bye.\r\n")
        .build();

    let mut session = create_session(stream, None);

    assert!(matches!(
        session.handle(CancellationToken::new()).await.unwrap_err(),
        SessionError::Quit
    ));
}

/// A sender that pipelines sends all of its recipients before it sees any reply.
/// More of them past the limit than `max_errors` don't end the session: the
/// accepted ones get the message.
#[tokio::test]
async fn test_max_recipients_pipelined() {
    let mut rcpts = b"MAIL FROM:<foo@bar>\r\n".to_vec();
    let mut replies = b"250 2.1.0 OK\r\n".to_vec();
    for (i, rcpt) in ["a", "b", "c", "d", "e", "f", "g", "h", "i"]
        .iter()
        .enumerate()
    {
        rcpts.extend_from_slice(format!("RCPT TO:<{rcpt}@b>\r\n").as_bytes());
        replies.extend_from_slice(if i < 3 {
            b"250 2.1.5 OK\r\n".as_slice()
        } else {
            b"455 4.5.3 Too many recipients.\r\n".as_slice()
        });
    }
    rcpts.extend_from_slice(b"DATA\r\n");
    replies.extend_from_slice(b"354 Start mail input; end with <CRLF>.<CRLF>\r\n");

    let mut builder = create_basic_stream();
    let stream = builder
        .read(&rcpts)
        .write(&replies)
        .read(b"foobarmessage\r\n.\r\n")
        .write(
            b"250 2.0.0 Message (15 bytes) queued with id 00000000-0000-0000-0000-000000000000\r\n",
        )
        .read(b"QUIT\r\n")
        .write(b"221 2.0.0 Bye.\r\n")
        .build();

    let mut session = create_session(stream, None);

    assert!(matches!(
        session.handle(CancellationToken::new()).await.unwrap_err(),
        SessionError::Quit
    ));
    assert_eq!(session.counters.errors, 0);
}

/// Accepts the recipients named `ok`, the lookups of the others fail temporarily
#[derive(Debug)]
struct BusyResolver;

#[async_trait]
impl ResolvesRecipient for BusyResolver {
    async fn resolve_recipient(
        &self,
        _from: &EmailAddress,
        rcpt: &EmailAddress,
    ) -> Result<RecipientPolicy, RecipientResolveError> {
        if rcpt.local() == "ok" {
            Ok(RecipientPolicy::Accept)
        } else {
            Err(RecipientResolveError::Temporary("busy".into()))
        }
    }
}

/// Recipients whose lookups fail temporarily aren't errors of the client either:
/// more of them than `max_errors` from a sender that pipelines don't end the
/// session, the accepted ones get the message. Each is counted in the metrics,
/// the first `max_errors` are notified.
#[tokio::test]
async fn test_temporary_lookup_failures_pipelined() {
    let mut rcpts = b"MAIL FROM:<foo@bar>\r\nRCPT TO:<ok@b>\r\n".to_vec();
    let mut replies = b"250 2.1.0 OK\r\n250 2.1.5 OK\r\n".to_vec();
    for i in 0..8 {
        rcpts.extend_from_slice(format!("RCPT TO:<r{i}@b>\r\n").as_bytes());
        replies.extend_from_slice(b"451 4.4.3 Temporary error: busy\r\n");
    }
    rcpts.extend_from_slice(b"DATA\r\n");
    replies.extend_from_slice(b"354 Start mail input; end with <CRLF>.<CRLF>\r\n");

    let stream = create_basic_stream()
        .read(&rcpts)
        .write(&replies)
        .read(b"foobarmessage\r\n.\r\n")
        .write(
            b"250 2.0.0 Message (15 bytes) queued with id 00000000-0000-0000-0000-000000000000\r\n",
        )
        .read(b"QUIT\r\n")
        .write(b"221 2.0.0 Bye.\r\n")
        .build();

    let (mut session, agent) = create_delivering_session(stream);
    let notifications = Arc::new(TestNotificationsReceiver::default());
    let cfg = Arc::get_mut(&mut session.cfg).unwrap();
    cfg.recipient_resolver = Arc::new(BusyResolver);
    cfg.notifications_handler = Some(notifications.clone());

    assert!(matches!(
        session.handle(CancellationToken::new()).await.unwrap_err(),
        SessionError::Quit
    ));
    assert_eq!(session.counters.errors, 0);
    let message = agent.0.lock().unwrap().clone().unwrap();
    assert_eq!(message.rcpt_to, vec![email!("ok@b")]);

    // The notifications are sent by tasks of their own
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    assert_eq!(notifications.proto_errors.load(Ordering::SeqCst), 5);
    assert_eq!(
        session
            .metrics
            .protocol_errors
            .with_label_values(&["v4", "", "recipient_validation_failed"])
            .get(),
        8
    );
}

#[tokio::test]
async fn test_max_message_size() {
    let stream = create_basic_stream()
        .read(b"MAIL FROM:<foo@bar>\r\n")
        .write(b"250 2.1.0 OK\r\n")
        .read(b"RCPT TO:<baz@baz>\r\n")
        .write(b"250 2.1.5 OK\r\n")
        .read(b"DATA\r\n")
        .write(b"354 Start mail input; end with <CRLF>.<CRLF>\r\n")
        .read(format!("{}\r\n.\r\n", "1".repeat(513)).as_bytes())
        .write(b"552 5.3.4 Message too big, we accept up to 512 bytes.\r\n")
        .read(b"QUIT\r\n")
        .write(b"221 2.0.0 Bye.\r\n")
        .build();

    let mut session = create_session(stream, None);

    assert!(matches!(
        session.handle(CancellationToken::new()).await.unwrap_err(),
        SessionError::Quit
    ));
}

#[tokio::test]
async fn test_max_messages_per_session() {
    let mut builder = create_basic_stream();
    stream_send_message(&mut builder);
    stream_send_message(&mut builder);
    stream_send_message(&mut builder);

    let stream = builder
        .read(b"MAIL FROM:<foo@bar>\r\n")
        .write(b"250 2.1.0 OK\r\n")
        .read(b"RCPT TO:<dead@beef>\r\n")
        .write(b"250 2.1.5 OK\r\n")
        .read(b"DATA\r\n")
        .write(b"452 4.4.5 Maximum number of messages per session exceeded.\r\n")
        .build();

    let mut session = create_session(stream, None);

    assert!(matches!(
        session.handle(CancellationToken::new()).await.unwrap_err(),
        SessionError::TooManyMessagesPerSession
    ));
}

#[tokio::test]
async fn test_max_errors() {
    let stream = tokio_test::io::Builder::new()
        .write(b"220 test ESMTP IC SMTP Gateway\r\n")
        .read(b"FOO\r\n")
        .write(b"500 5.5.1 Invalid command.\r\n")
        .read(b"FOO\r\n")
        .write(b"500 5.5.1 Invalid command.\r\n")
        .read(b"FOO\r\n")
        .write(b"500 5.5.1 Invalid command.\r\n")
        .read(b"FOO\r\n")
        .write(b"500 5.5.1 Invalid command.\r\n")
        .read(b"FOO\r\n")
        .write(b"500 5.5.1 Invalid command.\r\n")
        // The 5th error closes the session right away
        .write(b"452 4.3.2 Too many errors.\r\n")
        .build();

    let mut session = create_session(stream, None);

    assert!(matches!(
        session.handle(CancellationToken::new()).await.unwrap_err(),
        SessionError::TooManyErrors
    ));
}

#[tokio::test]
async fn test_request_too_large() {
    let stream = tokio_test::io::Builder::new()
        .write(b"220 test ESMTP IC SMTP Gateway\r\n")
        .read(format!("EHLO {}", "1".repeat(2048)).as_bytes())
        .read(format!("{}\r\n", "1".repeat(2048)).as_bytes())
        .write(b"554 5.3.4 Line is too long.\r\n")
        .read(b"QUIT\r\n")
        .write(b"221 2.0.0 Bye.\r\n")
        .build();

    let mut session = create_session(stream, None);

    assert!(matches!(
        session.handle(CancellationToken::new()).await.unwrap_err(),
        SessionError::Quit
    ));
}

#[tokio::test]
async fn test_max_session_transfer_quota() {
    let stream = tokio_test::io::Builder::new()
        .write(b"220 test ESMTP IC SMTP Gateway\r\n")
        .read(format!("EHLO {}\r\n", "1".repeat(8192)).as_bytes())
        .write(b"452 4.7.28 Session transfer quota exceeded.\r\n")
        .build();

    let mut session = create_session(stream, None);

    assert!(matches!(
        session.handle(CancellationToken::new()).await.unwrap_err(),
        SessionError::TransferQuotaExceeded(_)
    ));
}

#[tokio::test]
async fn test_starttls() {
    rustls::crypto::aws_lc_rs::default_provider()
        .install_default()
        .ok();

    // Use an in-memory pipe
    let (stream1, mut stream2) = duplex(8192);

    let rustls_server_cfg = ServerConfig::builder()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(
            StubResolver::new(TEST_CERT_1.as_bytes(), TEST_KEY_1.as_bytes()).unwrap(),
        ));

    let mut cfg = SessionConfig::new("test", 512);
    cfg.tls_mode = SessionTlsMode::Required(Arc::new(rustls_server_cfg));

    tokio::spawn(async move {
        SessionManager::handle_connection(
            stream1,
            SocketAddr::from_str("1.1.1.1:123").unwrap(),
            Arc::new(cfg),
            Metrics::new(&Registry::new()),
            CancellationToken::new(),
        )
        .await;
    });

    let mut buf = vec![0; 8192];

    let r = stream2.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..r], b"220 test ESMTP IC SMTP Gateway\r\n");

    // Make sure EHLO advertises 250-STARTTLS
    stream2.write_all(b"EHLO foo.bar\r\n").await.unwrap();
    let r = stream2.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..r], b"250-test you had me at EHLO\r\n250-STARTTLS\r\n250-SMTPUTF8\r\n250-SIZE 512\r\n250-PIPELINING\r\n250-ENHANCEDSTATUSCODES\r\n250-CHUNKING\r\n250 8BITMIME\r\n");

    // Make sure TLS is required by the server due to SessionTlsMode::Required
    stream2.write_all(b"MAIL FROM:<a@b>\r\n").await.unwrap();
    let r = stream2.read(&mut buf).await.unwrap();
    assert_eq!(
        &buf[..r],
        b"503 5.5.1 TLS is required to submit mail on this server.\r\n"
    );

    // Fire up TLS handshake
    stream2.write_all(b"STARTTLS\r\n").await.unwrap();
    let r = stream2.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..r], b"220 2.0.0 Ready to start TLS.\r\n");

    let rustls_client_cfg = ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoopServerCertVerifier::default()))
        .with_no_client_auth();
    let tls_connector = TlsConnector::from(Arc::new(rustls_client_cfg));
    let mut tls_stream = tls_connector
        .connect(ServerName::try_from("foo").unwrap(), stream2)
        .await
        .unwrap();

    // Make sure there's no 250-STARTTLS and 250-REQUIRETLS in EHLO anymore inside TLS session
    tls_stream.write_all(b"EHLO foo.bar\r\n").await.unwrap();
    let r = tls_stream.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..r], b"250-test you had me at EHLO\r\n250-SMTPUTF8\r\n250-SIZE 512\r\n250-PIPELINING\r\n250-ENHANCEDSTATUSCODES\r\n250-CHUNKING\r\n250 8BITMIME\r\n");

    // No TLS-in-TLS allowed
    tls_stream.write_all(b"STARTTLS\r\n").await.unwrap();
    let r = tls_stream.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..r], b"504 5.7.4 Already in TLS mode.\r\n");

    // Now MAIL FROM should work
    tls_stream.write_all(b"MAIL FROM:<a@b>\r\n").await.unwrap();
    let r = tls_stream.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..r], b"250 2.1.0 OK\r\n");

    // All good
    tls_stream.write_all(b"QUIT\r\n").await.unwrap();
    let r = tls_stream.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..r], b"221 2.0.0 Bye.\r\n");
}

#[tokio::test]
async fn test_with_smtp_client() {
    rustls::crypto::aws_lc_rs::default_provider()
        .install_default()
        .ok();

    let rustls_server_cfg = ServerConfig::builder()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(
            StubResolver::new(TEST_CERT_1.as_bytes(), TEST_KEY_1.as_bytes()).unwrap(),
        ));

    let agent = Arc::new(TestDeliveryAgent::default());
    let notification_handler = Arc::new(TestNotificationsReceiver::default());

    // Listen on the random free port
    let listener = listen_tcp("127.0.0.1:0".parse().unwrap(), ListenerOpts::default()).unwrap();
    let port = listener.local_addr().unwrap().port();

    let mut cfg = SessionConfig::new("test", 10 * 1024 * 1024);
    cfg.delivery_agent = agent.clone();
    cfg.tls_mode = SessionTlsMode::Allowed(Arc::new(rustls_server_cfg));
    cfg.notifications_handler = Some(notification_handler.clone());

    let token = CancellationToken::new();
    let token_child = token.child_token();
    let server = Server::new_with_listener(listener, cfg, Metrics::new(&Registry::new())).unwrap();
    let server_handle = tokio::spawn(async move {
        server.serve(token_child).await.unwrap();
    });

    let message = MessageBuilder::new()
        .from(("John Doe", "john@doe.com"))
        .to(("Jane Doe", "jane@doe.com"))
        .subject("Hello")
        .text_body("Blah");

    let mut client = SmtpClientBuilder::new("127.0.0.1", port)
        .unwrap()
        .implicit_tls(false)
        .helo_host("foo.bar")
        .allow_invalid_certs()
        .connect()
        .await
        .unwrap();

    // Try some commands
    client.noop().await.unwrap();
    client.rset().await.unwrap();

    // Make sure we have the required caps
    let caps = client.capabilities("foo.bar", false).await.unwrap();
    assert_eq!(
        caps.capabilities,
        EXT_SMTP_UTF8
            | EXT_8BIT_MIME
            | EXT_CHUNKING
            | EXT_ENHANCED_STATUS_CODES
            | EXT_SIZE
            | EXT_PIPELINING
    );

    client.send(message).await.unwrap();
    // Send some bad command to emit a protocol error notification
    client.cmd(b"FOOBAR\r\n").await.ok();
    client.quit().await.unwrap();

    // Make sure the agent gets the correct mail
    let msg = agent.0.lock().unwrap().clone().unwrap();
    assert_eq!(msg.id, Uuid::nil());
    assert_eq!(msg.mail_from, "john@doe.com");
    assert_eq!(msg.rcpt_to, vec!["jane@doe.com"]);

    let parsed = MessageParser::new().parse(&msg.body).unwrap();
    assert_eq!(parsed.subject(), Some("Hello"));
    let from = parsed.from().unwrap();
    assert!(!from.has_groups());
    assert_eq!(
        from.mailboxes()
            .map(|m| (m.name(), m.address()))
            .collect::<Vec<_>>(),
        vec![(Some("John Doe"), Some("john@doe.com"))]
    );
    let to = parsed.to().unwrap();
    assert!(!to.has_groups());
    assert_eq!(
        to.mailboxes()
            .map(|m| (m.name(), m.address()))
            .collect::<Vec<_>>(),
        vec![(Some("Jane Doe"), Some("jane@doe.com"))]
    );
    assert_eq!(parsed.body_text(0).unwrap(), "Blah\r\n");

    // Shutdown the server
    token.cancel();
    server_handle.await.unwrap();

    // Check notifications
    let (meta, msg, error) = notification_handler.msg.lock().unwrap().clone().unwrap();
    assert_eq!(meta.id, Uuid::nil());
    assert_eq!(meta.message_id, Uuid::nil());
    assert_eq!(msg.mail_from, "john@doe.com");
    assert_eq!(msg.rcpt_to, vec!["jane@doe.com"]);
    assert!(error.is_none());

    let (meta, error) = notification_handler.sess.lock().unwrap().take().unwrap();
    assert_eq!(meta.id, Uuid::nil());
    assert_eq!(meta.remote_ip, IpAddr::from_str("127.0.0.1").unwrap());
    assert!(matches!(meta.last_error, Some(ProtocolError::SmtpError(_))));
    assert_eq!(meta.tls_info.unwrap().protocol, ProtocolVersion::TLSv1_3);
    assert!(matches!(error, Some(SessionError::Quit)));

    // Error from the FOOBAR command
    let (meta, error) = notification_handler
        .proto_error
        .lock()
        .unwrap()
        .take()
        .unwrap();
    assert_eq!(meta.id, Uuid::nil());
    assert_eq!(meta.remote_ip, IpAddr::from_str("127.0.0.1").unwrap());
    assert!(matches!(error, ProtocolError::SmtpError(_)));
}

#[test]
fn test_session_error() {
    let s: &'static str = SessionError::Quit.into();
    assert_eq!(s, "quit");

    let s: &'static str = SessionError::SendsBeforeGreeting.into();
    assert_eq!(s, "sends_before_greeting");

    let s: &'static str = SessionError::TooManyMessagesPerSession.into();
    assert_eq!(s, "too_many_messages_per_session");
}

/// Accepts or rejects every recipient (after a delay, if set) & counts the calls
#[derive(Debug, Default)]
struct CountingResolver {
    reject: bool,
    delay: Duration,
    calls: AtomicUsize,
}

#[async_trait]
impl ResolvesRecipient for CountingResolver {
    async fn resolve_recipient(
        &self,
        _from: &EmailAddress,
        _rcpt: &EmailAddress,
    ) -> Result<RecipientPolicy, RecipientResolveError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        tokio::time::sleep(self.delay).await;

        if self.reject {
            Err(RecipientResolveError::UnknownRecipient)
        } else {
            Ok(RecipientPolicy::Accept)
        }
    }
}

/// Session with an accept-all resolver & a delivery agent that keeps the last message
fn create_delivering_session<S: AsyncReadWrite>(stream: S) -> (Session<S>, Arc<TestDeliveryAgent>) {
    let agent = Arc::new(TestDeliveryAgent::default());
    let mut session = create_session(stream, None);
    let cfg = Arc::get_mut(&mut session.cfg).unwrap();
    cfg.delivery_agent = agent.clone();
    cfg.recipient_resolver = Arc::new(CountingResolver::default());

    (session, agent)
}

fn queued(size: usize) -> Vec<u8> {
    format!(
        "250 2.0.0 Message ({size} bytes) queued with id 00000000-0000-0000-0000-000000000000\r\n"
    )
    .into_bytes()
}

/// A message rejected as too big ends the transaction: a client that goes on
/// without RSET can't have its next message sent to the old recipients
#[tokio::test]
async fn test_too_big_data_resets_the_transaction() {
    let stream = create_basic_stream()
        .read(b"MAIL FROM:<a@b.c>\r\n")
        .write(b"250 2.1.0 OK\r\n")
        .read(b"RCPT TO:<victim@x.y>\r\n")
        .write(b"250 2.1.5 OK\r\n")
        .read(b"DATA\r\n")
        .write(b"354 Start mail input; end with <CRLF>.<CRLF>\r\n")
        .read(format!("{}\r\n.\r\n", "1".repeat(600)).as_bytes())
        .write(b"552 5.3.4 Message too big, we accept up to 512 bytes.\r\n")
        // No sender anymore
        .read(b"RCPT TO:<other@x.y>\r\n")
        .write(b"503 5.5.1 MAIL FROM is required first.\r\n")
        .read(b"MAIL FROM:<c@d.e>\r\n")
        .write(b"250 2.1.0 OK\r\n")
        .read(b"RCPT TO:<other@x.y>\r\n")
        .write(b"250 2.1.5 OK\r\n")
        .read(b"DATA\r\n")
        .write(b"354 Start mail input; end with <CRLF>.<CRLF>\r\n")
        .read(b"Subject: x\r\n\r\nhi\r\n.\r\n")
        .write(&queued(18))
        .read(b"QUIT\r\n")
        .write(b"221 2.0.0 Bye.\r\n")
        .build();

    let (mut session, agent) = create_delivering_session(stream);
    assert!(matches!(
        session.handle(CancellationToken::new()).await.unwrap_err(),
        SessionError::Quit
    ));

    assert_eq!(
        agent.0.lock().unwrap().clone().unwrap().as_ref(),
        &EmailMessage {
            id: Uuid::nil(),
            mail_from: email!("c@d.e"),
            rcpt_to: vec![email!("other@x.y")],
            body: "Subject: x\r\n\r\nhi\r\n".into(),
        }
    );
}

/// Same for a BDAT chunk over the limit: the chunks buffered before it are gone too
#[tokio::test]
async fn test_too_big_bdat_resets_the_transaction() {
    let stream = create_basic_stream()
        .read(b"MAIL FROM:<a@b.c>\r\n")
        .write(b"250 2.1.0 OK\r\n")
        .read(b"RCPT TO:<victim@x.y>\r\n")
        .write(b"250 2.1.5 OK\r\n")
        .read(format!("BDAT 300\r\n{}", "1".repeat(300)).as_bytes())
        .write(b"250 2.6.0 Chunk accepted.\r\n")
        .read(format!("BDAT 300 LAST\r\n{}", "2".repeat(300)).as_bytes())
        .write(b"552 5.3.4 Message too big, we accept up to 512 bytes.\r\n")
        // A new transaction can start right away
        .read(b"MAIL FROM:<c@d.e>\r\n")
        .write(b"250 2.1.0 OK\r\n")
        .read(b"RCPT TO:<other@x.y>\r\n")
        .write(b"250 2.1.5 OK\r\n")
        .read(b"BDAT 5 LAST\r\nhello")
        .write(&queued(5))
        .read(b"QUIT\r\n")
        .write(b"221 2.0.0 Bye.\r\n")
        .build();

    let (mut session, agent) = create_delivering_session(stream);
    assert!(matches!(
        session.handle(CancellationToken::new()).await.unwrap_err(),
        SessionError::Quit
    ));

    assert_eq!(
        agent.0.lock().unwrap().clone().unwrap().as_ref(),
        &EmailMessage {
            id: Uuid::nil(),
            mail_from: email!("c@d.e"),
            rcpt_to: vec![email!("other@x.y")],
            body: "hello".into(),
        }
    );
}

/// A BDAT refused for the lack of recipients ends the transaction too
#[tokio::test]
async fn test_bdat_without_recipients_resets_the_transaction() {
    let stream = create_basic_stream()
        .read(b"MAIL FROM:<a@b.c>\r\n")
        .write(b"250 2.1.0 OK\r\n")
        .read(b"BDAT 5 LAST\r\nhello")
        .write(b"503 5.5.1 RCPT TO is required first.\r\n")
        .read(b"RCPT TO:<other@x.y>\r\n")
        .write(b"503 5.5.1 MAIL FROM is required first.\r\n")
        .read(b"QUIT\r\n")
        .write(b"221 2.0.0 Bye.\r\n")
        .build();

    let (mut session, _) = create_delivering_session(stream);
    assert!(matches!(
        session.handle(CancellationToken::new()).await.unwrap_err(),
        SessionError::Quit
    ));
    assert!(session.data.message.is_empty());
}

/// Runs a session over an in-memory pipe with everything the client sends
/// arriving in a single read. Returns the session result & all it replied.
async fn run_pipelined(
    mut session: Session<tokio::io::DuplexStream>,
    mut client: tokio::io::DuplexStream,
    input: &[u8],
) -> (SessionResult<SessionUpgrade>, String) {
    assert!(input.len() < 8192, "must fit into a single read");
    client.write_all(input).await.unwrap();

    let res = tokio::time::timeout(
        Duration::from_secs(10),
        session.handle(CancellationToken::new()),
    )
    .await
    .expect("session must end");
    drop(session);

    let mut out = String::new();
    client.read_to_string(&mut out).await.unwrap();
    (res, out)
}

/// The error limit holds for pipelined commands: the session ends as soon as it
/// is reached, the rest of what came in the same read is not run
#[tokio::test]
async fn test_max_errors_pipelined() {
    let (server, client) = duplex(65536);
    let resolver = Arc::new(CountingResolver {
        reject: true,
        ..Default::default()
    });
    let mut session = create_session(server, None);
    Arc::get_mut(&mut session.cfg).unwrap().recipient_resolver = resolver.clone();

    let mut input = b"EHLO foo.bar\r\nMAIL FROM:<a@b.c>\r\n".to_vec();
    for i in 0..20 {
        input.extend_from_slice(format!("RCPT TO:<r{i}@x.y>\r\n").as_bytes());
    }

    let (res, out) = run_pipelined(session, client, &input).await;
    assert!(matches!(res, Err(SessionError::TooManyErrors)), "{res:?}");

    // Exactly `max_errors` failures, then the session is closed
    assert_eq!(
        out.matches("550 5.1.2 Mailbox does not exist.\r\n").count(),
        5
    );
    assert!(out.ends_with("550 5.1.2 Mailbox does not exist.\r\n452 4.3.2 Too many errors.\r\n"));
    assert_eq!(resolver.calls.load(Ordering::SeqCst), 5);
}

/// So does the session TTL: slow commands that came in the same read
/// can't keep the session going past it
#[tokio::test]
async fn test_ttl_pipelined() {
    let (server, client) = duplex(65536);
    let resolver = Arc::new(CountingResolver {
        delay: Duration::from_millis(100),
        ..Default::default()
    });
    let mut session = create_session(server, None);
    let cfg = Arc::get_mut(&mut session.cfg).unwrap();
    cfg.recipient_resolver = resolver.clone();
    cfg.max_recipients = 100;
    cfg.max_session_duration = Duration::from_millis(250);

    let mut input = b"EHLO foo.bar\r\nMAIL FROM:<a@b.c>\r\n".to_vec();
    for i in 0..20 {
        input.extend_from_slice(format!("RCPT TO:<r{i}@x.y>\r\n").as_bytes());
    }

    let (res, out) = run_pipelined(session, client, &input).await;
    assert!(matches!(res, Err(SessionError::TtlExceeded(_))), "{res:?}");
    assert!(
        out.ends_with("421 4.3.2 Session open for too long.\r\n"),
        "{out}"
    );
    // ~3 fit into the TTL, leave some room for a slow machine
    let calls = resolver.calls.load(Ordering::SeqCst);
    assert!((1..10).contains(&calls), "{calls}");
}

/// A delivery error text can't add lines to the reply
#[tokio::test]
async fn test_delivery_error_text_cannot_inject_replies() {
    let stream = create_basic_stream()
        .read(b"MAIL FROM:<foo@bar>\r\n")
        .write(b"250 2.1.0 OK\r\n")
        .read(b"RCPT TO:<dead@beef>\r\n")
        .write(b"250 2.1.5 OK\r\n")
        .read(b"DATA\r\n")
        .write(b"354 Start mail input; end with <CRLF>.<CRLF>\r\n")
        .read(b"foobarmessage\r\n.\r\n")
        .write(b"450 4.5.0 Temporary delivery error: boom  250 2.0.0 hacked  \r\n")
        .read(b"QUIT\r\n")
        .write(b"221 2.0.0 Bye.\r\n")
        .build();

    let mut session = create_session(stream, None);
    Arc::get_mut(&mut session.cfg).unwrap().delivery_agent = Arc::new(TestDeliveryAgent(
        Mutex::default(),
        Some(DeliveryError::Temporary(
            "boom\r\n250 2.0.0 hacked\r\n".into(),
        )),
    ));

    assert!(matches!(
        session.handle(CancellationToken::new()).await.unwrap_err(),
        SessionError::Quit
    ));
}

/// A session that sends only messages that get refused is closed after
/// `max_failed_messages` of them, whatever they're refused for
#[tokio::test]
async fn test_max_failed_messages() {
    use crate::smtp::inbound::mail_from::test::dns::FakeDns;

    // The body hash doesn't match, so the signature fails
    let signed = "DKIM-Signature: v=1; a=rsa-sha256; c=simple/simple; d=example.com; \
                  s=sel; h=from; bh=AAAA; b=AAAA\r\nFrom: a@b.c\r\n\r\nhi";
    let dns = FakeDns::new().spawn().await;

    let dkim = |cfg: &mut SessionConfig| {
        cfg.skip_verification = false;
        cfg.verify_dkim = true;
        cfg.authenticator = dns.authenticator.clone();
    };
    // There's no capacity to verify it in time
    let dkim_timeout = |cfg: &mut SessionConfig| {
        dkim(cfg);
        cfg.verify_dkim_permits = Arc::new(Semaphore::new(0));
        cfg.verify_dkim_timeout = Duration::from_millis(100);
    };
    let delivery = |cfg: &mut SessionConfig| {
        cfg.delivery_agent = Arc::new(TestDeliveryAgent(
            Mutex::default(),
            Some(DeliveryError::Temporary("boom".into())),
        ));
    };
    let none = |_: &mut SessionConfig| {};
    let too_big = "1".repeat(600);

    for (setup, body, reply) in [
        (
            &dkim as &dyn Fn(&mut SessionConfig),
            signed,
            &b"550 5.7.20 DKIM validation failed.\r\n"[..],
        ),
        (
            &dkim_timeout as &dyn Fn(&mut SessionConfig),
            signed,
            b"451 4.7.20 DKIM validation temporary failure.\r\n",
        ),
        (
            &delivery as &dyn Fn(&mut SessionConfig),
            "Subject: x\r\n\r\nhi",
            b"450 4.5.0 Temporary delivery error: boom\r\n",
        ),
        (
            &none as &dyn Fn(&mut SessionConfig),
            too_big.as_str(),
            b"552 5.3.4 Message too big, we accept up to 512 bytes.\r\n",
        ),
    ] {
        let mut builder = create_basic_stream();
        for _ in 0..2 {
            builder
                .read(b"MAIL FROM:<foo@bar>\r\n")
                .write(b"250 2.1.0 OK\r\n")
                .read(b"RCPT TO:<dead@beef>\r\n")
                .write(b"250 2.1.5 OK\r\n")
                .read(b"DATA\r\n")
                .write(b"354 Start mail input; end with <CRLF>.<CRLF>\r\n")
                .read(format!("{body}\r\n.\r\n").as_bytes())
                .write(reply);
        }
        // Closed right after the last one, nothing else is run
        let stream = builder
            .write(b"421 4.3.2 Too many failed messages.\r\n")
            .build();

        let mut session = create_session(stream, None);
        let cfg = Arc::get_mut(&mut session.cfg).unwrap();
        cfg.max_failed_messages = 2;
        setup(cfg);

        let res = session.handle(CancellationToken::new()).await;
        assert!(
            matches!(res, Err(SessionError::TooManyFailedMessages)),
            "{res:?}"
        );
        assert_eq!(session.counters.messages_failed, 2);
        assert_eq!(session.counters.messages_queued, 0);
    }

    let s: &'static str = SessionError::TooManyFailedMessages.into();
    assert_eq!(s, "too_many_failed_messages");
}

/// Messages that are queued don't count, and the limit is per session
#[tokio::test]
async fn test_max_failed_messages_counts_only_refused_ones() {
    let mut builder = create_basic_stream();
    for _ in 0..2 {
        builder
            .read(b"MAIL FROM:<foo@bar>\r\n")
            .write(b"250 2.1.0 OK\r\n")
            .read(b"RCPT TO:<dead@beef>\r\n")
            .write(b"250 2.1.5 OK\r\n")
            .read(b"DATA\r\n")
            .write(b"354 Start mail input; end with <CRLF>.<CRLF>\r\n")
            .read(format!("{}\r\n.\r\n", "1".repeat(600)).as_bytes())
            .write(b"552 5.3.4 Message too big, we accept up to 512 bytes.\r\n");
        stream_send_message(&mut builder);
    }
    let stream = builder
        .read(b"QUIT\r\n")
        .write(b"221 2.0.0 Bye.\r\n")
        .build();

    let mut session = create_session(stream, None);
    Arc::get_mut(&mut session.cfg).unwrap().max_failed_messages = 3;

    assert!(matches!(
        session.handle(CancellationToken::new()).await.unwrap_err(),
        SessionError::Quit
    ));
    assert_eq!(session.counters.messages_failed, 2);
    assert_eq!(session.counters.messages_queued, 2);
}
