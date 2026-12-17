use std::{
    fmt::{Debug, Display},
    sync::Arc,
    time::Duration,
};

use ::candid::{CandidType, Deserialize, Encode, Principal, de::DecoderConfig};
use anyhow::Context as _;
use async_trait::async_trait;
use bytes::Bytes;
use derive_new::new;
use ic_agent::{Agent, AgentError};
use mail_parser::MessageParser;
use prometheus::{
    HistogramVec, IntCounter, IntCounterVec, Registry, register_histogram_vec_with_registry,
    register_int_counter_vec_with_registry, register_int_counter_with_registry,
};
use tracing::debug;

use crate::smtp::{
    DeliveryError, EmailMessage, SessionMeta,
    ic::{
        candid::{
            Header, Message, SmtpCapabilities, SmtpRequest, SmtpResponse, SmtpUploadChunk,
            SmtpUploadChunkResponse, SmtpUploadCommit, SmtpUploadId, SmtpUploadStatusResponse,
        },
        delivery_agent::IcSmtpDeliveryAgentError,
    },
};

pub mod candid;
pub mod delivery_agent;
#[cfg(test)]
mod e2e;
mod slots;
pub mod upload;

/// Destination canisters of the mail.
/// SMTP canister is equal to the original one
/// if there's no dedicated SMTP canister.
#[derive(Debug, Clone, Copy, Hash, Eq, PartialEq, PartialOrd, Ord)]
pub struct DestCanister {
    pub smtp: Principal,
    pub orig: Principal,
    pub custom_domain: bool,
}

/// Trait to execute IC SMTP Request
///
/// The chunked-upload methods all default to reporting that the canister does
/// not implement them for the sake of backwards compatibility.
#[async_trait]
pub trait ExecutesIcSmtpRequest: Send + Sync + Debug {
    /// Sends [`SmtpRequest`] to the specified canister
    async fn canister_request(
        &self,
        canister_id: Principal,
        request: SmtpRequest,
        validate: bool,
    ) -> Result<SmtpResponse, IcSmtpDeliveryAgentError>;

    /// Asks the canister what it is willing to accept
    async fn canister_capabilities(
        &self,
        _canister_id: Principal,
    ) -> Result<SmtpCapabilities, IcSmtpDeliveryAgentError> {
        Err(IcSmtpDeliveryAgentError::Unsupported("smtp_capabilities"))
    }

    /// Uploads one body slice
    async fn canister_upload_chunk(
        &self,
        _canister_id: Principal,
        _chunk: &SmtpUploadChunk,
    ) -> Result<SmtpUploadChunkResponse, IcSmtpDeliveryAgentError> {
        Err(IcSmtpDeliveryAgentError::Unsupported("smtp_upload_chunk"))
    }

    /// Finalizes an upload
    async fn canister_upload_commit(
        &self,
        _canister_id: Principal,
        _commit: SmtpUploadCommit,
    ) -> Result<SmtpResponse, IcSmtpDeliveryAgentError> {
        Err(IcSmtpDeliveryAgentError::Unsupported("smtp_upload_commit"))
    }

    /// Reads back the state of an upload. Used only to check a commit whose
    /// outcome is unknown - retrying could deliver the mail twice.
    async fn canister_upload_status(
        &self,
        _canister_id: Principal,
        _upload: SmtpUploadId,
    ) -> Result<SmtpUploadStatusResponse, IcSmtpDeliveryAgentError> {
        Err(IcSmtpDeliveryAgentError::Unsupported("smtp_upload_status"))
    }

    /// Best-effort release of an abandoned upload.
    /// The canister should expire the upload on its own.
    async fn canister_upload_abort(
        &self,
        _canister_id: Principal,
        _upload: SmtpUploadId,
    ) -> Result<SmtpResponse, IcSmtpDeliveryAgentError> {
        Err(IcSmtpDeliveryAgentError::Unsupported("smtp_upload_abort"))
    }
}

/// Gets notifications about IC SMTP messages
#[async_trait]
pub trait ReceivesIcSmtpNotifications: Send + Sync + Debug {
    /// Notify when the message is sent to the canister
    async fn notify_ic_message(
        &self,
        meta: Arc<SessionMeta>,
        message: Arc<EmailMessage>,
        dest: DestCanister,
        latency: Duration,
        error: Option<DeliveryError>,
    );
}

/// Executes IC SMTP requests through IC Agent
#[derive(new, Debug)]
pub struct IcSmtpRequestExecutor(Agent);

#[async_trait]
impl ExecutesIcSmtpRequest for IcSmtpRequestExecutor {
    async fn canister_request(
        &self,
        canister_id: Principal,
        ic_smtp_request: SmtpRequest,
        validate: bool,
    ) -> Result<SmtpResponse, IcSmtpDeliveryAgentError> {
        debug!(
            "{self}: {canister_id}: sending IC SMTP request (validate: {validate}): {}",
            describe_request(&ic_smtp_request)
        );

        let arg = Encode!(&ic_smtp_request).context("unable to encode SMTP request")?;

        let resp = if validate {
            self.0
                .query(&canister_id, "smtp_request_validate")
                .with_arg(arg)
                .call()
                .await?
        } else {
            self.0
                .update(&canister_id, "smtp_request")
                .with_arg(arg)
                .call_and_wait()
                .await?
        };

        let ic_smtp_response = decode_reply(&resp).context("unable to decode SMTP response")?;
        debug!("{self}: {canister_id}: got IC SMTP response: '{ic_smtp_response:?}'");

        Ok(ic_smtp_response)
    }

    async fn canister_capabilities(
        &self,
        canister_id: Principal,
    ) -> Result<SmtpCapabilities, IcSmtpDeliveryAgentError> {
        let resp = self
            .0
            .query(&canister_id, "smtp_capabilities")
            .with_arg(Encode!().context("unable to encode capabilities request")?)
            .call()
            .await?;

        let caps = decode_reply(&resp).context("unable to decode capabilities")?;
        debug!("{self}: {canister_id}: capabilities: '{caps:?}'");

        Ok(caps)
    }

    async fn canister_upload_chunk(
        &self,
        canister_id: Principal,
        chunk: &SmtpUploadChunk,
    ) -> Result<SmtpUploadChunkResponse, IcSmtpDeliveryAgentError> {
        debug!(
            "{self}: {canister_id}: uploading chunk {}/{} ({} bytes, message_id: {})",
            chunk.index + 1,
            chunk.total_chunks,
            chunk.payload.len(),
            chunk.message_id
        );

        let arg = Encode!(chunk).context("unable to encode upload chunk")?;
        let resp = self
            .0
            .update(&canister_id, "smtp_upload_chunk")
            .with_arg(arg)
            .call_and_wait()
            .await?;

        Ok(decode_reply(&resp).context("unable to decode chunk response")?)
    }

    async fn canister_upload_commit(
        &self,
        canister_id: Principal,
        commit: SmtpUploadCommit,
    ) -> Result<SmtpResponse, IcSmtpDeliveryAgentError> {
        debug!(
            "{self}: {canister_id}: committing upload {} ({} chunks)",
            commit.message_id, commit.total_chunks
        );

        let arg = Encode!(&commit).context("unable to encode upload commit")?;
        let resp = self
            .0
            .update(&canister_id, "smtp_upload_commit")
            .with_arg(arg)
            .call_and_wait()
            .await?;

        let ic_smtp_response = decode_reply(&resp).context("unable to decode commit response")?;
        debug!("{self}: {canister_id}: commit response: '{ic_smtp_response:?}'");

        Ok(ic_smtp_response)
    }

    async fn canister_upload_status(
        &self,
        canister_id: Principal,
        upload: SmtpUploadId,
    ) -> Result<SmtpUploadStatusResponse, IcSmtpDeliveryAgentError> {
        let arg = Encode!(&upload).context("unable to encode upload ref")?;
        let resp = self
            .0
            .query(&canister_id, "smtp_upload_status")
            .with_arg(arg)
            .call()
            .await?;

        Ok(decode_reply(&resp).context("unable to decode upload status")?)
    }

    async fn canister_upload_abort(
        &self,
        canister_id: Principal,
        upload: SmtpUploadId,
    ) -> Result<SmtpResponse, IcSmtpDeliveryAgentError> {
        let arg = Encode!(&upload).context("unable to encode upload ref")?;
        let resp = self
            .0
            .update(&canister_id, "smtp_upload_abort")
            .with_arg(arg)
            .call_and_wait()
            .await?;

        Ok(decode_reply(&resp).context("unable to decode abort response")?)
    }
}

impl Display for IcSmtpRequestExecutor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "IcSmtpRequestExecutor")
    }
}

/// Limit on the Candid decoding work for one canister reply.
/// The replies are tiny, so this leaves plenty of headroom for legit ones.
const REPLY_DECODING_QUOTA: usize = 1_000_000;
/// Limit on the work spent skipping unexpected data (extra fields/arguments) in a reply
const REPLY_SKIPPING_QUOTA: usize = 10_000;

/// Decodes a canister reply with bounded decoding work.
///
/// The destination canister is picked by the SMTP client, so the reply is untrusted.
/// Plain `Decode!` applies no quota and a few bytes can then demand
/// an unbounded amount of work (e.g. a huge `vec null`), blocking the async worker.
fn decode_reply<T>(bytes: &[u8]) -> Result<T, ::candid::Error>
where
    T: CandidType + for<'a> Deserialize<'a>,
{
    let mut config = DecoderConfig::new();
    config
        .set_decoding_quota(REPLY_DECODING_QUOTA)
        .set_skipping_quota(REPLY_SKIPPING_QUOTA)
        // Don't hex-dump the whole reply into the error
        .set_full_error_message(false);

    ::candid::decode_one_with_config(bytes, &config)
}

#[derive(Clone, Debug)]
pub struct Metrics {
    canister_id_lookups: IntCounterVec,
    canister_id_lookup_latency: HistogramVec,
    smtp_requests: IntCounterVec,
    smtp_request_latency: HistogramVec,
    deliveries: IntCounterVec,

    // Chunked upload metrics
    capability_lookups: IntCounterVec,
    upload_calls: IntCounterVec,
    upload_call_latency: HistogramVec,
    upload_duration: HistogramVec,
    upload_chunk_retries: IntCounterVec,
    upload_bytes: IntCounter,
}

impl Metrics {
    pub fn new(registry: &Registry) -> Self {
        const CANISTER_LABELS: &[&str] =
            &["success", "custom_domain", "is_smtp_canister", "cached"];
        const REQUEST_LABELS: &[&str] = &["validate", "error"];
        const UPLOAD_LABELS: &[&str] = &["method", "error"];

        Self {
            canister_id_lookups: register_int_counter_vec_with_registry!(
                "smtp_ic_agent_canister_id_lookups",
                "Number of canister ID lookups",
                CANISTER_LABELS,
                registry
            )
            .unwrap(),

            canister_id_lookup_latency: register_histogram_vec_with_registry!(
                "smtp_ic_agent_canister_id_lookup_latency",
                "Time it took to resolve the canister ID",
                CANISTER_LABELS,
                vec![0.01, 0.05, 0.1, 0.2, 0.4, 0.8, 1.6],
                registry
            )
            .unwrap(),

            smtp_requests: register_int_counter_vec_with_registry!(
                "smtp_ic_agent_smtp_requests",
                "Number of IC SMTP requests",
                REQUEST_LABELS,
                registry
            )
            .unwrap(),

            smtp_request_latency: register_histogram_vec_with_registry!(
                "smtp_ic_agent_smtp_request_latency",
                "Time it took to execute IC SMTP request",
                REQUEST_LABELS,
                vec![0.2, 0.4, 0.8, 1.6, 3.2, 6.4, 12.8, 25.6, 51.2, 102.4],
                registry
            )
            .unwrap(),

            deliveries: register_int_counter_vec_with_registry!(
                "smtp_ic_agent_deliveries",
                "Number of message deliveries by transfer mode",
                &["mode", "error"],
                registry
            )
            .unwrap(),

            capability_lookups: register_int_counter_vec_with_registry!(
                "smtp_ic_agent_capability_lookups",
                "Number of canister SMTP capability lookups",
                &["cached", "chunking"],
                registry
            )
            .unwrap(),

            upload_calls: register_int_counter_vec_with_registry!(
                "smtp_ic_agent_upload_calls",
                "Number of chunked upload protocol calls",
                UPLOAD_LABELS,
                registry
            )
            .unwrap(),

            upload_call_latency: register_histogram_vec_with_registry!(
                "smtp_ic_agent_upload_call_latency",
                "Time it took to execute a single chunked upload call",
                UPLOAD_LABELS,
                vec![0.5, 1.0, 2.0, 4.0, 8.0, 16.0, 32.0],
                registry
            )
            .unwrap(),

            upload_duration: register_histogram_vec_with_registry!(
                "smtp_ic_agent_upload_duration",
                "Time it took to upload & commit a whole message",
                &["error"],
                vec![1.0, 2.0, 5.0, 10.0, 20.0, 40.0, 80.0, 160.0],
                registry
            )
            .unwrap(),

            upload_chunk_retries: register_int_counter_vec_with_registry!(
                "smtp_ic_agent_upload_chunk_retries",
                "Number of chunk upload retries",
                &["error"],
                registry
            )
            .unwrap(),

            upload_bytes: register_int_counter_with_registry!(
                "smtp_ic_agent_upload_bytes",
                "Number of body bytes uploaded in chunks",
                registry
            )
            .unwrap(),
        }
    }
}

/// Renders an `SmtpRequest` for logging without dumping the message body
pub fn describe_request(r: &SmtpRequest) -> String {
    let msg = r.message.as_ref().map_or_else(
        || "none".to_string(),
        |m| format!("{} headers, {} body bytes", m.headers.len(), m.body.len()),
    );

    let rcpts = r.envelope.as_ref().map_or(0, |e| e.to.len());

    format!(
        "message_id: {}, envelope: {rcpts} rcpt(s), message: {msg}",
        r.message_id.as_deref().unwrap_or("none")
    )
}

/// Check if the error means "this canister does not export that method"
pub fn is_missing_method(e: &IcSmtpDeliveryAgentError) -> bool {
    match e {
        IcSmtpDeliveryAgentError::Agent(
            AgentError::CertifiedReject { reject, .. }
            | AgentError::UncertifiedReject { reject, .. },
        ) => reject.error_code.as_deref() == Some("IC0536"),

        // Kept as belt-and-braces even though the replica never produces it here.
        IcSmtpDeliveryAgentError::Agent(AgentError::InvalidMethodError(_)) => true,

        _ => false,
    }
}

/// Check if the replica refused the message because it was too large
pub const fn is_payload_too_large(e: &IcSmtpDeliveryAgentError) -> bool {
    matches!(
        e,
        IcSmtpDeliveryAgentError::Agent(AgentError::HttpError(p)) if p.status == 413
    )
}

/// Check if the replica is rate-limiting or temporarily unavailable
pub const fn is_rate_limited(e: &IcSmtpDeliveryAgentError) -> bool {
    matches!(
        e,
        IcSmtpDeliveryAgentError::Agent(AgentError::HttpError(p))
            if p.status == 429 || p.status == 503
    )
}

/// Check if an update call's outcome is unknown
pub const fn is_ambiguous(e: &IcSmtpDeliveryAgentError) -> bool {
    match e {
        // Explicit reject
        IcSmtpDeliveryAgentError::Agent(
            AgentError::CertifiedReject { .. } | AgentError::UncertifiedReject { .. },
        ) => false,

        // Local errors (encoding etc)
        IcSmtpDeliveryAgentError::Agent(
            AgentError::CandidError(_)
            | AgentError::InvalidCborData(_)
            | AgentError::SigningError(_)
            | AgentError::UrlParseError(_)
            | AgentError::InvalidReplicaUrl(_)
            | AgentError::InvalidMethodError(_)
            | AgentError::PrincipalError(_),
        ) => false,

        IcSmtpDeliveryAgentError::Parser(_) => false,

        // 413 is an explicit refusal, other HTTP codes - who knows...
        IcSmtpDeliveryAgentError::Agent(AgentError::HttpError(p)) => p.status != 413,

        // Timeouts, transport errors, everything else: unknown
        _ => true,
    }
}

/// A parsed message that shares the original buffer instead of copying it
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ParsedEmail {
    pub headers: Vec<Header>,
    pub body: Bytes,
}

impl ParsedEmail {
    /// Creates the owned `Message`
    pub fn to_message(&self) -> Message {
        Message {
            headers: self.headers.clone(),
            body: self.body.to_vec(),
        }
    }
}

/// Most header lines a message to be delivered may have
pub(crate) const MAX_PARSED_HEADERS: usize = 10_000;

/// Upper bound of the number of header fields the parser can find in `raw`.
///
/// A field takes at least one line, and the parser's header block ends at the
/// first empty line (or before it).
fn max_header_fields(raw: &[u8]) -> usize {
    let mut lines = 1;
    for (i, &c) in raw.iter().enumerate() {
        if c != b'\n' {
            continue;
        }
        match raw.get(i + 1..) {
            // An empty line ends the header block, so does the end of the message
            Some([] | [b'\n', ..] | [b'\r', b'\n', ..]) | None => break,
            _ => lines += 1,
        }
    }
    lines
}

/// Splits a raw message into its headers and the offset of the body.
///
/// Messages with more than `max_headers` header fields are refused.
fn split_email(
    raw: &[u8],
    max_headers: usize,
) -> Result<(Vec<Header>, usize), IcSmtpDeliveryAgentError> {
    // The parser builds a record for every field, and so does this function,
    // kept for the whole delivery. The SMTP session refuses messages with too
    // many fields before they get here, but the parser splits the fields a bit
    // differently (it e.g. skips colon-less lines), so bound them before parsing.
    if max_header_fields(raw) > MAX_PARSED_HEADERS {
        return Err(IcSmtpDeliveryAgentError::Parser(format!(
            "too many header lines (max {MAX_PARSED_HEADERS})"
        )));
    }

    // Only the root header block: the MIME parts (and their headers) aren't needed
    let parsed = MessageParser::new()
        .parse_headers(raw)
        // Make sure there's at least one standard header present
        .filter(|p| p.headers().iter().any(|h| !h.name().is_other()))
        .ok_or(IcSmtpDeliveryAgentError::Parser(
            "No parsable message found".into(),
        ))?;

    // All the fields the parser found, also the ones dropped below
    if parsed.headers().len() > max_headers {
        return Err(IcSmtpDeliveryAgentError::Parser(format!(
            "too many header fields ({}, max {max_headers})",
            parsed.headers().len()
        )));
    }

    // Raw header values (everything after the colon incl. the trailing line break).
    // Names are canonical for known headers and as-written for others.
    // Headers with non-UTF8 values are skipped.
    let headers = parsed
        .headers()
        .iter()
        .filter_map(|h| {
            Some(Header {
                name: h.name().as_str().into(),
                value: std::str::from_utf8(h.raw_value()).ok()?.into(),
            })
        })
        .collect::<Vec<_>>();

    // Get the offset to the beginning of the body.
    // In case of an empty body the offset would be == len.
    let body_offset = parsed.root_part().offset_body() as usize;
    if body_offset > raw.len() {
        // Should never happen, unless the parser is broken
        return Err(IcSmtpDeliveryAgentError::Parser(
            "Body offset incorrect".into(),
        ));
    }

    Ok((headers, body_offset))
}

/// Parses raw MIME email into IC SMTP Message
pub fn parse_email(raw: &[u8]) -> Result<Message, IcSmtpDeliveryAgentError> {
    let (headers, body_offset) = split_email(raw, MAX_PARSED_HEADERS)?;

    Ok(Message {
        headers,
        body: raw[body_offset..].into(),
    })
}

/// Zero-copy version of [`parse_email`].
///
/// Gets the same headers and body bytes, but the body is a slice of
/// `raw` rather than a copy. Messages with more than `max_headers` header
/// fields are refused.
pub fn parse_email_bytes(
    raw: &Bytes,
    max_headers: usize,
) -> Result<ParsedEmail, IcSmtpDeliveryAgentError> {
    let (headers, body_offset) = split_email(raw, max_headers)?;

    Ok(ParsedEmail {
        headers,
        body: raw.slice(body_offset..),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::smtp::ic::candid::{SmtpOk, SmtpRequestError, SmtpUploadChunkOk, SmtpUploadStatus};
    use ::candid::types::{Serializer, Type, TypeInner};
    use indoc::indoc;
    use std::time::Instant;

    /// `vec null` of the given length: it takes only the LEB128 length on the wire
    struct NullVec(usize);

    impl CandidType for NullVec {
        fn _ty() -> Type {
            TypeInner::Vec(TypeInner::Null.into()).into()
        }

        fn idl_serialize<S: Serializer>(&self, s: S) -> Result<(), S::Error> {
            s.serialize_vec(self.0).map(|_| ())
        }
    }

    /// Error arm of the variant replies with an unexpected extra field
    #[derive(CandidType)]
    enum PaddedErr {
        Err {
            code: u64,
            message: String,
            pad: NullVec,
        },
    }

    /// `SmtpCapabilities` with an unexpected extra field
    #[derive(CandidType)]
    struct PaddedCaps {
        upload_protocol_version: Option<u32>,
        pad: NullVec,
    }

    /// `SmtpCapabilities` with a mismatched option field
    #[derive(CandidType)]
    struct MismatchedCaps {
        max_message_size: Option<NullVec>,
    }

    const HUGE: usize = 1 << 60;

    fn padded_err(len: usize) -> Vec<u8> {
        Encode!(&PaddedErr::Err {
            code: 451,
            message: "x".into(),
            pad: NullVec(len),
        })
        .unwrap()
    }

    fn assert_rejected_fast<T: CandidType + for<'a> Deserialize<'a> + Debug>(
        site: &str,
        bytes: &[u8],
    ) {
        let start = Instant::now();
        let res = decode_reply::<T>(bytes);
        let elapsed = start.elapsed();

        assert!(res.is_err(), "{site}: hostile reply decoded: {res:?}");
        assert!(
            elapsed < Duration::from_secs(1),
            "{site}: rejecting hostile reply took {elapsed:?}"
        );
    }

    fn check_site<T>(site: &str, legit: T, hostile_field: &[u8])
    where
        T: CandidType + for<'a> Deserialize<'a> + Debug + PartialEq,
    {
        // Legit replies still decode, also with a few unknown extra values
        assert_eq!(decode_reply::<T>(&Encode!(&legit).unwrap()).unwrap(), legit);
        assert_eq!(
            decode_reply::<T>(&Encode!(&legit, &NullVec(100)).unwrap()).unwrap(),
            legit
        );

        // Huge zero-sized collection as an extra argument
        assert_rejected_fast::<T>(site, &Encode!(&legit, &NullVec(HUGE)).unwrap());
        // Huge zero-sized collection as an extra record field
        assert_rejected_fast::<T>(site, hostile_field);
    }

    /// Feeds hostile replies through the decoding used by each of
    /// `IcSmtpRequestExecutor` methods
    #[test]
    fn test_decode_reply_bounded() {
        let ok = SmtpResponse::Ok(SmtpOk {});
        let err = SmtpResponse::Err(SmtpRequestError {
            code: 550,
            message: "no such user".into(),
        });

        // Small padding is fine
        assert!(decode_reply::<SmtpResponse>(&padded_err(100)).is_ok());

        // canister_request (smtp_request & smtp_request_validate)
        check_site("smtp_request", ok.clone(), &padded_err(HUGE));
        check_site("smtp_request", err.clone(), &padded_err(HUGE));

        // canister_capabilities
        let caps = SmtpCapabilities {
            upload_protocol_version: Some(1),
            max_message_size: Some(1 << 20),
        };
        check_site(
            "smtp_capabilities",
            caps,
            &Encode!(&PaddedCaps {
                upload_protocol_version: Some(1),
                pad: NullVec(HUGE),
            })
            .unwrap(),
        );
        assert_rejected_fast::<SmtpCapabilities>(
            "smtp_capabilities",
            &Encode!(&MismatchedCaps {
                max_message_size: Some(NullVec(HUGE)),
            })
            .unwrap(),
        );

        // canister_upload_chunk
        check_site(
            "smtp_upload_chunk",
            SmtpUploadChunkResponse::Ok(SmtpUploadChunkOk { chunks_received: 3 }),
            &padded_err(HUGE),
        );

        // canister_upload_commit
        check_site("smtp_upload_commit", ok.clone(), &padded_err(HUGE));

        // canister_upload_status
        check_site(
            "smtp_upload_status",
            SmtpUploadStatusResponse::Ok(SmtpUploadStatus {
                known: true,
                committed: true,
                result: Some(err),
            }),
            &padded_err(HUGE),
        );

        // canister_upload_abort
        check_site("smtp_upload_abort", ok, &padded_err(HUGE));
    }

    #[test]
    fn test_parser() {
        let raw = indoc! {r#"
            From: Some One <someone@example.com>
            To: John Doe <john@doe.com>
            MIME-Version: 1.0
            Content-Type: multipart/mixed;
                    boundary="XXXXboundary text"
            DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed;
                d=newsletter2.foo.bar; s=elaine; t=1779173482;
                bh=P1hWhNvLxYPQvK4IuGO72BKkVgfo5OkCVlIHCyLXvmI=;
                h=Date:X-CSA-Complaints:To:From:Reply-To:Subject:Feedback-ID:
                 CFBL-Feedback-ID:CFBL-Address:List-Unsubscribe:
                 List-Unsubscribe-Post;
                b=Eh4/u+8dKXri3jwPO1s6Zk6PwV2h5H6y0PGPn/FLVo/LhwlJbfGStSFLBja4nll8f
                 J5xqDmnlbijjqjXMODiIXPTmqYrfGbbcS5WSCmOyFKhdwGqlAkOOlAXTRkju7QkbtO
                 E5MpnYd4kPHnRC0MuyetIMr6CuQxrR2BGKq4LWB0=

            This is a multipart message in MIME format.

            --XXXXboundary text
            Content-Type: text/plain

            this is the body text

            --XXXXboundary text
            Content-Type: text/plain;
            Content-Disposition: attachment;
                    filename="test.txt"

            this is the attachment text

            --XXXXboundary text--        
        "#};

        let msg = parse_email(raw.as_bytes()).unwrap();

        // Make sure all headers are in place
        assert!(
            msg.headers
                .iter()
                .any(|x| x.name == "From" && x.value == " Some One <someone@example.com>\n")
        );
        // Make sure all headers are in place
        assert!(
            msg.headers
                .iter()
                .any(|x| x.name == "To" && x.value == " John Doe <john@doe.com>\n")
        );
        assert!(
            msg.headers
                .iter()
                .any(|x| x.name == "MIME-Version" && x.value == " 1.0\n")
        );
        assert!(msg.headers.iter().any(|x| x.name == "Content-Type"
            && x.value == " multipart/mixed;\n        boundary=\"XXXXboundary text\"\n"));

        let dkim_header = [
            " v=1; a=rsa-sha256; c=relaxed/relaxed;",
            "    d=newsletter2.foo.bar; s=elaine; t=1779173482;",
            "    bh=P1hWhNvLxYPQvK4IuGO72BKkVgfo5OkCVlIHCyLXvmI=;",
            "    h=Date:X-CSA-Complaints:To:From:Reply-To:Subject:Feedback-ID:",
            "     CFBL-Feedback-ID:CFBL-Address:List-Unsubscribe:",
            "     List-Unsubscribe-Post;",
            "    b=Eh4/u+8dKXri3jwPO1s6Zk6PwV2h5H6y0PGPn/FLVo/LhwlJbfGStSFLBja4nll8f",
            "     J5xqDmnlbijjqjXMODiIXPTmqYrfGbbcS5WSCmOyFKhdwGqlAkOOlAXTRkju7QkbtO",
            "     E5MpnYd4kPHnRC0MuyetIMr6CuQxrR2BGKq4LWB0=\n",
        ]
        .join("\n");
        assert!(
            msg.headers
                .iter()
                .any(|x| { x.name == "DKIM-Signature" && x.value == dkim_header })
        );

        let body = indoc! {r#"
            This is a multipart message in MIME format.

            --XXXXboundary text
            Content-Type: text/plain

            this is the body text

            --XXXXboundary text
            Content-Type: text/plain;
            Content-Disposition: attachment;
                    filename="test.txt"

            this is the attachment text

            --XXXXboundary text--        
        "#};

        assert_eq!(msg.body, body.as_bytes());

        // Empty
        assert!(matches!(
            parse_email(&[]).unwrap_err(),
            IcSmtpDeliveryAgentError::Parser(_)
        ));

        // No standard headers
        let raw = indoc! {r#"
            X-Header-1: Foo
            X-Header-2: Bar

            This is a multipart message in MIME format.
        "#};
        assert!(matches!(
            parse_email(raw.as_bytes()).unwrap_err(),
            IcSmtpDeliveryAgentError::Parser(_)
        ));
    }

    #[test]
    fn test_empty_body() {
        let raw = indoc! {r#"
            From: Igor Novgorodov <igor@novg.net>
            Content-Type: text/plain
            Content-Transfer-Encoding: 7bit
            Mime-Version: 1.0 (Mac OS X Mail 16.0 \(3864.600.51.1.1\))
            Subject: II-Recovery-ae3eb3c2fff5b256
            X-Universally-Unique-Identifier: 1096E119-BB3F-4C1C-B43F-CE5FD830D693
            Message-Id: <A05648D4-1996-4B72-8D18-FC5122445F27@novg.net>
            Date: Wed, 27 May 2026 12:10:22 +0200
            To: register@beta.id.ai

        "#};

        let r = parse_email(raw.as_bytes()).unwrap();
        assert!(r.body.is_empty());
    }

    /// The chunked path uses `parse_email_bytes` and the single-call path uses
    /// `parse_email`; they must agree exactly, or the same mail would arrive
    /// differently depending on its size.
    #[test]
    fn test_parse_email_and_parse_email_bytes_agree() {
        let cases: [&[u8]; 4] = [
            indoc! {r#"
                From: Some One <someone@example.com>
                To: John Doe <john@doe.com>
                Content-Type: text/plain

                body text here
            "#}
            .as_bytes(),
            // Empty body
            b"From: a@b.c\nSubject: x\n\n",
            // CRLF line endings, as they arrive over the wire
            b"From: a@b.c\r\nSubject: x\r\n\r\nbody\r\n",
            // Binary body
            b"From: a@b.c\nSubject: x\n\n\x00\xff\xfe\x0d\x0a",
        ];

        for raw in cases {
            let owned = parse_email(raw).unwrap();
            let shared =
                parse_email_bytes(&Bytes::copy_from_slice(raw), MAX_PARSED_HEADERS).unwrap();

            assert_eq!(owned.headers, shared.headers);
            assert_eq!(owned.body, shared.body.as_ref());
            assert_eq!(owned, shared.to_message());
        }

        // Both reject the same inputs
        assert!(parse_email(&[]).is_err());
        assert!(parse_email_bytes(&Bytes::new(), MAX_PARSED_HEADERS).is_err());
    }

    /// A message with too many header fields is refused, also when the session's
    /// count of them (which stops at the colon-less line) was lower
    #[test]
    fn test_too_many_headers() {
        let msg =
            |n| Bytes::from("From: a@b.c\r\nX\r\n".to_string() + &"a:\r\n".repeat(n) + "\r\nbody");

        // Two lines besides the minimal fields
        let r = parse_email_bytes(&msg(MAX_PARSED_HEADERS - 2), MAX_PARSED_HEADERS).unwrap();
        assert_eq!(r.headers.len(), MAX_PARSED_HEADERS - 1);
        assert_eq!(r.body.as_ref(), b"body");

        for n in [MAX_PARSED_HEADERS - 1, 500_000] {
            assert!(matches!(
                parse_email_bytes(&msg(n), MAX_PARSED_HEADERS),
                Err(IcSmtpDeliveryAgentError::Parser(e)) if e.contains("too many header lines")
            ));
        }

        // The bound is never below what the parser finds
        for raw in [
            &b"A: b\r\nC: d\r\n\r\nE: f\r\n"[..],
            b"A: b\nC: d\n\nE: f\n",
            b"A: b\r\n  folded\r\nX\r\nC: d\r\n \r\nE: f\r\n\r\n",
            b"A: b\r\n\x0c\r\nC: d\r\n",
            b"A: b",
            b"A: b\r\nC: d",
        ] {
            let parsed = MessageParser::new().parse(raw).unwrap();
            assert!(
                max_header_fields(raw) >= parsed.headers().len(),
                "{:?}",
                String::from_utf8_lossy(raw)
            );
        }
        assert_eq!(max_header_fields(b"A: b\r\nC: d\r\n\r\nE: f\r\n"), 2);

        // A line ending at the end of the message doesn't start another line
        assert_eq!(max_header_fields(b"A: b\n"), 1);
        assert_eq!(max_header_fields(b"A: b\r\nC: d\r\n"), 2);
        let raw = "From: a@b.c\r\n".to_string() + &"a:\r\n".repeat(MAX_PARSED_HEADERS - 1);
        let r = parse_email_bytes(&Bytes::from(raw), MAX_PARSED_HEADERS).unwrap();
        assert_eq!(r.headers.len(), MAX_PARSED_HEADERS);
        assert!(r.body.is_empty());
    }

    /// Only the root header block is parsed: the headers of the MIME parts are
    /// neither materialised nor counted, and the body is the same as with a full parse
    #[test]
    fn test_parts_are_not_parsed() {
        let multipart = format!(
            "From: a@b.c\r\nContent-Type: multipart/mixed; boundary=\"b\"\r\n\r\n\
             --b\r\n{}\r\npart\r\n--b--\r\n",
            "a:\r\n".repeat(20_000)
        );

        let parsed =
            parse_email_bytes(&Bytes::from(multipart.clone()), MAX_PARSED_HEADERS).unwrap();
        assert_eq!(parsed.headers.len(), 2);
        assert!(parsed.body.starts_with(b"--b\r\na:\r\n"));

        for raw in [
            multipart.as_bytes(),
            b"From: a@b.c\r\nSubject: x\r\n\r\nbody\r\n",
            b"From: a@b.c\nSubject: x\n\n",
            b"From: a@b.c\r\nContent-Type: multipart/alternative; boundary=x\r\n\r\n\
              --x\r\nContent-Type: text/plain\r\n\r\nhi\r\n--x--\r\n",
        ] {
            let full = MessageParser::new().parse(raw).unwrap();
            let (_, body_offset) = split_email(raw, MAX_PARSED_HEADERS).unwrap();
            assert_eq!(body_offset, full.root_part().offset_body() as usize);
        }
    }

    /// The zero-copy variant must actually share the buffer rather than copy it.
    #[test]
    fn test_parse_email_bytes_is_zero_copy() {
        let raw = Bytes::from_static(
            b"From: a@b.c
Subject: x

the body",
        );
        let parsed = parse_email_bytes(&raw, MAX_PARSED_HEADERS).unwrap();

        assert_eq!(parsed.body.as_ref(), b"the body");
        // A slice of the same allocation, not a fresh one
        assert!(
            parsed.body.as_ptr() >= raw.as_ptr()
                && parsed.body.as_ptr() <= unsafe { raw.as_ptr().add(raw.len()) }
        );
    }
}
