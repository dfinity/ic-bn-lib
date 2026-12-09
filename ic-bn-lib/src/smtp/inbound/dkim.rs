//! DKIM verification split into its network & CPU-bound parts.
//!
//! Verifying a signature needs a DNS lookup of a name taken from the message,
//! so the sender picks it & can make it take as long as the resolver allows.
//! The lookups are made first, on their own, & the verification itself
//! (parsing, hashing, public-key operations) is then answered from their
//! results only: it never waits on the network, so whatever limits it limits
//! CPU work only. The lookups have limits of their own, and a deadline that
//! leaves time for verifying whatever they came up with.

use std::{
    borrow::Borrow,
    collections::{HashMap, HashSet},
    hash::Hash,
    time::Instant,
};

use futures::{FutureExt, StreamExt, stream};
use mail_auth::{
    AuthenticatedMessage, DkimResult, DnsCache, DnsError, Error, MessageAuthenticator, NoCache,
    Parameters, ResolverCache, TxtRecord,
    dkim::{AtpsRecord, DomainKey, Signature, VerifySignature},
    dns::ToFqdn,
};
use tokio::{
    sync::Semaphore,
    time::{Instant as TokioInstant, timeout, timeout_at},
};

use crate::smtp::inbound::headers::header_block_len;

/// Kind of record a lookup is for
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Kind {
    /// The public key of a signature (`<s>._domainkey.<d>`)
    Key,
    /// An RFC 6541 ATPS authorization
    Atps,
}

/// A TXT record that verifying the signatures of a message will look up
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Lookup {
    name: String,
    kind: Kind,
}

/// Lists the lookups that verifying the DKIM signatures of the message makes:
/// the key of every signature & the ATPS record of the ones with an `atps=` tag.
/// The RFC 6651 report records are left out, they don't change the results.
pub fn lookups(message: &[u8]) -> Vec<Lookup> {
    // A full parse hashes the body too, the signatures are all in the header block
    let Some(parsed) = AuthenticatedMessage::parse(&message[..header_block_len(message)]) else {
        return vec![];
    };

    let mut lookups = Vec::with_capacity(parsed.dkim_signatures().len());
    for signature in parsed.dkim_signatures().iter().map(|x| &x.header) {
        lookups.push(Lookup {
            name: signature.domain_key(),
            kind: Kind::Key,
        });

        if let Some(atps) = &signature.atps {
            lookups.push(Lookup {
                name: atps_name(signature, atps),
                kind: Kind::Atps,
            });
        }
    }

    lookups
}

/// Name of the ATPS record that the verifier looks up for the signature,
/// built the same way (RFC 6541 section 4.2)
fn atps_name(signature: &Signature, atps: &str) -> String {
    let mut name = signature.atpsh.as_ref().map_or_else(
        || signature.d.clone(),
        |v| base32(v.hash(signature.d.as_bytes()).as_ref()),
    );

    name.push_str("._atps.");
    name.push_str(atps);
    name.push('.');
    name
}

/// RFC 4648 base32, without padding
pub fn base32(data: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

    let mut out = String::with_capacity(data.len().div_ceil(5) * 8);
    let (mut buf, mut bits) = (0u32, 0);

    for &b in data {
        buf = (buf << 8) | u32::from(b);
        bits += 8;

        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[((buf >> bits) & 31) as usize] as char);
        }
    }

    if bits > 0 {
        out.push(ALPHABET[((buf << (5 - bits)) & 31) as usize] as char);
    }

    out
}

/// Makes the lookups, all at once as far as the limits on the lookups in flight
/// allow: the client's own, then the global one.
///
/// The outcome of each is kept whatever it is, so that the verification ends up
/// with the same result for the signature as if it had made the lookup itself.
/// The ones that don't finish by the deadline are left out, so the verification
/// gives their signatures a temporary error and still verifies the others.
///
/// `client_limit` is how many slots the client has (`client_slots`' permits):
/// a lookup may take only as long as lets every lookup of the message get a turn
/// by the deadline, even if all the earlier ones hold their slots that long.
pub async fn prefetch(
    authenticator: &MessageAuthenticator,
    lookups: Vec<Lookup>,
    client_slots: &Semaphore,
    client_limit: usize,
    slots: &Semaphore,
    deadline: TokioInstant,
) -> Prefetched {
    // Each name once, keyed the same way as the verifier's lookups are
    let mut names = HashSet::with_capacity(lookups.len());
    let lookups = lookups
        .into_iter()
        .filter_map(|Lookup { name, kind }| {
            let name = Box::<str>::from(name.to_fqdn());
            names.insert(name.clone()).then_some((name, kind))
        })
        .collect::<Vec<_>>();

    // The lookups get the client's slots in turns of `client_limit`
    let turns = lookups.len().div_ceil(client_limit.max(1)).max(1);
    let lookup_timeout = deadline.saturating_duration_since(TokioInstant::now())
        / u32::try_from(turns).unwrap_or(u32::MAX);

    let concurrency = lookups.len().max(1);
    let mut lookups = stream::iter(lookups)
        .map(|(name, kind)| async move {
            let _client_slot = client_slots.acquire().await.ok()?;
            let _slot = slots.acquire().await.ok()?;

            let lookup = async {
                match kind {
                    Kind::Key => authenticator
                        .txt_lookup::<DomainKey>(name.as_ref(), None::<&NoCache>)
                        .await
                        .map(TxtRecord::DomainKey),

                    Kind::Atps => authenticator
                        .txt_lookup::<AtpsRecord>(name.as_ref(), None::<&NoCache>)
                        .await
                        .map(TxtRecord::Atps),
                }
            };

            let record = timeout(lookup_timeout, lookup)
                .await
                .unwrap_or_else(|_| Err(not_in_time()));

            // As `TxtRecord::Error`, a failure is the answer to a lookup of any kind
            Some((name, record.unwrap_or_else(TxtRecord::Error)))
        })
        .buffer_unordered(concurrency);

    let mut records = HashMap::with_capacity(names.len());
    while let Ok(Some(v)) = timeout_at(deadline, lookups.next()).await {
        records.extend(v);
    }

    Prefetched(records)
}

/// Error of a lookup that wasn't made in time: a temporary one, like a
/// resolver timeout
fn not_in_time() -> Error {
    Error::Dns(DnsError::Resolver("not looked up in time".into()))
}

/// Parses the message & verifies its DKIM signatures with the prefetched records only.
///
/// It's CPU-bound work only & never waits for anything.
pub fn verify(
    authenticator: &MessageAuthenticator,
    message: &[u8],
    records: &Prefetched,
) -> Result<Vec<DkimResult>, &'static str> {
    let message = AuthenticatedMessage::parse(message).ok_or("message parsing failed")?;

    // Every lookup is answered by `records` right away. The only one that isn't
    // is for a name that was prefetched as another kind of record, which only a
    // crafted message has: it would go to the network, so give up instead.
    let outputs = authenticator
        .verify_dkim(Parameters::new(&message).with_cache(records))
        .now_or_never()
        .ok_or("verification needs a lookup that was not made beforehand")?;

    Ok(outputs.into_iter().map(|x| x.result().clone()).collect())
}

/// Records looked up for verifying a message, by their name.
///
/// Used as the verifier's DNS cache, which answers every lookup:
/// names that weren't prefetched (in time) get a temporary error.
#[derive(Default)]
pub struct Prefetched(HashMap<Box<str>, TxtRecord>);

impl ResolverCache<Box<str>, TxtRecord> for Prefetched {
    fn get<Q>(&self, name: &Q) -> Option<TxtRecord>
    where
        Box<str>: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        Some(
            self.0
                .get(name)
                .cloned()
                .unwrap_or_else(|| TxtRecord::Error(not_in_time())),
        )
    }

    fn remove<Q>(&self, _name: &Q) -> Option<TxtRecord>
    where
        Box<str>: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        None
    }

    // Nothing that is looked up during the verification is kept
    fn insert(&self, _key: Box<str>, _value: TxtRecord, _valid_until: Instant) {}
}

impl DnsCache for Prefetched {
    type Txt = Self;
    type Mx = NoCache;
    type Ipv4 = NoCache;
    type Ipv6 = NoCache;
    type Ptr = NoCache;

    fn txt(&self) -> Option<&Self::Txt> {
        Some(self)
    }

    fn mx(&self) -> Option<&Self::Mx> {
        None
    }

    fn ipv4(&self) -> Option<&Self::Ipv4> {
        None
    }

    fn ipv6(&self) -> Option<&Self::Ipv6> {
        None
    }

    fn ptr(&self) -> Option<&Self::Ptr> {
        None
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::smtp::inbound::MAX_VERIFIED_DKIM_SIGNATURES;

    #[test]
    fn test_base32() {
        // RFC 4648 section 10, without the padding
        for (data, encoded) in [
            ("", ""),
            ("f", "MY"),
            ("fo", "MZXQ"),
            ("foo", "MZXW6"),
            ("foob", "MZXW6YQ"),
            ("fooba", "MZXW6YTB"),
            ("foobar", "MZXW6YTBOI"),
        ] {
            assert_eq!(base32(data.as_bytes()), encoded);
        }

        assert_eq!(base32(&[0xff; 32]).len(), 52);
    }

    /// The limit on the signatures of a message relies on `mail-auth` verifying
    /// exactly `MAX_VERIFIED_DKIM_SIGNATURES` of them: if this fails, it changed
    /// its limit and the constant has to follow it.
    #[test]
    fn test_mail_auth_signature_limit() {
        let msg = "DKIM-Signature: v=1; a=rsa-sha256; d=b.c; s=s; h=from; bh=AAAA; b=AAAA\r\n"
            .repeat(MAX_VERIFIED_DKIM_SIGNATURES + 1)
            + "From: a@b.c\r\n\r\nbody";
        let parsed = AuthenticatedMessage::parse(msg.as_bytes()).unwrap();
        assert_eq!(parsed.dkim_signatures().len(), MAX_VERIFIED_DKIM_SIGNATURES);
        assert!(!parsed.has_dkim_errors());
    }

    /// Only the signatures in the header block are looked up, all of them
    #[test]
    fn test_lookups() {
        let lookups = |v: &str| {
            super::lookups(v.as_bytes())
                .into_iter()
                .map(|x| (x.name, x.kind))
                .collect::<Vec<_>>()
        };

        assert_eq!(lookups("From: a@b.c\r\n\r\nbody"), vec![]);
        assert_eq!(lookups("no headers"), vec![]);
        assert_eq!(
            lookups(
                "DKIM-Signature: v=1; a=rsa-sha256; d=Example.COM; s=Sel; h=from; bh=AAAA; b=AAAA\r\n\
                 DKIM-Signature: v=1; a=rsa-sha256; d=b.c; s=s; h=from; bh=AAAA; b=AAAA; atps=a.b\r\n\
                 From: a@b.c\r\n\
                 \r\n\
                 DKIM-Signature: v=1; a=rsa-sha256; d=d.e; s=s; h=from; bh=AAAA; b=AAAA\r\n"
            ),
            vec![
                ("sel._domainkey.example.com.".into(), Kind::Key),
                ("s._domainkey.b.c.".into(), Kind::Key),
                ("b.c._atps.a.b.".into(), Kind::Atps),
            ]
        );
    }
}
