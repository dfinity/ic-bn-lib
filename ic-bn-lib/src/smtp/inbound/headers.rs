//! Cheap inspection of the header block of a received message.
//!
//! Gives what the session needs to know about every message (loop detection,
//! how much work a DKIM verification would be) in a single linear pass,
//! without handing the message to a full parser.
//!
//! The limits based on these numbers only hold if they match what the DKIM
//! verifier (`mail-auth`) sees, so the fields are split and their names
//! classified exactly the way it does (`mail-auth` 0.17 `headers/parse.rs`),
//! quirks included: e.g. it skips whitespace in names (`Received :`) and
//! takes anything starting with `ARC-Seal` as one.

/// What a header field is, as far as we're concerned
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum FieldClass {
    Received,
    /// A `DKIM-Signature`, the only kind of signature that is verified: a
    /// `Signature` whose size counts too
    DkimSignature,
    /// Verifying it costs a DNS lookup and a public-key operation (and maybe a
    /// pass over the body): `DKIM2-Signature`, `ARC-Message-Signature` and
    /// `ARC-Seal` (and `DKIM-Signature`, see above).
    ///
    /// The ARC ones only when `mail-auth` is built with its `arc` feature,
    /// but they're always counted: any crate in the build can enable it.
    Signature,
    Other,
}

/// What the header block of a message contains
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct HeaderStats {
    /// Number of header fields
    pub fields: usize,
    /// Number of `Received` fields
    pub received: usize,
    /// Number of signature fields (`DKIM-Signature`, `ARC-Seal` etc)
    pub signatures: usize,
    /// Size of the largest `DKIM-Signature` field, from the start of its name
    /// to the end of its line ending: the work of verifying it grows with its
    /// size (the names in its `h=` tag) times the number of header fields
    pub max_dkim_signature: usize,
}

impl HeaderStats {
    /// Scans the header block of the raw message in a single pass
    pub fn scan(msg: &[u8]) -> Self {
        let mut stats = Self::default();
        let mut start = 0;

        loop {
            match scan_field(msg, start) {
                Field::Named { colon, end } => {
                    stats.fields += 1;

                    match classify_name(&msg[start..colon]) {
                        FieldClass::Received => stats.received += 1,
                        FieldClass::DkimSignature => {
                            stats.signatures += 1;
                            stats.max_dkim_signature = stats.max_dkim_signature.max(end - start);
                        }
                        FieldClass::Signature => stats.signatures += 1,
                        FieldClass::Other => {}
                    }

                    start = end;
                }

                Field::Unnamed { end } => {
                    stats.fields += 1;
                    start = end;
                }

                Field::End => break,
            }
        }

        stats
    }
}

/// Length of the header block of the raw message: up to the end of the last
/// field that `HeaderStats::scan` (and `mail-auth`) finds in it
pub fn header_block_len(msg: &[u8]) -> usize {
    let mut start = 0;
    while let Field::Named { end, .. } | Field::Unnamed { end } = scan_field(msg, start) {
        start = end;
    }

    start
}

/// A header field found by `scan_field`
enum Field {
    /// `name: value`, with the colon's position & the end of the field
    Named { colon: usize, end: usize },
    /// A line with no colon that ends with a bare LF
    Unnamed { end: usize },
    /// End of the header block
    End,
}

/// Finds the field that starts at `start`.
///
/// The header block ends at an empty line, at a colon-less line ending with
/// CRLF, or with a field that isn't terminated by a line ending. Before the
/// colon, a bare LF followed by whitespace continues the name.
fn scan_field(msg: &[u8], start: usize) -> Field {
    let mut cur = start;

    while let Some(rest) = msg.get(cur..) {
        let Some(offset) = rest.iter().position(|&b| b == b':' || b == b'\n') else {
            break;
        };
        let pos = cur + offset;

        if msg[pos] == b':' {
            return scan_value(msg, pos);
        }

        // An empty line, or a line ending with CRLF without a colon
        if pos == start || msg[pos - 1] == b'\r' {
            return Field::End;
        }

        match msg.get(pos + 1) {
            Some(b' ' | b'\t') => cur = pos + 1,
            _ => return Field::Unnamed { end: pos + 1 },
        }
    }

    Field::End
}

/// Finds the end of the value: a line ending that isn't followed by whitespace
fn scan_value(msg: &[u8], colon: usize) -> Field {
    let mut cur = colon + 1;

    while let Some(rest) = msg.get(cur..) {
        let Some(offset) = rest.iter().position(|&b| b == b'\n') else {
            break;
        };
        let pos = cur + offset;

        match msg.get(pos + 1) {
            Some(b' ' | b'\t') => cur = pos + 1,
            _ => {
                return Field::Named {
                    colon,
                    end: pos + 1,
                };
            }
        }
    }

    Field::End
}

const fn is_field_token(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'-'
}

/// Classifies a field name
fn classify_name(name: &[u8]) -> FieldClass {
    if !name.iter().all(|&c| is_field_token(c)) {
        return classify_folded_name(name);
    }

    if name.eq_ignore_ascii_case(b"received") {
        FieldClass::Received
    } else if name.eq_ignore_ascii_case(b"dkim-signature") {
        FieldClass::DkimSignature
    } else if name.eq_ignore_ascii_case(b"dkim2-signature")
        || name.eq_ignore_ascii_case(b"arc-message-signature")
        || name
            .get(..8)
            .is_some_and(|x| x.eq_ignore_ascii_case(b"arc-seal"))
    {
        FieldClass::Signature
    } else {
        FieldClass::Other
    }
}

/// Classifies a name that has whitespace (or other non-token characters) in it.
///
/// Whitespace (incl. CR & LF) is skipped & any other non-token character makes
/// it an unknown field. The first 8 token characters are matched, then the rest
/// of the name, from 8 bytes after the first token character to the last one, is
/// compared as is. So whitespace is fine around a name but not inside it, except
/// for `ARC-Seal`: it has nothing to compare after its 8 characters.
fn classify_folded_name(name: &[u8]) -> FieldClass {
    let mut prefix = [0u8; 8];
    let mut prefix_len = 0;
    let mut first = None;
    let mut last = 0;

    for (pos, &c) in name.iter().enumerate() {
        if matches!(c, b' ' | b'\t' | b'\r' | b'\n') {
            continue;
        }

        if !is_field_token(c) {
            return FieldClass::Other;
        }

        if prefix_len < prefix.len() {
            prefix[prefix_len] = c.to_ascii_lowercase();
            prefix_len += 1;
            first.get_or_insert(pos);
        }
        last = pos;
    }

    let Some(first) = first else {
        return FieldClass::Other;
    };
    if prefix_len < prefix.len() {
        // Nothing we're interested in is that short
        return FieldClass::Other;
    }

    let rest = name.get(first + 8..=last).unwrap_or_default();

    match &prefix {
        // All 8 characters next to each other, nothing after them
        b"received" if last == first + 7 => FieldClass::Received,
        b"arc-seal" => FieldClass::Signature,
        b"arc-mess" if rest.eq_ignore_ascii_case(b"age-signature") => FieldClass::Signature,
        b"dkim-sig" if rest.eq_ignore_ascii_case(b"nature") => FieldClass::DkimSignature,
        b"dkim2-si" if rest.eq_ignore_ascii_case(b"gnature") => FieldClass::Signature,
        _ => FieldClass::Other,
    }
}

#[cfg(test)]
mod test {
    use mail_auth::AuthenticatedMessage;

    use super::*;

    const fn stats(fields: usize, received: usize, signatures: usize) -> HeaderStats {
        HeaderStats {
            fields,
            received,
            signatures,
            max_dkim_signature: 0,
        }
    }

    /// Our numbers for the message, and the ones `mail-auth` comes up with.
    ///
    /// The signatures are only compared for DKIM ones: `mail-auth` isn't built
    /// with ARC support here, so it doesn't tell ARC headers apart.
    fn ours_and_theirs(msg: &[u8]) -> (HeaderStats, HeaderStats) {
        let ours = HeaderStats::scan(msg);

        let theirs = AuthenticatedMessage::parse(msg).map_or_else(HeaderStats::default, |v| {
            // The `DKIM-Signature` fields, also the ones that failed to parse
            let dkim_signatures = v.dkim_signatures().iter().map(|x| (x.name, x.value)).chain(
                v.errors()
                    .iter()
                    .filter(|x| !matches!(x.header, mail_auth::Error::Dkim2(_)))
                    .map(|x| (x.name, x.value)),
            );

            HeaderStats {
                fields: v.headers().len(),
                received: v.received_headers_count(),
                // Signatures that failed to parse end up in `errors()`
                signatures: v.dkim_signatures().len()
                    + v.dkim2_signatures().len()
                    + v.errors().len(),
                // The name, the colon & the value with its line ending
                max_dkim_signature: dkim_signatures
                    .map(|(name, value)| name.len() + 1 + value.len())
                    .max()
                    .unwrap_or_default(),
            }
        });

        (ours, theirs)
    }

    #[test]
    fn test_scan() {
        // No headers at all
        assert_eq!(HeaderStats::scan(b""), stats(0, 0, 0));
        assert_eq!(HeaderStats::scan(b"\r\nbody"), stats(0, 0, 0));
        assert_eq!(HeaderStats::scan(b"foobarmessage\r\n"), stats(0, 0, 0));
        assert_eq!(HeaderStats::scan(b"no newline at all"), stats(0, 0, 0));

        // Ordinary message
        let msg = b"Received: from a\r\n\
            RECEIVED: from b\r\n\
            \tby c\r\n\
            From: a@b.c\r\n\
            Subject: test\r\n\
            \r\n\
            Received: in the body, not counted\r\n";
        assert_eq!(HeaderStats::scan(msg), stats(4, 2, 0));

        // Signatures, in any case, folded or not
        let msg = b"DKIM-Signature: v=1;\r\n  a=rsa-sha256\r\n\
            dkim-signature: v=1\r\n\
            ARC-Seal: i=1\r\n\
            ARC-Message-Signature: i=1\r\n\
            ARC-Authentication-Results: i=1\r\n\
            DKIM2-Signature: i=1\r\n\
            X-DKIM-Signature: not one\r\n\
            \r\n";
        assert_eq!(
            HeaderStats::scan(msg),
            HeaderStats {
                // The first one, folded
                max_dkim_signature: 38,
                ..stats(7, 0, 5)
            }
        );

        // A colon-less CRLF line ends the block, a bare LF one is a field
        assert_eq!(
            HeaderStats::scan(b"A: b\r\nbody\r\nC: d\r\n"),
            stats(1, 0, 0)
        );
        assert_eq!(HeaderStats::scan(b"A: b\nbody\nC: d\n"), stats(3, 0, 0));

        // Bare LF line endings
        assert_eq!(
            HeaderStats::scan(b"Received: a\nReceived: b\n\nbody"),
            stats(2, 2, 0)
        );

        // A field without a line ending isn't one
        assert_eq!(HeaderStats::scan(b"Received: a"), stats(0, 0, 0));
        assert_eq!(
            HeaderStats::scan(b"Received: a\r\nReceived: b"),
            stats(1, 1, 0)
        );
        assert_eq!(
            HeaderStats::scan(b"Received: a\r\nReceived: b\r\n c"),
            stats(1, 1, 0)
        );
    }

    /// The size of the largest `DKIM-Signature` field, whole: name, folded
    /// lines & line ending. Other signatures and the body don't count.
    #[test]
    fn test_max_dkim_signature() {
        let max = |msg: &[u8]| HeaderStats::scan(msg).max_dkim_signature;

        assert_eq!(max(b"From: a@b.c\r\n\r\nbody"), 0);
        assert_eq!(max(b"DKIM-Signature: v=1\r\n\r\n"), 21);
        assert_eq!(
            max(b"DKIM-Signature: v=1;\r\n\th=from\r\nFrom: a\r\n\r\n"),
            31
        );
        // A name folded over a bare LF
        assert_eq!(max(b"DKIM-Signature\n : v=1\n\n"), 22);
        // Not terminated: not a field
        assert_eq!(max(b"From: a\r\nDKIM-Signature: v=1"), 0);

        let big = format!("DKIM-Signature: h={}from\r\n", "a:".repeat(100));
        let msg = format!("DKIM-Signature: v=1\r\n{big}dkim-signature: v=1\r\n\r\n");
        assert_eq!(max(msg.as_bytes()), big.len());

        let other = "a:".repeat(1000);
        let msg = format!(
            "ARC-Message-Signature: h={other}\r\nDKIM2-Signature: {other}\r\n\
             X-DKIM-Signature: {other}\r\n\r\n{big}"
        );
        assert_eq!(max(msg.as_bytes()), 0);
    }

    /// Whitespace in a name is skipped the way `mail-auth` does it
    #[test]
    fn test_classify_name() {
        use FieldClass::*;

        for (name, class) in [
            // Plain
            (&b"Received"[..], Received),
            (b"received", Received),
            (b"DKIM-Signature", DkimSignature),
            (b"DKIM2-Signature", Signature),
            (b"ARC-Message-Signature", Signature),
            (b"ARC-Seal", Signature),
            (b"ARC-Authentication-Results", Other),
            (b"X-Received", Other),
            (b"Receivedx", Other),
            // Anything starting with `ARC-Seal` is one
            (b"ARC-Sealed", Signature),
            // Whitespace around the name
            (b"Received ", Received),
            (b" Received\t", Received),
            (b"Received\n ", Received),
            (b"DKIM-Signature ", DkimSignature),
            (b" DKIM-Signature", DkimSignature),
            (b"DKIM2-Signature\t", Signature),
            (b"ARC-Message-Signature ", Signature),
            (b"ARC-Seal ", Signature),
            // Whitespace in the name: only after the first 8 characters, or in `ARC-Seal`
            (b"Rec eived", Other),
            (b"Received x", Other),
            (b"DKIM -Signature", Other),
            (b"DKIM-Sig nature", Other),
            (b"A R C - S e a l", Signature),
            (b"ARC-Seal anything", Signature),
            // Other characters
            (b"Received.", Other),
            (b"Received_ ", Other),
            (b" ", Other),
            (b"", Other),
        ] {
            assert_eq!(
                classify_name(name),
                class,
                "{:?}",
                String::from_utf8_lossy(name)
            );
        }
    }

    /// The numbers are the same as the ones `mail-auth` comes up with
    #[test]
    fn test_scan_matches_mail_auth() {
        let msgs: &[&[u8]] = &[
            b"",
            b"foobarmessage\r\n",
            b"\r\nbody",
            b"Received: a\r\nReceived: b\r\n\tc\r\nFrom: x@y.z\r\n\r\nReceived: body\r\n",
            b"Received: a\nReceived: b\n\nbody",
            b"A: b\r\nbody\r\nReceived: d\r\n",
            b"A: b\nbody\nReceived: d\n",
            b"Received: a",
            b"Received: a\r\nReceived: b",
            b"Received: a\r\nReceived: b\r\n c",
            b"DKIM-Signature: v=1\r\nDKIM2-Signature: i=1\r\nReceived: x\r\n\r\n",
            // Whitespace in the names
            b"Received : a\r\n Received\t: b\r\nDKIM-Signature : v=1\r\n\r\n",
            b"Rec eived: a\r\nDKIM -Signature: v=1\r\nDKIM-Sig nature: v=1\r\n\r\n",
            // A name folded over a bare LF
            b"Received\n : a\nDKIM-Signature\n\t: v=1\n\n",
            b"Received\r\n : a\r\n\r\n",
            // Signatures of different sizes, folded, some of them valid
            b"DKIM-Signature: v=1; a=rsa-sha256; d=b.c; s=s;\r\n\th=from:to; bh=AAAA; b=AAAA\r\n\
              DKIM-Signature: v=1; a=rsa-sha256; d=b.c; s=s; h=from; bh=AAAA; b=AAAA\r\n\
              DKIM2-Signature: i=1; this one is longer than both of them, by quite a bit\r\n\
              From: a@b.c\r\n\r\nDKIM-Signature: in the body, longer than all of them\r\n",
            b" DKIM-Signature\n : v=1;\n h=from:to:subject\n\n",
        ];

        for msg in msgs {
            let (ours, theirs) = ours_and_theirs(msg);
            assert_eq!(ours, theirs, "{:?}", String::from_utf8_lossy(msg));
        }
    }

    /// Same, for lots of random header blocks made of the bits that matter
    #[test]
    fn test_scan_matches_mail_auth_random() {
        const PARTS: &[&[u8]] = &[
            b"Received",
            b"DKIM-Signature",
            b"DKIM2-Signature",
            b"From",
            b"Rec",
            b"eived",
            b"DKIM",
            b"-Signature",
            b"X",
            b":",
            b":",
            b" ",
            b"\t",
            b"\r\n",
            b"\r\n",
            b"\n",
            b"\n",
            b"\r",
            b"v=1;",
            b".",
        ];

        // xorshift64, so that a failure is reproducible
        let mut seed = 0x2545_f491_4f6c_dd1d_u64;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };

        for _ in 0..50_000 {
            let len = (next() % 40) as usize;
            let msg = (0..len)
                .flat_map(|_| PARTS[(next() % PARTS.len() as u64) as usize])
                .copied()
                .collect::<Vec<_>>();

            let (ours, theirs) = ours_and_theirs(&msg);
            assert_eq!(ours, theirs, "{:?}", String::from_utf8_lossy(&msg));
        }
    }

    /// `mail-auth` finds the same header fields in the header block alone as in
    /// the whole message, & no body in it
    #[test]
    fn test_header_block_len() {
        let check = |msg: &[u8]| {
            let len = header_block_len(msg);
            let block = AuthenticatedMessage::parse(&msg[..len]);
            let whole = AuthenticatedMessage::parse(msg);
            let ctx = String::from_utf8_lossy(msg);

            assert_eq!(
                block.as_ref().map(|x| x.headers().to_vec()),
                whole.as_ref().map(|x| x.headers().to_vec()),
                "{ctx:?}"
            );
            assert_eq!(
                block.as_ref().map(|x| x.dkim_signatures().len()),
                whole.as_ref().map(|x| x.dkim_signatures().len()),
                "{ctx:?}"
            );
            assert!(block.is_none_or(|x| x.raw_body().is_empty()), "{ctx:?}");
        };

        assert_eq!(header_block_len(b""), 0);
        assert_eq!(header_block_len(b"\r\nbody"), 0);
        assert_eq!(header_block_len(b"A: b\r\nC: d\r\n\r\nbody"), 12);
        assert_eq!(header_block_len(b"A: b\r\nbody\r\nC: d\r\n"), 6);
        assert_eq!(header_block_len(b"A: b\nbody\nC: d\n"), 15);
        assert_eq!(header_block_len(b"A: b\r\nC: d"), 6);

        for msg in [
            &b"DKIM-Signature: v=1; d=a.b; s=s\r\n\tb=AAAA\r\nFrom: a@b.c\r\n\r\nbody\r\n"[..],
            b"DKIM-Signature: v=1; d=a.b; s=s\r\nFrom: a@b.c\r\nbody\r\nDKIM-Signature: v=1\r\n",
            b"DKIM-Signature: v=1; d=a.b; s=s\nFrom: a@b.c\nbody\nDKIM-Signature: v=1\n\nx",
            b"From: a@b.c\r\nDKIM-Signature: v=1; d=a.b; s=s",
        ] {
            check(msg);
        }

        // The same random header blocks as above
        const PARTS: &[&[u8]] = &[
            b"Received",
            b"DKIM-Signature",
            b"From",
            b"X",
            b":",
            b" ",
            b"\t",
            b"\r\n",
            b"\r\n",
            b"\n",
            b"\r",
            b"v=1;",
            b"body",
        ];

        let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };

        for _ in 0..20_000 {
            let len = (next() % 40) as usize;
            let msg = (0..len)
                .flat_map(|_| PARTS[(next() % PARTS.len() as u64) as usize])
                .copied()
                .collect::<Vec<_>>();

            check(&msg);
        }
    }

    /// Large inputs are scanned in linear time
    #[test]
    fn test_scan_many_headers() {
        let mut msg = Vec::new();
        for i in 0..50_000 {
            msg.extend_from_slice(format!("ARC-Message-Signature: i={i}; l={i}\r\n").as_bytes());
        }
        msg.extend_from_slice(b"\r\n");
        msg.extend(std::iter::repeat_n(b'a', 2 * 1024 * 1024));

        assert_eq!(HeaderStats::scan(&msg), stats(50_000, 0, 50_000));

        // Same with a name folded over many lines
        let mut msg = b"Received".to_vec();
        msg.extend(std::iter::repeat_n(&b"\n "[..], 100_000).flatten());
        msg.extend_from_slice(b": a\n\n");
        assert_eq!(HeaderStats::scan(&msg), stats(1, 1, 0));
    }
}
