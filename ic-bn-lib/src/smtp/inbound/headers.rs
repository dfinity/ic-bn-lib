//! Cheap inspection of the header block of a received message.
//!
//! Gives what the session needs to know about every message (loop detection,
//! how much work a DKIM verification would be) in a single linear pass,
//! without handing the message to a full parser.

/// Field names of the headers whose verification costs a DNS lookup and a
/// public-key operation each (and, for some, a pass over the body)
const SIGNATURE_FIELDS: &[&[u8]] = &[
    b"dkim-signature",
    b"dkim2-signature",
    b"arc-message-signature",
    b"arc-seal",
];

/// What the header block of a message contains
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct HeaderStats {
    /// Number of header fields
    pub fields: usize,
    /// Number of `Received` fields
    pub received: usize,
    /// Number of signature fields (`DKIM-Signature`, `ARC-Seal` etc)
    pub signatures: usize,
}

impl HeaderStats {
    /// Scans the header block of the raw message in a single pass.
    ///
    /// Splits the fields the same way `mail-auth` does, so the numbers match
    /// what the DKIM verifier would see: the block ends at an empty line, at
    /// a line that has no colon & ends with CRLF, or at a line with no line
    /// ending at all. A colon-less line ending with a bare LF is a (nameless) field.
    pub fn scan(msg: &[u8]) -> Self {
        let mut stats = Self::default();
        let mut rest = msg;

        while !rest.is_empty() {
            let line_len = rest
                .iter()
                .position(|&b| b == b'\n')
                .map_or(rest.len(), |i| i + 1);
            let (line, next) = rest.split_at(line_len);
            rest = next;

            // An empty line separates the headers from the body.
            // A field is only complete with its line ending.
            if line == b"\n" || line == b"\r\n" || !line.ends_with(b"\n") {
                break;
            }

            // Folded continuation of the previous field
            if stats.fields > 0 && matches!(line[0], b' ' | b'\t') {
                continue;
            }

            let Some(colon) = line.iter().position(|&b| b == b':') else {
                if line.ends_with(b"\r\n") {
                    // Not a field - the body starts here
                    break;
                }

                stats.fields += 1;
                continue;
            };

            stats.fields += 1;

            let name = &line[..colon];
            if name.eq_ignore_ascii_case(b"received") {
                stats.received += 1;
            } else if SIGNATURE_FIELDS
                .iter()
                .any(|x| name.eq_ignore_ascii_case(x))
            {
                stats.signatures += 1;
            }
        }

        stats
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
        }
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
        assert_eq!(HeaderStats::scan(msg), stats(7, 0, 5));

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

        // Last field without a line ending isn't one
        assert_eq!(HeaderStats::scan(b"Received: a"), stats(0, 0, 0));
        assert_eq!(
            HeaderStats::scan(b"Received: a\r\nReceived: b"),
            stats(1, 1, 0)
        );

        // Name with a space isn't the `Received` field
        assert_eq!(HeaderStats::scan(b"Received : a\r\n\r\n"), stats(1, 0, 0));
    }

    /// The counts are the same as the ones `mail-auth` comes up with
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
            b"DKIM-Signature: v=1\r\nARC-Seal: i=1\r\nReceived: x\r\n\r\n",
        ];

        for msg in msgs {
            let ours = HeaderStats::scan(msg);
            let theirs = AuthenticatedMessage::parse(msg);

            assert_eq!(
                ours.fields == 0,
                theirs.is_none(),
                "{:?}",
                String::from_utf8_lossy(msg)
            );

            if let Some(v) = theirs {
                assert_eq!(ours.fields, v.headers().len(), "{msg:?}");
                assert_eq!(ours.received, v.received_headers_count(), "{msg:?}");
            }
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
    }
}
