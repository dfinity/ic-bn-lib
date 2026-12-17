use std::{
    pin::{Pin, pin},
    sync::Mutex,
    sync::atomic::{AtomicBool, Ordering},
    task::{Context, Poll},
    time::Duration,
};

use axum::body::Body;
use bytes::{Buf, BufMut, Bytes};
use futures_util::ready;
use http_body::{Body as HttpBody, Frame, SizeHint};
use http_body_util::{BodyExt, LengthLimitError};
use tokio::sync::{
    mpsc,
    oneshot::{self, Receiver, Sender},
};

use super::calc_headers_size;
use crate::http::Error;

/// Read the given body enforcing a size & time limit.
///
/// The data of each frame is copied into one buffer as it arrives and the frame is dropped
/// right away, so the memory held doesn't grow with the number of frames. `size_limit` bounds
/// the data and the buffer's capacity (which is also at most twice the data), not all of the
/// memory: the frame being copied keeps alive any larger allocation that it's a slice of
/// (e.g. the connection read buffer), and growing the buffer briefly needs both the old and
/// the new allocation. Trailers are dropped.
pub async fn buffer_body<H: HttpBody + Send>(
    body: H,
    size_limit: usize,
    timeout: Duration,
) -> Result<Bytes, Error>
where
    <H as HttpBody>::Data: Buf + Send + Sync + 'static,
    <H as HttpBody>::Error: std::error::Error + Send + Sync + 'static,
{
    // Read the body up to the limit
    let body = tokio::time::timeout(timeout, read_body(body, size_limit)).await;

    // Body reading timed out
    let Ok(body) = body else {
        return Err(Error::BodyTimedOut);
    };

    Ok(Bytes::from(body?))
}

/// Read the body into a buffer that doesn't grow beyond `size_limit`
async fn read_body<H: HttpBody>(body: H, size_limit: usize) -> Result<Vec<u8>, Error>
where
    <H as HttpBody>::Error: std::error::Error + 'static,
{
    let mut body = pin!(body);
    let mut buf = BodyBuffer::new(size_limit);

    while let Some(frame) = body.frame().await {
        // Trailers aren't returned, so they're dropped right away instead of being collected
        if let Ok(data) = frame.map_err(body_error)?.into_data() {
            buf.push(data, || body.size_hint().upper())?;
        }
    }

    Ok(buf.data)
}

/// Infer the error from the one that the body failed with
fn body_error<E: std::error::Error + 'static>(e: E) -> Error {
    let e = &e as &(dyn std::error::Error + 'static);
    let chain = || std::iter::successors(Some(e), |x| x.source());

    // The body itself could have timed out (e.g. the one returned by the Hyper client)
    if chain().any(|x| matches!(x.downcast_ref::<Error>(), Some(Error::BodyTimedOut))) {
        return Error::BodyTimedOut;
    }

    // TODO improve the inferring somehow
    e.downcast_ref::<LengthLimitError>().map_or_else(
        || {
            // Keep the nested causes, the top-level message alone often omits them
            let mut msg = chain().map(ToString::to_string).collect::<Vec<_>>();
            // Transparent wrappers repeat their source's message
            msg.dedup();
            Error::BodyReadingFailed(msg.join(": "))
        },
        |_| Error::BodyTooBig,
    )
}

/// Buffer that the data of a body is copied into as it arrives
struct BodyBuffer {
    data: Vec<u8>,
    limit: usize,
    /// Whether the size that the body announces for the rest of it can still be trusted
    trust_hint: bool,
}

impl BodyBuffer {
    const fn new(limit: usize) -> Self {
        Self {
            data: Vec::new(),
            limit,
            trust_hint: true,
        }
    }

    /// Append the data of a frame, failing if that would exceed the limit.
    /// `rest` gives the most that the body announces to have left after it, if it's known.
    fn push(&mut self, data: impl Buf, rest: impl FnOnce() -> Option<u64>) -> Result<(), Error> {
        let len = self.data.len();
        if data.remaining() > self.limit - len {
            return Err(Error::BodyTooBig);
        }

        let needed = len + data.remaining();
        if needed > self.data.capacity() {
            // Double the capacity so that the copying stays linear, but never beyond the limit
            let mut target = self.data.capacity().saturating_mul(2).min(self.limit);

            // Nor beyond what the body announces (e.g. its `Content-Length`), so that a body that
            // keeps to it ends up in a buffer of exactly its size. A body that sends more than that
            // isn't trusted again, so that the doubling stays in effect for it.
            // The announced size comes from the peer, so it can only make the buffer smaller.
            if self.trust_hint
                && let Some(rest) = rest()
            {
                let total = needed.saturating_add(usize::try_from(rest).unwrap_or(usize::MAX));
                if total < target {
                    target = total;
                    self.trust_hint = false;
                }
            }

            self.data.reserve_exact(target.max(needed) - len);
        }

        // Copy the data so that the frame is dropped right away: it might keep alive
        // a much larger buffer (e.g. the connection read buffer that it was sliced from)
        self.data.put(data);
        Ok(())
    }
}

/// Result of reading a body
pub type BodyResult = Result<u64, String>;

/// Wrapper that makes the provided body `Sync`
#[derive(Debug)]
pub struct SyncBody {
    inner: Mutex<Pin<Box<Body>>>,
}

impl SyncBody {
    /// Create a new `SyncBody`
    pub fn new(inner: Body) -> Self {
        Self {
            inner: Mutex::new(Box::pin(inner)),
        }
    }
}

impl HttpBody for SyncBody {
    type Data = Bytes;
    type Error = axum::Error;

    #[inline]
    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        self.inner.lock().unwrap().as_mut().poll_frame(cx)
    }

    #[inline]
    fn is_end_stream(&self) -> bool {
        self.inner.lock().unwrap().as_ref().is_end_stream()
    }

    #[inline]
    fn size_hint(&self) -> SizeHint {
        self.inner.lock().unwrap().as_ref().size_hint()
    }
}

/// Body that notifies that it has finished by sending a value over the provided channel.
/// Use AtomicBool flag to make sure we notify only once.
pub struct NotifyingBody<D, E, S: Clone + Unpin> {
    inner: Pin<Box<dyn HttpBody<Data = D, Error = E> + Send + 'static>>,
    tx: mpsc::Sender<S>,
    sig: S,
    sent: AtomicBool,
}

impl<D, E, S: Clone + Unpin> NotifyingBody<D, E, S> {
    /// Create a new `NotifyingBody`
    pub fn new<B>(inner: B, tx: mpsc::Sender<S>, sig: S) -> Self
    where
        B: HttpBody<Data = D, Error = E> + Send + 'static,
        D: Buf,
    {
        Self {
            inner: Box::pin(inner),
            tx,
            sig,
            sent: AtomicBool::new(false),
        }
    }

    fn notify(&self) {
        if self
            .sent
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            == Ok(false)
        {
            let _ = self.tx.try_send(self.sig.clone()).is_ok();
        }
    }
}

impl<D, E, S: Clone + Unpin> HttpBody for NotifyingBody<D, E, S>
where
    D: Buf,
    E: ToString,
{
    type Data = D;
    type Error = E;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let poll = ready!(pin!(&mut self.inner).poll_frame(cx));
        if poll.is_none() {
            self.notify();
        }

        Poll::Ready(poll)
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }

    fn is_end_stream(&self) -> bool {
        let end = self.inner.is_end_stream();
        if end {
            self.notify();
        }

        end
    }
}

/// Body that counts the number of bytes streamed
pub struct CountingBody<D, E> {
    inner: Pin<Box<dyn HttpBody<Data = D, Error = E> + Send + 'static>>,
    tx: Option<Sender<BodyResult>>,
    expected_size: Option<u64>,
    bytes_sent: u64,
}

impl<D, E> CountingBody<D, E> {
    /// Create a new `CountingBody`
    pub fn new<B>(inner: B) -> (Self, Receiver<BodyResult>)
    where
        B: HttpBody<Data = D, Error = E> + Send + 'static,
        D: Buf,
    {
        let expected_size = inner.size_hint().exact();
        let (tx, rx) = oneshot::channel();

        let mut body = Self {
            inner: Box::pin(inner),
            tx: Some(tx),
            expected_size,
            bytes_sent: 0,
        };

        // If the size is known and zero - finish now,
        // otherwise it won't be called anywhere else
        if expected_size == Some(0) {
            body.finish(Ok(0));
        }

        (body, rx)
    }

    fn finish(&mut self, res: Result<u64, String>) {
        if let Some(v) = self.tx.take() {
            let _ = v.send(res);
        }
    }
}

impl<D, E> HttpBody for CountingBody<D, E>
where
    D: Buf,
    E: ToString,
{
    type Data = D;
    type Error = E;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let poll = ready!(pin!(&mut self.inner).poll_frame(cx));

        match &poll {
            // There is still some data available
            Some(v) => match v {
                Ok(buf) => {
                    // Normal data frame
                    if buf.is_data() {
                        self.bytes_sent += buf.data_ref().unwrap().remaining() as u64;
                    } else if buf.is_trailers() {
                        // Trailers are very uncommon, for the sake of completeness
                        self.bytes_sent += calc_headers_size(buf.trailers_ref().unwrap()) as u64;
                    }

                    // Check if we already got what was expected
                    if Some(self.bytes_sent) >= self.expected_size {
                        // Make borrow checker happy
                        let x = self.bytes_sent;
                        self.finish(Ok(x));
                    }
                }

                // Error occured
                Err(e) => {
                    self.finish(Err(e.to_string()));
                }
            },

            // Nothing left
            None => {
                // Make borrow checker happy
                let x = self.bytes_sent;
                self.finish(Ok(x));
            }
        }

        Poll::Ready(poll)
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }
}

#[cfg(test)]
mod test {
    use std::sync::{Arc, atomic::AtomicUsize};

    use futures::StreamExt;
    use http::{HeaderMap, HeaderValue};

    use super::*;

    /// Allocation that a test frame is sliced from, counting how many of them are alive
    struct Tracked {
        buf: Vec<u8>,
        live: Arc<AtomicUsize>,
    }

    impl AsRef<[u8]> for Tracked {
        fn as_ref(&self) -> &[u8] {
            &self.buf
        }
    }

    impl Drop for Tracked {
        fn drop(&mut self) {
            self.live.fetch_sub(1, Ordering::SeqCst);
        }
    }

    /// Return the data as a slice of a much larger allocation of its own,
    /// like the connection read buffer that hyper slices the frames from
    fn tracked(live: &Arc<AtomicUsize>, data: &[u8]) -> Bytes {
        let mut buf = vec![0; 64 * 1024];
        buf[..data.len()].copy_from_slice(data);
        live.fetch_add(1, Ordering::SeqCst);

        Bytes::from_owner(Tracked {
            buf,
            live: live.clone(),
        })
        .slice(..data.len())
    }

    /// Body that creates its frames only when they're polled, then ends or, if `stall` is set,
    /// never does. If `remaining` is set, it's announced as the exact size of the rest of the body.
    struct LazyBody<I> {
        frames: I,
        stall: bool,
        remaining: Option<u64>,
    }

    impl<I: Iterator> LazyBody<I> {
        fn new(frames: impl IntoIterator<IntoIter = I>) -> Self {
            Self {
                frames: frames.into_iter(),
                stall: false,
                remaining: None,
            }
        }
    }

    impl<I: Iterator<Item = Frame<Bytes>> + Unpin> HttpBody for LazyBody<I> {
        type Data = Bytes;
        type Error = std::convert::Infallible;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
            let this = &mut *self;

            match this.frames.next() {
                Some(frame) => {
                    if let (Some(v), Some(data)) = (&mut this.remaining, frame.data_ref()) {
                        *v = v.saturating_sub(data.len() as u64);
                    }
                    Poll::Ready(Some(Ok(frame)))
                }
                None if this.stall => Poll::Pending,
                None => Poll::Ready(None),
            }
        }

        fn size_hint(&self) -> SizeHint {
            self.remaining
                .map_or_else(SizeHint::default, SizeHint::with_exact)
        }
    }

    fn data_frames(data: &[u8], frame_size: usize) -> Vec<Frame<Bytes>> {
        data.chunks(frame_size)
            .map(|x| Frame::data(Bytes::copy_from_slice(x)))
            .collect()
    }

    const TIMEOUT: Duration = Duration::from_secs(10);

    #[tokio::test]
    async fn test_buffer_body_drops_frames_as_they_arrive() {
        const FRAMES: usize = 4096;

        let live = Arc::new(AtomicUsize::new(0));
        let max_live = Arc::new(AtomicUsize::new(0));

        // One-byte frames, each one keeping a large allocation alive
        let frames = {
            let (live, max_live) = (live.clone(), max_live.clone());
            (0..FRAMES).map(move |i| {
                // Allocations of the frames that were read before this one
                max_live.fetch_max(live.load(Ordering::SeqCst), Ordering::SeqCst);
                Frame::data(tracked(&live, &[i as u8]))
            })
        };

        let body = buffer_body(LazyBody::new(frames), FRAMES, TIMEOUT)
            .await
            .unwrap();

        assert_eq!(body, (0..FRAMES).map(|i| i as u8).collect::<Vec<_>>());
        // Each frame was released before the next one was read
        assert_eq!(max_live.load(Ordering::SeqCst), 0);
        assert_eq!(live.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn test_buffer_body_drops_trailers() {
        // Data, then trailers, as usual
        let mut trailers = HeaderMap::new();
        trailers.insert("foo", HeaderValue::from_static("bar"));
        let body = LazyBody::new([
            Frame::data(Bytes::from_static(b"foo")),
            Frame::data(Bytes::from_static(b"bar")),
            Frame::trailers(trailers),
        ]);
        let body = buffer_body(body, 6, TIMEOUT).await.unwrap();
        assert_eq!(body, &b"foobar"[..]);

        // Lots of trailers, each one keeping a large allocation alive, aren't accumulated
        let live = Arc::new(AtomicUsize::new(0));
        let max_live = Arc::new(AtomicUsize::new(0));

        let frames = {
            let (live, max_live) = (live.clone(), max_live.clone());
            (0..1024).map(move |i| {
                max_live.fetch_max(live.load(Ordering::SeqCst), Ordering::SeqCst);

                if i % 2 == 0 {
                    return Frame::data(tracked(&live, b"x"));
                }

                let mut trailers = HeaderMap::new();
                let name = http::HeaderName::try_from(format!("trailer-{i}")).unwrap();
                let value = HeaderValue::from_maybe_shared(tracked(&live, b"value")).unwrap();
                trailers.insert(name, value);
                Frame::trailers(trailers)
            })
        };

        let body = buffer_body(LazyBody::new(frames), 512, TIMEOUT)
            .await
            .unwrap();
        assert_eq!(body, vec![b'x'; 512]);
        assert_eq!(max_live.load(Ordering::SeqCst), 0);
        assert_eq!(live.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn test_buffer_body_size_limit() {
        let data = (0..100).collect::<Vec<u8>>();

        for frame_size in [1, 7, 50, 100] {
            // Exactly at the limit
            let body = LazyBody::new(data_frames(&data, frame_size));
            let body = buffer_body(body, data.len(), TIMEOUT).await.unwrap();
            assert_eq!(body, data, "{frame_size}");

            // One byte over it
            let body = LazyBody::new(data_frames(&data, frame_size));
            let err = buffer_body(body, data.len() - 1, TIMEOUT)
                .await
                .unwrap_err();
            assert!(matches!(err, Error::BodyTooBig), "{frame_size}: {err:?}");
        }

        // Zero limit
        let body = LazyBody::new(data_frames(b"x", 1));
        let err = buffer_body(body, 0, TIMEOUT).await.unwrap_err();
        assert!(matches!(err, Error::BodyTooBig), "{err:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn test_buffer_body_size_limit_stops_reading() {
        // The body stalls after the frame that exceeds the limit,
        // so it must fail right at that frame instead of running into the timeout
        let mut body = LazyBody::new(data_frames(&[0; 100], 10));
        body.stall = true;

        let start = tokio::time::Instant::now();
        let err = buffer_body(body, 95, TIMEOUT).await.unwrap_err();
        assert!(matches!(err, Error::BodyTooBig), "{err:?}");
        assert_eq!(start.elapsed(), Duration::ZERO);
    }

    #[tokio::test(start_paused = true)]
    async fn test_buffer_body_timeout() {
        // A body that stalls
        let mut body = LazyBody::new(data_frames(b"foobar", 1));
        body.stall = true;

        let start = tokio::time::Instant::now();
        let err = buffer_body(body, 1024, TIMEOUT).await.unwrap_err();
        assert!(matches!(err, Error::BodyTimedOut), "{err:?}");
        assert_eq!(start.elapsed(), TIMEOUT);

        // A body that keeps sending a frame each second runs into the overall deadline
        let stream = futures::stream::iter(0..100u8).then(|i| async move {
            tokio::time::sleep(Duration::from_secs(1)).await;
            Ok::<_, std::convert::Infallible>(Bytes::from(vec![i]))
        });

        let start = tokio::time::Instant::now();
        let err = buffer_body(Body::from_stream(stream), 1024, TIMEOUT)
            .await
            .unwrap_err();
        assert!(matches!(err, Error::BodyTimedOut), "{err:?}");
        assert_eq!(start.elapsed(), TIMEOUT);
    }

    #[tokio::test]
    async fn test_buffer_body_empty() {
        let body = buffer_body(Body::empty(), 1024, TIMEOUT).await.unwrap();
        assert!(body.is_empty());

        let body = buffer_body(Body::empty(), 0, TIMEOUT).await.unwrap();
        assert!(body.is_empty());

        // Only empty data frames
        let body = LazyBody::new((0..10).map(|_| Frame::data(Bytes::new())));
        let body = buffer_body(body, 0, TIMEOUT).await.unwrap();
        assert!(body.is_empty());
    }

    #[tokio::test]
    async fn test_body_buffer_growth() {
        const LIMIT: usize = 1000;

        // Pushes the given frame sizes, returning the number of times the buffer grew
        let push_all =
            |buf: &mut BodyBuffer, sizes: &[usize], rest: &dyn Fn(usize) -> Option<u64>| {
                let mut grown = 0;
                for &size in sizes {
                    let capacity = buf.data.capacity();
                    let after = buf.data.len() + size;
                    buf.push(&vec![0; size][..], || rest(after)).unwrap();

                    assert!(buf.data.capacity() <= LIMIT);
                    assert!(buf.data.capacity() <= 2 * buf.data.len());
                    if buf.data.capacity() != capacity {
                        grown += 1;
                    }
                }
                grown
            };

        // The most times that doubling the capacity up to the limit grows it, plus one
        // for the growth limited by a size announced wrongly
        let max_grown = LIMIT.ilog2() as usize + 3;

        // Unknown size, one byte at a time
        let mut buf = BodyBuffer::new(LIMIT);
        let grown = push_all(&mut buf, &[1; LIMIT], &|_| None);
        assert!(grown <= max_grown, "{grown}");
        assert_eq!(buf.data.len(), LIMIT);
        assert_eq!(buf.data.capacity(), LIMIT);

        // A body announcing its size correctly ends up in a buffer of exactly its size
        let total = 700;
        let mut buf = BodyBuffer::new(LIMIT);
        let grown = push_all(&mut buf, &[7; 100], &|after| Some((total - after) as u64));
        assert!(grown <= max_grown, "{grown}");
        assert_eq!(buf.data.len(), total);
        assert_eq!(buf.data.capacity(), total);

        // A body announcing a wrong size is still read with the doubling
        for rest in [Some(0), Some(1), Some(u64::MAX)] {
            let mut buf = BodyBuffer::new(LIMIT);
            let grown = push_all(&mut buf, &[1; LIMIT], &|_| rest);
            assert!(grown <= max_grown, "{rest:?}: {grown}");
            assert_eq!(buf.data.len(), LIMIT);
        }

        // The data that would exceed the limit isn't added
        let mut buf = BodyBuffer::new(LIMIT);
        push_all(&mut buf, &[LIMIT - 1], &|_| None);
        let err = buf.push(&[0, 0][..], || None).unwrap_err();
        assert!(matches!(err, Error::BodyTooBig), "{err:?}");
        assert_eq!(buf.data.len(), LIMIT - 1);
        buf.push(&[0][..], || None).unwrap();
        assert_eq!(buf.data.len(), LIMIT);

        // Same when reading a body
        let mut body = LazyBody::new(data_frames(&[0; 700], 7));
        body.remaining = Some(700);
        let data = read_body(body, LIMIT).await.unwrap();
        assert_eq!(data.len(), 700);
        assert_eq!(data.capacity(), 700);
    }

    #[tokio::test]
    async fn test_buffer_body_keeps_nested_timeout() {
        // A body that times out by itself is reported as a timeout
        let body = Body::from_stream(futures::stream::once(async {
            Err::<Bytes, _>(Error::BodyTimedOut)
        }));
        let err = buffer_body(body, 1024, Duration::from_secs(10))
            .await
            .unwrap_err();
        assert!(matches!(err, Error::BodyTimedOut), "{err:?}");

        // Other body errors are still reading failures
        let body = Body::from_stream(futures::stream::once(async {
            Err::<Bytes, _>(Error::BodyTooBig)
        }));
        let err = buffer_body(body, 1024, Duration::from_secs(10))
            .await
            .unwrap_err();
        assert!(matches!(err, Error::BodyReadingFailed(_)), "{err:?}");

        // Nested causes are kept in the message even if the outer error doesn't print them
        #[derive(Debug)]
        struct Outer(Error);
        impl std::fmt::Display for Outer {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(f, "outer")
            }
        }
        impl std::error::Error for Outer {
            fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
                Some(&self.0)
            }
        }

        let body = Body::from_stream(futures::stream::once(async {
            Err::<Bytes, _>(Outer(Error::BodyReadingFailed("inner cause".into())))
        }));
        let err = buffer_body(body, 1024, Duration::from_secs(10))
            .await
            .unwrap_err();
        assert_eq!(
            err.to_string(),
            "HTTP body reading failed: outer: HTTP body reading failed: inner cause"
        );
    }

    #[tokio::test]
    async fn test_counting_body_stream() {
        let data = b"foobarblahblahfoobarblahblahfoobarblahblahfoobarblahblahfoobarbl\
        ahblahfoobarblahblahfoobarblahblahfoobarblahblahfoobarblahblahfoobarblahblahfoobarblahbla\
        hfoobarblahblahfoobarblahblahfoobarblahblahfoobarblahblahfoobarblahblahfoobarblahblahfoob\
        arblahblahfoobarblahblahfoobarblahblahfoobarblahblahfoobarblahblahfoobarblahblahfoobarbla\
        blahfoobarblahblah";

        let stream = tokio_util::io::ReaderStream::new(&data[..]);
        let body = Body::from_stream(stream);

        let (body, rx) = CountingBody::new(body);

        // Check that the body streams the same data back
        let body = body.collect().await.unwrap().to_bytes().to_vec();
        assert_eq!(body, data);

        // Check that the counting body got right number
        let size = rx.await.unwrap().unwrap();
        assert_eq!(size, data.len() as u64);
    }

    #[tokio::test]
    async fn test_counting_body_full() {
        let data = vec![0; 512];
        let buf = Bytes::from_iter(data.clone());
        let body = http_body_util::Full::new(buf);

        let (body, rx) = CountingBody::new(body);

        // Check that the body streams the same data back
        let body = body.collect().await.unwrap().to_bytes().to_vec();
        assert_eq!(body, data);

        // Check that the counting body got right number
        let size = rx.await.unwrap().unwrap();
        assert_eq!(size, data.len() as u64);
    }

    #[tokio::test]
    async fn test_notifying_body() {
        let data = b"foobarblahblahfoobarblahblahfoobarblahblahfoobarblahblahfoobarbl\
        ahblahfoobarblahblahfoobarblahblahfoobarblahblahfoobarblahblahfoobarblahblahfoobarblahbla\
        hfoobarblahblahfoobarblahblahfoobarblahblahfoobarblahblahfoobarblahblahfoobarblahblahfoob\
        arblahblahfoobarblahblahfoobarblahblahfoobarblahblahfoobarblahblahfoobarblahblahfoobarbla\
        blahfoobarblahblah";

        let stream = tokio_util::io::ReaderStream::new(&data[..]);
        let body = Body::from_stream(stream);

        let sig = 357;
        let (tx, mut rx) = mpsc::channel(10);
        let body = NotifyingBody::new(body, tx, sig);

        // Check that the body streams the same data back
        let body = body.collect().await.unwrap().to_bytes().to_vec();
        assert_eq!(body, data);

        // Make sure we're notified
        assert_eq!(sig, rx.recv().await.unwrap());
    }
}
