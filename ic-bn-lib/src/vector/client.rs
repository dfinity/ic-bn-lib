use std::{
    fmt::Display,
    mem,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use anyhow::{Context, Error, anyhow};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use http::header::{AUTHORIZATION, CONTENT_ENCODING, CONTENT_TYPE};
use prometheus::{
    HistogramVec, IntCounterVec, IntGauge, IntGaugeVec, Registry,
    register_histogram_vec_with_registry, register_int_counter_vec_with_registry,
    register_int_gauge_vec_with_registry,
};
use reqwest::{Method, Request, header::HeaderValue};
use serde_json::Value;
use tokio::{
    select,
    sync::mpsc,
    time::{Interval, interval, sleep},
};
use tokio_util::{sync::CancellationToken, task::TaskTracker};
use tracing::{debug, warn};
use url::Url;

use crate::{
    DurationDisplay,
    http::{Client as HttpClient, client::basic_auth, headers::CONTENT_TYPE_OCTET_STREAM},
    hval,
    vector::{self, VectorOptions},
};

pub const KB: f64 = 1024.0;
pub const MB: f64 = 1024.0 * KB;

const CONTENT_ENCODING_ZSTD: HeaderValue = hval!("zstd");

#[derive(Clone, Debug)]
pub struct Metrics {
    sent: IntCounterVec,
    sent_compressed: IntCounterVec,
    sent_events: IntCounterVec,
    buffer_event_size: IntGaugeVec,
    buffer_bytes: IntGaugeVec,
    batch_size: IntGaugeVec,
    buffer_drops: IntCounterVec,
    oversized_events: IntCounterVec,
    encoding_failures: IntCounterVec,
    batch_buffer_size: IntGaugeVec,
    batch_flush_retries: IntCounterVec,
    batch_flushes: IntCounterVec,
    batch_queue_duration: HistogramVec,
    batch_encode_duration: HistogramVec,
    batch_flush_duration: HistogramVec,
    batch_sizes: HistogramVec,
}

impl Metrics {
    pub fn new(registry: &Registry) -> Self {
        Self {
            sent: register_int_counter_vec_with_registry!(
                "vector_sent",
                "Number of bytes sent",
                &["namespace"],
                registry
            )
            .unwrap(),

            sent_compressed: register_int_counter_vec_with_registry!(
                "vector_sent_compressed",
                "Number of bytes sent (compressed)",
                &["namespace"],
                registry
            )
            .unwrap(),

            sent_events: register_int_counter_vec_with_registry!(
                "vector_sent_events",
                "Number of events sent",
                &["namespace"],
                registry
            )
            .unwrap(),

            buffer_event_size: register_int_gauge_vec_with_registry!(
                "vector_event_buffer_size",
                "Number of events in the incoming buffer",
                &["namespace"],
                registry
            )
            .unwrap(),

            buffer_bytes: register_int_gauge_vec_with_registry!(
                "vector_buffer_bytes",
                "Estimated size of all events held by the client (bytes)",
                &["namespace"],
                registry
            )
            .unwrap(),

            batch_size: register_int_gauge_vec_with_registry!(
                "vector_batch_size",
                "Current size of the events queued for the next batch",
                &["namespace"],
                registry
            )
            .unwrap(),

            buffer_drops: register_int_counter_vec_with_registry!(
                "vector_buffer_drops",
                "Number of events that were dropped due to buffer overflow",
                &["namespace"],
                registry
            )
            .unwrap(),

            oversized_events: register_int_counter_vec_with_registry!(
                "vector_oversized_events",
                "Number of events that exceeded the size limit and were truncated or dropped",
                &["namespace", "action"],
                registry
            )
            .unwrap(),

            encoding_failures: register_int_counter_vec_with_registry!(
                "vector_encoding_failures",
                "Number of events that were dropped due to encoding failure",
                &["namespace"],
                registry
            )
            .unwrap(),

            batch_buffer_size: register_int_gauge_vec_with_registry!(
                "vector_batch_buffer_size",
                "Number of batches in the outgoing buffer",
                &["namespace"],
                registry
            )
            .unwrap(),

            batch_flush_retries: register_int_counter_vec_with_registry!(
                "vector_batch_flush_retries",
                "Number of batch flush retries",
                &["namespace"],
                registry
            )
            .unwrap(),

            batch_flushes: register_int_counter_vec_with_registry!(
                "vector_batch_flushes",
                "Count of batch flushes",
                &["namespace", "ok"],
                registry
            )
            .unwrap(),

            batch_queue_duration: register_histogram_vec_with_registry!(
                "vector_batch_queue_duration",
                "Time it takes to queue the batch",
                &["namespace"],
                vec![0.05, 0.1, 0.2, 0.4, 0.8, 1.6, 3.2],
                registry
            )
            .unwrap(),

            batch_encode_duration: register_histogram_vec_with_registry!(
                "vector_batch_encode_duration",
                "Time it takes to encode the batch",
                &["namespace"],
                vec![0.05, 0.1, 0.2, 0.4, 0.8, 1.6, 3.2],
                registry
            )
            .unwrap(),

            batch_flush_duration: register_histogram_vec_with_registry!(
                "vector_batch_flush_duration",
                "Time it takes to flush the batch",
                &["namespace"],
                vec![0.05, 0.1, 0.2, 0.4, 0.8, 1.6, 3.2],
                registry
            )
            .unwrap(),

            batch_sizes: register_histogram_vec_with_registry!(
                "vector_batch_sizes",
                "Batch sizes histogram",
                &["namespace"],
                vec![
                    128.0 * KB,
                    256.0 * KB,
                    1.0 * MB,
                    4.0 * MB,
                    8.0 * MB,
                    16.0 * MB
                ],
                registry
            )
            .unwrap(),
        }
    }
}

/// Encodes the event into provided buffer and adds framing
pub fn encode_event(event: Value, buf: &mut BytesMut) -> Result<(), Error> {
    // Get a pointer to the length prefix & reserve 4 bytes for it
    let mut length = buf.split_off(buf.len());
    length.reserve(4);

    // Get a pointer to the data & encode the event there
    let mut data = length.split_off(4);
    vector::encode_event(event, &mut data).context("unable to encode the event")?;

    // Write the length prefix in Big Endian
    length.put_u32(data.len() as u32);

    // Return the buffer to its original state
    buf.unsplit(length);
    buf.unsplit(data);

    Ok(())
}

/// Encodes the given vec of events into Vector protobuf format
pub fn encode_batch(batch: Vec<Value>) -> Result<Bytes, Error> {
    let mut buf = BytesMut::with_capacity(512 * 1024);
    for v in batch {
        encode_event(v, &mut buf)?;
    }

    Ok(buf.freeze())
}

/// Estimated overhead of each event on top of its value:
/// its slot in the batch, and the Protobuf envelope & length prefix added by the encoder.
const EVENT_OVERHEAD: usize = 64;
/// Estimated size of each value on top of its heap data: its in-memory representation,
/// which also exceeds its Protobuf framing.
const VALUE_OVERHEAD: usize = size_of::<Value>();
/// Estimated overhead of each object entry on top of its key data & value:
/// the key `String` itself, a spare slot in a partially filled B-tree node & bookkeeping.
const ENTRY_OVERHEAD: usize = 2 * size_of::<String>() + size_of::<Value>() + 16;
/// Estimated overhead of each non-empty object: it allocates at least one B-tree node (11 slots)
const OBJECT_OVERHEAD: usize = 11 * (size_of::<String>() + size_of::<Value>()) + 16;

/// Estimates the memory used by the event (in bytes).
/// The estimate is also an upper bound of the event's encoded size.
fn event_size(event: &Value) -> usize {
    let mut size = EVENT_OVERHEAD;
    let mut stack = Vec::with_capacity(64);
    stack.push(event);

    while let Some(v) = stack.pop() {
        size += VALUE_OVERHEAD;

        match v {
            Value::String(s) => size += s.capacity(),
            Value::Array(a) => {
                // Unused capacity is allocated too
                size += (a.capacity() - a.len()) * VALUE_OVERHEAD;
                stack.extend(a);
            }
            Value::Object(o) => {
                if !o.is_empty() {
                    size += OBJECT_OVERHEAD;
                }

                for (k, v) in o {
                    size += ENTRY_OVERHEAD + k.capacity();
                    stack.push(v);
                }
            }
            _ => {}
        }
    }

    size
}

/// Releases the unused capacity in the event and then, if it's still needed,
/// truncates the longest strings so that its estimated size fits into `max`.
/// Returns the new estimated size & whether any content was cut,
/// or `None` if the event can't fit even with all strings emptied.
fn truncate_event(event: &mut Value, max: usize) -> Option<(usize, bool)> {
    let size = event_size(event);
    if size <= max {
        return Some((size, false));
    }

    // Release the unused capacity first since it doesn't lose any content,
    // and collect the memory taken by each string
    let mut strings = vec![];
    let mut stack = vec![&mut *event];
    while let Some(v) = stack.pop() {
        match v {
            Value::String(s) => {
                s.shrink_to_fit();
                strings.push(s.capacity());
            }
            Value::Array(a) => {
                a.shrink_to_fit();
                stack.extend(a);
            }
            Value::Object(o) => stack.extend(o.values_mut()),
            _ => {}
        }
    }

    let size = event_size(event);
    if size <= max {
        return Some((size, false));
    }
    let excess = size - max;

    // How much is freed when all strings are cut down to the given limit
    let freed = |limit: usize| {
        strings
            .iter()
            .map(|x| x.saturating_sub(limit))
            .sum::<usize>()
    };

    if freed(0) < excess {
        return None;
    }

    // Find the largest limit that frees enough.
    // Invariant: freed(lo) >= excess > freed(hi)
    let (mut lo, mut hi) = (0, strings.iter().copied().max().unwrap_or_default());
    while hi - lo > 1 {
        let mid = lo + (hi - lo) / 2;
        if freed(mid) >= excess {
            lo = mid;
        } else {
            hi = mid;
        }
    }

    // Cut the strings down & release their memory
    let mut cut = false;
    let mut stack = vec![&mut *event];
    while let Some(v) = stack.pop() {
        match v {
            Value::String(s) => {
                if s.capacity() > lo {
                    if s.len() > lo {
                        s.truncate(s.floor_char_boundary(lo));
                        cut = true;
                    }
                    s.shrink_to_fit();
                }
            }
            Value::Array(a) => stack.extend(a),
            Value::Object(o) => stack.extend(o.values_mut()),
            _ => {}
        }
    }

    // Check again since `shrink_to_fit()` might leave some extra capacity
    Some(event_size(event))
        .filter(|&x| x <= max)
        .map(|x| (x, cut))
}

/// Limits the estimated size of all events held by the client
#[derive(Debug)]
struct Budget {
    used: AtomicUsize,
    max: usize,
    gauge: IntGauge,
}

impl Budget {
    /// Reserves the given number of bytes, returns false if the limit would be exceeded
    fn acquire(&self, size: usize) -> bool {
        if self
            .used
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |x| {
                x.checked_add(size).filter(|&x| x <= self.max)
            })
            .is_err()
        {
            return false;
        }

        // Apply deltas instead of setting totals: concurrent updates
        // might be applied out of order & leave the gauge stale.
        self.gauge.add(size as i64);
        true
    }

    /// Releases the given number of bytes reserved with `acquire()`
    fn release(&self, size: usize) {
        self.used.fetch_sub(size, Ordering::Relaxed);
        self.gauge.sub(size as i64);
    }
}

/// Event with its estimated size reserved in the `Budget`
struct Event {
    value: Value,
    size: usize,
}

#[derive(Debug)]
pub struct Vector {
    namespace: String,
    token_batcher: CancellationToken,
    token_flushers: CancellationToken,
    token_flushers_drain: CancellationToken,
    tracker_batcher: TaskTracker,
    tracker_flushers: TaskTracker,
    tx: mpsc::Sender<Event>,
    budget: Arc<Budget>,
    max_event_size: usize,
    metrics: Metrics,
}

impl Display for Vector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Vector({})", self.namespace)
    }
}

impl Vector {
    pub fn new(
        opts: VectorOptions,
        client: Arc<dyn HttpClient>,
        namespace: &str,
        registry: &Registry,
    ) -> Self {
        let metrics = Metrics::new(registry);
        Self::new_with_metrics(opts, client, namespace, metrics)
    }

    pub fn new_with_metrics(
        opts: VectorOptions,
        client: Arc<dyn HttpClient>,
        namespace: &str,
        metrics: Metrics,
    ) -> Self {
        let (tx_event, rx_event) = mpsc::channel(opts.buffer);
        let (tx_batch, rx_batch) = async_channel::bounded(opts.batch_queue);

        let budget = Arc::new(Budget {
            used: AtomicUsize::new(0),
            max: opts.buffer_bytes,
            gauge: metrics.buffer_bytes.with_label_values(&[namespace]),
        });

        // An open batch is always smaller than its size limit, so if the budget can fit
        // the batch plus one more event then the limit can always be reached.
        // Otherwise the batch could exhaust the budget & new events would be dropped
        // until the flush interval passes. A single event must also fit into a batch.
        let max_event_size = opts.max_event_size.min(opts.buffer_bytes / 2);
        let batch_bytes = opts.batch_bytes.min(opts.buffer_bytes - max_event_size);
        let max_event_size = max_event_size.min(batch_bytes);

        if batch_bytes < opts.batch_bytes {
            warn!(
                "Vector({namespace}): batch size limit lowered to {batch_bytes} bytes to leave room for one more event in the buffer size limit"
            );
        }
        if max_event_size < opts.max_event_size {
            warn!(
                "Vector({namespace}): max event size lowered to {max_event_size} bytes to fit into batch & buffer size limits"
            );
        }

        // Start batcher
        warn!("Vector({namespace}): starting batcher");
        let token_batcher = CancellationToken::new();

        let mut interval = interval(opts.batch_flush_interval);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        interval.reset();

        let batcher = Batcher {
            rx: rx_event,
            tx: tx_batch,
            batch: Vec::with_capacity(opts.batch_size),
            batch_bytes: 0,
            batch_bytes_max: batch_bytes,
            budget: budget.clone(),
            interval,
            token: token_batcher.child_token(),
            namespace: namespace.to_string(),
            metrics: metrics.clone(),
        };

        let tracker_batcher = TaskTracker::new();
        tracker_batcher.spawn(async move {
            batcher.run().await;
        });

        // Start flushers
        let token_flushers = CancellationToken::new();
        let token_flushers_drain = CancellationToken::new();
        let tracker_flushers = TaskTracker::new();

        // Prepare auth header
        let auth = opts.user.map(|x| basic_auth(x, opts.pass));

        warn!("Vector({namespace}): starting flushers ({})", opts.flushers);
        for id in 0..opts.flushers {
            let flusher = Flusher {
                id,
                rx: rx_batch.clone(),
                client: client.clone(),
                url: opts.url.clone(),
                auth: auth.clone(),
                zstd_level: opts.zstd_level,
                token: token_flushers.child_token(),
                token_drain: token_flushers_drain.child_token(),
                retry_interval: opts.retry_interval,
                retry_count: opts.retry_count,
                timeout: opts.flush_timeout,
                namespace: namespace.to_string(),
                metrics: metrics.clone(),
            };

            tracker_flushers.spawn(async move {
                flusher.run().await;
            });
        }

        Self {
            namespace: namespace.to_string(),
            token_batcher,
            token_flushers,
            token_flushers_drain,
            tracker_batcher,
            tracker_flushers,
            tx: tx_event,
            budget,
            max_event_size,
            metrics,
        }
    }

    pub fn send(&self, mut event: Value) {
        let mut size = event_size(&event);
        if size > self.max_event_size {
            let Some((v, cut)) = truncate_event(&mut event, self.max_event_size) else {
                self.metrics
                    .oversized_events
                    .with_label_values(&[self.namespace.as_str(), "dropped"])
                    .inc();
                return;
            };

            size = v;
            // It might have fit just by releasing the unused capacity
            if cut {
                self.metrics
                    .oversized_events
                    .with_label_values(&[self.namespace.as_str(), "truncated"])
                    .inc();
            }
        }

        // If it fails we'll lose the event, but it's better than to block & eat memory.
        // The reservation is released when the batch with this event is processed by a Flusher.
        if !self.budget.acquire(size) {
            self.metrics
                .buffer_drops
                .with_label_values(&[&self.namespace])
                .inc();
            return;
        }

        if self.tx.try_send(Event { value: event, size }).is_err() {
            self.budget.release(size);
            self.metrics
                .buffer_drops
                .with_label_values(&[&self.namespace])
                .inc();
        } else {
            let len = self.tx.max_capacity() - self.tx.capacity();
            self.metrics
                .buffer_event_size
                .with_label_values(&[&self.namespace])
                .set(len as i64);
        };
    }

    pub async fn stop(&self) {
        // Signal the flushers to limit the retries first
        self.token_flushers_drain.cancel();

        warn!("{self}: shutting down batcher");
        self.token_batcher.cancel();
        self.tracker_batcher.close();
        self.tracker_batcher.wait().await;

        warn!("{self}: shutting down flushers");
        self.token_flushers.cancel();
        self.tracker_flushers.close();
        self.tracker_flushers.wait().await;
    }
}

struct Batch {
    events: Vec<Value>,
    /// Estimated size of the events, reserved in the `Budget`
    size: usize,
    budget: Arc<Budget>,
}

impl Drop for Batch {
    fn drop(&mut self) {
        self.budget.release(self.size);
    }
}

struct Batcher {
    rx: mpsc::Receiver<Event>,
    tx: async_channel::Sender<Batch>,
    batch: Vec<Value>,
    /// Estimated size of the events in `batch`
    batch_bytes: usize,
    batch_bytes_max: usize,
    budget: Arc<Budget>,
    interval: Interval,
    token: CancellationToken,
    namespace: String,
    metrics: Metrics,
}

impl Display for Batcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Vector/Batcher({})", self.namespace)
    }
}

impl Batcher {
    async fn add_to_batch(&mut self, event: Event) {
        // Close the batch first if this event would push it over the size limit
        if !self.batch.is_empty() && self.batch_bytes + event.size > self.batch_bytes_max {
            self.flush().await;
            // Reset the timer so that we don't flush again too soon
            self.interval.reset();
        }

        self.batch.push(event.value);
        self.batch_bytes += event.size;

        let len = self.rx.max_capacity() - self.rx.capacity();
        self.metrics
            .buffer_event_size
            .with_label_values(&[&self.namespace])
            .set(len as i64);
        self.metrics
            .batch_size
            .with_label_values(&[&self.namespace])
            .set(self.batch.len() as i64);

        // If we've reached the capacity or the size limit - it's time to flush
        if self.batch.len() == self.batch.capacity() || self.batch_bytes >= self.batch_bytes_max {
            self.flush().await;
            // Reset the timer so that we don't flush again too soon
            self.interval.reset();
        }
    }

    async fn flush(&mut self) {
        if self.batch.is_empty() {
            return;
        }

        let len = self.batch.len();
        // Drain all elements from the batch without deallocating backing memory.
        // Don't use `mem::take` as clippy suggests: it would drop the capacity
        // that `add_to_batch()` relies on to decide when to flush.
        #[allow(clippy::drain_collect)]
        let batch = Batch {
            events: self.batch.drain(..).collect::<Vec<_>>(),
            size: mem::take(&mut self.batch_bytes),
            budget: self.budget.clone(),
        };
        debug!("{self}: queueing batch ({len} events)");

        let start = Instant::now();
        // In our case the Batcher is dropped before the Flusher, so no error can occur
        let _ = self.tx.send(batch).await;
        let dur = start.elapsed().as_secs_f64();

        debug!("{self}: batch ({len} events) queued in {dur}s");

        self.metrics
            .batch_size
            .with_label_values(&[&self.namespace])
            .set(0);
        self.metrics
            .batch_queue_duration
            .with_label_values(&[&self.namespace])
            .observe(dur);
        self.metrics
            .batch_buffer_size
            .with_label_values(&[&self.namespace])
            .inc();
    }

    async fn drain(&mut self) {
        // Close the channel
        self.rx.close();

        // Drain the buffer
        while let Some(v) = self.rx.recv().await {
            self.add_to_batch(v).await;
        }

        // Flush the rest if anything left
        self.flush().await;
    }

    async fn run(mut self) {
        loop {
            select! {
                biased;

                () = self.token.cancelled() => {
                    warn!("{self}: stopping, draining");
                    self.drain().await;
                    warn!("{self}: stopped");
                    return;
                },

                _ = self.interval.tick() => {
                    self.flush().await;
                },

                Some(event) = self.rx.recv() => {
                    self.add_to_batch(event).await;
                }
            }
        }
    }
}

struct Flusher {
    id: usize,
    rx: async_channel::Receiver<Batch>,
    client: Arc<dyn HttpClient>,
    retry_interval: Duration,
    retry_count: usize,
    timeout: Duration,
    url: Url,
    auth: Option<HeaderValue>,
    zstd_level: usize,
    token: CancellationToken,
    token_drain: CancellationToken,
    namespace: String,
    metrics: Metrics,
}

impl Display for Flusher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Vector/Flusher{}({})", self.id, self.namespace)
    }
}

impl Flusher {
    // Sends the given body to Vector
    async fn send_batch(&self, body: Bytes, timeout: Duration) -> Result<(), Error> {
        let mut request = Request::new(Method::POST, self.url.clone());
        request
            .headers_mut()
            .insert(CONTENT_TYPE, CONTENT_TYPE_OCTET_STREAM);
        request
            .headers_mut()
            .insert(CONTENT_ENCODING, CONTENT_ENCODING_ZSTD);

        // Add basic auth header if configured
        if let Some(v) = &self.auth {
            request.headers_mut().insert(AUTHORIZATION, v.clone());
        }

        *request.body_mut() = Some(body.into());
        *request.timeout_mut() = Some(timeout);

        let response = self
            .client
            .execute(request)
            .await
            .context("unable to execute HTTP request")?;

        if !response.status().is_success() {
            return Err(anyhow!("incorrect HTTP code: {}", response.status()));
        }

        Ok(())
    }

    #[allow(clippy::cognitive_complexity)]
    async fn send_batch_retry(&self, batch: Bytes) -> Result<(), Error> {
        let raw_size = batch.len();

        let mut batch = zstd::encode_all(batch.reader(), self.zstd_level as i32)
            .context("unable to compress batch")?;
        // Release the unused capacity since we might hold the batch for a long time while retrying
        batch.shrink_to_fit();
        let batch = Bytes::from(batch);

        // Retry
        let mut interval = self.retry_interval;
        let mut retries = 1;
        let mut timeout = self.timeout;

        loop {
            let start = Instant::now();
            debug!(
                "{self}: sending batch (raw size {raw_size}, compressed {}, retry {})",
                batch.len(),
                retries
            );

            // Bytes is cheap to clone
            if let Err(e) = self.send_batch(batch.clone(), timeout).await {
                self.metrics
                    .batch_flushes
                    .with_label_values(&[self.namespace.as_str(), "no"])
                    .inc();

                warn!(
                    "{self}: unable to send (try {}, retry interval {}): {e:#}",
                    retries,
                    interval.display()
                );
            } else {
                self.metrics
                    .sent
                    .with_label_values(&[&self.namespace])
                    .inc_by(raw_size as u64);
                self.metrics
                    .sent_compressed
                    .with_label_values(&[&self.namespace])
                    .inc_by(batch.len() as u64);
                self.metrics
                    .batch_flushes
                    .with_label_values(&[self.namespace.as_str(), "yes"])
                    .inc();

                debug!("{self}: batch sent in {}", start.elapsed().display());
                return Ok(());
            }

            // Back off until some limit
            interval = (interval + self.retry_interval).min(self.retry_interval * 5);
            timeout = (timeout + self.timeout).min(self.timeout * 10);

            self.metrics
                .batch_flush_retries
                .with_label_values(&[&self.namespace])
                .inc();
            retries += 1;

            // Limit the retry count and reset the interval/timeout if we're draining.
            // Otherwise we wouldn't be able to stop with a dead endpoint.
            if self.token_drain.is_cancelled() {
                warn!("{self}: draining...");
                interval = self.retry_interval;
                timeout = self.timeout;

                if retries > self.retry_count {
                    break;
                }
            }

            sleep(interval).await;
        }

        Err(anyhow!("unable to flush batch: retries exhausted"))
    }

    /// Encodes & sends the batch.
    /// Its reservation in the `Budget` is held until we're done & the batch is dropped.
    #[allow(clippy::cognitive_complexity)]
    async fn process_batch(&self, mut batch: Batch) {
        let len = batch.events.len();
        self.metrics
            .batch_buffer_size
            .with_label_values(&[&self.namespace])
            .dec();

        debug!("{self}: received batch ({len} events)");

        // Encode the batch into wire format
        let start = Instant::now();
        match encode_batch(mem::take(&mut batch.events)) {
            Ok(v) => {
                self.metrics
                    .batch_encode_duration
                    .with_label_values(&[&self.namespace])
                    .observe(start.elapsed().as_secs_f64());
                self.metrics
                    .batch_sizes
                    .with_label_values(&[&self.namespace])
                    .observe(v.len() as f64);

                // Send it
                let start = Instant::now();
                if let Err(e) = self.send_batch_retry(v).await {
                    warn!("{self}: unable to flush: {e:#}");
                } else {
                    self.metrics
                        .sent_events
                        .with_label_values(&[&self.namespace])
                        .inc_by(len as u64);
                };
                self.metrics
                    .batch_flush_duration
                    .with_label_values(&[&self.namespace])
                    .observe(start.elapsed().as_secs_f64());

                debug!("{self}: {len} events flushed");
            }

            Err(e) => {
                self.metrics
                    .encoding_failures
                    .with_label_values(&[&self.namespace])
                    .inc();
                warn!("{self}: unable to encode batch: {e:#}")
            }
        };
    }

    async fn drain(&self) -> Result<(), Error> {
        // Close the channel
        self.rx.close();

        // Drain the buffer
        while let Ok(v) = self.rx.recv().await {
            self.process_batch(v).await;
        }

        Ok(())
    }

    #[allow(clippy::cognitive_complexity)]
    async fn run(self) {
        loop {
            select! {
                biased;

                () = self.token.cancelled() => {
                    warn!("{self}: stopping, draining");

                    if let Err(e) = self.drain().await {
                        warn!("{self}: unable to drain: {e:#}");
                    }

                    warn!("{self}: stopped");
                    return;
                }

                Ok(batch) = self.rx.recv() => {
                    self.process_batch(batch).await;
                }
            }
        }
    }
}

#[cfg(test)]
mod test {
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

    use super::*;
    use async_trait::async_trait;
    use serde_json::json;

    #[derive(Debug)]
    struct TestClient(AtomicU64, AtomicU64);

    #[async_trait]
    impl HttpClient for TestClient {
        async fn execute(
            &self,
            req: reqwest::Request,
        ) -> Result<reqwest::Response, reqwest::Error> {
            let mut resp = http::Response::new(vec![]);

            // fail from time to time
            if rand::random::<f64>() < 0.05 {
                *resp.status_mut() = http::StatusCode::SERVICE_UNAVAILABLE;
                return Ok(resp.into());
            }

            let body = zstd::decode_all(req.body().unwrap().as_bytes().unwrap()).unwrap();
            self.0.fetch_add(1, Ordering::SeqCst);
            self.1.fetch_add(body.len() as u64, Ordering::SeqCst);

            Ok(resp.into())
        }
    }

    #[derive(Debug)]
    struct TestClientOk;

    #[async_trait]
    impl HttpClient for TestClientOk {
        async fn execute(&self, _: reqwest::Request) -> Result<reqwest::Response, reqwest::Error> {
            let resp = http::Response::new(vec![]);
            Ok(resp.into())
        }
    }

    #[derive(Debug)]
    struct TestClientDead;

    #[async_trait]
    impl HttpClient for TestClientDead {
        async fn execute(
            &self,
            _req: reqwest::Request,
        ) -> Result<reqwest::Response, reqwest::Error> {
            let mut resp = http::Response::new(vec![]);
            *resp.status_mut() = http::StatusCode::SERVICE_UNAVAILABLE;
            Ok(resp.into())
        }
    }

    #[test]
    fn test_encoder() {
        let event = json!({
            "foo": "bar",
        });

        let mut buf = BytesMut::new();
        assert!(encode_event(event.clone(), &mut buf).is_ok());
        assert!(encode_event(event, &mut buf).is_ok());
        assert_eq!(
            &buf.freeze().to_vec(),
            &[
                0, 0, 0, 31, 10, 29, 10, 27, 10, 7, 10, 1, 46, 18, 2, 72, 0, 18, 16, 58, 14, 10,
                12, 10, 3, 102, 111, 111, 18, 5, 10, 3, 98, 97, 114, 0, 0, 0, 31, 10, 29, 10, 27,
                10, 7, 10, 1, 46, 18, 2, 72, 0, 18, 16, 58, 14, 10, 12, 10, 3, 102, 111, 111, 18,
                5, 10, 3, 98, 97, 114
            ],
        );
    }

    fn make_opts() -> VectorOptions {
        VectorOptions {
            url: Url::parse("http://127.0.0.1:1234").unwrap(),
            user: None,
            pass: None,
            batch_size: 50,
            batch_bytes: 64 * 1024 * 1024,
            buffer: 5000,
            buffer_bytes: 1024 * 1024 * 1024,
            max_event_size: 64 * 1024,
            batch_flush_interval: Duration::from_secs(100),
            flush_timeout: Duration::from_secs(10),
            flushers: 4,
            zstd_level: 3,
            batch_queue: 32,
            retry_interval: Duration::from_millis(1),
            retry_count: 100,
        }
    }

    #[tokio::test]
    async fn test_vector() {
        let client = Arc::new(TestClient(AtomicU64::new(0), AtomicU64::new(0)));
        let vector = Vector::new(make_opts(), client.clone(), "", &Registry::new());

        for i in 0..5000 {
            let event = json!({
                format!("foo{i}"): format!("bar{i}"),
            });

            vector.send(event);
        }

        vector.stop().await;

        assert_eq!(client.0.load(Ordering::SeqCst), 100); // Batches
        assert_eq!(client.1.load(Ordering::SeqCst), 212780); // Uncompressed size
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn test_vector_drain_alive() {
        let mut opts = make_opts();
        opts.buffer = 10000;
        opts.batch_size = 1000;
        opts.batch_flush_interval = Duration::from_secs(1);
        opts.flushers = 32;

        let client = Arc::new(TestClientOk);
        let vector = Vector::new(opts.clone(), client, "", &Registry::new());

        for _ in 0..opts.buffer {
            let event = json!({
                "env": "prod",
                "hostname": "da11-bnp00",
                "msec": 1000,
                "request_id": "69f9acca-6321-4d03-905b-d2424cba4ba2",
                "request_method": "PUT",
                "server_protocol": "HTTP/2.0",
                "status": 200,
                "status_upstream": 200,
                "http_host": "foobar.com",
                "http_origin": "foobar2.com",
                "http_referer": "foobar3.com/foo/bar",
                "http_user_agent": "Mozilla/5.0 (Windows NT 6.1; Win64; x64; rv:47.0) Gecko/20100101 Firefox/47.0",
                "content_type": "text/plain",
                "geo_country_code": "CH",
                "request_uri": "https://foobar.com/foo/bar/baz/dead/beef",
                "query_string": "?foo=1&bar=2&baz=3",
                "ic_node_id": "upg5h-ggk5u-6qxp7-ksz3r-osynn-z2wou-65klx-cuala-sd6y3-3lorr-dae",
                "ic_subnet_id": "yqbqe-whgvn-teyic-zvtln-rcolf-yztin-ecal6-smlwy-6imph-6isdn-qqe",
                "ic_method_name": "http_request",
                "ic_request_type": "query",
                "ic_sender": "4fssn-4vi43-2qufr-hlrfz-hfohd-jgrwc-7l7ok-uatwb-ukau7-lwmoz-tae",
                "ic_canister_id": "canister_id",
                "ic_canister_id_cbor": "4fssn-4vi43-2qufr-hlrfz",
                "ic_error_cause": "foobar",
                "retries": 0,
                "error_cause": "no_error",
                "ssl_protocol": "TLSv1_3",
                "ssl_cipher": "TLS13_AES_256_GCM_SHA384",
                "request_length": 1000,
                "body_bytes_sent": 2000,
                "bytes_sent": 2500,
                "remote_addr": "5fcfafd1a139fc995662feea66e52ae7",
                "request_time": 1.5,
                "request_time_headers": 0,
                "cache_status": "MISS",
                "cache_status_nginx": "MISS",
                "cache_bypass_reason": "unable_to_extract_key",
                "upstream": "or1-dll01.gntlficpnode.com",
            });

            vector.send(event);
        }

        vector.stop().await;

        assert_eq!(
            vector.metrics.sent_events.with_label_values(&[""]).get(),
            opts.buffer as u64,
        );
    }

    /// Make sure we can drain when the endpoint is down
    #[tokio::test(start_paused = true)]
    async fn test_vector_drain_dead() {
        let client = Arc::new(TestClientDead);
        let vector = Vector::new(make_opts(), client, "", &Registry::new());

        for i in 0..6000 {
            let event = json!({
                format!("foo{i}"): format!("bar{i}"),
            });

            vector.send(event.clone());
        }

        vector.stop().await;
    }

    /// Records the uncompressed size of each batch
    #[derive(Debug, Default)]
    struct TestClientRecord(std::sync::Mutex<Vec<usize>>);

    #[async_trait]
    impl HttpClient for TestClientRecord {
        async fn execute(
            &self,
            req: reqwest::Request,
        ) -> Result<reqwest::Response, reqwest::Error> {
            let body = zstd::decode_all(req.body().unwrap().as_bytes().unwrap()).unwrap();
            self.0.lock().unwrap().push(body.len());
            Ok(http::Response::new(vec![]).into())
        }
    }

    fn encoded_len(event: &Value) -> usize {
        let mut buf = BytesMut::new();
        encode_event(event.clone(), &mut buf).unwrap();
        buf.len()
    }

    #[test]
    fn test_event_size() {
        let events = [
            json!(null),
            json!({}),
            json!([]),
            json!(""),
            json!({"": ""}),
            json!({"a": null, "b": true, "c": -1, "d": i64::MIN, "e": u64::MAX, "f": 1.5}),
            json!([i64::MIN, u64::MAX, -0.5, f64::MAX, null, false, "", [], {}]),
            json!({"foo": "x".repeat(100_000), "bar": "中🌍".repeat(1000)}),
            json!({"a": {"b": {"c": [[[{"d": "e"}]]]}}}),
            json!({"k".repeat(1000): ["v".repeat(1000), {"k".repeat(1000): "v".repeat(1000)}]}),
            Value::Object(
                (0..1000)
                    .map(|i| (i.to_string(), json!(i)))
                    .collect::<serde_json::Map<_, _>>(),
            ),
            Value::Array((0..1000).map(|i| json!(-i)).collect()),
        ];

        // The estimate must not be less than the encoded size
        for e in events {
            let (size, enc) = (event_size(&e), encoded_len(&e));
            assert!(size >= enc, "{size} < {enc}: {e}");
        }

        // Grows with the string contents
        let a = event_size(&json!({"foo": "bar"}));
        let b = event_size(&json!({"foo": "x".repeat(10_000)}));
        assert_eq!(b - a, 10_000 - 3);

        // Unused capacity counts too
        let mut s = String::with_capacity(10_000);
        s.push_str("bar");
        let mut e = json!({"foo": ""});
        e["foo"] = Value::String(s);
        assert_eq!(event_size(&e), b);
    }

    /// Make sure that the gauge matches the budget after concurrent updates
    #[test]
    fn test_budget_concurrent() {
        let metrics = Metrics::new(&Registry::new());
        let budget = Budget {
            used: AtomicUsize::new(0),
            max: usize::MAX,
            gauge: metrics.buffer_bytes.with_label_values(&[""]),
        };

        let barrier = std::sync::Barrier::new(8);

        for _ in 0..500 {
            // Release concurrently so that the last updates race with each other
            std::thread::scope(|s| {
                for _ in 0..8 {
                    s.spawn(|| {
                        for _ in 0..1000 {
                            assert!(budget.acquire(1));
                        }
                        barrier.wait();
                        for _ in 0..1000 {
                            budget.release(1);
                        }
                    });
                }
            });

            assert_eq!(budget.used.load(Ordering::SeqCst), 0);
            assert_eq!(budget.gauge.get(), 0);
        }
    }

    #[test]
    fn test_truncate_event() {
        // Event that fits is left as is
        let small = json!({"foo": "bar", "baz": 1});
        let mut e = small.clone();
        assert_eq!(
            truncate_event(&mut e, 10_000),
            Some((event_size(&small), false))
        );
        assert_eq!(e, small);

        // The longest strings are cut down, the rest are left intact
        let mut e = json!({
            "a": "a".repeat(100_000),
            "b": "b".repeat(50_000),
            "c": "c".repeat(1000),
            "n": 1,
            "arr": ["d".repeat(20_000), "short"],
        });
        let max = 8 * 1024;
        let (size, cut) = truncate_event(&mut e, max).unwrap();
        assert!(cut);
        // The estimate counts the capacity, so it's released and not only the length
        assert!(size <= max);
        assert_eq!(size, event_size(&e));
        assert!(e["a"].as_str().unwrap().len() < 8 * 1024);
        assert_eq!(
            e["a"].as_str().unwrap().len(),
            e["b"].as_str().unwrap().len()
        );
        assert_eq!(e["a"], e["arr"][0].as_str().unwrap().replace('d', "a"));
        assert_eq!(e["c"], "c".repeat(1000));
        assert_eq!(e["n"], 1);
        assert_eq!(e["arr"][1], "short");
        assert!(encoded_len(&e) <= max);

        // Multi-byte chars are not split
        let mut e = json!({"a": "🌍".repeat(10_000)});
        let (size, cut) = truncate_event(&mut e, 1001).unwrap();
        assert!(cut);
        assert!(size <= 1001);
        assert!(e["a"].as_str().unwrap().chars().all(|c| c == '🌍'));

        // Unused string capacity is released before any content is cut
        let mut s = String::with_capacity(1_000_000);
        s.push('x');
        let long = "y".repeat(60_000);
        let mut e = Value::Array(vec![Value::String(s), Value::String(long.clone())]);
        let (size, cut) = truncate_event(&mut e, 64 * 1024).unwrap();
        assert!(!cut);
        assert!(size <= 64 * 1024);
        assert_eq!(e, json!(["x", long]));

        // Same for unused array capacity
        let mut a = Vec::with_capacity(100_000);
        a.push(json!(long));
        let mut e = Value::Array(a);
        let (size, cut) = truncate_event(&mut e, 64 * 1024).unwrap();
        assert!(!cut);
        assert!(size <= 64 * 1024);
        assert_eq!(e, json!([long]));

        // Can't fit if there's too much besides the strings
        let mut e = Value::Object(
            (0..1000)
                .map(|i| (i.to_string(), json!(i)))
                .collect::<serde_json::Map<_, _>>(),
        );
        assert_eq!(truncate_event(&mut e, 1024), None);
        let mut e = json!({"a": "x".repeat(10_000)});
        assert_eq!(truncate_event(&mut e, EVENT_OVERHEAD), None);
    }

    #[tokio::test]
    async fn test_vector_oversized_events() {
        let mut opts = make_opts();
        opts.max_event_size = 4096;

        let client = Arc::new(TestClientRecord::default());
        let vector = Vector::new(opts.clone(), client.clone(), "", &Registry::new());

        vector.send(json!({"foo": "x".repeat(1_000_000)}));
        vector.send(Value::Object(
            (0..1000)
                .map(|i| (i.to_string(), json!(i)))
                .collect::<serde_json::Map<_, _>>(),
        ));
        // Fits after releasing the unused capacity, so it's not truncated
        let mut s = String::with_capacity(1_000_000);
        s.push_str("bar");
        let mut e = json!({"foo": ""});
        e["foo"] = Value::String(s);
        vector.send(e);
        vector.stop().await;

        let m = &vector.metrics;
        assert_eq!(
            m.oversized_events
                .with_label_values(&["", "truncated"])
                .get(),
            1
        );
        assert_eq!(
            m.oversized_events.with_label_values(&["", "dropped"]).get(),
            1
        );
        assert_eq!(m.sent_events.with_label_values(&[""]).get(), 2);

        let batches = client.0.lock().unwrap().clone();
        assert_eq!(batches.len(), 1);
        assert!(batches[0] <= 2 * opts.max_event_size);
    }

    #[tokio::test]
    async fn test_vector_batch_bytes() {
        let mut opts = make_opts();
        opts.batch_size = 100_000;
        opts.batch_bytes = 16 * 1024;
        opts.max_event_size = 4096;

        let client = Arc::new(TestClientRecord::default());
        let vector = Vector::new(opts.clone(), client.clone(), "", &Registry::new());

        for i in 0..1000 {
            // Mix of small events & huge ones that are truncated to the max size
            let len = if i % 3 == 0 { 1_000_000 } else { 500 };
            vector.send(json!({"id": i, "uri": "x".repeat(len), "ua": "y".repeat(len)}));
        }
        vector.stop().await;

        assert_eq!(
            vector.metrics.sent_events.with_label_values(&[""]).get(),
            1000
        );

        // Batches are closed by size before the count is reached
        let batches = client.0.lock().unwrap().clone();
        assert!(batches.len() > 100, "{}", batches.len());
        for &b in batches.iter() {
            assert!(b <= opts.batch_bytes, "{b}");
        }

        assert_eq!(vector.budget.used.load(Ordering::SeqCst), 0);
    }

    /// Make sure that the memory is bounded when the endpoint is down
    #[tokio::test(start_paused = true)]
    async fn test_vector_buffer_bytes() {
        let mut opts = make_opts();
        opts.buffer = 1_000_000;
        opts.batch_size = 100_000;
        opts.batch_queue = 2;
        opts.flushers = 2;
        opts.batch_bytes = 64 * 1024;
        opts.buffer_bytes = 1024 * 1024;
        opts.max_event_size = 8192;
        opts.batch_flush_interval = Duration::from_millis(100);

        let client = Arc::new(TestClientDead);
        let vector = Vector::new(opts.clone(), client, "", &Registry::new());
        let used = || vector.budget.used.load(Ordering::SeqCst);

        let event = json!({"uri": "x".repeat(20_000)});
        let mut truncated = event.clone();
        let (size, _) = truncate_event(&mut truncated, opts.max_event_size).unwrap();
        let mut sent = 0;

        for _ in 0..10 {
            for _ in 0..2000 {
                vector.send(event.clone());
                sent += 1;
            }

            assert!(used() <= opts.buffer_bytes);
            assert!(used() > opts.buffer_bytes - opts.max_event_size);
            assert_eq!(
                vector.metrics.buffer_bytes.with_label_values(&[""]).get(),
                used() as i64
            );

            // Let the batcher & flushers work: the flushers keep their batches
            // since the endpoint is dead, so the budget isn't freed.
            sleep(Duration::from_secs(5)).await;
        }

        // Only what fits into the budget was accepted
        let accepted = sent - vector.metrics.buffer_drops.with_label_values(&[""]).get();
        assert_eq!(accepted as usize, opts.buffer_bytes / size);

        // Everything is released after the batches are given up on
        vector.stop().await;
        assert_eq!(used(), 0);
        assert_eq!(
            vector.metrics.buffer_bytes.with_label_values(&[""]).get(),
            0
        );
    }

    /// Fails while the flag is false
    #[derive(Debug)]
    struct TestClientSwitch(AtomicBool);

    #[async_trait]
    impl HttpClient for TestClientSwitch {
        async fn execute(
            &self,
            _req: reqwest::Request,
        ) -> Result<reqwest::Response, reqwest::Error> {
            let mut resp = http::Response::new(vec![]);
            if !self.0.load(Ordering::SeqCst) {
                *resp.status_mut() = http::StatusCode::SERVICE_UNAVAILABLE;
            }
            Ok(resp.into())
        }
    }

    /// Make sure that the budget is freed when the endpoint comes back
    #[tokio::test(start_paused = true)]
    async fn test_vector_buffer_bytes_recovery() {
        let mut opts = make_opts();
        opts.buffer = 1_000_000;
        opts.batch_size = 100_000;
        opts.batch_queue = 2;
        opts.flushers = 2;
        opts.batch_bytes = 64 * 1024;
        opts.buffer_bytes = 1024 * 1024;
        opts.batch_flush_interval = Duration::from_millis(100);

        let client = Arc::new(TestClientSwitch(AtomicBool::new(false)));
        let vector = Vector::new(opts.clone(), client.clone(), "", &Registry::new());
        let used = || vector.budget.used.load(Ordering::SeqCst);
        let drops = || vector.metrics.buffer_drops.with_label_values(&[""]).get();
        let event = json!({"uri": "x".repeat(4000)});

        // Fill the budget while the endpoint is down
        for _ in 0..1000 {
            vector.send(event.clone());
        }
        sleep(Duration::from_secs(5)).await;
        assert!(used() > opts.buffer_bytes - event_size(&event));
        let drops_dead = drops();
        assert!(drops_dead > 0);

        // Everything is flushed & released when it's back
        client.0.store(true, Ordering::SeqCst);
        sleep(Duration::from_secs(5)).await;
        assert_eq!(used(), 0);

        // New events are accepted again
        for _ in 0..100 {
            vector.send(event.clone());
        }
        assert_eq!(drops(), drops_dead);

        vector.stop().await;
        assert_eq!(used(), 0);
        assert_eq!(
            vector.metrics.sent_events.with_label_values(&[""]).get(),
            1100 - drops_dead
        );
    }

    /// Make sure that the reservation is released if the event doesn't fit into the channel
    #[tokio::test]
    async fn test_vector_channel_full() {
        let mut opts = make_opts();
        opts.buffer = 2;

        let vector = Vector::new(opts, Arc::new(TestClientOk), "", &Registry::new());
        let event = json!({"foo": "bar"});

        for _ in 0..10 {
            vector.send(event.clone());
        }
        assert_eq!(
            vector.budget.used.load(Ordering::SeqCst),
            2 * event_size(&event)
        );
        assert_eq!(
            vector.metrics.buffer_drops.with_label_values(&[""]).get(),
            8
        );

        vector.stop().await;
        assert_eq!(vector.budget.used.load(Ordering::SeqCst), 0);
        assert_eq!(vector.metrics.sent_events.with_label_values(&[""]).get(), 2);
    }

    /// Make sure that a batch size limit above the budget can't block new events
    /// until the flush interval passes
    #[tokio::test(start_paused = true)]
    async fn test_vector_batch_bytes_above_buffer_bytes() {
        let mut opts = make_opts();
        opts.batch_size = 100_000;
        opts.batch_bytes = 1024 * 1024;
        opts.buffer_bytes = 256 * 1024;

        let client = Arc::new(TestClientRecord::default());
        let vector = Vector::new(opts.clone(), client.clone(), "", &Registry::new());
        let event = json!({"uri": "x".repeat(4000)});

        for _ in 0..2000 {
            vector.send(event.clone());
            // Let the batcher & flushers process everything.
            // The flush interval is much longer than the whole test.
            sleep(Duration::from_millis(1)).await;
        }

        assert_eq!(
            vector.metrics.buffer_drops.with_label_values(&[""]).get(),
            0
        );

        // Batches are closed by size before they fill the budget
        let batches = client.0.lock().unwrap().clone();
        assert!(batches.len() > 30, "{}", batches.len());
        for &b in &batches {
            assert!(b < opts.buffer_bytes, "{b}");
        }

        vector.stop().await;
        assert_eq!(vector.budget.used.load(Ordering::SeqCst), 0);
        assert_eq!(
            vector.metrics.sent_events.with_label_values(&[""]).get(),
            2000
        );
    }
}
