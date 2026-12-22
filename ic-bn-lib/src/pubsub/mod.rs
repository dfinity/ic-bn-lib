use std::{
    hash::Hash,
    marker::PhantomData,
    sync::{
        Arc, Mutex, MutexGuard, PoisonError, Weak,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use ahash::RandomState;
use moka::sync::{Cache, CacheBuilder};
use prometheus::{
    IntCounter, IntGauge, Registry, register_int_counter_with_registry,
    register_int_gauge_with_registry,
};
use tokio::sync::broadcast::{Receiver, Sender, error::RecvError};

/// Trait that a topic ID should implement
pub trait TopicId: Hash + Eq + Clone + Send + Sync + 'static {}
impl<T: Hash + Eq + Clone + Send + Sync + 'static> TopicId for T {}

/// Trait that a message should implement
pub trait Message: Clone + Send + Sync + 'static {}
impl<T: Clone + Send + Sync + 'static> Message for T {}

/// Broker options
#[derive(Clone, Debug)]
pub struct Opts {
    /// How many topics maximum we will support.
    /// Oldest topic will be evicted if this number is exceeded.
    pub max_topics: u64,
    /// If the topic doesn't get messages or subscribers for that long, then it will be deleted.
    pub idle_timeout: Duration,
    /// Maximum buffer size of the publishing queue (per-topic).
    /// When it's exceeded (due to slow consumers) - the slow consumers lose the oldest messages.
    /// The buffer is allocated in full when a topic gets its first subscriber and is freed
    /// when the last one is gone. It holds `buffer_size` rounded up to a power of two messages,
    /// each taking about `size_of::<M>() + 24` bytes, and up to `max_active_topics` topics
    /// can have one at the same time.
    pub buffer_size: usize,
    /// Maximum number of subscribers (per-topic).
    /// No new subscribers can be created if this number is exceeded.
    pub max_subscribers: usize,
    /// Maximum number of topics that have subscribers (and thus a buffer) at the same time.
    /// Topics without subscribers can't get new ones if this number is reached.
    /// This bounds the memory used by the buffers, e.g. to about 0.9 GiB with the defaults
    /// and 32-byte messages. The limit is shared by all topics, so if clients can choose
    /// the topics, then the number of subscriptions each of them can hold should be limited.
    pub max_active_topics: usize,
}

impl Default for Opts {
    fn default() -> Self {
        Self {
            max_topics: 1_000_000,
            idle_timeout: Duration::from_secs(600),
            buffer_size: 10_000,
            max_subscribers: 10_000,
            max_active_topics: 1_000,
        }
    }
}

/// Result of a publish operation
#[derive(Debug, Clone, Eq, PartialEq, thiserror::Error)]
pub enum PublishError {
    #[error("Topic does not exist")]
    TopicDoesNotExist,
    #[error("Topic has no subscribers")]
    NoSubscribers,
}

/// Result of a subscribe operation
#[derive(Debug, Clone, Eq, PartialEq, thiserror::Error)]
pub enum SubscribeError {
    #[error("Too many subscribers")]
    TooManySubscribers,
    #[error("Too many topics with subscribers")]
    TooManyActiveTopics,
}

/// Metrics for a Broker
#[derive(Debug, Clone)]
pub struct Metrics {
    topics: IntGauge,
    subscribers: IntGauge,
    msgs_sent: IntCounter,
    msgs_dropped: IntCounter,
}

impl Metrics {
    pub fn new(registry: &Registry) -> Self {
        Self {
            topics: register_int_gauge_with_registry!(
                "pubsub_topics",
                "Number of topics currently active",
                registry
            )
            .unwrap(),

            msgs_sent: register_int_counter_with_registry!(
                "pubsub_msgs_published",
                "Number of messages published",
                registry
            )
            .unwrap(),

            msgs_dropped: register_int_counter_with_registry!(
                "pubsub_msgs_dropped",
                "Number of messages dropped",
                registry
            )
            .unwrap(),

            subscribers: register_int_gauge_with_registry!(
                "pubsub_subscribers",
                "Number of subscribers currently active",
                registry
            )
            .unwrap(),
        }
    }
}

/// Counts a topic's buffer as active for as long as it's allocated
#[derive(Debug)]
struct Buffer(Arc<AtomicUsize>);

impl Buffer {
    /// Counts a new buffer, unless there are already `max` of them
    fn new(count: &Arc<AtomicUsize>, max: usize) -> Option<Self> {
        // `fetch_update` is deprecated in favour of `try_update`, which older toolchains lack
        #[allow(deprecated)]
        let reserved = count.fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
            (n < max).then_some(n + 1)
        });
        reserved.ok().map(|_| Self(count.clone()))
    }
}

impl Drop for Buffer {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Topic's channel, it exists only while the topic has subscribers
type Channel<M> = Mutex<Option<(Sender<M>, Arc<Buffer>)>>;

fn lock<M>(chan: &Channel<M>) -> MutexGuard<'_, Option<(Sender<M>, Arc<Buffer>)>> {
    chan.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Frees the topic's channel (and its buffer) when the last subscriber is gone
#[derive(Debug)]
struct Release<M: Message> {
    chan: Weak<Channel<M>>,
    _buffer: Arc<Buffer>,
}

impl<M: Message> Drop for Release<M> {
    fn drop(&mut self) {
        if let Some(chan) = self.chan.upgrade() {
            let mut tx = lock(&chan);
            // Unlock before dropping the channel, since that drops the messages in it
            let _freed = tx.take_if(|x| x.0.receiver_count() == 0);
            drop(tx);
        }
    }
}

/// Subscriber to receive messages
#[derive(Debug)]
pub struct Subscriber<M: Message> {
    rx: Receiver<M>,
    // Must come after `rx` since the fields are dropped in order
    _release: Release<M>,
    metrics: Arc<Metrics>,
}

impl<M: Message> Subscriber<M> {
    /// Receive the next message from the topic
    pub async fn recv(&mut self) -> Result<M, RecvError> {
        self.rx.recv().await
    }
}

impl<M: Message> Drop for Subscriber<M> {
    fn drop(&mut self) {
        // Decrement subscriber count
        self.metrics.subscribers.dec();
    }
}

/// Topic to manage subscribers
#[derive(Debug, Clone)]
pub struct Topic<M: Message> {
    tx: Arc<Channel<M>>,
    capacity: usize,
    max_subscribers: usize,
    active_topics: Arc<AtomicUsize>,
    max_active_topics: usize,
    metrics: Arc<Metrics>,
}

impl<M: Message> Topic<M> {
    fn new(
        capacity: usize,
        metrics: Arc<Metrics>,
        max_subscribers: usize,
        active_topics: Arc<AtomicUsize>,
        max_active_topics: usize,
    ) -> Self {
        metrics.topics.inc();

        Self {
            tx: Arc::new(Mutex::new(None)),
            capacity,
            max_subscribers,
            active_topics,
            max_active_topics,
            metrics,
        }
    }

    /// Returns the number of subscribers on this topic
    pub fn subscriber_count(&self) -> usize {
        lock(&self.tx).as_ref().map_or(0, |x| x.0.receiver_count())
    }

    /// Subscribes to this topic.
    /// Fails if there are already too many subscirbers,
    /// or if this topic has none and too many other topics have some.
    pub fn subscribe(&self) -> Result<Subscriber<M>, SubscribeError> {
        let mut chan = lock(&self.tx);

        // Check if we're at the limit already
        if chan.as_ref().map_or(0, |x| x.0.receiver_count()) >= self.max_subscribers {
            return Err(SubscribeError::TooManySubscribers);
        }

        let (tx, buffer) = match &mut *chan {
            Some(x) => x,
            None => {
                let buffer = Buffer::new(&self.active_topics, self.max_active_topics)
                    .ok_or(SubscribeError::TooManyActiveTopics)?;
                chan.insert((Sender::new(self.capacity), Arc::new(buffer)))
            }
        };
        let (rx, buffer) = (tx.subscribe(), buffer.clone());
        drop(chan);

        self.metrics.subscribers.inc();
        Ok(Subscriber {
            rx,
            _release: Release {
                chan: Arc::downgrade(&self.tx),
                _buffer: buffer,
            },
            metrics: self.metrics.clone(),
        })
    }

    /// Publishes the message to this topic
    pub fn publish(&self, message: M) -> Result<usize, PublishError> {
        // Send without holding the lock, since sending can drop messages.
        // The cloned channel keeps its buffer counted until it's dropped.
        let chan = lock(&self.tx).clone();
        let sent = chan.as_ref().and_then(|x| x.0.send(message).ok());
        sent.map_or_else(
            || {
                self.metrics.msgs_dropped.inc();
                Err(PublishError::NoSubscribers)
            },
            |v| {
                self.metrics.msgs_sent.inc();
                Ok(v)
            },
        )
    }
}

impl<M: Message> Drop for Topic<M> {
    fn drop(&mut self) {
        // Decrement topic count
        self.metrics.topics.dec();
    }
}

/// Broker that manages topics
#[derive(Debug, Clone)]
pub struct Broker<M: Message, T: TopicId> {
    opts: Opts,
    topics: Cache<T, Arc<Topic<M>>, RandomState>,
    active_topics: Arc<AtomicUsize>,
    metrics: Arc<Metrics>,
}

impl<M: Message, T: TopicId> Broker<M, T> {
    /// Create a new Broker
    pub fn new(opts: Opts, metrics: Metrics) -> Self {
        let metrics = Arc::new(metrics);

        let topics = CacheBuilder::new(opts.max_topics)
            .time_to_idle(opts.idle_timeout)
            .build_with_hasher(RandomState::new());

        Self {
            opts,
            topics,
            active_topics: Arc::new(AtomicUsize::new(0)),
            metrics,
        }
    }

    /// Fetches the given topic if it exists
    pub fn topic_get(&self, topic: &T) -> Option<Arc<Topic<M>>> {
        self.topics.get(topic)
    }

    /// Fetches or creates the given topic
    pub fn topic_get_or_create(&self, topic: &T) -> Arc<Topic<M>> {
        loop {
            // Fails only if it waited for a concurrent `subscribe()` that was refused
            if let Ok(v) = self.topic_get_or_try_create(topic, |_| Ok(())) {
                return v;
            }
        }
    }

    /// Fetches the given topic, or creates it if `init` succeeds on it.
    /// All topics must be created here: concurrent calls for the same topic wait
    /// for each other only when they use the same Moka method and error type.
    fn topic_get_or_try_create(
        &self,
        topic: &T,
        init: impl FnOnce(&Topic<M>) -> Result<(), SubscribeError>,
    ) -> Result<Arc<Topic<M>>, Arc<SubscribeError>> {
        self.topics.try_get_with_by_ref(topic, || {
            let topic = Topic::new(
                self.opts.buffer_size,
                self.metrics.clone(),
                self.opts.max_subscribers,
                self.active_topics.clone(),
                self.opts.max_active_topics,
            );
            init(&topic)?;
            Ok(Arc::new(topic))
        })
    }

    /// Tells if the given topic exists
    pub fn topic_exists(&self, topic: &T) -> bool {
        self.topics.contains_key(topic)
    }

    /// Removes the given topic.
    /// If there are subscribers - they will get a RecvError.
    pub fn topic_remove(&self, topic: &T) {
        self.topics.invalidate(topic);
        self.topics.run_pending_tasks();
    }

    /// Subscribes to the given topic, creating it if needed.
    /// If the subscription is refused, then the topic isn't created.
    pub fn subscribe(&self, topic: &T) -> Result<Subscriber<M>, SubscribeError> {
        // Create a topic only along with its first subscriber,
        // since adding a topic to the cache can evict another one
        let mut sub = None;
        let topic = self
            .topic_get_or_try_create(topic, |x| {
                sub = Some(x.subscribe()?);
                Ok(())
            })
            .map_err(Arc::unwrap_or_clone)?;

        sub.map_or_else(|| topic.subscribe(), Ok)
    }

    /// Shorthand for topic_get().publish(message)
    pub fn publish(&self, topic: &T, message: M) -> Result<usize, PublishError> {
        // Check if the topic exists
        let Some(topic) = self.topic_get(topic) else {
            self.metrics.msgs_dropped.inc();
            return Err(PublishError::TopicDoesNotExist);
        };

        topic.publish(message)
    }
}

/// Builder to build a Broker
pub struct BrokerBuilder<M, T> {
    opts: Opts,
    metrics: Metrics,
    _m: PhantomData<M>,
    _t: PhantomData<T>,
}

impl<M: Message, T: TopicId> Default for BrokerBuilder<M, T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<M: Message, T: TopicId> BrokerBuilder<M, T> {
    /// Create a new BrokerBuilder
    pub fn new() -> Self {
        Self {
            opts: Opts::default(),
            metrics: Metrics::new(&Registry::new()),
            _m: PhantomData,
            _t: PhantomData,
        }
    }

    /// Set the max number of topics supported. Default is 1 million.
    pub const fn with_max_topics(mut self, max_topics: u64) -> Self {
        self.opts.max_topics = max_topics;
        self
    }

    /// Set the idle timeout when an inactive topic is removed. Default it 10min.
    pub const fn with_idle_timeout(mut self, idle_timeout: Duration) -> Self {
        self.opts.idle_timeout = idle_timeout;
        self
    }

    /// Set per-topic buffer size. Default is 10k.
    pub const fn with_buffer_size(mut self, buffer_size: usize) -> Self {
        self.opts.buffer_size = buffer_size;
        self
    }

    /// Set per-topic max subscriber limit. Default is 10k.
    pub const fn with_max_subscribers(mut self, max_subscribers: usize) -> Self {
        self.opts.max_subscribers = max_subscribers;
        self
    }

    /// Set the max number of topics with subscribers. Default is 1k.
    pub const fn with_max_active_topics(mut self, max_active_topics: usize) -> Self {
        self.opts.max_active_topics = max_active_topics;
        self
    }

    /// Set Metrics to use
    pub fn with_metrics(mut self, metrics: Metrics) -> Self {
        self.metrics = metrics;
        self
    }

    /// Set Prometheus registry to use
    pub fn with_metric_registry(mut self, registry: &Registry) -> Self {
        self.metrics = Metrics::new(registry);
        self
    }

    /// Build the Broker
    pub fn build(self) -> Broker<M, T> {
        Broker::new(self.opts, self.metrics)
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[tokio::test]
    async fn test_pubsub() {
        let b: Broker<String, String> = BrokerBuilder::new()
            .with_buffer_size(3)
            .with_max_subscribers(1)
            .build();

        let topic1 = "foo".to_string();
        let topic2 = "dead".to_string();

        // No subscribers
        assert_eq!(
            b.publish(&topic1, "".into()),
            Err(PublishError::TopicDoesNotExist)
        );
        assert_eq!(
            b.publish(&topic2, "".into()),
            Err(PublishError::TopicDoesNotExist)
        );
        assert_eq!(b.metrics.topics.get(), 0);
        assert_eq!(b.metrics.msgs_dropped.get(), 2);

        // Subscribe
        let mut t1_sub = b.subscribe(&topic1).unwrap();
        let mut t2_sub = b.subscribe(&topic2).unwrap();
        assert!(b.topic_exists(&topic1));
        assert!(b.topic_exists(&topic2));
        assert_eq!(b.metrics.topics.get(), 2);

        // Make sure we hit the subscriber limit
        assert_eq!(
            b.subscribe(&topic1).unwrap_err(),
            SubscribeError::TooManySubscribers
        );
        assert_eq!(b.metrics.subscribers.get(), 2);

        // Publish up to a buffer size & receive
        assert_eq!(b.publish(&topic1, "bar1".into()), Ok(1));
        assert_eq!(b.publish(&topic2, "beef1".into()), Ok(1));
        assert_eq!(b.publish(&topic1, "bar2".into()), Ok(1));
        assert_eq!(b.publish(&topic2, "beef2".into()), Ok(1));
        assert_eq!(b.publish(&topic1, "bar3".into()), Ok(1));
        assert_eq!(b.publish(&topic2, "beef3".into()), Ok(1));
        assert_eq!(b.metrics.msgs_sent.get(), 6);

        assert_eq!(t1_sub.recv().await.unwrap(), "bar1");
        assert_eq!(t2_sub.recv().await.unwrap(), "beef1");
        assert_eq!(t1_sub.recv().await.unwrap(), "bar2");
        assert_eq!(t2_sub.recv().await.unwrap(), "beef2");
        assert_eq!(t1_sub.recv().await.unwrap(), "bar3");
        assert_eq!(t2_sub.recv().await.unwrap(), "beef3");

        // Publish more than a buffer size.
        // The oldest message is lost.
        assert_eq!(b.publish(&topic1, "bar1".into()), Ok(1));
        assert_eq!(b.publish(&topic2, "beef1".into()), Ok(1));
        assert_eq!(b.publish(&topic1, "bar2".into()), Ok(1));
        assert_eq!(b.publish(&topic2, "beef2".into()), Ok(1));
        assert_eq!(b.publish(&topic1, "bar3".into()), Ok(1));
        assert_eq!(b.publish(&topic2, "beef3".into()), Ok(1));
        assert_eq!(b.publish(&topic1, "bar4".into()), Ok(1));
        assert_eq!(b.publish(&topic2, "beef4".into()), Ok(1));
        assert_eq!(b.publish(&topic1, "bar5".into()), Ok(1));
        assert_eq!(b.publish(&topic2, "beef5".into()), Ok(1));

        assert!(matches!(
            t1_sub.recv().await.unwrap_err(),
            RecvError::Lagged(_)
        ));
        assert!(matches!(
            t2_sub.recv().await.unwrap_err(),
            RecvError::Lagged(_)
        ));
        assert_eq!(t1_sub.recv().await.unwrap(), "bar2");
        assert_eq!(t2_sub.recv().await.unwrap(), "beef2");
        assert_eq!(t1_sub.recv().await.unwrap(), "bar3");
        assert_eq!(t2_sub.recv().await.unwrap(), "beef3");
        assert_eq!(t1_sub.recv().await.unwrap(), "bar4");
        assert_eq!(t2_sub.recv().await.unwrap(), "beef4");
        assert_eq!(t1_sub.recv().await.unwrap(), "bar5");
        assert_eq!(t2_sub.recv().await.unwrap(), "beef5");

        // Drop subscribers
        drop(t1_sub);
        drop(t2_sub);
        assert_eq!(b.metrics.subscribers.get(), 0);
        assert_eq!(b.metrics.topics.get(), 2);

        // No subscribers
        assert_eq!(
            b.publish(&topic1, "".into()).unwrap_err(),
            PublishError::NoSubscribers
        );
        assert_eq!(
            b.publish(&topic2, "".into()).unwrap_err(),
            PublishError::NoSubscribers
        );

        // Try to subscribe again using topic API
        let t1 = b.topic_get_or_create(&topic1);
        let t2 = b.topic_get_or_create(&topic2);
        let mut t1_sub = t1.subscribe().unwrap();
        let mut t2_sub = t2.subscribe().unwrap();

        // Publish & read
        assert_eq!(t1.publish("foo".into()).unwrap(), 1);
        assert_eq!(t2.publish("bar".into()).unwrap(), 1);
        assert_eq!(t1_sub.recv().await.unwrap(), "foo");
        assert_eq!(t2_sub.recv().await.unwrap(), "bar");

        // Remove topics
        b.topic_remove(&topic1);
        b.topic_remove(&topic2);
        drop(t1);
        drop(t2);

        // Subscribers should error out
        assert_eq!(t1_sub.recv().await.unwrap_err(), RecvError::Closed);
        assert_eq!(t2_sub.recv().await.unwrap_err(), RecvError::Closed);
    }

    fn has_buffer(b: &Broker<String, String>, topic: &str) -> bool {
        lock(&b.topic_get(&topic.to_string()).unwrap().tx).is_some()
    }

    #[test]
    fn test_pubsub_buffer_freed() {
        let b: Broker<String, String> = BrokerBuilder::new().with_max_subscribers(2).build();

        // Topics that lost their subscribers don't keep their buffers
        for i in 0..1000 {
            drop(b.subscribe(&i.to_string()).unwrap());
            assert!(!has_buffer(&b, &i.to_string()));
        }

        // The buffer is kept while there are subscribers
        let sub1 = b.subscribe(&"foo".into()).unwrap();
        let sub2 = b.subscribe(&"foo".into()).unwrap();
        drop(sub1);
        assert!(has_buffer(&b, "foo"));
        drop(sub2);
        assert!(!has_buffer(&b, "foo"));

        // Rejected subscribers don't create a topic
        let b: Broker<String, String> = BrokerBuilder::new().with_max_subscribers(0).build();
        assert_eq!(
            b.subscribe(&"foo".into()).unwrap_err(),
            SubscribeError::TooManySubscribers
        );
        assert!(!b.topic_exists(&"foo".into()));
    }

    #[test]
    fn test_pubsub_max_active_topics() {
        let b: Broker<String, String> = BrokerBuilder::new().with_max_active_topics(2).build();

        // Active topics can still get subscribers, others can't
        let sub_a = b.subscribe(&"a".into()).unwrap();
        let sub_b1 = b.subscribe(&"b".into()).unwrap();
        let sub_b2 = b.subscribe(&"b".into()).unwrap();
        assert_eq!(
            b.subscribe(&"c".into()).unwrap_err(),
            SubscribeError::TooManyActiveTopics
        );
        assert!(!b.topic_exists(&"c".into()));

        // A topic that lost its subscribers is no longer active
        drop(sub_a);
        let _sub_c = b.subscribe(&"c".into()).unwrap();

        // A removed topic's buffer counts until its subscribers are gone
        b.topic_remove(&"b".into());
        assert_eq!(
            b.subscribe(&"d".into()).unwrap_err(),
            SubscribeError::TooManyActiveTopics
        );
        assert!(!b.topic_exists(&"d".into()));
        drop(sub_b1);
        drop(sub_b2);
        let _sub_d = b.subscribe(&"d".into()).unwrap();
    }

    #[test]
    fn test_pubsub_max_active_topics_concurrent() {
        let b: Broker<String, String> = BrokerBuilder::new()
            .with_buffer_size(1)
            .with_max_active_topics(1)
            .build();

        // Subscribes to all given topics at once
        let subscribe = |topics: &[String]| -> Vec<_> {
            let barrier = std::sync::Barrier::new(topics.len());
            std::thread::scope(|s| {
                let threads = topics
                    .iter()
                    .map(|x| {
                        s.spawn(|| {
                            barrier.wait();
                            b.subscribe(x)
                        })
                    })
                    .collect::<Vec<_>>();
                threads.into_iter().map(|x| x.join().unwrap()).collect()
            })
        };

        for i in 0..500 {
            // The same new topic takes a single slot, so nobody is refused
            let subs = subscribe(&vec![format!("same{i}"); 4]);
            assert!(subs.iter().all(Result::is_ok));
            drop(subs);

            // Only one of different new topics gets the slot, others aren't created
            let topics = (0..4).map(|x| format!("diff{i}-{x}")).collect::<Vec<_>>();
            let subs = subscribe(&topics);
            assert_eq!(subs.iter().filter(|x| x.is_ok()).count(), 1);
            for (topic, sub) in topics.iter().zip(&subs) {
                assert_eq!(b.topic_exists(topic), sub.is_ok());
            }
        }
    }
}
