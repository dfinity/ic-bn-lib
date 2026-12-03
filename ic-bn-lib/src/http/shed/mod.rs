pub mod ewma;
pub mod little;
pub mod sharded;
pub mod system;

use anyhow::{Context, anyhow};
use async_trait::async_trait;
use clap::Args;
use std::{fmt::Debug, future::Future, pin::Pin, str::FromStr, time::Duration};

use crate::{http::Error, parse_duration};

/// Boxed future, akin to futures::BoxFuture, but w/o lifetimes
pub(crate) type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send>>;

/// Trait to get system information
#[async_trait]
pub trait GetsSystemInfo: Send + Sync + Clone + 'static {
    async fn cpu_usage(&self) -> Result<f64, Error>;
    fn memory_usage(&self) -> Result<f64, Error>;
    fn load_avg(&self) -> Result<(f64, f64, f64), Error>;
}

/// Trait to extract the shedding key from the given request
pub trait TypeExtractor: Clone + Debug + Send + Sync + 'static {
    /// The type of the request.
    type Type: Clone + Debug + Send + Sync + Ord + 'static;
    type Request: Send;

    /// Extraction method, should return None response when the extraction failed
    fn extract(&self, req: &Self::Request) -> Option<Self::Type>;
}

/// Reason for shedding
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ShedReason {
    CPU,
    Memory,
    LoadAvg,
    Latency,
}

/// Either an error from the wrapped service or message that the request was shed
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ShedResponse<T> {
    /// A response from the inner service.
    Inner(T),
    /// The request was shed due to overload.
    Overload(ShedReason),
}

/// Options for system load shedder
#[derive(Debug, Clone, Copy)]
pub struct SystemOptions {
    pub cpu: Option<f64>,
    pub memory: Option<f64>,
    pub loadavg_1: Option<f64>,
    pub loadavg_5: Option<f64>,
    pub loadavg_15: Option<f64>,
}

/// Request type and latency pair
#[derive(Debug, Clone, Eq, PartialEq, Hash)]
pub struct TypeLatency<T>(pub T, pub Duration);

/// Generic parser for TypeLatency in "foo:<duration>" format.
/// Supports anything that implements FromStr.
impl<T: FromStr> FromStr for TypeLatency<T>
where
    T::Err: std::error::Error + Send + Sync + Sized + 'static,
{
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (rtype, lat) = s
            .split_once(":")
            .ok_or_else(|| anyhow!("incorrect format"))?;

        let rtype = T::from_str(rtype).context("unknown request type")?;
        let lat = parse_duration(lat).context("unable to parse latency")?;

        Ok(Self(rtype, lat))
    }
}

/// Options for sharded load shedder
#[derive(Debug, Clone)]
pub struct ShardedOptions<T: TypeExtractor> {
    pub extractor: T,
    pub ewma_alpha: f64,
    pub passthrough_count: u64,
    pub latencies: Vec<TypeLatency<T::Type>>,
}

/// System load shedder CLI
#[derive(Args, Clone, Debug, PartialEq)]
pub struct ShedSystemCli {
    /// EWMA alpha coefficient in [0.0, 1.0] range.
    /// It represents the weight of the more recent measurements relative to the older ones.
    #[clap(env, long, default_value = "0.8")]
    pub shed_system_ewma: f64,

    /// CPU load where to start shedding, range [0.0, 1.0]
    #[clap(env, long)]
    pub shed_system_cpu: Option<f64>,

    /// Memory usage where to start shedding, range [0.0, 1.0]
    #[clap(env, long)]
    pub shed_system_memory: Option<f64>,

    /// 1-minute load average where to start shedding, range [0.0, inf)
    #[clap(env, long)]
    pub shed_system_load_avg_1: Option<f64>,

    /// 5-minute load average where to start shedding, range [0.0, inf)
    #[clap(env, long)]
    pub shed_system_load_avg_5: Option<f64>,

    /// 15-minute load average where to start shedding, range [0.0, inf)
    #[clap(env, long)]
    pub shed_system_load_avg_15: Option<f64>,
}

impl From<ShedSystemCli> for SystemOptions {
    fn from(v: ShedSystemCli) -> Self {
        Self {
            cpu: v.shed_system_cpu,
            memory: v.shed_system_memory,
            loadavg_1: v.shed_system_load_avg_1,
            loadavg_5: v.shed_system_load_avg_5,
            loadavg_15: v.shed_system_load_avg_15,
        }
    }
}

/// Sharded load shedder CLI
#[derive(Args, Clone, Debug, PartialEq)]
pub struct ShedShardedCli<T: FromStr + Clone + Send + Sync + 'static>
where
    T::Err: std::error::Error + Send + Sync + 'static,
{
    /// EWMA alpha coefficient in [0.0, 1.0] range.
    /// It represents the weight of the more recent measurements relative to the older ones.
    #[clap(env, long, default_value = "0.8")]
    pub shed_sharded_ewma: f64,

    /// Number of initial requests to allow through without shedding.
    /// This allows for a gradual load buildup avoiding false positives.
    #[clap(env, long, default_value = "1000")]
    pub shed_sharded_passthrough: u64,

    /// Request types and their target latency, colon separated e.g. "query:100ms".
    /// This specifies target latency for Little's load-shedding algorithm for a given request type.
    /// Can be specified several times.
    /// A queued request waits for at most the target latency, and a running request
    /// counts against the concurrency limit for at most 4x the target latency.
    /// Important: if the request type is not specified in the list then it's not shedded at all.
    #[clap(env, long, value_delimiter = ',')]
    pub shed_sharded_latency: Vec<TypeLatency<T>>,
}

#[cfg(test)]
mod test {
    use std::time::Duration;

    use clap::Parser;

    use crate::RequestType;

    use super::*;

    #[test]
    fn test_type_latency() {
        assert!(TypeLatency::<RequestType>::from_str("foo").is_err());
        assert!(TypeLatency::<RequestType>::from_str(":").is_err());
        assert!(TypeLatency::<RequestType>::from_str("foo:100ms").is_err());
        assert!(TypeLatency::<RequestType>::from_str("query_v2:").is_err());
        assert!(TypeLatency::<RequestType>::from_str("query_v2:1gigasecond").is_err());

        assert_eq!(
            TypeLatency::<RequestType>::from_str("query_v2:100ms").unwrap(),
            TypeLatency::<RequestType>(RequestType::QueryV2, Duration::from_millis(100))
        );

        assert_eq!(
            TypeLatency::<RequestType>::from_str("call_v3:1s").unwrap(),
            TypeLatency::<RequestType>(RequestType::CallV3, Duration::from_millis(1000))
        );

        // A latency that carries into u64::MAX seconds used to panic in humantime 2.4.0
        assert!(
            TypeLatency::<RequestType>::from_str(&format!("query_v2:{}s1000ms", u64::MAX)).is_err()
        );
    }

    #[derive(clap::Parser)]
    struct Cli {
        #[command(flatten)]
        sharded: ShedShardedCli<RequestType>,
        #[command(flatten)]
        system: ShedSystemCli,
    }

    #[test]
    fn test_cli() {
        let args: Vec<&str> = vec![];
        Cli::parse_from(args);
    }
}
