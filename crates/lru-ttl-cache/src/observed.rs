use std::{fmt, time::Instant};

/// A value and the earliest instant when this process began reading its inputs.
///
/// Capture the instant before starting the authoritative read. Insertion,
/// publication and cloning do not make old data newer. For derived values use
/// the oldest input stamp, or `undated` if any input's provenance is unknown.
#[derive(Clone)]
pub struct Observed<T> {
    value: T,
    started_at: Option<Instant>,
}

impl<T> Observed<T> {
    #[must_use]
    pub fn from_read(value: T, started_at: Instant) -> Self {
        Self {
            value,
            started_at: Some(started_at),
        }
    }

    /// Suitable for ordinary TTL reads, never for satisfying a minimum.
    #[must_use]
    pub fn undated(value: T) -> Self {
        Self {
            value,
            started_at: None,
        }
    }

    #[must_use]
    pub fn value(&self) -> &T {
        &self.value
    }

    pub fn into_value(self) -> T {
        self.value
    }

    #[must_use]
    pub fn started_at(&self) -> Option<Instant> {
        self.started_at
    }

    pub(super) fn meets(&self, minimum: Instant) -> bool {
        self.started_at.is_some_and(|start| start >= minimum)
    }
}

/// Admission failures belong to the requesting leader. Source failures can be
/// shared. An unconfirmed read has no proof that the requested cutoff was met.
pub enum SinceError<E> {
    Source(E),
    RefreshDenied(E),
    Unconfirmed,
}

impl<E> fmt::Display for SinceError<E> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Source(_) => "cache source unavailable",
            Self::RefreshDenied(_) => "cache refresh denied",
            Self::Unconfirmed => "cache freshness unconfirmed",
        })
    }
}

impl<E> fmt::Debug for SinceError<E> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, formatter)
    }
}

impl<E> std::error::Error for SinceError<E> {}
