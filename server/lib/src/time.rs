use std::time::{Duration, SystemTime};

pub fn duration_from_epoch_now() -> Duration {
    #[allow(clippy::expect_used)]
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .expect("invalid duration from epoch now");
    #[cfg(test)]
    let now = now + test_clock::skipped();
    now
}

/// Wait this long by the clock of [`duration_from_epoch_now`].
///
/// Use this for a delay that the protocol needs. Timeouts for I/O should use tokio's timers.
pub async fn sleep(duration: Duration) {
    #[cfg(test)]
    if test_clock::skip(duration).await {
        return;
    }
    tokio::time::sleep(duration).await;
}

/// Wait until [`duration_from_epoch_now`] reaches this time.
///
/// Use this for a schedule. Unlike [`sleep`], waiting here never moves the clock of a test.
pub async fn sleep_until(time: Duration) {
    #[cfg(test)]
    if test_clock::reach(time).await {
        return;
    }
    tokio::time::sleep(time.saturating_sub(duration_from_epoch_now())).await;
}

/// A clock for this crate's own tests that can skip time. No other build contains it, so nothing
/// can shorten a delay elsewhere.
///
/// It runs at the normal speed, and also skips every [`sleep`]. Everything that reads
/// [`duration_from_epoch_now`] sees the time that was skipped, as if all of it had really passed.
/// Only timeouts for I/O don't, because they use tokio's own timers.
///
/// It belongs to one thread. Each test has its own, with a runtime that only uses that thread.
#[cfg(test)]
pub(crate) mod test_clock {
    use super::{duration_from_epoch_now, Duration};
    use std::{cell::RefCell, sync::Arc};
    use tokio::sync::watch;

    #[derive(Default)]
    struct State {
        skipped: Duration,
        holds: usize,
        /// The last delay that a hold stopped.
        held: Option<Duration>,
    }

    thread_local! {
        static CLOCK: RefCell<Option<Arc<watch::Sender<State>>>> = const { RefCell::new(None) };
    }

    fn current() -> Option<Arc<watch::Sender<State>>> {
        CLOCK.with_borrow(Clone::clone)
    }

    pub(super) fn skipped() -> Duration {
        current().map_or(Duration::ZERO, |clock| clock.borrow().skipped)
    }

    fn advance_to(clock: &watch::Sender<State>, time: Duration) {
        let remaining = time.saturating_sub(duration_from_epoch_now());
        clock.send_modify(|state| state.skipped += remaining);
    }

    /// Returns false if this test uses real time.
    pub(super) async fn skip(duration: Duration) -> bool {
        let Some(clock) = current() else {
            return false;
        };
        let until = duration_from_epoch_now() + duration;
        // Other tasks can also run during a real delay, and start one at the same time.
        tokio::task::yield_now().await;
        if clock.borrow().holds > 0 {
            clock.send_modify(|state| state.held = Some(duration));
        }
        let _ = clock.subscribe().wait_for(|state| state.holds == 0).await;
        // One of them can have skipped some of this time already.
        advance_to(&clock, until);
        true
    }

    /// Returns false if this test uses real time.
    pub(super) async fn reach(time: Duration) -> bool {
        let Some(clock) = current() else {
            return false;
        };
        let mut changes = clock.subscribe();
        loop {
            let remaining = time.saturating_sub(duration_from_epoch_now());
            if remaining.is_zero() {
                return true;
            }
            tokio::select! {
                _ = changes.changed() => {}
                () = tokio::time::sleep(remaining) => {}
            }
        }
    }

    /// Without one of these a test uses real time.
    pub(crate) struct TestClock(Arc<watch::Sender<State>>);

    impl TestClock {
        pub(crate) fn start() -> Self {
            let clock = Arc::new(watch::Sender::default());
            let previous = CLOCK.replace(Some(clock.clone()));
            assert!(previous.is_none(), "This test already has a clock");
            TestClock(clock)
        }

        pub(crate) fn advance(&self, duration: Duration) {
            advance_to(&self.0, duration_from_epoch_now() + duration);
        }

        /// Don't let any [`sleep`](super::sleep) finish before the result is dropped. A test can
        /// then change something during a delay, however fast or slow everything else is.
        #[must_use]
        pub(crate) fn hold(&self) -> Hold {
            self.0.send_modify(|state| {
                state.holds += 1;
                state.held = None;
            });
            Hold(self.0.clone())
        }
    }

    impl Drop for TestClock {
        fn drop(&mut self) {
            CLOCK.set(None);
        }
    }

    pub(crate) struct Hold(Arc<watch::Sender<State>>);

    impl Hold {
        /// Wait until something is in a [`sleep`](super::sleep), and return how long that is.
        pub(crate) async fn delay(&self) -> Duration {
            let mut changes = self.0.subscribe();
            let state = changes
                .wait_for(|state| state.held.is_some())
                .await
                .unwrap();
            state.held.unwrap()
        }
    }

    impl Drop for Hold {
        fn drop(&mut self) {
            self.0.send_modify(|state| state.holds -= 1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{duration_from_epoch_now, sleep, sleep_until, test_clock::TestClock, Duration};
    use futures::FutureExt;
    use std::time::Instant;

    const HOUR: Duration = Duration::from_secs(3600);

    /// This is all that a release has.
    #[tokio::test]
    async fn delays_are_real_without_a_test_clock() {
        let delay = Duration::from_millis(50);
        let started = Instant::now();
        sleep(delay).await;
        assert!(started.elapsed() >= delay);

        let started = Instant::now();
        sleep_until(duration_from_epoch_now() + delay).await;
        // The other clock can be adjusted meanwhile, so leave some room.
        assert!(started.elapsed() >= delay / 2);
    }

    #[tokio::test]
    async fn test_clock_skips_whole_delays() {
        let started = Instant::now();
        let clock = TestClock::start();
        let before = duration_from_epoch_now();

        // Delays at the same time overlap.
        tokio::join!(sleep(HOUR), sleep(HOUR));
        let passed = duration_from_epoch_now() - before;
        assert!(passed >= HOUR && passed < HOUR * 2);

        // A schedule waits for time that passes elsewhere.
        let mut scheduled = Box::pin(sleep_until(duration_from_epoch_now() + HOUR));
        assert!(scheduled.as_mut().now_or_never().is_none());
        clock.advance(HOUR / 2);
        assert!(scheduled.as_mut().now_or_never().is_none());
        sleep(HOUR / 2).await;
        scheduled.await;

        // Nothing is skipped during a hold.
        let hold = clock.hold();
        let mut held = Box::pin(sleep(HOUR));
        let before = duration_from_epoch_now();
        assert!(hold.delay().now_or_never().is_none());
        assert!(futures::poll!(&mut held).is_pending());
        assert!(futures::poll!(&mut held).is_pending());
        assert_eq!(hold.delay().await, HOUR);
        assert!(duration_from_epoch_now() - before < HOUR);
        drop(hold);
        held.await;
        assert!(duration_from_epoch_now() - before >= HOUR);

        drop(clock);
        assert!(duration_from_epoch_now() < before);
        assert!(started.elapsed() < HOUR);
    }
}
