//! Every deadline the runtime sleeps to. C adds a length to `now_ms`, the clock
//! cut to a millisecond, and polls for what is left: what it waits for ends at a
//! millisecond of its clock, up to 1 ms short of the length and never longer.
//! tokio rounds a deadline up to the next of its milliseconds, so a deadline is
//! armed at the last point of a grid of milliseconds at or before it, which is
//! the one `now_ms` + length names.
//!
//! One grid is shared by all: each thread's runtime is built on one of its
//! points ([`on_the_grid`]), and every clock which counts whole milliseconds
//! starts on one ([`on_grid`]). A wait which such a clock works out then rings
//! when that clock says it is over.
//!
//! The deadlines themselves stay what they are, so that sums, differences and
//! what `show sess` and logs print of them are unchanged. A deadline which is
//! compared with the time, after a wait for it or in place of one, is asked
//! with [`is_over`]: compared with `Instant::now()` it would not be over yet
//! when its own timer has rung, and a loop would spin until it is.
//!
//! Nothing but this file takes a timer from `tokio::time`; a test sees to it.
//! C: `tick_add`, `tick_is_expired`, `compute_poll_timeout`

use std::future::{Future, IntoFuture};
use std::pin::Pin;
use std::sync::LazyLock;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::time::{Instant, Timeout};

/// Where the grid of milliseconds begins.
static GRID: LazyLock<std::time::Instant> = LazyLock::new(std::time::Instant::now);

/// The last point of the grid at or before `at`: where a clock of whole
/// milliseconds starts.
pub(crate) fn on_grid(at: std::time::Instant) -> std::time::Instant {
    let since = at.saturating_duration_since(*GRID);
    *GRID + Duration::from_millis(u64::try_from(since.as_millis()).unwrap_or(u64::MAX))
}

/// Has `build` make a runtime whose milliseconds, which it counts from the
/// moment it is made, are those of the grid. It waits for the next point, a
/// millisecond at most, and tries again if the machine took the thread away
/// while the runtime was made.
pub(crate) fn on_the_grid<R>(mut build: impl FnMut() -> R) -> R {
    /// How far after a point of the grid a runtime may begin.
    const NEAR: Duration = Duration::from_micros(50);
    /// How much later than asked a sleeping thread may wake.
    const LATE: Duration = Duration::from_micros(100);
    let mut tries = 0;
    loop {
        let began = std::time::Instant::now();
        let point = on_grid(began) + Duration::from_millis(1);
        // Asleep for most of the way: the threads all start at once, and what
        // they spin they take from whoever answers the first connections.
        if let Some(wait) = (point - began).checked_sub(LATE) {
            std::thread::sleep(wait);
        }
        while std::time::Instant::now() < point {
            std::hint::spin_loop();
        }
        let built = build();
        tries += 1;
        if point.elapsed() <= NEAR || tries == 20 {
            return built;
        }
    }
}

/// When the timer of `deadline` is set to ring.
fn armed(deadline: Instant) -> Instant {
    on_grid(deadline.into_std()).into()
}

/// Whether `deadline` has come (`tick_is_expired`): the millisecond of the grid
/// which it falls into has begun.
pub(crate) fn is_over(deadline: Instant) -> bool {
    Instant::now() >= armed(deadline)
}

pin_project_lite::pin_project! {
    /// `tokio::time::Sleep` with the deadline it was asked for.
    #[derive(Debug)]
    pub(crate) struct Sleep {
        #[pin]
        inner: tokio::time::Sleep,
    }
}

impl Sleep {
    /// Whether it is set to ring later than a timer of `deadline` would.
    pub(crate) fn rings_after(&self, deadline: Instant) -> bool {
        self.inner.deadline() > armed(deadline)
    }

    /// Whether it is set to ring sooner than a timer of `deadline` would.
    pub(crate) fn rings_before(&self, deadline: Instant) -> bool {
        self.inner.deadline() < armed(deadline)
    }

    pub(crate) fn is_elapsed(&self) -> bool {
        self.inner.is_elapsed()
    }

    pub(crate) fn reset(self: Pin<&mut Self>, deadline: Instant) {
        self.project().inner.reset(armed(deadline));
    }
}

impl Future for Sleep {
    type Output = ();

    fn poll(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<()> {
        self.project().inner.poll(context)
    }
}

pub(crate) fn sleep_until(deadline: Instant) -> Sleep {
    Sleep {
        inner: tokio::time::sleep_until(armed(deadline)),
    }
}

pub(crate) fn sleep(length: Duration) -> Sleep {
    match Instant::now().checked_add(length) {
        Some(deadline) => sleep_until(deadline),
        // Further off than the clock can say: tokio's "never".
        None => Sleep {
            inner: tokio::time::sleep(length),
        },
    }
}

pub(crate) fn timeout_at<F: IntoFuture>(deadline: Instant, future: F) -> Timeout<F::IntoFuture> {
    tokio::time::timeout_at(armed(deadline), future)
}

pub(crate) fn timeout<F: IntoFuture>(length: Duration, future: F) -> Timeout<F::IntoFuture> {
    match Instant::now().checked_add(length) {
        Some(deadline) => timeout_at(deadline, future),
        None => tokio::time::timeout(length, future),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(test: impl Future<Output = ()>) {
        on_the_grid(|| {
            tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .build()
                .expect("a runtime")
        })
        .block_on(test);
    }

    #[test]
    fn a_timer_rings_at_its_millisecond_and_is_then_over() {
        run(async {
            for length in [1u64, 2, 5] {
                for _ in 0..20 {
                    let began = Instant::now();
                    let deadline = began + Duration::from_millis(length);
                    sleep_until(deadline).await;
                    let took = began.elapsed();
                    // Never sooner than C's, which cuts `now` to its millisecond.
                    assert!(took + Duration::from_millis(1) >= Duration::from_millis(length));
                    assert!(is_over(deadline), "{took:?}");
                    std::thread::sleep(Duration::from_micros(130));
                }
            }
        });
    }

    #[test]
    fn a_timer_is_not_a_millisecond_late() {
        run(async {
            // The shortest of many: a busy machine only adds.
            let mut shortest = Duration::MAX;
            for _ in 0..40 {
                let began = Instant::now();
                sleep(Duration::from_millis(3)).await;
                shortest = shortest.min(began.elapsed());
                std::thread::sleep(Duration::from_micros(170));
            }
            assert!(shortest < Duration::from_micros(3300), "{shortest:?}");
        });
    }

    #[test]
    fn a_clock_on_the_grid_agrees_with_the_timer() {
        run(async {
            let epoch = on_grid(std::time::Instant::now());
            let ms = || epoch.elapsed().as_millis();
            for turn in 0..40 {
                let due = ms() + 2;
                let deadline = Instant::now() + Duration::from_micros(1100 + turn * 41);
                let other = Instant::now() + Duration::from_millis(2);
                sleep(Duration::from_millis(2)).await;
                assert!(ms() >= due, "{turn}");
                // Over when its timer has rung, and not before.
                sleep_until(deadline).await;
                assert!(is_over(deadline) && is_over(other));
                std::thread::sleep(Duration::from_micros(170));
            }
        });
    }

    #[test]
    fn a_deadline_stands_for_its_millisecond() {
        run(async {
            let point = Instant::from(on_grid(std::time::Instant::now())) + Duration::from_secs(5);
            let deadline = point + Duration::from_micros(700);
            let mut timer = std::pin::pin!(sleep_until(deadline));
            assert!(!timer.rings_after(point) && !timer.rings_before(point));
            assert!(timer.rings_before(deadline + Duration::from_millis(1)));
            timer.as_mut().reset(deadline + Duration::from_millis(1));
            assert!(timer.rings_after(deadline));
            assert!(!is_over(deadline));
        });
    }

    #[test]
    fn what_is_over_already_waits_for_nothing() {
        run(async {
            let past = Instant::now() - Duration::from_millis(1);
            assert!(is_over(past));
            sleep_until(past).await;
            assert!(timeout_at(past, std::future::ready(1)).await.is_ok());
            assert!(timeout(Duration::MAX, std::future::ready(1)).await.is_ok());
        });
    }

    /// The other files of the crates which have timers. Those in `LEFT` are still
    /// to be moved here.
    #[test]
    fn no_file_takes_a_timer_from_tokio() {
        const LEFT: &[&str] = &["lua/", "peers/", "server/tls.rs"];
        let mut left = vec![std::path::PathBuf::from(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/src"
        ))];
        let mut found = Vec::new();
        while let Some(path) = left.pop() {
            if path.is_dir() {
                left.extend(
                    std::fs::read_dir(&path)
                        .expect("a directory")
                        .flatten()
                        .map(|e| e.path()),
                );
                continue;
            }
            let name = path.to_string_lossy();
            if !name.ends_with(".rs") || name.ends_with("runtime/timer.rs") {
                continue;
            }
            if LEFT.iter().any(|l| name.contains(&format!("/src/{l}"))) {
                continue;
            }
            let text = std::fs::read_to_string(&path).expect("a source file");
            found.extend(
                taken(&text)
                    .into_iter()
                    .map(|what| format!("{name}: {what}")),
            );
        }
        assert!(
            found.is_empty(),
            "take these from runtime::timer: {found:#?}"
        );
    }

    /// What `text` names of `tokio::time` besides the types which arm nothing.
    fn taken(text: &str) -> Vec<String> {
        let code: String = text
            .lines()
            .filter(|line| !line.trim_start().starts_with("//"))
            .flat_map(|line| [line, "\n"])
            .collect();
        let harmless = |name: &str| matches!(name.trim(), "" | "Instant" | "Duration" | "error");
        let mut found = Vec::new();
        for after in code.split("tokio::time::").skip(1) {
            let names = match after.strip_prefix('{') {
                Some(list) => list.split('}').next().unwrap_or(list),
                None => after
                    .split(|c: char| !c.is_alphanumeric() && c != '_')
                    .next()
                    .unwrap_or(after),
            };
            found.extend(names.split(',').filter(|n| !harmless(n)).map(str::to_owned));
        }
        // `use tokio::{time, ..}` would hide the path.
        if code.contains("use tokio::time;") {
            found.push("use tokio::time".to_owned());
        }
        found
    }
}
