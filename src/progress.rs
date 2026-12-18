use crate::security::format_bytes;
use std::cell::Cell;
use std::io::{self, IsTerminal, Read, Write};
use std::time::{Duration, Instant};

pub const PROGRESS_THRESHOLD: u64 = 10 * 1024 * 1024;
const BAR_WIDTH: usize = 24;
const DRAW_INTERVAL: Duration = Duration::from_millis(100);

pub fn should_show(total: u64, no_progress: bool, stderr_is_tty: bool) -> bool {
    !no_progress && stderr_is_tty && total >= PROGRESS_THRESHOLD
}

pub fn format_eta(seconds: f64) -> String {
    if !seconds.is_finite() || seconds < 0.0 {
        return "--".to_string();
    }
    let total = seconds.ceil() as u64;
    if total < 60 {
        format!("{}s", total)
    } else if total < 3600 {
        format!("{}m{:02}s", total / 60, total % 60)
    } else {
        format!("{}h{:02}m", total / 3600, (total % 3600) / 60)
    }
}

pub fn render_line(label: &str, done: u64, total: u64, elapsed_secs: f64) -> String {
    let speed = if elapsed_secs > 0.05 {
        done as f64 / elapsed_secs
    } else {
        0.0
    };
    let speed_str = format!("{}/s", format_bytes(speed as u64));
    if total == 0 {
        return format!(
            "{} {}  {}",
            label,
            format_bytes(done),
            speed_str
        );
    }
    let ratio = (done as f64 / total as f64).clamp(0.0, 1.0);
    let filled = (ratio * BAR_WIDTH as f64).round() as usize;
    let bar: String = "█".repeat(filled) + &"░".repeat(BAR_WIDTH - filled);
    let eta = if done >= total {
        "0s".to_string()
    } else if speed > 0.0 {
        format_eta((total - done) as f64 / speed)
    } else {
        "--".to_string()
    };
    format!(
        "{} [{}] {:3.0}%  {} / {}  {}  ETA {}",
        label,
        bar,
        ratio * 100.0,
        format_bytes(done),
        format_bytes(total),
        speed_str,
        eta
    )
}

pub struct Progress {
    label: &'static str,
    total: u64,
    done: Cell<u64>,
    enabled: bool,
    start: Instant,
    last_draw: Cell<Option<Instant>>,
    drawn: Cell<bool>,
}

impl Progress {
    pub fn new(label: &'static str, total: u64, no_progress: bool) -> Self {
        Self {
            label,
            total,
            done: Cell::new(0),
            enabled: should_show(total, no_progress, io::stderr().is_terminal()),
            start: Instant::now(),
            last_draw: Cell::new(None),
            drawn: Cell::new(false),
        }
    }

    pub fn unknown_total(label: &'static str, approx_size: u64, no_progress: bool) -> Self {
        Self {
            label,
            total: 0,
            done: Cell::new(0),
            enabled: should_show(approx_size, no_progress, io::stderr().is_terminal()),
            start: Instant::now(),
            last_draw: Cell::new(None),
            drawn: Cell::new(false),
        }
    }

    pub fn add(&self, bytes: u64) {
        if !self.enabled || bytes == 0 {
            return;
        }
        let done = self.done.get().saturating_add(bytes);
        self.done.set(done);
        let now = Instant::now();
        let due = match self.last_draw.get() {
            None => true,
            Some(last) => now.duration_since(last) >= DRAW_INTERVAL,
        };
        if due || (self.total > 0 && done >= self.total) {
            self.last_draw.set(Some(now));
            self.draw();
        }
    }

    fn draw(&self) {
        let line = render_line(
            self.label,
            self.done.get(),
            self.total,
            self.start.elapsed().as_secs_f64(),
        );
        let mut err = io::stderr().lock();
        let _ = write!(err, "\r\x1b[2K{}", line);
        let _ = err.flush();
        self.drawn.set(true);
    }

    pub fn finish(&self) {
        if self.drawn.get() {
            let mut err = io::stderr().lock();
            let _ = write!(err, "\r\x1b[2K");
            let _ = err.flush();
            self.drawn.set(false);
        }
    }
}

impl Drop for Progress {
    fn drop(&mut self) {
        self.finish();
    }
}

pub struct ProgressReader<'a, R> {
    inner: R,
    progress: &'a Progress,
}

impl<'a, R> ProgressReader<'a, R> {
    pub fn new(inner: R, progress: &'a Progress) -> Self {
        Self { inner, progress }
    }
}

impl<R: Read> Read for ProgressReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.progress.add(n as u64);
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn threshold_and_tty_gate_the_bar() {
        assert!(should_show(PROGRESS_THRESHOLD, false, true));
        assert!(!should_show(PROGRESS_THRESHOLD - 1, false, true));
        assert!(!should_show(PROGRESS_THRESHOLD * 10, false, false));
        assert!(!should_show(PROGRESS_THRESHOLD * 10, true, true));
    }

    #[test]
    fn eta_formats_seconds_minutes_hours() {
        assert_eq!(format_eta(0.0), "0s");
        assert_eq!(format_eta(42.1), "43s");
        assert_eq!(format_eta(125.0), "2m05s");
        assert_eq!(format_eta(3725.0), "1h02m");
        assert_eq!(format_eta(f64::INFINITY), "--");
    }

    #[test]
    fn line_shows_percent_bytes_speed_and_eta() {
        let line = render_line(
            "Extracting",
            100 * 1024 * 1024,
            200 * 1024 * 1024,
            2.0,
        );
        assert!(line.contains("50%"), "{}", line);
        assert!(line.contains("100.00 MB / 200.00 MB"), "{}", line);
        assert!(line.contains("50.00 MB/s"), "{}", line);
        assert!(line.contains("ETA 2s"), "{}", line);
    }

    #[test]
    fn line_caps_at_one_hundred_percent() {
        let line = render_line("Building", 300, 200, 1.0);
        assert!(line.contains("100%"), "{}", line);
        assert!(line.contains("ETA 0s"), "{}", line);
    }

    #[test]
    fn unknown_total_line_has_no_percent() {
        let line = render_line("Extracting", 50 * 1024 * 1024, 0, 1.0);
        assert!(!line.contains('%'), "{}", line);
        assert!(line.contains("50.00 MB"), "{}", line);
    }
}
