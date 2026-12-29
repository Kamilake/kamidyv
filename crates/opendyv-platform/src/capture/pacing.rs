use std::time::{Duration, Instant};

const TILE: usize = 16;
const SECOND: Duration = Duration::from_secs(1);
const REFRESH: Duration = Duration::from_secs(5);
const QUIET: Duration = Duration::from_millis(1500);

#[derive(Default, Clone)]
struct Tile {
    last: Option<Instant>,
    changes: u8,
    consecutive: u8,
    settled: bool,
    moving: [u16; TILE],
}

impl Tile {
    fn observe(&mut self, now: Instant, changed: bool, novel: bool, sent: Option<Instant>) -> bool {
        let idle = self.last.map_or(Duration::MAX, |at| now.duration_since(at));
        if changed {
            self.changes = self.changes.saturating_add(1);
            self.consecutive = if idle < Duration::from_millis(400) { self.consecutive.saturating_add(1) } else { 1 };
            self.settled = false;
            self.last = Some(now);
            return novel || self.changes <= 2;
        }
        if self.changes >= 3 && !self.settled && idle >= if self.consecutive >= 3 { SECOND } else { QUIET } {
            self.settled = true;
            return sent < self.last;
        }
        false
    }
}

#[derive(Default)]
pub(super) struct Pacing {
    previous: Vec<u8>,
    width: usize,
    tiles: Vec<Tile>,
    last_sent: Option<Instant>,
    interactive_until: Option<Instant>,
}

impl Pacing {
    pub(super) fn sample(
        &mut self,
        rgba: &[u8],
        width: usize,
        now: Instant,
        interactive: bool,
        force: bool,
    ) -> Option<Duration> {
        let gap = self.last_sent.map_or(Duration::ZERO, |at| now.duration_since(at));
        let initial = self.previous.len() != rgba.len() || self.width != width || force;
        let columns = width.div_ceil(TILE);
        let stride = width * 4;
        let rows = (rgba.len() / stride).div_ceil(TILE);
        if initial {
            self.width = width;
            self.tiles.clear();
            self.tiles.resize(columns * rows, Tile::default());
            self.previous.resize(rgba.len(), 0);
        }
        if initial || interactive {
            self.interactive_until = Some(now + SECOND);
        }
        let mut wake = false;
        let mut motion = 0;
        if !initial {
            for (index, tile) in self.tiles.iter_mut().enumerate() {
                let left = index % columns * TILE;
                let top = index / columns * TILE;
                let bytes = (width - left).min(TILE) * 4;
                let mut changed = false;
                let mut novel = false;
                for row in top..(top + TILE).min(rgba.len() / stride) {
                    let start = row * stride + left * 4;
                    let before = &self.previous[start..start + bytes];
                    let after = &rgba[start..start + bytes];
                    if before == after {
                        continue;
                    }
                    if !changed && tile.last.is_some_and(|at| now.duration_since(at) >= REFRESH) {
                        *tile = Tile::default();
                    }
                    changed = true;
                    let seen = &mut tile.moving[row - top];
                    if *seen != u16::MAX {
                        let pixels = before.as_chunks::<4>().0.iter().zip(after.as_chunks::<4>().0);
                        for (column, (old, new)) in pixels.enumerate() {
                            if old != new {
                                let bit = 1 << column;
                                novel |= *seen & bit == 0;
                                *seen |= bit;
                            }
                        }
                    }
                }
                wake |= tile.observe(now, changed, novel, self.last_sent);
                motion += usize::from(changed);
            }
        }
        self.previous.copy_from_slice(rgba);
        let widespread = motion > 4 && motion * 100 > self.tiles.len();
        if !wake
            && self.interactive_until.is_none_or(|until| now >= until)
            && gap < if widespread { SECOND } else { REFRESH }
        {
            return None;
        }
        self.last_sent = Some(now);
        Some(gap)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capture::{AdaptiveFps, DisplayInfo, H264ScreenCapturer};

    #[test]
    fn adaptive_capture_skips_before_encoding_and_recovers_with_an_idr() {
        let display = DisplayInfo {
            id: 1,
            name: "Test".into(),
            x: 0,
            y: 0,
            width: 320,
            height: 180,
            scale_factor: 1.0,
            is_primary: true,
        };
        let mut capture =
            H264ScreenCapturer::from_rgba_frames(display, vec![vec![128; 320 * 180 * 4]; 6], 320, 4).unwrap();
        let mut state = AdaptiveFps::default();
        let mut sample = |state: &mut AdaptiveFps, active| capture.capture_sample(None, Some((state, active))).unwrap();
        assert!(sample(&mut state, false).unwrap().is_keyframe);
        state.pacing.interactive_until = None;
        assert!(sample(&mut state, false).is_none());
        assert!(sample(&mut state, true).is_some());
        state.pacing.interactive_until = None;
        state.pacing.last_sent = Some(Instant::now() - REFRESH);
        let refresh = sample(&mut state, false).unwrap();
        assert!(refresh.is_keyframe && refresh.duration >= REFRESH);
        assert_eq!((refresh.width, refresh.height), (320, 180));
        capture.request_keyframe();
        assert!(capture.capture_sample(None, Some((&mut state, false))).unwrap().unwrap().is_keyframe);
        assert_eq!(capture.frame_index, 4);
    }

    #[test]
    fn widespread_motion_sends_each_second_and_input_restores_full_cadence() {
        let start = Instant::now();
        let mut policy = Pacing::default();
        let mut sent = Vec::new();
        for tick in 0..24 {
            let now = start + Duration::from_millis(u64::from(tick) * 250);
            if policy.sample(&[tick; 48 * 48 * 4], 48, now, tick == 16, false).is_some() {
                sent.push(tick);
            }
        }
        assert_eq!(sent, [0, 1, 2, 3, 7, 11, 15, 16, 17, 18, 19, 23]);
    }

    #[test]
    fn four_k_preset_tracks_a_spinner_clock_and_caret_without_missing_a_check() {
        const WIDTH: usize = 2720;
        const HEIGHT: usize = 1530;
        let start = Instant::now();
        let mut policy = Pacing::default();
        let mut pixels = vec![255; WIDTH * HEIGHT * 4];
        let mut sent = Vec::new();
        let ring = [(6, 0), (10, 2), (12, 6), (10, 10), (6, 12), (2, 10), (0, 6), (2, 2)];
        for tick in 0..120 {
            let mut dot = |left: usize, top: usize, value: u8| {
                let index = (top * WIDTH + left) * 4;
                pixels[index..index + 3].fill(value);
            };
            for (index, (left, top)) in ring.iter().enumerate() {
                dot(100 + left, 36 + top, if index == tick.min(80) % ring.len() { 0 } else { 192 });
            }
            for row in 0..16 {
                dot(900, 310 + row, if tick % 4 < 2 { 255 } else { 0 });
                for column in 0..8 {
                    dot(WIDTH - 20 + column, HEIGHT - 20 + row, ((tick / 4) % 10 * 20) as u8);
                }
            }
            if tick == 53 {
                for offset in 0..6 {
                    dot(1300 + offset, 720 - offset, 0);
                }
            }
            let now = start + Duration::from_millis(tick as u64 * 250);
            if policy.sample(&pixels, WIDTH, now, false, false).is_some() {
                sent.push(tick);
            }
        }
        assert!(sent.contains(&53), "{sent:?}");
        assert!(sent.iter().any(|tick| (80..=84).contains(tick)), "{sent:?}");
        assert!(sent.len() < 24, "{sent:?}");
        assert!(sent.windows(2).all(|pair| pair[1] - pair[0] <= 20));
        println!("2720x1530: {} of 120 samples sent at ticks {sent:?}", sent.len());
    }

    #[test]
    fn clock_spinner_and_caret_do_not_hide_a_check_or_spinner_stop() {
        let start = Instant::now();
        let mut policy = Pacing::default();
        let mut pixels = vec![0; 321 * 199 * 4];
        let mut sent = Vec::new();
        for tick in 0..120 {
            pixels[0] = tick.min(60);
            pixels[64] = tick / 2 % 2;
            pixels[128] = tick / 4;
            if tick == 43 {
                pixels[4 * (321 * 199 - 1)] = 255;
            }
            if tick == 46 {
                pixels[4] = 255;
            }
            let now = start + Duration::from_millis(u64::from(tick) * 250);
            if policy.sample(&pixels, 321, now, false, false).is_some() {
                sent.push(tick);
            }
        }
        assert!(sent.contains(&43), "{sent:?}");
        assert!(sent.contains(&46), "{sent:?}");
        assert!(!sent.contains(&60) && sent.contains(&64), "{sent:?}");
        assert!(sent.len() <= 15, "{sent:?}");
    }
}
