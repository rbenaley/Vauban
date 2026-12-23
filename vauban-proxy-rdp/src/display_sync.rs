//! Complete picture of a session, on request.
//!
//! An operator who starts watching a running session has nothing to
//! draw: a video decoder cannot start on a delta frame, a PNG viewer
//! only receives the regions that change, and a still desktop sends
//! nothing at all. `vauban-web` therefore asks for a complete picture
//! (`RdpRequestDisplaySync`).
//!
//! - In video mode the session forces a key frame.
//! - In PNG mode the framebuffer is cut into tiles, each small enough
//!   for one IPC message ([`snapshot_tiles`]).
//!
//! Both cost CPU, and a key frame also costs bytes in the recording.
//! [`SyncThrottle`] makes a burst of requests cost one picture: it is
//! the proxy's own floor, independent of the cooldown `vauban-web`
//! applies, so that a faulty or compromised `vauban-web` cannot turn
//! requests into an encoding storm.

use std::time::{Duration, Instant};

use shared::messages::RDP_SNAPSHOT_TILE_MAX_BYTES;

use crate::error::{SessionError, SessionResult};

/// Shortest delay between two complete pictures of one session.
pub const DISPLAY_SYNC_MIN_INTERVAL: Duration = Duration::from_millis(500);

/// Edge of a tile, in pixels. 192 x 192 RGB pixels are 110 592 bytes
/// raw: even an incompressible tile stays under
/// [`RDP_SNAPSHOT_TILE_MAX_BYTES`] once PNG framing is added.
pub const SNAPSHOT_TILE_EDGE: u16 = 192;

/// Spaces the complete pictures of one session.
///
/// A request inside the interval is not dropped: it is served when the
/// interval ends, together with every request that arrived meanwhile.
#[derive(Debug)]
pub struct SyncThrottle {
    min_interval: Duration,
    last_served: Option<Instant>,
    pending: Option<u64>,
}

impl SyncThrottle {
    pub fn new(min_interval: Duration) -> Self {
        Self {
            min_interval,
            last_served: None,
            pending: None,
        }
    }

    /// A request arrived. `Some(id)`: serve it now. `None`: it waits for
    /// [`SyncThrottle::deadline`].
    pub fn request(&mut self, sync_id: u64, now: Instant) -> Option<u64> {
        // The latest identifier answers every earlier request.
        let sync_id = self.pending.map_or(sync_id, |pending| pending.max(sync_id));
        match self.last_served {
            Some(last) if now.saturating_duration_since(last) < self.min_interval => {
                self.pending = Some(sync_id);
                None
            }
            _ => {
                self.pending = None;
                self.last_served = Some(now);
                Some(sync_id)
            }
        }
    }

    /// When the waiting request must be served, if one waits.
    pub fn deadline(&self) -> Option<Instant> {
        self.pending?;
        self.last_served.map(|last| last + self.min_interval)
    }

    /// The waiting request, if its time has come.
    pub fn take_due(&mut self, now: Instant) -> Option<u64> {
        let deadline = self.deadline()?;
        if now < deadline {
            return None;
        }
        self.last_served = Some(now);
        self.pending.take()
    }
}

/// One tile of a complete picture.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotTile {
    pub x: u16,
    pub y: u16,
    pub width: u16,
    pub height: u16,
    pub png: Vec<u8>,
}

#[derive(Debug, Clone, Copy)]
struct Rect {
    x: u16,
    y: u16,
    width: u16,
    height: u16,
}

/// The grid that covers a `width` x `height` framebuffer, row by row.
fn grid(width: u16, height: u16) -> Vec<Rect> {
    let mut rects = Vec::new();
    let mut y = 0u16;
    while y < height {
        let h = SNAPSHOT_TILE_EDGE.min(height - y);
        let mut x = 0u16;
        while x < width {
            let w = SNAPSHOT_TILE_EDGE.min(width - x);
            rects.push(Rect {
                x,
                y,
                width: w,
                height: h,
            });
            x += w;
        }
        y += h;
    }
    rects
}

/// Cut a `width` x `height` framebuffer into PNG tiles.
///
/// `encode(x, y, width, height)` returns the PNG of one region. Every
/// pixel is covered by exactly one tile, and no tile is larger than
/// [`RDP_SNAPSHOT_TILE_MAX_BYTES`]: a tile whose PNG is too large is cut
/// in two along its longer edge until it fits.
pub fn snapshot_tiles(
    width: u16,
    height: u16,
    mut encode: impl FnMut(u16, u16, u16, u16) -> SessionResult<Vec<u8>>,
) -> SessionResult<Vec<SnapshotTile>> {
    let mut tiles = Vec::new();
    for cell in grid(width, height) {
        let mut stack = vec![cell];
        while let Some(rect) = stack.pop() {
            let png = encode(rect.x, rect.y, rect.width, rect.height)?;
            if png.len() <= RDP_SNAPSHOT_TILE_MAX_BYTES {
                tiles.push(SnapshotTile {
                    x: rect.x,
                    y: rect.y,
                    width: rect.width,
                    height: rect.height,
                    png,
                });
            } else if rect.width >= rect.height && rect.width > 1 {
                let left = rect.width / 2;
                stack.push(Rect {
                    x: rect.x + left,
                    width: rect.width - left,
                    ..rect
                });
                stack.push(Rect {
                    width: left,
                    ..rect
                });
            } else if rect.height > 1 {
                let top = rect.height / 2;
                stack.push(Rect {
                    y: rect.y + top,
                    height: rect.height - top,
                    ..rect
                });
                stack.push(Rect {
                    height: top,
                    ..rect
                });
            } else {
                return Err(SessionError::PngEncodingFailed(
                    "a one-pixel tile exceeds the tile size limit".to_owned(),
                ));
            }
        }
    }
    Ok(tiles)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use image::codecs::png::PngEncoder;
    use image::{ExtendedColorType, ImageEncoder};
    use proptest::prelude::*;

    /// A framebuffer in the session's layout: RGBx, four bytes a pixel.
    struct Framebuffer {
        width: u16,
        height: u16,
        data: Vec<u8>,
    }

    impl Framebuffer {
        fn filled(width: u16, height: u16, mut pixel: impl FnMut(u16, u16) -> [u8; 3]) -> Self {
            let mut data = Vec::with_capacity(usize::from(width) * usize::from(height) * 4);
            for y in 0..height {
                for x in 0..width {
                    let [r, g, b] = pixel(x, y);
                    data.extend_from_slice(&[r, g, b, 0]);
                }
            }
            Self {
                width,
                height,
                data,
            }
        }

        fn rgb(&self, x: u16, y: u16) -> [u8; 3] {
            let at = (usize::from(y) * usize::from(self.width) + usize::from(x)) * 4;
            [self.data[at], self.data[at + 1], self.data[at + 2]]
        }

        fn encode(&self, x: u16, y: u16, w: u16, h: u16) -> SessionResult<Vec<u8>> {
            let mut rgb = Vec::with_capacity(usize::from(w) * usize::from(h) * 3);
            for row in y..y + h {
                for col in x..x + w {
                    rgb.extend_from_slice(&self.rgb(col, row));
                }
            }
            let mut png = Vec::new();
            PngEncoder::new(&mut png)
                .write_image(&rgb, u32::from(w), u32::from(h), ExtendedColorType::Rgb8)
                .map_err(|e| SessionError::PngEncodingFailed(e.to_string()))?;
            Ok(png)
        }

        fn tiles(&self) -> Vec<SnapshotTile> {
            snapshot_tiles(self.width, self.height, |x, y, w, h| {
                self.encode(x, y, w, h)
            })
            .unwrap()
        }
    }

    /// Paint the tiles on a blank canvas and return it with a count of
    /// how many tiles covered each pixel.
    fn paint(width: u16, height: u16, tiles: &[SnapshotTile]) -> (Vec<[u8; 3]>, Vec<u8>) {
        let size = usize::from(width) * usize::from(height);
        let mut canvas = vec![[0u8; 3]; size];
        let mut covered = vec![0u8; size];
        for tile in tiles {
            let decoded = image::load_from_memory(&tile.png).unwrap().to_rgb8();
            assert_eq!(decoded.width(), u32::from(tile.width));
            assert_eq!(decoded.height(), u32::from(tile.height));
            for ty in 0..tile.height {
                for tx in 0..tile.width {
                    let at =
                        usize::from(tile.y + ty) * usize::from(width) + usize::from(tile.x + tx);
                    canvas[at] = decoded.get_pixel(u32::from(tx), u32::from(ty)).0;
                    covered[at] += 1;
                }
            }
        }
        (canvas, covered)
    }

    fn assert_rebuilds(fb: &Framebuffer, tiles: &[SnapshotTile]) {
        let (canvas, covered) = paint(fb.width, fb.height, tiles);
        assert!(
            covered.iter().all(|c| *c == 1),
            "a pixel is missed or doubled"
        );
        for y in 0..fb.height {
            for x in 0..fb.width {
                let at = usize::from(y) * usize::from(fb.width) + usize::from(x);
                assert_eq!(canvas[at], fb.rgb(x, y), "pixel ({x},{y})");
            }
        }
    }

    fn noise(seed: u32) -> impl FnMut(u16, u16) -> [u8; 3] {
        let mut state = seed | 1;
        move |_, _| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            let [r, g, b, _] = state.to_le_bytes();
            [r, g, b]
        }
    }

    #[test]
    fn limit_tile_constants() {
        assert_eq!(RDP_SNAPSHOT_TILE_MAX_BYTES, 128 * 1024);
        assert_eq!(SNAPSHOT_TILE_EDGE, 192);
        // Raw size of a full tile, with one filter byte a row, leaves
        // room for the PNG framing.
        let raw = usize::from(SNAPSHOT_TILE_EDGE) * (usize::from(SNAPSHOT_TILE_EDGE) * 3 + 1);
        assert!(raw + 4096 < RDP_SNAPSHOT_TILE_MAX_BYTES);
        assert_eq!(DISPLAY_SYNC_MIN_INTERVAL, Duration::from_millis(500));
    }

    #[test]
    fn tiles_rebuild_a_desktop_picture() {
        let fb = Framebuffer::filled(640, 400, |x, y| {
            [(x % 251) as u8, (y % 241) as u8, ((x + y) % 239) as u8]
        });
        let tiles = fb.tiles();
        assert_eq!(tiles.len(), 4 * 3);
        assert_rebuilds(&fb, &tiles);
    }

    #[test]
    fn tiles_cover_odd_and_tiny_sizes() {
        for (w, h) in [(1, 1), (1, 300), (300, 1), (193, 193), (191, 385), (577, 3)] {
            let fb = Framebuffer::filled(w, h, |x, y| [(x % 256) as u8, (y % 256) as u8, 7]);
            assert_rebuilds(&fb, &fb.tiles());
        }
    }

    #[test]
    fn empty_framebuffer_has_no_tile() {
        assert!(
            snapshot_tiles(0, 0, |_, _, _, _| Ok(Vec::new()))
                .unwrap()
                .is_empty()
        );
        assert!(
            snapshot_tiles(0, 600, |_, _, _, _| Ok(Vec::new()))
                .unwrap()
                .is_empty()
        );
        assert!(
            snapshot_tiles(800, 0, |_, _, _, _| Ok(Vec::new()))
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn limit_incompressible_picture_stays_under_the_tile_limit() {
        let fb = Framebuffer::filled(800, 600, noise(0x9e37_79b9));
        let tiles = fb.tiles();
        for tile in &tiles {
            assert!(
                tile.png.len() <= RDP_SNAPSHOT_TILE_MAX_BYTES,
                "{}",
                tile.png.len()
            );
        }
        assert_rebuilds(&fb, &tiles);
    }

    #[test]
    fn limit_oversized_tile_is_cut_until_it_fits() {
        // An encoder that needs 40 bytes a pixel: a full tile would be
        // 1.4 MiB. The pictures it returns are never decoded here.
        let tiles = snapshot_tiles(400, 300, |_, _, w, h| {
            Ok(vec![0u8; usize::from(w) * usize::from(h) * 40])
        })
        .unwrap();
        let mut covered = vec![0u8; 400 * 300];
        for tile in &tiles {
            assert!(tile.png.len() <= RDP_SNAPSHOT_TILE_MAX_BYTES);
            for ty in 0..tile.height {
                for tx in 0..tile.width {
                    covered[usize::from(tile.y + ty) * 400 + usize::from(tile.x + tx)] += 1;
                }
            }
        }
        assert!(covered.iter().all(|c| *c == 1));
    }

    #[test]
    fn limit_pixel_that_cannot_fit_is_an_error_not_a_loop() {
        let result = snapshot_tiles(4, 4, |_, _, _, _| {
            Ok(vec![0u8; RDP_SNAPSHOT_TILE_MAX_BYTES + 1])
        });
        assert!(matches!(result, Err(SessionError::PngEncodingFailed(_))));
    }

    #[test]
    fn encoder_failure_is_reported() {
        let result = snapshot_tiles(10, 10, |_, _, _, _| {
            Err(SessionError::PngEncodingFailed("boom".to_owned()))
        });
        assert!(matches!(result, Err(SessionError::PngEncodingFailed(_))));
    }

    #[test]
    fn first_request_is_served_at_once() {
        let mut throttle = SyncThrottle::new(DISPLAY_SYNC_MIN_INTERVAL);
        assert_eq!(throttle.request(1, Instant::now()), Some(1));
        assert_eq!(throttle.deadline(), None);
    }

    #[test]
    fn burst_of_requests_costs_one_more_picture() {
        let t0 = Instant::now();
        let mut throttle = SyncThrottle::new(DISPLAY_SYNC_MIN_INTERVAL);
        assert_eq!(throttle.request(1, t0), Some(1));
        for (id, ms) in [(2, 1), (3, 50), (4, 499)] {
            assert_eq!(throttle.request(id, t0 + Duration::from_millis(ms)), None);
        }
        let deadline = t0 + DISPLAY_SYNC_MIN_INTERVAL;
        assert_eq!(throttle.deadline(), Some(deadline));
        assert_eq!(throttle.take_due(t0 + Duration::from_millis(499)), None);
        // One picture answers the three requests, with the latest id.
        assert_eq!(throttle.take_due(deadline), Some(4));
        assert_eq!(throttle.deadline(), None);
        assert_eq!(throttle.take_due(deadline + Duration::from_secs(1)), None);
    }

    #[test]
    fn deferred_request_keeps_the_highest_identifier() {
        let t0 = Instant::now();
        let mut throttle = SyncThrottle::new(DISPLAY_SYNC_MIN_INTERVAL);
        assert_eq!(throttle.request(9, t0), Some(9));
        assert_eq!(throttle.request(12, t0), None);
        assert_eq!(throttle.request(11, t0), None);
        assert_eq!(throttle.take_due(t0 + DISPLAY_SYNC_MIN_INTERVAL), Some(12));
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]

        /// Any size, any content: every pixel is in exactly one tile,
        /// every tile fits, and the picture is rebuilt exactly.
        #[test]
        fn prop_tiles_rebuild_any_framebuffer(
            width in 1u16..500,
            height in 1u16..400,
            seed in any::<u32>(),
            noisy in any::<bool>(),
        ) {
            let fb = if noisy {
                Framebuffer::filled(width, height, noise(seed))
            } else {
                Framebuffer::filled(width, height, |x, y| {
                    [(x / 7) as u8, (y / 5) as u8, seed as u8]
                })
            };
            let tiles = fb.tiles();
            for tile in &tiles {
                prop_assert!(tile.png.len() <= RDP_SNAPSHOT_TILE_MAX_BYTES);
                prop_assert!(tile.width >= 1 && tile.height >= 1);
            }
            assert_rebuilds(&fb, &tiles);
        }

        /// Whatever the arrival times, two pictures are never closer
        /// than the interval, and a request is never lost: once the
        /// deadline is polled, nothing is left waiting.
        #[test]
        fn prop_pictures_are_spaced_and_no_request_is_lost(
            interval_ms in 1u64..2_000,
            gaps in proptest::collection::vec(0u64..1_500, 1..100),
        ) {
            let interval = Duration::from_millis(interval_ms);
            let mut throttle = SyncThrottle::new(interval);
            let mut now = Instant::now();
            let mut last_served: Option<Instant> = None;
            let mut highest_asked = 0u64;
            let mut highest_served = 0u64;
            let serve = |at: Instant, id: u64, last: &mut Option<Instant>| {
                if let Some(previous) = *last {
                    assert!(at.duration_since(previous) >= interval);
                }
                *last = Some(at);
                id
            };
            for (index, gap) in gaps.iter().enumerate() {
                now += Duration::from_millis(*gap);
                if let Some(id) = throttle.take_due(now) {
                    highest_served = highest_served.max(serve(now, id, &mut last_served));
                }
                let id = index as u64 + 1;
                highest_asked = id;
                if let Some(id) = throttle.request(id, now) {
                    highest_served = highest_served.max(serve(now, id, &mut last_served));
                }
            }
            if let Some(deadline) = throttle.deadline() {
                let id = throttle.take_due(deadline).expect("due at its deadline");
                highest_served = highest_served.max(serve(deadline, id, &mut last_served));
            }
            prop_assert_eq!(highest_served, highest_asked);
            prop_assert_eq!(throttle.deadline(), None);
        }
    }
}
