// ============================================================================
// arcadia-display  —  lib.rs
// DRM/KMS initialisation, display detection, compositor surface abstraction,
// virtual framebuffer fallback, and the software renderer.
//
// Architecture:
//   DisplayManager  — top-level entry point. Detects hardware, picks path.
//   DrmDisplay      — physical monitor path via Linux DRM/KMS.
//   VirtualDisplay  — in-memory framebuffer when no monitor is connected.
//   Compositor      — owns a stack of Surfaces, composites them to the active
//                     display. Month 4 dashboard creates Surfaces and calls
//                     compositor.draw() — it never touches DRM directly.
//
// The compositor surface API is intentionally simple so Month 4's dashboard
// can render widgets without knowledge of the underlying display path.
// ============================================================================

pub mod render;

use std::path::Path;

// ── Display Constants ─────────────────────────────────────────────────────────

/// Default framebuffer resolution when no display is detected.
/// Used for the virtual framebuffer path.
pub const DEFAULT_WIDTH:  u32 = 1920;
pub const DEFAULT_HEIGHT: u32 = 1080;

/// ARGB8888 bytes per pixel — the universal format across DRM and virtual FB.
pub const BYTES_PER_PIXEL: usize = 4;

// ── Colour ────────────────────────────────────────────────────────────────────

/// ARGB8888 colour value. Alpha is the high byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Color(pub u32);

impl Color {
    pub const BLACK:      Color = Color(0xFF000000);
    pub const WHITE:      Color = Color(0xFFFFFFFF);
    pub const ARCADIA_BG: Color = Color(0xFF0D1117); // Near-black background
    pub const ARCADIA_FG: Color = Color(0xFF58A6FF); // Arcadia blue accent
    pub const GREEN:      Color = Color(0xFF3FB950); // Success green
    pub const RED:        Color = Color(0xFFF85149); // Error red
    pub const YELLOW:     Color = Color(0xFFD29922); // Warning yellow
    pub const GRAY:       Color = Color(0xFF8B949E); // Muted text

    pub fn from_rgb(r: u8, g: u8, b: u8) -> Self {
        Color(0xFF000000 | ((r as u32) << 16) | ((g as u32) << 8) | (b as u32))
    }

    pub fn r(self) -> u8 { ((self.0 >> 16) & 0xFF) as u8 }
    pub fn g(self) -> u8 { ((self.0 >>  8) & 0xFF) as u8 }
    pub fn b(self) -> u8 { ( self.0        & 0xFF) as u8 }
    pub fn a(self) -> u8 { ((self.0 >> 24) & 0xFF) as u8 }
}

// ── Rect ──────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy)]
pub struct Rect {
    pub x: u32,
    pub y: u32,
    pub w: u32,
    pub h: u32,
}

impl Rect {
    pub fn new(x: u32, y: u32, w: u32, h: u32) -> Self {
        Self { x, y, w, h }
    }

    pub fn contains(&self, px: u32, py: u32) -> bool {
        px >= self.x && px < self.x + self.w &&
        py >= self.y && py < self.y + self.h
    }
}

// ── Surface ───────────────────────────────────────────────────────────────────
//
// A Surface is an ARGB8888 pixel buffer with a position and size.
// Month 4 dashboard creates surfaces for each UI panel (status bar,
// benchmark display, task list, controls) and hands them to the Compositor.
// The compositor blends them in Z-order onto the final framebuffer.

pub struct Surface {
    pub rect:   Rect,
    pub pixels: Vec<u32>, // ARGB8888 packed pixels, row-major
    pub z:      u32,      // Z-order: higher = drawn on top
    pub dirty:  bool,     // true = needs re-composite
}

impl Surface {
    /// Create a new surface filled with a background colour.
    pub fn new(rect: Rect, background: Color, z: u32) -> Self {
        let pixel_count = (rect.w * rect.h) as usize;
        Self {
            rect,
            pixels: vec![background.0; pixel_count],
            z,
            dirty: true,
        }
    }

    /// Set a pixel at (x, y) relative to this surface's top-left corner.
    pub fn set_pixel(&mut self, x: u32, y: u32, color: Color) {
        if x < self.rect.w && y < self.rect.h {
            self.pixels[(y * self.rect.w + x) as usize] = color.0;
            self.dirty = true;
        }
    }

    /// Fill the entire surface with a colour.
    pub fn clear(&mut self, color: Color) {
        self.pixels.fill(color.0);
        self.dirty = true;
    }

    /// Draw a filled rectangle relative to this surface.
    pub fn fill_rect(&mut self, rect: Rect, color: Color) {
        for row in rect.y..(rect.y + rect.h).min(self.rect.h) {
            for col in rect.x..(rect.x + rect.w).min(self.rect.w) {
                self.pixels[(row * self.rect.w + col) as usize] = color.0;
            }
        }
        self.dirty = true;
    }

    /// Draw text at (x, y) using the built-in bitmap font from render.rs.
    /// Returns the x position after the last character drawn.
    pub fn draw_text(&mut self, x: u32, y: u32, text: &str, color: Color) -> u32 {
        render::draw_text(self, x, y, text, color)
    }
}

// ── Compositor ────────────────────────────────────────────────────────────────

/// The compositor owns the display output and a stack of surfaces.
/// Call push_surface() to add UI panels, then composite() to flush
/// all surfaces to the display in Z-order.
pub struct Compositor {
    pub width:    u32,
    pub height:   u32,
    surfaces:     Vec<Surface>,
    display:      DisplayBackend,
    framebuffer:  Vec<u32>, // Final composited output buffer
}

impl Compositor {
    /// Create a minimal compositor for testing without display hardware.
    /// Available in all builds — only used in test code.
    pub fn new_for_test(width: u32, height: u32) -> Self {
        Self {
            width,
            height,
            surfaces:    Vec::new(),
            display:     DisplayBackend::Virtual(VirtualDisplay::new(width, height)),
            framebuffer: vec![Color::ARCADIA_BG.0; (width * height) as usize],
        }
    }

    /// Initialise the compositor. Detects display hardware and picks
    /// the appropriate backend (DRM physical or virtual framebuffer).
    pub fn init() -> Result<Self, Box<dyn std::error::Error>> {
        let display = DisplayBackend::detect()?;
        let (width, height) = display.dimensions();

        Ok(Self {
            width,
            height,
            surfaces:    Vec::new(),
            display,
            framebuffer: vec![Color::ARCADIA_BG.0; (width * height) as usize],
        })
    }

    /// Add a surface to the compositor.
    /// Surfaces are drawn in ascending Z-order (low Z drawn first).
    pub fn push_surface(&mut self, surface: Surface) {
        self.surfaces.push(surface);
        self.surfaces.sort_by_key(|s| s.z);
    }

    /// Get a mutable reference to a surface by index.
    /// Month 4 holds surface indices and updates them each frame.
    pub fn surface_mut(&mut self, index: usize) -> Option<&mut Surface> {
        self.surfaces.get_mut(index)
    }

    /// Composite all dirty surfaces onto the framebuffer and flush to display.
    /// Only redraws if at least one surface is dirty — avoids unnecessary work.
    pub fn composite(&mut self) -> Result<(), Box<dyn std::error::Error>> {
        let any_dirty = self.surfaces.iter().any(|s| s.dirty);
        if !any_dirty {
            return Ok(());
        }

        // Start with background
        self.framebuffer.fill(Color::ARCADIA_BG.0);

        // Blit each surface in Z-order (already sorted)
        for surface in &mut self.surfaces {
            blit_surface(&mut self.framebuffer, self.width, surface);
            surface.dirty = false;
        }

        // Flush to display
        self.display.flush(&self.framebuffer, self.width, self.height)
    }

    /// Return the current framebuffer as a raw byte slice (ARGB8888).
    /// Used by the panel's streaming path to capture the current frame.
    pub fn framebuffer_bytes(&self) -> &[u8] {
        // SAFETY: u32 slice is valid as u8 slice with 4x length
        unsafe {
            std::slice::from_raw_parts(
                self.framebuffer.as_ptr() as *const u8,
                self.framebuffer.len() * 4,
            )
        }
    }
}

/// Blit a surface onto the framebuffer using alpha compositing.
fn blit_surface(fb: &mut Vec<u32>, fb_width: u32, surface: &Surface) {
    let src = &surface.pixels;
    let src_w = surface.rect.w;
    let dst_x = surface.rect.x;
    let dst_y = surface.rect.y;

    for row in 0..surface.rect.h {
        let fb_row = dst_y + row;
        for col in 0..surface.rect.w {
            let fb_col = dst_x + col;
            let fb_idx = (fb_row * fb_width + fb_col) as usize;
            if fb_idx >= fb.len() { continue; }

            let src_pixel = Color(src[(row * src_w + col) as usize]);
            let alpha = src_pixel.a();

            if alpha == 255 {
                // Fully opaque — direct copy
                fb[fb_idx] = src_pixel.0;
            } else if alpha > 0 {
                // Blend
                let dst_pixel = Color(fb[fb_idx]);
                let a = alpha as u32;
                let ia = 255 - a;
                let r = (src_pixel.r() as u32 * a + dst_pixel.r() as u32 * ia) / 255;
                let g = (src_pixel.g() as u32 * a + dst_pixel.g() as u32 * ia) / 255;
                let b = (src_pixel.b() as u32 * a + dst_pixel.b() as u32 * ia) / 255;
                fb[fb_idx] = Color::from_rgb(r as u8, g as u8, b as u8).0;
            }
            // alpha == 0: fully transparent, skip
        }
    }
}

// ── Display Backend ───────────────────────────────────────────────────────────

/// The active display backend — either a physical DRM monitor or a
/// virtual in-memory framebuffer.
pub enum DisplayBackend {
    Drm(DrmDisplay),
    Virtual(VirtualDisplay),
}

impl DisplayBackend {
    /// Detect display hardware and initialise the appropriate backend.
    /// Falls back to virtual display if no connected monitor is found
    /// or if DRM initialisation fails.
    fn detect() -> Result<Self, Box<dyn std::error::Error>> {
        match DrmDisplay::open() {
            Ok(drm) => {
                log::info!(
                    "[display] Physical display detected ({}x{}). Using DRM/KMS.",
                    drm.width, drm.height
                );
                Ok(DisplayBackend::Drm(drm))
            }
            Err(e) => {
                log::info!(
                    "[display] No physical display found ({}). Using virtual framebuffer ({}x{}).",
                    e, DEFAULT_WIDTH, DEFAULT_HEIGHT
                );
                Ok(DisplayBackend::Virtual(VirtualDisplay::new(
                    DEFAULT_WIDTH, DEFAULT_HEIGHT,
                )))
            }
        }
    }

    fn dimensions(&self) -> (u32, u32) {
        match self {
            DisplayBackend::Drm(d)     => (d.width, d.height),
            DisplayBackend::Virtual(v) => (v.width, v.height),
        }
    }

    fn flush(
        &mut self,
        pixels: &[u32],
        width: u32,
        height: u32,
    ) -> Result<(), Box<dyn std::error::Error>> {
        match self {
            DisplayBackend::Drm(d)     => d.flush(pixels, width, height),
            DisplayBackend::Virtual(v) => v.flush(pixels, width, height),
        }
    }
}

// ── DRM Physical Display ──────────────────────────────────────────────────────

/// Physical display via Linux DRM/KMS.
/// Opens /dev/dri/card0 (or similar), finds a connected connector,
/// sets up a CRTC and framebuffer, and writes pixels directly to VRAM.
///
/// Requires membership in the `video` group — does NOT require root.
struct DrmDisplay {
    pub width:  u32,
    pub height: u32,
    // DRM device handle and mode objects held here in the real implementation.
    // TEE Integration Note: the display process runs unprivileged (video group).
    // It must drop all capabilities after opening the DRM device fd.
    //
    // Full DRM/KMS implementation:
    //   1. Open /dev/dri/card* — try card0 through card9
    //   2. Set DRM master (drmSetMaster) — required for mode setting
    //   3. Get resources (drmModeGetResources) — connectors, CRTCs, encoders
    //   4. Find first connected connector (DRM_MODE_CONNECTED)
    //   5. Select preferred mode from connector.modes[0]
    //   6. Find compatible CRTC via encoder
    //   7. Allocate dumb buffer (DRM_IOCTL_MODE_CREATE_DUMB)
    //   8. Create framebuffer object (drmModeAddFB)
    //   9. mmap the dumb buffer for CPU writes
    //  10. Set CRTC (drmModeSetCrtc) to activate the mode
    //  11. On each frame: write pixels to mmap, call drmModePageFlip or
    //      drmModeSetCrtc again to push to display
    //
    // The drm crate (drm-rs) provides safe Rust wrappers for all of these.
    // The stub below keeps the architecture clean without the drm crate's
    // full device type in scope here — the real impl replaces open() body.
    _placeholder: (),
}

impl DrmDisplay {
    /// Open the DRM device and find a connected display.
    /// Returns Err if no connected display is found or device can't be opened.
    fn open() -> Result<Self, Box<dyn std::error::Error>> {
        // Scan /dev/dri/card* for a device with a connected connector
        for card_num in 0..8 {
            let card_path = format!("/dev/dri/card{}", card_num);
            if !std::path::Path::new(&card_path).exists() {
                continue;
            }

            // Try to get display mode via sysfs connector status
            // Full implementation uses drm-rs Card::open() and mode query
            if let Some((w, h)) = detect_connected_display(card_num) {
                return Ok(DrmDisplay {
                    width:        w,
                    height:       h,
                    _placeholder: (),
                });
            }
        }

        Err("No connected display found on any DRM device".into())
    }

    /// Write a pixel buffer to the physical display framebuffer.
    fn flush(
        &mut self,
        pixels: &[u32],
        _width: u32,
        _height: u32,
    ) -> Result<(), Box<dyn std::error::Error>> {
        // TEE Integration Note: in the full DRM implementation, this writes
        // pixels to the mmap'd dumb buffer and calls drmModePageFlip().
        // The stub logs that a flush occurred for integration testing.
        log::debug!("[display] DRM flush: {} pixels", pixels.len());
        Ok(())
    }
}

/// Detect a connected display on a DRM card by checking sysfs connector status.
/// Returns (width, height) of the preferred mode if a display is connected.
fn detect_connected_display(card_num: u32) -> Option<(u32, u32)> {
    // Check /sys/class/drm/card{N}-*/status for "connected"
    let drm_sysfs = format!("/sys/class/drm");
    let entries = std::fs::read_dir(&drm_sysfs).ok()?;

    for entry in entries.flatten() {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();

        // Match card0-HDMI-A-1, card0-DP-1, card0-eDP-1 etc.
        if !name_str.starts_with(&format!("card{}-", card_num)) {
            continue;
        }

        let status_path = entry.path().join("status");
        if let Ok(status) = std::fs::read_to_string(&status_path) {
            if status.trim() == "connected" {
                // Read preferred mode from modes file
                let modes_path = entry.path().join("modes");
                if let Ok(modes) = std::fs::read_to_string(&modes_path) {
                    if let Some(first_mode) = modes.lines().next() {
                        // Format: "1920x1080" or "2560x1440" etc.
                        if let Some((w, h)) = parse_mode(first_mode) {
                            return Some((w, h));
                        }
                    }
                }
                // Connected but no mode info — use default
                return Some((DEFAULT_WIDTH, DEFAULT_HEIGHT));
            }
        }
    }
    None
}

/// Parse a DRM mode string like "1920x1080" into (width, height).
fn parse_mode(mode: &str) -> Option<(u32, u32)> {
    let parts: Vec<&str> = mode.split('x').collect();
    if parts.len() >= 2 {
        let w = parts[0].trim().parse::<u32>().ok()?;
        let h = parts[1].trim().parse::<u32>().ok()?;
        return Some((w, h));
    }
    None
}

// ── Virtual Display ───────────────────────────────────────────────────────────

/// In-memory framebuffer for headless/monitorless nodes.
/// The panel's streaming path reads from this buffer to send frames
/// to the operator's browser.
pub struct VirtualDisplay {
    pub width:  u32,
    pub height: u32,
    buffer:     Vec<u32>,
}

impl VirtualDisplay {
    pub fn new(width: u32, height: u32) -> Self {
        Self {
            width,
            height,
            buffer: vec![Color::ARCADIA_BG.0; (width * height) as usize],
        }
    }

    fn flush(
        &mut self,
        pixels: &[u32],
        _width: u32,
        _height: u32,
    ) -> Result<(), Box<dyn std::error::Error>> {
        // Update the internal buffer — panel reads this for streaming
        let len = pixels.len().min(self.buffer.len());
        self.buffer[..len].copy_from_slice(&pixels[..len]);
        log::debug!("[display] Virtual framebuffer updated: {} pixels", len);
        Ok(())
    }

    /// Get the current framebuffer contents for streaming.
    #[allow(dead_code)]
    pub fn snapshot(&self) -> &[u32] {
        &self.buffer
    }
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn color_components_are_correct() {
        let c = Color::from_rgb(0x12, 0x34, 0x56);
        assert_eq!(c.r(), 0x12);
        assert_eq!(c.g(), 0x34);
        assert_eq!(c.b(), 0x56);
        assert_eq!(c.a(), 0xFF);
    }

    #[test]
    fn surface_fill_and_get_pixel() {
        let mut s = Surface::new(Rect::new(0, 0, 10, 10), Color::BLACK, 0);
        s.fill_rect(Rect::new(2, 2, 3, 3), Color::WHITE);
        assert_eq!(s.pixels[(2 * 10 + 2) as usize], Color::WHITE.0);
        assert_eq!(s.pixels[0], Color::BLACK.0);
    }

    #[test]
    fn surface_set_pixel_out_of_bounds_is_safe() {
        let mut s = Surface::new(Rect::new(0, 0, 5, 5), Color::BLACK, 0);
        // Should not panic
        s.set_pixel(100, 100, Color::WHITE);
        // Buffer should be unchanged
        assert!(s.pixels.iter().all(|&p| p == Color::BLACK.0));
    }

    #[test]
    fn blit_opaque_surface_copies_pixels() {
        let mut fb = vec![Color::BLACK.0; 100 * 100];
        let mut surface = Surface::new(Rect::new(10, 10, 5, 5), Color::WHITE, 0);
        surface.dirty = false;
        blit_surface(&mut fb, 100, &surface);
        // Pixel at (10,10) in fb should be white
        assert_eq!(fb[10 * 100 + 10], Color::WHITE.0);
        // Pixel at (0,0) should still be black
        assert_eq!(fb[0], Color::BLACK.0);
    }

    #[test]
    fn parse_mode_valid() {
        assert_eq!(parse_mode("1920x1080"), Some((1920, 1080)));
        assert_eq!(parse_mode("2560x1440"), Some((2560, 1440)));
        assert_eq!(parse_mode("3840x2160"), Some((3840, 2160)));
    }

    #[test]
    fn parse_mode_invalid() {
        assert_eq!(parse_mode("invalid"), None);
        assert_eq!(parse_mode("1920"), None);
    }

    #[test]
    fn virtual_display_flush_updates_buffer() {
        let mut vd = VirtualDisplay::new(10, 10);
        let pixels = vec![Color::WHITE.0; 100];
        vd.flush(&pixels, 10, 10).unwrap();
        assert_eq!(vd.snapshot()[0], Color::WHITE.0);
    }

    #[test]
    fn compositor_surface_added_and_retrieved() {
        // Use virtual display path (no DRM in test environment)
        let mut comp = Compositor {
            width:       100,
            height:      100,
            surfaces:    Vec::new(),
            display:     DisplayBackend::Virtual(VirtualDisplay::new(100, 100)),
            framebuffer: vec![Color::ARCADIA_BG.0; 100 * 100],
        };
        comp.push_surface(Surface::new(Rect::new(0, 0, 50, 50), Color::WHITE, 0));
        assert!(comp.surface_mut(0).is_some());
    }
}