//! Watching a camera for a setup QR code.
//!
//! The camera runs on its own thread and is on only while a [`Scan`] exists. Frames stay in
//! memory and are wiped after use.

use crate::otp::Otp;
use crate::qr::{self, QrError};
use std::io;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use thiserror::Error;
use zeroize::Zeroizing;

/// How often a waiting camera thread checks whether it should stop.
const PATIENCE: Duration = Duration::from_millis(100);
/// Cameras take a second or two to start.
const SILENCE: Duration = Duration::from_secs(8);
/// Enough for a code held at arm's length, without slowing down the search.
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
const WANTED_SIZE: (u32, u32) = (1280, 720);
/// Frames per second.
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
const WANTED_RATE: f64 = 30.0;

#[derive(Error, Debug)]
pub enum CameraError {
    #[error("No camera was found")]
    None,
    #[error("There is no camera \"{name}\". Available: {available}")]
    Unknown { name: String, available: String },
    #[error("Another program is using the camera")]
    Busy,
    // macOS asks only once, and on behalf of the terminal that keyrex runs in.
    #[cfg_attr(
        target_os = "macos",
        error("macOS does not allow access to the camera. Allow your terminal in System Settings → Privacy & Security → Camera, then try again")
    )]
    #[cfg_attr(
        not(target_os = "macos"),
        error("The system does not allow access to the camera")
    )]
    Denied,
    #[error("The camera only offers picture formats that are not supported")]
    Format,
    #[error("The camera stopped sending pictures")]
    Silent,
    #[error("The camera failed: {0}")]
    Failed(#[from] io::Error),
    #[error("Cameras are not supported on this system")]
    Unsupported,
}

/// A camera that can be asked for by name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CameraInfo {
    /// What [`start`] accepts: a device path on Linux, a number elsewhere.
    pub id: String,
    pub name: String,
}

/// A picture from the camera: three bytes per pixel, red, green, and blue.
pub struct Frame {
    pub width: usize,
    pub height: usize,
    pub rgb: Zeroizing<Vec<u8>>,
}

impl Frame {
    fn read(&self, inverted: bool) -> Result<Otp, QrError> {
        qr::scan(self.width, self.height, |x, y| {
            let at = (y * self.width + x) * 3;
            // Green carries most of the brightness and is sharpest in most cameras.
            let light = self.rgb[at + 1];
            if inverted {
                255 - light
            } else {
                light
            }
        })
    }

    /// Scaled to `width` by `height` and mirrored, so that moving a phone in front of the
    /// camera looks the way it does in a mirror.
    pub fn preview(&self, width: usize, height: usize) -> Frame {
        let mut rgb = Zeroizing::new(Vec::with_capacity(width * height * 3));
        for y in 0..height {
            let rows = span(y, height, self.height);
            for x in (0..width).rev() {
                let columns = span(x, width, self.width);
                let mut sum = [0_usize; 3];
                for row in rows.clone() {
                    let line = &self.rgb[row * self.width * 3..][..self.width * 3];
                    for pixel in line[columns.start * 3..columns.end * 3].as_chunks::<3>().0 {
                        for (sum, channel) in sum.iter_mut().zip(pixel) {
                            *sum += usize::from(*channel);
                        }
                    }
                }
                let count = rows.len() * columns.len();
                rgb.extend(sum.map(|sum| (sum / count) as u8));
            }
        }
        Frame { width, height, rgb }
    }

    /// Draw corner marks that show where to hold a code, or that one was `found`. Meant for
    /// previews: the search takes place in the camera's own picture.
    pub fn mark(&mut self, found: bool) {
        let size = (self.width, self.height);
        let Some(marks) = Marks::new(size, size) else {
            return;
        };
        let color = if found { FOUND_COLOR } else { [255; 3] };
        for (at, pixel) in self.rgb.as_chunks_mut::<3>().0.iter_mut().enumerate() {
            match marks.at(at % self.width, at / self.width) {
                Some(Mark::Outline) => *pixel = [20; 3],
                Some(_) => *pixel = color,
                None => {}
            }
        }
    }

    /// The largest size with this frame's proportions that fits.
    pub fn fit(&self, width: usize, height: usize) -> (usize, usize) {
        if width * self.height <= height * self.width {
            (width.max(1), (width * self.height / self.width).max(1))
        } else {
            ((height * self.width / self.height).max(1), height.max(1))
        }
    }

    /// Four bytes per pixel, the last one for opacity.
    pub fn rgba(&self) -> Vec<u8> {
        let pixels = self.rgb.as_chunks::<3>().0;
        pixels
            .iter()
            .flat_map(|&[r, g, b]| [r, g, b, 255])
            .collect()
    }
}

/// The green of the marks once a code was found.
pub(crate) const FOUND_COLOR: [u8; 3] = [60, 210, 110];

/// Marks at the corners of a square in the middle of the picture. A code anywhere else is found
/// as well, but the size of the square tells how close to hold it.
pub(crate) struct Marks {
    left: usize,
    top: usize,
    width: usize,
    height: usize,
    thickness: usize,
}

/// A part of the corner marks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Mark {
    Corner,
    Horizontal,
    Vertical,
    /// Around the others, to set them off against a picture of any color.
    Outline,
}

impl Marks {
    /// Marks for a picture drawn as `columns` by `rows` dots, which need not be square. `None`
    /// if there are so few that marks would hide the picture.
    pub(crate) fn new(picture: (usize, usize), (columns, rows): (usize, usize)) -> Option<Self> {
        let side = picture.0.min(picture.1) * 2 / 3;
        let width = side * columns / picture.0.max(1);
        let height = side * rows / picture.1.max(1);
        (width.min(height) >= 7).then(|| Self {
            left: (columns - width) / 2,
            top: (rows - height) / 2,
            width,
            height,
            thickness: (rows / 90).max(1),
        })
    }

    pub(crate) fn at(&self, x: usize, y: usize) -> Option<Mark> {
        // How far inside the nearest side of the square. Negative if outside.
        let inside = |at: usize, start: usize, length: usize| {
            let from_start = at as isize - start as isize;
            from_start.min(length as isize - 1 - from_start)
        };
        let (dx, dy) = (
            inside(x, self.left, self.width),
            inside(y, self.top, self.height),
        );
        let arm = |length: usize| (length / 4).max(1) as isize;
        let thickness = self.thickness as isize;
        let covers = |margin: isize| {
            let (thick, long_x, long_y) = (
                thickness + margin,
                arm(self.width) + margin,
                arm(self.height) + margin,
            );
            dx.min(dy) >= -margin && dx < long_x && dy < long_y && dx.min(dy) < thick
        };
        if covers(0) {
            Some(match (dx < thickness, dy < thickness) {
                (true, true) => Mark::Corner,
                (true, false) => Mark::Vertical,
                _ => Mark::Horizontal,
            })
        } else {
            covers((thickness + 1) / 2).then_some(Mark::Outline)
        }
    }
}

/// The source pixels that target pixel `index` of `target` covers: always at least one.
fn span(index: usize, target: usize, source: usize) -> std::ops::Range<usize> {
    let start = index * source / target;
    start..((index + 1) * source / target).max(start + 1)
}

pub enum ScanEvent {
    Frame(Frame),
    /// A QR code was read, but it cannot be used. The scan goes on.
    Rejected(QrError),
    /// The scan is over and the camera is off.
    Found(Otp),
    Failed(CameraError),
}

/// A running camera. Dropping this turns it off.
pub struct Scan {
    stop: Arc<AtomicBool>,
}

impl Drop for Scan {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

/// The cameras of this computer, the most suitable first. Turns none of them on.
pub fn list() -> Vec<CameraInfo> {
    system::list()
}

/// Turn on the camera called `name`, or else the first one, and look for a setup QR code until
/// one is found or the returned [`Scan`] is dropped. `on_event` runs on the camera's thread.
pub fn start(
    name: Option<String>,
    on_event: impl FnMut(ScanEvent) + Send + 'static,
) -> io::Result<Scan> {
    start_from(
        move || system::Camera::open(&choose(name, list())?),
        on_event,
    )
}

fn choose(name: Option<String>, cameras: Vec<CameraInfo>) -> Result<CameraInfo, CameraError> {
    let Some(name) = name else {
        return cameras.into_iter().next().ok_or(CameraError::None);
    };
    if let Some(camera) = cameras
        .iter()
        .find(|camera| camera.id == name)
        .or_else(|| cameras.iter().find(|camera| camera.name == name))
    {
        return Ok(camera.clone());
    }
    let names: Vec<_> = cameras
        .iter()
        .map(|camera| format!("{} ({})", camera.id, camera.name))
        .collect();
    if names.is_empty() {
        return Err(CameraError::None);
    }
    Err(CameraError::Unknown {
        name,
        available: names.join(", "),
    })
}

/// Where frames come from.
trait Source {
    /// The next frame, or `None` if there is none yet. Returns before long either way, so that
    /// a scan can be stopped.
    fn frame(&mut self) -> Result<Option<Frame>, CameraError>;
}

fn start_from<S: Source>(
    open: impl FnOnce() -> Result<S, CameraError> + Send + 'static,
    mut on_event: impl FnMut(ScanEvent) + Send + 'static,
) -> io::Result<Scan> {
    let stop = Arc::new(AtomicBool::new(false));
    let stopped = stop.clone();
    std::thread::Builder::new()
        .name("keyrex camera".into())
        .spawn(move || {
            let watched = catch_unwind(AssertUnwindSafe(|| {
                // The camera is off again before anyone hears of the outcome.
                watch(open()?, &stopped, &mut on_event)
            }));
            let event = match watched {
                Ok(Ok(Some(otp))) => ScanEvent::Found(otp),
                Ok(Ok(None)) => return,
                Ok(Err(error)) => ScanEvent::Failed(error),
                Err(_) => ScanEvent::Failed(io::Error::other("unexpected internal error").into()),
            };
            if !stopped.load(Ordering::Relaxed) {
                on_event(event);
            }
        })?;
    Ok(Scan { stop })
}

fn watch(
    mut source: impl Source,
    stop: &AtomicBool,
    on_event: &mut impl FnMut(ScanEvent),
) -> Result<Option<Otp>, CameraError> {
    let mut last = Instant::now();
    let mut inverted = false;
    while !stop.load(Ordering::Relaxed) {
        let Some(frame) = source.frame()? else {
            if last.elapsed() > SILENCE {
                return Err(CameraError::Silent);
            }
            continue;
        };
        last = Instant::now();
        // Light codes on a dark background are rare, so they get every other frame.
        let result = frame.read(inverted);
        inverted = !inverted;
        on_event(ScanEvent::Frame(frame));
        match result {
            Ok(otp) => return Ok(Some(otp)),
            Err(QrError::NoCode) => {}
            Err(error) => on_event(ScanEvent::Rejected(error)),
        }
    }
    Ok(None)
}

/// How a camera packs its pixels.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(dead_code)] // Each system uses some of these.
enum Packing {
    Jpeg,
    /// Two pixels in four bytes: brightness, blue, brightness, red.
    Yuyv,
    /// The brightness of all pixels, then blue and red for every two by two pixels.
    Nv12,
    Gray,
    Rgb,
    Bgr,
}

/// Turn what a camera sent into a frame. `None` if it is damaged, as the first ones often are.
#[allow(dead_code)] // Unused where cameras are not supported.
fn unpack(
    packing: Packing,
    (width, height): (usize, usize),
    bytes_per_line: usize,
    data: &[u8],
) -> Option<Frame> {
    if packing == Packing::Jpeg {
        let mut reader = image::ImageReader::new(io::Cursor::new(data));
        reader.set_format(image::ImageFormat::Jpeg);
        let picture = reader.decode().ok()?.into_rgb8();
        return Some(Frame {
            width: picture.width() as usize,
            height: picture.height() as usize,
            rgb: Zeroizing::new(picture.into_raw()),
        });
    }

    let line_length = match packing {
        Packing::Jpeg => unreachable!("returned above"),
        Packing::Yuyv => width.next_multiple_of(2) * 2,
        Packing::Nv12 => width.next_multiple_of(2),
        Packing::Gray => width,
        Packing::Rgb | Packing::Bgr => width * 3,
    };
    // Some drivers leave it at zero.
    let bytes_per_line = bytes_per_line.max(line_length);
    let line = |index: usize| data.get(index * bytes_per_line..)?.get(..line_length);
    let mut rgb = Zeroizing::new(Vec::with_capacity(width * height * 3));
    for y in 0..height {
        let bytes = line(y)?;
        match packing {
            Packing::Jpeg => unreachable!("returned above"),
            Packing::Yuyv => {
                for x in 0..width {
                    let pair = &bytes[x / 2 * 4..][..4];
                    rgb.extend(from_yuv(pair[x % 2 * 2], pair[1], pair[3]));
                }
            }
            Packing::Nv12 => {
                let colors = line(height + y / 2)?;
                for x in 0..width {
                    let pair = &colors[x / 2 * 2..][..2];
                    rgb.extend(from_yuv(bytes[x], pair[0], pair[1]));
                }
            }
            Packing::Gray => rgb.extend(bytes.iter().flat_map(|light| [*light; 3])),
            Packing::Rgb => rgb.extend(bytes),
            Packing::Bgr => {
                let pixels = bytes.as_chunks::<3>().0;
                rgb.extend(pixels.iter().flat_map(|&[b, g, r]| [r, g, b]));
            }
        }
    }
    Some(Frame { width, height, rgb })
}

/// BT.601 with limited range, which webcams use.
fn from_yuv(y: u8, u: u8, v: u8) -> [u8; 3] {
    let y = (i32::from(y) - 16) * 298;
    let (u, v) = (i32::from(u) - 128, i32::from(v) - 128);
    [y + 409 * v, y - 100 * u - 208 * v, y + 516 * u]
        .map(|channel| ((channel + 128) >> 8).clamp(0, 255) as u8)
}

/// Prefer sizes near [`WANTED_SIZE`], and compressed frames among equal ones. Many cameras send
/// large frames only a few times per second, so a smaller size that moves smoothly goes first,
/// unless it is too small to read a code from. The rate is in frames per second, if known.
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
fn rank(packing: Packing, (width, height): (u32, u32), rate: Option<f64>) -> (bool, u32, bool) {
    let poor = width < 640 || rate.is_some_and(|rate| rate < 15.0);
    let off = width.abs_diff(WANTED_SIZE.0) + height.abs_diff(WANTED_SIZE.1);
    (poor, off, packing != Packing::Jpeg)
}

#[cfg(target_os = "linux")]
mod system {
    use super::*;
    use linuxvideo::format::{FrameIntervals, FrameSizes, PixFormat, PixelFormat};
    use linuxvideo::stream::ReadStream;
    use linuxvideo::{BufType, Device, Fract};
    use std::os::fd::AsRawFd;

    const PACKINGS: [(PixelFormat, Packing); 5] = [
        (PixelFormat::MJPG, Packing::Jpeg),
        (PixelFormat::JPEG, Packing::Jpeg),
        (PixelFormat::YUYV, Packing::Yuyv),
        (PixelFormat::from_fourcc(*b"NV12"), Packing::Nv12),
        (PixelFormat::from_fourcc(*b"GREY"), Packing::Gray),
    ];

    fn packing(format: PixelFormat) -> Option<Packing> {
        let known = PACKINGS.iter().find(|(known, _)| *known == format)?;
        Some(known.1)
    }

    fn describe(error: io::Error) -> CameraError {
        match error.raw_os_error() {
            Some(libc::EBUSY) => CameraError::Busy,
            Some(libc::EACCES | libc::EPERM) => CameraError::Denied,
            Some(libc::ENODEV | libc::ENOENT) => CameraError::None,
            _ => error.into(),
        }
    }

    /// The time between frames that is closest to [`WANTED_RATE`], if the camera says.
    fn interval(device: &Device, format: PixelFormat, size: (u32, u32)) -> Option<Fract> {
        let off = |it: &Fract| (rate(it) - WANTED_RATE).abs();
        match device.frame_intervals(format, size.0, size.1).ok()? {
            FrameIntervals::Discrete(all) => all
                .iter()
                .map(|it| *it.fract())
                .min_by(|a, b| off(a).total_cmp(&off(b))),
            FrameIntervals::Stepwise(range) | FrameIntervals::Continuous(range) => {
                let (fastest, slowest) = (*range.min(), *range.max());
                Some(if rate(&fastest) < WANTED_RATE {
                    fastest
                } else if rate(&slowest) > WANTED_RATE {
                    slowest
                } else {
                    Fract::new(1, WANTED_RATE as u32)
                })
            }
        }
    }

    fn rate(interval: &Fract) -> f64 {
        f64::from(interval.denominator()) / f64::from(interval.numerator().max(1))
    }

    /// The formats this program can read, best first, each with the rate to ask for.
    fn formats(device: &Device) -> Vec<(PixFormat, Option<Fract>)> {
        let mut found = Vec::new();
        for format in device.formats(BufType::VIDEO_CAPTURE).flatten() {
            let format = format.pixel_format();
            let Some(packing) = packing(format) else {
                continue;
            };
            let sizes = match device.frame_sizes(format) {
                Ok(FrameSizes::Discrete(sizes)) => {
                    sizes.iter().map(|it| (it.width(), it.height())).collect()
                }
                Ok(FrameSizes::Stepwise(range) | FrameSizes::Continuous(range)) => vec![(
                    WANTED_SIZE.0.clamp(range.min_width(), range.max_width()),
                    WANTED_SIZE.1.clamp(range.min_height(), range.max_height()),
                )],
                // Virtual cameras may not say. They settle on a size of their own.
                Err(_) => vec![WANTED_SIZE],
            };
            for size in sizes {
                let interval = interval(device, format, size);
                let rank = rank(packing, size, interval.as_ref().map(rate));
                let format = PixFormat::new(size.0, size.1, format);
                found.push((packing == Packing::Gray, rank, format, interval));
            }
        }
        found.sort_by_key(|(gray, rank, ..)| (*gray, *rank));
        found
            .into_iter()
            .map(|(_, _, format, interval)| (format, interval))
            .collect()
    }

    pub fn list() -> Vec<CameraInfo> {
        // Devices this user may not open are listed too, so that choosing one says why.
        let mut paths: Vec<_> = std::fs::read_dir("/dev")
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|entry| {
                let number = entry.file_name().to_str()?.strip_prefix("video")?.parse();
                Some((number.ok()?, entry.path()))
            })
            .collect::<Vec<(u32, _)>>();
        paths.sort();
        let mut cameras = Vec::new();
        for (number, path) in paths {
            let id = path.display().to_string();
            // Infrared cameras for face recognition only offer gray, and see no screens.
            let (gray, name) = match Device::open(&path) {
                Ok(device) => {
                    let formats = formats(&device);
                    // Cameras also have a device for metadata, and TV cards have others.
                    let Some((best, _)) = formats.first() else {
                        continue;
                    };
                    let name = device.capabilities().map(|it| it.card().to_owned());
                    let gray = packing(best.pixel_format()) == Some(Packing::Gray);
                    (gray, name.unwrap_or_else(|_| id.clone()))
                }
                Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
                    (false, "no permission".into())
                }
                Err(_) => continue,
            };
            cameras.push((gray, number, CameraInfo { id, name }));
        }
        cameras.sort_by_key(|(gray, number, _)| (*gray, *number));
        cameras.into_iter().map(|(.., camera)| camera).collect()
    }

    pub struct Camera {
        stream: ReadStream,
        packing: Packing,
        size: (usize, usize),
        bytes_per_line: usize,
    }

    impl Camera {
        pub fn open(camera: &CameraInfo) -> Result<Self, CameraError> {
            let device = Device::open(&camera.id).map_err(describe)?;
            let wanted = formats(&device).into_iter().next();
            let (wanted, interval) = wanted.ok_or(CameraError::Format)?;
            let device = device.video_capture(wanted).map_err(describe)?;
            if let Some(interval) = interval {
                // Its usual rate works too.
                let _ = device.set_frame_interval(interval);
            }
            // The driver may have chosen something else.
            let format = device.format();
            let packing = packing(format.pixel_format()).ok_or(CameraError::Format)?;
            let size = (format.width() as usize, format.height() as usize);
            let bytes_per_line = format.bytes_per_line() as usize;
            Ok(Self {
                stream: device.into_stream().map_err(describe)?,
                packing,
                size,
                bytes_per_line,
            })
        }
    }

    impl Source for Camera {
        fn frame(&mut self) -> Result<Option<Frame>, CameraError> {
            let mut ready = libc::pollfd {
                fd: self.stream.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: `ready` is one valid pollfd for the whole call.
            let count = unsafe { libc::poll(&mut ready, 1, PATIENCE.as_millis() as i32) };
            if count < 0 {
                let error = io::Error::last_os_error();
                return match error.kind() {
                    io::ErrorKind::Interrupted => Ok(None),
                    _ => Err(error.into()),
                };
            }
            if count == 0 {
                return Ok(None);
            }
            // An unplugged camera is always "ready", and says why when asked for a frame.
            let (packing, size, line) = (self.packing, self.size, self.bytes_per_line);
            self.stream
                .dequeue(|data| Ok(unpack(packing, size, line, &data)))
                .map_err(describe)
        }
    }
}

#[cfg(any(target_os = "macos", windows))]
mod system {
    use super::*;
    use nokhwa::pixel_format::RgbFormat;
    use nokhwa::utils::{
        ApiBackend, CameraFormat, CameraIndex, FrameFormat, RequestedFormat, RequestedFormatType,
    };
    use nokhwa::NokhwaError;

    fn packing(format: FrameFormat) -> Packing {
        match format {
            FrameFormat::MJPEG => Packing::Jpeg,
            FrameFormat::YUYV => Packing::Yuyv,
            FrameFormat::NV12 => Packing::Nv12,
            FrameFormat::GRAY => Packing::Gray,
            FrameFormat::RAWRGB => Packing::Rgb,
            FrameFormat::RAWBGR => Packing::Bgr,
        }
    }

    fn describe(error: NokhwaError) -> CameraError {
        io::Error::other(error.to_string()).into()
    }

    pub fn list() -> Vec<CameraInfo> {
        let cameras = nokhwa::query(ApiBackend::Auto).unwrap_or_default();
        cameras
            .iter()
            .map(|camera| CameraInfo {
                id: camera.index().as_string(),
                name: camera.human_name(),
            })
            .collect()
    }

    /// Ask the user for access. Only macOS has a question to show.
    fn request_access() -> Result<(), CameraError> {
        if nokhwa::nokhwa_check() {
            return Ok(());
        }
        let (answer, answered) = std::sync::mpsc::channel();
        let answer = std::sync::Mutex::new(answer);
        nokhwa::nokhwa_initialize(move |allowed| {
            if let Ok(answer) = answer.lock() {
                let _ = answer.send(allowed);
            }
        });
        match answered.recv() {
            Ok(true) => Ok(()),
            _ => Err(CameraError::Denied),
        }
    }

    pub struct Camera(nokhwa::Camera);

    impl Camera {
        pub fn open(camera: &CameraInfo) -> Result<Self, CameraError> {
            request_access()?;
            let index = camera.id.parse().map_err(|_| CameraError::None)?;
            let any = RequestedFormat::new::<RgbFormat>(RequestedFormatType::None);
            let mut camera =
                nokhwa::Camera::new(CameraIndex::Index(index), any).map_err(describe)?;
            let mut formats = camera.compatible_camera_formats().unwrap_or_default();
            formats.sort_by_key(|format: &CameraFormat| {
                let size = (format.width(), format.height());
                // Among equal ones, a rate that is fast but not wasteful.
                let rate = f64::from(format.frame_rate());
                let rank = rank(packing(format.format()), size, Some(rate));
                (rank, (rate - WANTED_RATE).abs() as u32)
            });
            if let Some(best) = formats.first() {
                let best = RequestedFormat::new::<RgbFormat>(RequestedFormatType::Exact(*best));
                // The format it already has works too.
                let _ = camera.set_camera_requset(best);
            }
            camera.open_stream().map_err(describe)?;
            Ok(Self(camera))
        }
    }

    impl Source for Camera {
        fn frame(&mut self) -> Result<Option<Frame>, CameraError> {
            let buffer = self.0.frame().map_err(describe)?;
            let size = buffer.resolution();
            Ok(unpack(
                packing(buffer.source_frame_format()),
                (size.width() as usize, size.height() as usize),
                0,
                buffer.buffer(),
            ))
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
mod system {
    use super::*;

    pub fn list() -> Vec<CameraInfo> {
        Vec::new()
    }

    pub enum Camera {}

    impl Camera {
        pub fn open(_: &CameraInfo) -> Result<Self, CameraError> {
            Err(CameraError::Unsupported)
        }
    }

    impl Source for Camera {
        fn frame(&mut self) -> Result<Option<Frame>, CameraError> {
            match *self {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::qr::tests::{code, LINK};
    use std::collections::VecDeque;
    use std::sync::mpsc::{channel, Receiver};

    const SIZE: (usize, usize) = (640, 480);

    #[test]
    fn marks_frame_the_middle_and_leave_it_free() {
        let gray = [90; 3];
        let mut frame = Frame {
            width: 640,
            height: 360,
            rgb: Zeroizing::new(gray.repeat(640 * 360)),
        };
        let pixel = |frame: &Frame, x: usize, y: usize| {
            let at = (y * 640 + x) * 3;
            [frame.rgb[at], frame.rgb[at + 1], frame.rgb[at + 2]]
        };
        frame.mark(false);
        // A square of 240 pixels, from 200 to 439 and from 60 to 299.
        for (x, y) in [(200, 60), (439, 60), (200, 299), (439, 299)] {
            assert_eq!(pixel(&frame, x, y), [255; 3]);
        }
        assert_eq!(pixel(&frame, 199, 60), [20; 3]);
        for (x, y) in [(320, 180), (320, 60), (200, 180), (0, 0), (639, 359)] {
            assert_eq!(pixel(&frame, x, y), gray);
        }
        frame.mark(true);
        assert_eq!(pixel(&frame, 200, 60), FOUND_COLOR);
        assert!(!frame.rgb.as_chunks::<3>().0.contains(&[255; 3]));
    }

    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    #[test]
    fn a_smooth_picture_goes_before_a_large_one() {
        let best = |mut offered: Vec<(Packing, (u32, u32), Option<f64>)>| {
            offered.sort_by_key(|&(packing, size, rate)| rank(packing, size, rate));
            (offered[0].0, offered[0].1)
        };
        let small = (Packing::Yuyv, (640, 480), Some(30.0));
        let slow = (Packing::Yuyv, (1280, 720), Some(10.0));
        let jpeg = (Packing::Jpeg, (1280, 720), Some(30.0));
        let tiny = (Packing::Yuyv, (320, 240), Some(30.0));
        assert_eq!(best(vec![slow, tiny, small]), (small.0, small.1));
        assert_eq!(best(vec![small, slow, jpeg]), (jpeg.0, jpeg.1));
        assert_eq!(best(vec![tiny, slow]), (slow.0, slow.1));
        // Virtual cameras may not tell their rate.
        let unknown = (Packing::Yuyv, (1280, 720), None);
        assert_eq!(best(vec![small, unknown]), (unknown.0, unknown.1));
    }

    /// What a camera sees when `text` is held in front of it as a QR code.
    fn view(text: &str) -> Vec<[u8; 3]> {
        let code = code(text, 7, [30, 30, 40, 255], [220, 225, 230, 255]);
        let mut pixels = vec![[120, 90, 60]; SIZE.0 * SIZE.1];
        for (x, y, pixel) in code.enumerate_pixels() {
            let [r, g, b, _] = pixel.0;
            pixels[(y as usize + 50) * SIZE.0 + x as usize + 90] = [r, g, b];
        }
        pixels
    }

    fn frame(pixels: &[[u8; 3]]) -> Frame {
        Frame {
            width: SIZE.0,
            height: SIZE.1,
            rgb: Zeroizing::new(pixels.concat()),
        }
    }

    /// The inverse of `from_yuv`.
    fn to_yuv([r, g, b]: [u8; 3]) -> [u8; 3] {
        let [r, g, b] = [r, g, b].map(f32::from);
        [
            16.0 + 0.257 * r + 0.504 * g + 0.098 * b,
            128.0 - 0.148 * r - 0.291 * g + 0.439 * b,
            128.0 + 0.439 * r - 0.368 * g - 0.071 * b,
        ]
        .map(|value| value.round() as u8)
    }

    fn assert_shows(frame: Option<Frame>, pixels: &[[u8; 3]]) {
        let frame = frame.unwrap();
        assert_eq!((frame.width, frame.height), SIZE);
        assert_eq!(frame.rgb.len(), pixels.len() * 3);
        // The plain background, away from edges that share their color with a neighbor.
        for (got, want) in frame.rgb[..3].iter().zip(pixels[0]) {
            assert!(got.abs_diff(want) <= 4, "{got} for {want}");
        }
        assert_eq!(frame.read(false).unwrap(), Otp::parse(LINK).unwrap());
    }

    #[test]
    fn every_packing_is_unpacked() {
        let pixels = view(LINK);
        let yuv: Vec<_> = pixels.iter().map(|pixel| to_yuv(*pixel)).collect();

        let yuyv: Vec<u8> = yuv
            .as_chunks::<2>()
            .0
            .iter()
            .flat_map(|[a, b]| [a[0], a[1], b[0], a[2]])
            .collect();
        assert_shows(unpack(Packing::Yuyv, SIZE, 0, &yuyv), &pixels);

        let mut nv12: Vec<u8> = yuv.iter().map(|pixel| pixel[0]).collect();
        for y in (0..SIZE.1).step_by(2) {
            let line = &yuv[y * SIZE.0..][..SIZE.0];
            nv12.extend(line.iter().step_by(2).flat_map(|it| [it[1], it[2]]));
        }
        assert_shows(unpack(Packing::Nv12, SIZE, SIZE.0, &nv12), &pixels);

        let bgr: Vec<u8> = pixels.iter().flat_map(|&[r, g, b]| [b, g, r]).collect();
        assert_shows(unpack(Packing::Bgr, SIZE, 0, &bgr), &pixels);
        assert_shows(unpack(Packing::Rgb, SIZE, 0, &pixels.concat()), &pixels);

        // Lines may be longer than the picture is wide.
        let padded: Vec<u8> = pixels
            .chunks(SIZE.0)
            .flat_map(|line| [&line.concat()[..], &[0; 40]].concat())
            .collect();
        let line = SIZE.0 * 3 + 40;
        assert_shows(unpack(Packing::Rgb, SIZE, line, &padded), &pixels);

        let gray: Vec<u8> = pixels.iter().map(|pixel| pixel[1]).collect();
        let frame = unpack(Packing::Gray, SIZE, 0, &gray).unwrap();
        assert!(frame.read(false).is_ok());
    }

    /// Many webcams leave out the tables that every JPEG file has.
    #[test]
    fn jpeg_frames_without_huffman_tables_are_unpacked() {
        let pixels = view(LINK);
        let mut jpeg = Vec::new();
        image::codecs::jpeg::JpegEncoder::new_with_quality(&mut jpeg, 90)
            .encode(
                &pixels.concat(),
                SIZE.0 as u32,
                SIZE.1 as u32,
                image::ExtendedColorType::Rgb8,
            )
            .unwrap();
        assert_shows(unpack(Packing::Jpeg, SIZE, 0, &jpeg), &pixels);

        let mut bare = jpeg[..2].to_vec();
        let mut at = 2;
        // Copy every segment but the tables, up to where the pixels start.
        loop {
            let length = usize::from(u16::from_be_bytes([jpeg[at + 2], jpeg[at + 3]])) + 2;
            if jpeg[at + 1] == 0xda {
                break bare.extend(&jpeg[at..]);
            }
            if jpeg[at + 1] != 0xc4 {
                bare.extend(&jpeg[at..at + length]);
            }
            at += length;
        }
        assert!(bare.len() < jpeg.len());
        assert_shows(unpack(Packing::Jpeg, SIZE, 0, &bare), &pixels);
    }

    #[test]
    fn damaged_frames_are_skipped() {
        for packing in [
            Packing::Jpeg,
            Packing::Yuyv,
            Packing::Nv12,
            Packing::Gray,
            Packing::Rgb,
            Packing::Bgr,
        ] {
            assert!(unpack(packing, SIZE, 0, &[]).is_none(), "{packing:?}");
            assert!(
                unpack(packing, SIZE, 0, &[0; 1000]).is_none(),
                "{packing:?}"
            );
        }
    }

    #[test]
    fn previews_are_scaled_and_mirrored() {
        let frame = Frame {
            width: 4,
            height: 2,
            rgb: Zeroizing::new([[10_u8; 3], [20; 3], [100; 3], [200; 3]].concat().repeat(2)),
        };
        assert_eq!(*frame.preview(2, 1).rgb, [150, 150, 150, 15, 15, 15]);
        assert_eq!(frame.preview(2, 1).rgba()[..5], [150, 150, 150, 255, 15]);
        // Larger than the frame, too.
        assert_eq!(frame.preview(8, 4).rgb.len(), 8 * 4 * 3);
        assert_eq!(frame.fit(100, 100), (100, 50));
        assert_eq!(frame.fit(100, 10), (20, 10));
        assert_eq!(frame.fit(0, 0), (1, 1));
    }

    #[test]
    fn cameras_are_chosen_by_id_or_name() {
        let camera = |id: &str, name: &str| CameraInfo {
            id: id.into(),
            name: name.into(),
        };
        let cameras = vec![camera("/dev/video0", "Front"), camera("/dev/video2", "USB")];
        let choose = |name: Option<&str>| choose(name.map(Into::into), cameras.clone());
        assert_eq!(choose(None).unwrap(), cameras[0]);
        assert_eq!(choose(Some("/dev/video2")).unwrap(), cameras[1]);
        assert_eq!(choose(Some("USB")).unwrap(), cameras[1]);
        let error = choose(Some("nope")).unwrap_err().to_string();
        assert!(error.contains("/dev/video0 (Front), /dev/video2 (USB)"));
        assert!(matches!(
            super::choose(None, Vec::new()),
            Err(CameraError::None)
        ));
    }

    enum Step {
        Show(&'static str),
        Wait,
        Fail,
        Panic,
    }

    /// Plays its steps, then waits for a frame that never comes.
    struct Fake(VecDeque<Step>, Arc<AtomicBool>);

    impl Source for Fake {
        fn frame(&mut self) -> Result<Option<Frame>, CameraError> {
            match self.0.pop_front() {
                Some(Step::Show(text)) => Ok(Some(frame(&view(text)))),
                Some(Step::Fail) => Err(CameraError::Busy),
                Some(Step::Panic) => panic!("expected by the test"),
                Some(Step::Wait) | None => {
                    std::thread::sleep(Duration::from_millis(5));
                    Ok(None)
                }
            }
        }
    }

    impl Drop for Fake {
        fn drop(&mut self) {
            self.1.store(true, Ordering::SeqCst);
        }
    }

    fn play(steps: impl Into<VecDeque<Step>>) -> (Scan, Receiver<(ScanEvent, bool)>) {
        let off = Arc::new(AtomicBool::new(false));
        let fake = Fake(steps.into(), off.clone());
        let (events, received) = channel();
        let scan = start_from(
            move || Ok(fake),
            move |event| {
                let _ = events.send((event, off.load(Ordering::SeqCst)));
            },
        );
        (scan.unwrap(), received)
    }

    #[test]
    fn other_codes_do_not_end_a_scan() {
        // Every other frame is read inverted, which hides a normal code.
        let (_scan, events) = play([
            Step::Show("https://example.com"),
            Step::Wait,
            Step::Show(LINK),
            Step::Show(LINK),
        ]);
        let events: Vec<_> = events.iter().map(|(event, _)| event).collect();
        assert!(matches!(
            events[..],
            [
                ScanEvent::Frame(_),
                ScanEvent::Rejected(QrError::OtherCode),
                ScanEvent::Frame(_),
                ScanEvent::Frame(_),
                ScanEvent::Found(_)
            ]
        ));
    }

    #[test]
    fn the_camera_is_off_before_the_result_arrives() {
        let (_scan, events) = play([Step::Show(LINK)]);
        assert!(matches!(
            events.recv().unwrap(),
            (ScanEvent::Frame(_), false)
        ));
        let (event, off) = events.recv().unwrap();
        assert!(matches!(event, ScanEvent::Found(otp) if otp == Otp::parse(LINK).unwrap()));
        assert!(off);
        // And the thread is gone.
        assert!(events.recv().is_err());
    }

    #[test]
    fn dropping_a_scan_turns_the_camera_off_without_another_word() {
        let (scan, events) = play([]);
        drop(scan);
        assert!(events.recv_timeout(Duration::from_secs(5)).is_err());
        // Disconnected rather than timed out: the thread and its camera are gone.
        assert!(matches!(
            events.try_recv(),
            Err(std::sync::mpsc::TryRecvError::Disconnected)
        ));
    }

    #[test]
    fn failures_and_panics_are_reported() {
        let (_scan, events) = play([Step::Fail]);
        let (event, off) = events.recv().unwrap();
        assert!(matches!(event, ScanEvent::Failed(CameraError::Busy)) && off);

        let (_scan, events) = play([Step::Panic]);
        let (event, off) = events.recv().unwrap();
        assert!(matches!(event, ScanEvent::Failed(CameraError::Failed(_))) && off);
    }
}
