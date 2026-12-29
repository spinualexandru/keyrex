//! Reading a two-factor setup key out of a QR code, in a picture or a camera frame.
//!
//! Pictures come from anywhere, so their size is limited before they are decoded. Everything
//! happens in memory: neither a picture nor what its code says is written to disk.

use crate::otp::{Otp, OtpError};
use image::{DynamicImage, GrayAlphaImage, GrayImage, ImageReader, Limits};
use std::fs::File;
use std::io::{self, Cursor, Read};
use std::path::Path;
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

/// A photo from a phone is around 10 MB.
const MAX_FILE_SIZE: u64 = 64 * 1024 * 1024;
const MAX_SIDE: u32 = 20_000;
/// Decoded, a 100-megapixel photo with transparency takes 400 MB.
const MAX_DECODED: u64 = 512 * 1024 * 1024;
/// Codes are found more reliably, and much faster, in pictures no larger than this.
const COMFORTABLE_SIDE: u32 = 1600;
/// The most a QR code can hold is 2953 bytes.
const MAX_CONTENT: usize = 4096;

/// None of these repeat what a code says, which may be a secret.
#[derive(Error, Debug)]
pub enum QrError {
    #[error("The picture could not be read: {0}")]
    Read(#[from] io::Error),
    #[error("The picture is too large")]
    TooLarge,
    #[error("This is not a PNG, JPEG, WebP, GIF, or BMP picture")]
    NotAPicture,
    #[error("No QR code was found in the picture. Make sure all of it is visible and sharp")]
    NoCode,
    #[error("The QR code is not for setting up two-factor codes")]
    OtherCode,
    #[error("The picture shows several setup QR codes. Crop it to the one you want")]
    SeveralCodes,
    #[error("This QR code moves accounts between authenticator apps, which is not supported. Use the QR code or setup key from the site itself")]
    AccountTransfer,
    #[error("The QR code cannot be used. {0}")]
    Setup(#[from] OtpError),
}

/// Find the setup QR code in a picture file.
pub fn read_file(path: &Path) -> Result<Otp, QrError> {
    let file = File::open(path)?;
    // Reading a directory fails with a confusing message on some systems, and a pipe or device
    // might never end.
    if !file.metadata()?.is_file() {
        return Err(QrError::NotAPicture);
    }
    read_from(file)
}

/// Find the setup QR code in a picture read to its end.
pub fn read_from(reader: impl Read) -> Result<Otp, QrError> {
    let mut bytes = Zeroizing::new(Vec::new());
    reader.take(MAX_FILE_SIZE + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_FILE_SIZE {
        return Err(QrError::TooLarge);
    }
    read_bytes(&bytes)
}

/// Find the setup QR code in an encoded picture, such as a PNG.
pub fn read_bytes(bytes: &[u8]) -> Result<Otp, QrError> {
    let mut reader = ImageReader::new(Cursor::new(bytes)).with_guessed_format()?;
    let mut limits = Limits::default();
    limits.max_image_width = Some(MAX_SIDE);
    limits.max_image_height = Some(MAX_SIDE);
    limits.max_alloc = Some(MAX_DECODED);
    reader.limits(limits);
    match reader.decode() {
        Ok(picture) => read_picture(picture),
        Err(image::ImageError::Limits(_)) => Err(QrError::TooLarge),
        Err(_) => Err(QrError::NotAPicture),
    }
}

/// Find the setup QR code in uncompressed pixels, four bytes each: red, green, blue, opacity.
pub fn read_rgba(width: usize, height: usize, pixels: Vec<u8>) -> Result<Otp, QrError> {
    let size = u32::try_from(width).ok().zip(u32::try_from(height).ok());
    size.and_then(|(width, height)| image::RgbaImage::from_raw(width, height, pixels))
        .ok_or(QrError::NotAPicture)
        .and_then(|picture| read_picture(picture.into()))
}

fn read_picture(picture: DynamicImage) -> Result<Otp, QrError> {
    let see_through = picture.color().has_alpha();
    let mut picture: GrayAlphaImage = picture.into_luma_alpha8();
    let mut result = Err(QrError::NoCode);
    // A code with a transparent background is drawn for a light page or for a dark one.
    for page in if see_through { &[255, 0][..] } else { &[255] } {
        let mut flat = GrayImage::from_fn(picture.width(), picture.height(), |x, y| {
            let [light, opacity] = picture.get_pixel(x, y).0.map(u32::from);
            image::Luma([((light * opacity + page * (255 - opacity)) / 255) as u8])
        });
        result = read_gray(&flat);
        flat.as_mut().zeroize();
        if !matches!(result, Err(QrError::NoCode)) {
            break;
        }
    }
    picture.as_mut().zeroize();
    result
}

fn read_gray(picture: &GrayImage) -> Result<Otp, QrError> {
    let (width, height) = picture.dimensions();
    let longest = width.max(height);
    if longest > COMFORTABLE_SIDE {
        let scaled = |side: u32| {
            (u64::from(side) * u64::from(COMFORTABLE_SIDE) / u64::from(longest)).max(1) as u32
        };
        let mut small = image::imageops::thumbnail(picture, scaled(width), scaled(height));
        let result = read_gray(&small);
        small.as_mut().zeroize();
        if !matches!(result, Err(QrError::NoCode)) {
            return result;
        }
    }
    let pixel = |x: usize, y: usize| picture.as_raw()[y * width as usize + x];
    let (width, height) = (width as usize, height as usize);
    match scan(width, height, pixel) {
        // Pages with a dark theme may show light codes on a dark background.
        Err(QrError::NoCode) => scan(width, height, |x, y| 255 - pixel(x, y)),
        result => result,
    }
}

/// Find the setup QR code among pixels given by their brightness.
pub(crate) fn scan(
    width: usize,
    height: usize,
    brightness: impl FnMut(usize, usize) -> u8,
) -> Result<Otp, QrError> {
    // The search looks at the corners of the picture without checking that there are any.
    if width < 21 || height < 21 {
        return Err(QrError::NoCode);
    }
    let mut picture = rqrr::PreparedImage::prepare_from_greyscale(width, height, brightness);
    let contents = picture.detect_grids().into_iter().filter_map(|code| {
        let mut content = Zeroizing::new(Vec::with_capacity(MAX_CONTENT));
        // Fails for things that only look like a code, and for blurred ones.
        code.decode_to(&mut *content).ok()?;
        Some(content)
    });
    choose(contents)
}

/// Pick the setup link among everything the codes in a picture say. Setup pages also show
/// codes for downloading an app, for example.
fn choose(contents: impl Iterator<Item = Zeroizing<Vec<u8>>>) -> Result<Otp, QrError> {
    let mut found: Option<Otp> = None;
    let mut otherwise = QrError::NoCode;
    for content in contents {
        let text = std::str::from_utf8(&content).unwrap_or_default().trim();
        if starts_with_ignoring_case(text, "otpauth-migration:") {
            otherwise = QrError::AccountTransfer;
        } else if starts_with_ignoring_case(text, "otpauth:") {
            match Otp::parse(text) {
                // The same code may be seen twice.
                Ok(otp) if found.as_ref().is_none_or(|found| *found == otp) => found = Some(otp),
                Ok(_) => return Err(QrError::SeveralCodes),
                Err(error) => otherwise = error.into(),
            }
        } else if matches!(otherwise, QrError::NoCode) {
            otherwise = QrError::OtherCode;
        }
    }
    found.ok_or(otherwise)
}

fn starts_with_ignoring_case(text: &str, prefix: &str) -> bool {
    text.get(..prefix.len())
        .is_some_and(|start| start.eq_ignore_ascii_case(prefix))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use image::{ImageFormat, Rgba, RgbaImage};
    use qrcode::{EcLevel, QrCode};
    use std::time::{Duration, UNIX_EPOCH};

    pub(crate) const LINK: &str =
        "otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&issuer=GitHub";

    fn expected() -> Otp {
        Otp::parse("JBSWY3DPEHPK3PXP").unwrap()
    }

    /// A code with the margin the standard asks for.
    pub(crate) fn code(text: &str, module: u32, dark: [u8; 4], light: [u8; 4]) -> RgbaImage {
        let code = QrCode::with_error_correction_level(text, EcLevel::M).unwrap();
        let width = code.width() as u32;
        let colors = code.to_colors();
        RgbaImage::from_fn((width + 8) * module, (width + 8) * module, |x, y| {
            let (x, y) = ((x / module).wrapping_sub(4), (y / module).wrapping_sub(4));
            let is_dark =
                x < width && y < width && colors[(y * width + x) as usize] == qrcode::Color::Dark;
            Rgba(if is_dark { dark } else { light })
        })
    }

    const BLACK: [u8; 4] = [0, 0, 0, 255];
    const WHITE: [u8; 4] = [255; 4];

    fn read(picture: RgbaImage) -> Result<Otp, QrError> {
        read_picture(picture.into())
    }

    fn encode(picture: &RgbaImage, format: ImageFormat) -> Vec<u8> {
        let mut bytes = Cursor::new(Vec::new());
        let picture = DynamicImage::from(picture.clone());
        // JPEG has no transparency.
        let picture = DynamicImage::from(picture.into_rgb8());
        picture.write_to(&mut bytes, format).unwrap();
        bytes.into_inner()
    }

    #[test]
    fn every_advertised_format_is_read() {
        let picture = code(LINK, 6, BLACK, WHITE);
        for format in [
            ImageFormat::Png,
            ImageFormat::Jpeg,
            ImageFormat::WebP,
            ImageFormat::Gif,
            ImageFormat::Bmp,
        ] {
            let otp = read_bytes(&encode(&picture, format));
            assert_eq!(otp.unwrap(), expected(), "{format:?}");
        }
        let (width, height) = picture.dimensions();
        let otp = read_rgba(width as usize, height as usize, picture.into_raw());
        assert_eq!(otp.unwrap(), expected());
    }

    #[test]
    fn the_settings_in_the_link_are_kept() {
        let link = "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=8&period=60&algorithm=SHA256";
        let otp = read(code(link, 5, BLACK, WHITE)).unwrap();
        assert_eq!(otp, Otp::parse(link).unwrap());
        let at = UNIX_EPOCH + Duration::from_secs(59);
        assert_eq!(otp.code_at(at).unwrap().code.len(), 8);
    }

    #[test]
    fn codes_are_read_however_a_page_draws_them() {
        const CLEAR: [u8; 4] = [0; 4];
        for (dark, light) in [
            (BLACK, WHITE),
            // A dark theme.
            ([230, 230, 230, 255], [20, 20, 30, 255]),
            // Transparent backgrounds, made for a light page and a dark one.
            (BLACK, CLEAR),
            (WHITE, CLEAR),
            // Colored.
            ([40, 30, 120, 255], [250, 240, 220, 255]),
        ] {
            let otp = read(code(LINK, 4, dark, light));
            assert_eq!(otp.unwrap(), expected(), "{dark:?} on {light:?}");
        }
    }

    #[test]
    fn a_small_code_in_a_large_screenshot_is_found() {
        for (width, height) in [(1920, 1080), (3840, 2160)] {
            let mut screen = RgbaImage::from_pixel(width, height, Rgba([245, 245, 250, 255]));
            image::imageops::overlay(&mut screen, &code(LINK, 4, BLACK, WHITE), 700, 300);
            assert_eq!(read(screen).unwrap(), expected(), "{width}x{height}");
        }
    }

    #[test]
    fn a_turned_photo_is_read() {
        let mut photo = RgbaImage::from_pixel(1280, 960, Rgba([90, 80, 70, 255]));
        let code = code(LINK, 12, BLACK, WHITE);
        let (sin, cos) = 0.3_f32.sin_cos();
        for (x, y, pixel) in photo.enumerate_pixels_mut() {
            let (dx, dy) = (x as f32 - 640.0, y as f32 - 480.0);
            let half = code.width() as f32 / 2.0;
            let (u, v) = (dx * cos + dy * sin + half, dy * cos - dx * sin + half);
            if u >= 0.0 && v >= 0.0 && (u as u32) < code.width() && (v as u32) < code.height() {
                *pixel = *code.get_pixel(u as u32, v as u32);
            }
        }
        let photo = image::imageops::blur(&photo, 2.0);
        assert_eq!(read(photo).unwrap(), expected());
    }

    /// Several codes beside each other.
    fn page(texts: &[&str]) -> RgbaImage {
        let mut page = RgbaImage::from_pixel(1500, 500, Rgba(WHITE));
        for (index, text) in texts.iter().enumerate() {
            let code = code(text, 5, BLACK, WHITE);
            image::imageops::overlay(&mut page, &code, index as i64 * 480, 20);
        }
        page
    }

    #[test]
    fn the_setup_code_is_picked_among_others() {
        let app = "https://example.com/get-the-app";
        assert_eq!(read(page(&[app, LINK])).unwrap(), expected());
        assert_eq!(read(page(&[LINK, app, LINK])).unwrap(), expected());
        assert!(matches!(read(page(&[app])), Err(QrError::OtherCode)));

        let other = "otpauth://totp/Bank?secret=KRSXG5CTMVRXEZLU";
        assert!(matches!(
            read(page(&[LINK, other])),
            Err(QrError::SeveralCodes)
        ));
    }

    #[test]
    fn unusable_codes_say_why() {
        let read = |text: &str| read(code(text, 5, BLACK, WHITE)).unwrap_err();
        assert!(matches!(
            read("otpauth-migration://offline?data=CjEKCkhlbGxvId6tvu8"),
            QrError::AccountTransfer
        ));
        assert!(matches!(
            read("otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP&counter=0"),
            QrError::Setup(OtpError::CounterBased)
        ));
        // Text that would pass for a setup key if it had been typed.
        assert!(matches!(read("JBSWY3DPEHPK3PXP"), QrError::OtherCode));
        let error = read("otpauth://totp/x?secret=NOT0VALID1");
        assert!(!error.to_string().contains("NOT0VALID"), "{error}");
    }

    #[test]
    fn bad_pictures_are_refused() {
        let blank = RgbaImage::from_pixel(300, 300, Rgba(WHITE));
        assert!(matches!(read(blank), Err(QrError::NoCode)));
        for side in [1, 2, 20] {
            let tiny = RgbaImage::from_pixel(side, side, Rgba(WHITE));
            assert!(matches!(read(tiny), Err(QrError::NoCode)));
        }
        for junk in [&b""[..], b"hello", b"\x89PNG\r\n\x1a\n", b"%PDF-1.7"] {
            assert!(matches!(read_bytes(junk), Err(QrError::NotAPicture)));
        }
        let png = encode(&code(LINK, 6, BLACK, WHITE), ImageFormat::Png);
        assert!(matches!(
            read_bytes(&png[..png.len() / 3]),
            Err(QrError::NotAPicture)
        ));
        assert!(matches!(
            read_rgba(10, 10, vec![0; 5]),
            Err(QrError::NotAPicture)
        ));
    }

    /// A few bytes can claim to be a picture that would not fit in memory.
    #[test]
    fn a_picture_that_claims_to_be_huge_is_refused() {
        let mut bmp = encode(
            &RgbaImage::from_pixel(30, 30, Rgba(WHITE)),
            ImageFormat::Bmp,
        );
        bmp[18..22].copy_from_slice(&60_000_i32.to_le_bytes());
        bmp[22..26].copy_from_slice(&60_000_i32.to_le_bytes());
        assert!(matches!(
            read_bytes(&bmp),
            Err(QrError::TooLarge | QrError::NotAPicture)
        ));
        let endless = io::repeat(0).take(MAX_FILE_SIZE * 2);
        assert!(matches!(read_from(endless), Err(QrError::TooLarge)));
    }

    #[test]
    fn files_are_read_and_directories_refused() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("code.png");
        std::fs::write(
            &path,
            encode(&code(LINK, 6, BLACK, WHITE), ImageFormat::Png),
        )
        .unwrap();
        assert_eq!(read_file(&path).unwrap(), expected());
        assert!(read_file(directory.path()).is_err());
        assert!(matches!(
            read_file(&directory.path().join("missing.png")),
            Err(QrError::Read(_))
        ));
    }
}
