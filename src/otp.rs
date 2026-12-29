//! Two-factor codes: time-based one-time passwords (TOTP, RFC 6238).
//!
//! A site hands out a secret once, as a base32 "setup key" or an `otpauth://` link, usually
//! inside a QR code. Codes are computed from that secret and the clock alone, so nothing here
//! uses the network. Counter-based codes (HOTP) are refused: each one would have to be saved.

use hmac::digest::{common::BlockSizeUser, Digest};
use hmac::{KeyInit, Mac, SimpleHmac};
use percent_encoding::percent_decode_str;
use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;
use zeroize::Zeroizing;

const MIN_DIGITS: u32 = 6;
const MAX_DIGITS: u32 = 8;
const MAX_PERIOD: u64 = 3600;
/// Base32 characters. Sites use 16 to 128; this only bounds what a vault can be made to hold.
const MAX_SECRET_LENGTH: usize = 1024;

/// None of these repeat the input, which may be a secret with a typo in it.
#[derive(Error, Debug, Clone, Copy, PartialEq, Eq)]
pub enum OtpError {
    #[error("The setup key is empty")]
    Empty,
    #[error("The setup key may only contain the letters A-Z and the digits 2-7")]
    InvalidCharacter,
    #[error("The setup key is incomplete or has extra characters")]
    InvalidLength,
    #[error("The setup key is too long")]
    TooLong,
    #[error("The otpauth:// link is not valid")]
    InvalidLink,
    #[error("Counter-based (HOTP) codes are not supported, only time-based (TOTP) ones")]
    CounterBased,
    #[error("This kind of otpauth:// link is not supported")]
    UnsupportedLink,
    #[error("Codes must use SHA1, SHA256, or SHA512")]
    UnsupportedAlgorithm,
    #[error("Codes must have 6 to 8 digits")]
    InvalidDigits,
    #[error("Codes must change every 1 to 3600 seconds")]
    InvalidPeriod,
    #[error("The system clock is set before 1970")]
    InvalidClock,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Algorithm {
    #[default]
    Sha1,
    Sha256,
    Sha512,
}

/// A base32 secret: upper case, without spaces or padding. Wiped when dropped, never printed.
#[derive(Clone, PartialEq, Eq)]
struct OtpSecret(Zeroizing<String>);

impl std::fmt::Debug for OtpSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[redacted]")
    }
}

impl Serialize for OtpSecret {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

/// Not checked here, so that a vault with a damaged secret still opens and can be fixed.
impl<'de> Deserialize<'de> for OtpSecret {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Ok(Self(Zeroizing::new(String::deserialize(deserializer)?)))
    }
}

impl OtpSecret {
    /// Accept a secret the way sites show it: in groups, in lower case, or padded.
    fn parse(text: &str) -> Result<Self, OtpError> {
        let text = text.trim_end_matches(|c: char| c == '=' || c.is_whitespace());
        // Sized up front: a growing string would leave unwiped copies behind.
        let mut secret = Zeroizing::new(String::with_capacity(text.len()));
        for c in text.chars().filter(|c| !c.is_whitespace() && *c != '-') {
            secret.push(c.to_ascii_uppercase());
        }
        let secret = Self(secret);
        secret.decode()?;
        Ok(secret)
    }

    fn decode(&self) -> Result<Zeroizing<Vec<u8>>, OtpError> {
        if self.0.is_empty() {
            return Err(OtpError::Empty);
        }
        if self.0.len() > MAX_SECRET_LENGTH {
            return Err(OtpError::TooLong);
        }
        let mut bytes = Zeroizing::new(Vec::with_capacity(self.0.len() * 5 / 8));
        let (mut buffer, mut bits) = (0u32, 0);
        for c in self.0.bytes() {
            let value = match c {
                b'A'..=b'Z' => c - b'A',
                b'2'..=b'7' => c - b'2' + 26,
                _ => return Err(OtpError::InvalidCharacter),
            };
            buffer = (buffer << 5) | u32::from(value);
            bits += 5;
            if bits >= 8 {
                bits -= 8;
                bytes.push((buffer >> bits) as u8);
                buffer &= (1 << bits) - 1;
            }
        }
        // No whole number of bytes encodes to these lengths, so a character is missing.
        if matches!(self.0.len() % 8, 1 | 3 | 6) {
            return Err(OtpError::InvalidLength);
        }
        Ok(bytes)
    }
}

/// Everything needed to compute an entry's two-factor codes.
///
/// Unknown fields are refused: dropping one on the next save could change the codes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Otp {
    #[serde(default)]
    algorithm: Algorithm,
    #[serde(default = "default_digits")]
    digits: u32,
    /// Seconds until the code changes.
    #[serde(default = "default_period")]
    period: u64,
    secret: OtpSecret,
}

fn default_digits() -> u32 {
    6
}

fn default_period() -> u64 {
    30
}

/// A code and how long it stays the current one.
pub struct OtpCode {
    pub code: Zeroizing<String>,
    /// Never zero.
    pub seconds_left: u64,
}

impl OtpCode {
    /// Split in the middle, which is easier to read and type: `123 456`.
    pub fn grouped(&self) -> Zeroizing<String> {
        let (left, right) = self.code.split_at(self.code.len() / 2);
        Zeroizing::new(format!("{left} {right}"))
    }
}

impl Otp {
    /// Read what a site shows during setup: a setup key, or an `otpauth://` link.
    pub fn parse(input: &str) -> Result<Self, OtpError> {
        let input = input.trim();
        match split_prefix_ignoring_case(input, "otpauth://") {
            Some(link) => Self::parse_link(link),
            None => Ok(Self {
                algorithm: Algorithm::default(),
                digits: default_digits(),
                period: default_period(),
                secret: OtpSecret::parse(input)?,
            }),
        }
    }

    /// `totp/<label>?secret=...&algorithm=...&digits=...&period=...`. The label and issuer only
    /// name the account, which the entry's key already does.
    fn parse_link(link: &str) -> Result<Self, OtpError> {
        let link = link.split('#').next().unwrap_or_default();
        let (path, query) = link.split_once('?').ok_or(OtpError::InvalidLink)?;
        let kind = path.split('/').next().unwrap_or_default();
        if kind.eq_ignore_ascii_case("hotp") {
            return Err(OtpError::CounterBased);
        }
        if !kind.eq_ignore_ascii_case("totp") {
            return Err(OtpError::UnsupportedLink);
        }

        let (mut secret, mut algorithm, mut digits, mut period) = (None, None, None, None);
        for parameter in query.split('&').filter(|parameter| !parameter.is_empty()) {
            let (name, value) = parameter.split_once('=').unwrap_or((parameter, ""));
            let value = Zeroizing::new(
                percent_decode_str(value)
                    .decode_utf8()
                    .map_err(|_| OtpError::InvalidLink)?
                    .into_owned(),
            );
            // Two different answers would make it a guess which code the site expects.
            let repeated = match name.to_ascii_lowercase().as_str() {
                "secret" => secret.replace(OtpSecret::parse(&value)?).is_some(),
                "algorithm" => algorithm.replace(parse_algorithm(&value)?).is_some(),
                "digits" => {
                    let parsed = value.parse().map_err(|_| OtpError::InvalidDigits)?;
                    digits.replace(parsed).is_some()
                }
                "period" => {
                    let parsed = value.parse().map_err(|_| OtpError::InvalidPeriod)?;
                    period.replace(parsed).is_some()
                }
                // Steam's codes are letters, computed differently.
                "encoder" => return Err(OtpError::UnsupportedLink),
                _ => false,
            };
            if repeated {
                return Err(OtpError::InvalidLink);
            }
        }
        let otp = Self {
            algorithm: algorithm.unwrap_or_default(),
            digits: digits.unwrap_or_else(default_digits),
            period: period.unwrap_or_else(default_period),
            secret: secret.ok_or(OtpError::Empty)?,
        };
        otp.validate()?;
        Ok(otp)
    }

    /// Whether codes can be computed, for data that did not come from [`Otp::parse`].
    pub fn validate(&self) -> Result<(), OtpError> {
        if !(MIN_DIGITS..=MAX_DIGITS).contains(&self.digits) {
            return Err(OtpError::InvalidDigits);
        }
        if !(1..=MAX_PERIOD).contains(&self.period) {
            return Err(OtpError::InvalidPeriod);
        }
        self.secret.decode().map(drop)
    }

    /// The code at `now`.
    pub fn code_at(&self, now: SystemTime) -> Result<OtpCode, OtpError> {
        self.validate()?;
        let now = now
            .duration_since(UNIX_EPOCH)
            .map_err(|_| OtpError::InvalidClock)?
            .as_secs();
        let key = self.secret.decode()?;
        let counter = now / self.period;
        let number = match self.algorithm {
            Algorithm::Sha1 => truncated_hmac::<sha1::Sha1>(&key, counter),
            Algorithm::Sha256 => truncated_hmac::<sha2::Sha256>(&key, counter),
            Algorithm::Sha512 => truncated_hmac::<sha2::Sha512>(&key, counter),
        } % 10u32.pow(self.digits);
        let width = self.digits as usize;
        Ok(OtpCode {
            code: Zeroizing::new(format!("{number:0width$}")),
            seconds_left: self.period - now % self.period,
        })
    }
}

fn parse_algorithm(name: &str) -> Result<Algorithm, OtpError> {
    match name.to_ascii_uppercase().replace('-', "").as_str() {
        "SHA1" => Ok(Algorithm::Sha1),
        "SHA256" => Ok(Algorithm::Sha256),
        "SHA512" => Ok(Algorithm::Sha512),
        _ => Err(OtpError::UnsupportedAlgorithm),
    }
}

fn split_prefix_ignoring_case<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    let (start, rest) = text.split_at_checked(prefix.len())?;
    start.eq_ignore_ascii_case(prefix).then_some(rest)
}

/// HOTP's 31-bit number for `counter` (RFC 4226, section 5.3).
fn truncated_hmac<D: Digest + BlockSizeUser>(key: &[u8], counter: u64) -> u32 {
    let mut mac = <SimpleHmac<D> as KeyInit>::new_from_slice(key).expect("HMAC takes any key");
    mac.update(&counter.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let offset = usize::from(digest[digest.len() - 1] & 0x0f);
    let mut number = [0; 4];
    number.copy_from_slice(&digest[offset..offset + 4]);
    u32::from_be_bytes(number) & 0x7fff_ffff
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn at(seconds: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(seconds)
    }

    fn code(otp: &Otp, seconds: u64) -> String {
        otp.code_at(at(seconds)).unwrap().code.to_string()
    }

    /// RFC 6238, appendix B. Each algorithm uses its own secret, as long as its digest.
    #[test]
    fn codes_match_the_standard() {
        let sha1 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        let sha256 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA";
        let sha512 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNA";
        for (time, expected) in [
            (59, ["94287082", "46119246", "90693936"]),
            (1_111_111_109, ["07081804", "68084774", "25091201"]),
            (1_111_111_111, ["14050471", "67062674", "99943326"]),
            (1_234_567_890, ["89005924", "91819424", "93441116"]),
            (2_000_000_000, ["69279037", "90698825", "38618901"]),
            (20_000_000_000, ["65353130", "77737706", "47863826"]),
        ] {
            for ((name, secret), expected) in
                [("SHA1", sha1), ("SHA256", sha256), ("SHA512", sha512)]
                    .into_iter()
                    .zip(expected)
            {
                let link =
                    format!("otpauth://totp/x?secret={secret}&algorithm={name}&digits=8&period=30");
                assert_eq!(
                    code(&Otp::parse(&link).unwrap(), time),
                    expected,
                    "{name} at {time}"
                );
            }
        }
    }

    #[test]
    fn setup_keys_are_read_the_way_sites_show_them() {
        let plain = Otp::parse("JBSWY3DPEHPK3PXP").unwrap();
        for input in [
            "jbsw y3dp ehpk 3pxp",
            "  JBSW-Y3DP-EHPK-3PXP\n",
            "JBSWY3DPEHPK3PXP======",
            "otpauth://totp/Site:me%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=Site",
            "OTPAUTH://TOTP/x?Secret=jbswy3dpehpk3pxp&algorithm=sha-1&digits=6&period=30&image=y",
            "otpauth://totp/x?secret=JBSW%20Y3DPEHPK3PXP%3D%3D#fragment",
        ] {
            assert_eq!(Otp::parse(input).as_ref(), Ok(&plain), "{input}");
        }
    }

    #[test]
    fn unusable_setup_keys_are_refused() {
        for (input, error) in [
            ("", OtpError::Empty),
            (" - = ", OtpError::Empty),
            ("JBSWY3DPEHPK3P", OtpError::InvalidLength),
            ("JBSWY3DPEHPK3PX1", OtpError::InvalidCharacter),
            ("JBSW=Y3DP", OtpError::InvalidCharacter),
            ("https://example.com", OtpError::InvalidCharacter),
            ("otpauth://totp/x", OtpError::InvalidLink),
            ("otpauth://totp/x?issuer=y", OtpError::Empty),
            (
                "otpauth://hotp/x?secret=JBSWY3DP&counter=1",
                OtpError::CounterBased,
            ),
            (
                "otpauth://steam/x?secret=JBSWY3DP",
                OtpError::UnsupportedLink,
            ),
            (
                "otpauth://totp/x?secret=JBSWY3DP&encoder=steam",
                OtpError::UnsupportedLink,
            ),
            (
                "otpauth://totp/x?secret=JBSWY3DP&secret=JBSWY3DP",
                OtpError::InvalidLink,
            ),
            (
                "otpauth://totp/x?secret=JBSWY3DP&algorithm=MD5",
                OtpError::UnsupportedAlgorithm,
            ),
            (
                "otpauth://totp/x?secret=JBSWY3DP&digits=9",
                OtpError::InvalidDigits,
            ),
            (
                "otpauth://totp/x?secret=JBSWY3DP&period=0",
                OtpError::InvalidPeriod,
            ),
            (
                "otpauth://totp/x?secret=JBSWY3DP&period=-1",
                OtpError::InvalidPeriod,
            ),
            ("otpauth://totp/x?secret=%FF", OtpError::InvalidLink),
        ] {
            assert_eq!(Otp::parse(input), Err(error), "{input}");
        }
        assert_eq!(Otp::parse(&"A".repeat(2000)), Err(OtpError::TooLong));
    }

    #[test]
    fn a_code_lasts_until_the_period_ends() {
        let otp = Otp::parse("JBSWY3DPEHPK3PXP").unwrap();
        let left = |seconds| otp.code_at(at(seconds)).unwrap().seconds_left;
        assert_eq!((left(60), left(61), left(89), left(90)), (30, 29, 1, 30));
        assert_eq!(code(&otp, 60), code(&otp, 89));
        assert_ne!(code(&otp, 89), code(&otp, 90));
        assert!(matches!(
            otp.code_at(UNIX_EPOCH - Duration::from_secs(1)),
            Err(OtpError::InvalidClock)
        ));
    }

    #[test]
    fn codes_keep_leading_zeros_and_are_grouped() {
        let code = |code: &str| OtpCode {
            code: Zeroizing::new(code.into()),
            seconds_left: 1,
        };
        assert_eq!(*code("012345").grouped(), "012 345");
        assert_eq!(*code("01234567").grouped(), "0123 4567");
    }

    #[test]
    fn secrets_are_never_printed() {
        let otp = Otp::parse("JBSWY3DPEHPK3PXP").unwrap();
        assert!(!format!("{otp:?}").contains("JBSW"));
    }

    #[test]
    fn stored_settings_round_trip_and_unknown_ones_are_refused() {
        let otp =
            Otp::parse("otpauth://totp/x?secret=JBSWY3DP&algorithm=SHA512&digits=8&period=60")
                .unwrap();
        let json = serde_json::to_string(&otp).unwrap();
        assert_eq!(
            json,
            r#"{"algorithm":"SHA512","digits":8,"period":60,"secret":"JBSWY3DP"}"#
        );
        assert_eq!(serde_json::from_str::<Otp>(&json).unwrap(), otp);
        let short: Otp = serde_json::from_str(r#"{"secret":"JBSWY3DP"}"#).unwrap();
        assert_eq!(short, Otp::parse("JBSWY3DP").unwrap());
        assert!(serde_json::from_str::<Otp>(r#"{"secret":"JBSWY3DP","skew":1}"#).is_err());
    }
}
