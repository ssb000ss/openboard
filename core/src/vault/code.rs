//! One-time codes (TOTP, RFC 6238), as authenticator apps show them.

use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use zeroize::Zeroizing;

use crate::error::CoreError;

const LETTERS: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// The code for now, and how long it lasts.
#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct VaultCode {
    pub code: String,
    pub seconds_left: u32,
    pub period: u32,
}

enum Hash {
    Sha1,
    Sha256,
    Sha512,
}

/// What a site gives to set up an authenticator app: a key in base 32, or an `otpauth://totp/` address.
pub(super) struct Setup {
    key: Zeroizing<Vec<u8>>,
    hash: Hash,
    digits: u32,
    period: u32,
}

impl Setup {
    pub fn parse(text: &str) -> Result<Self, CoreError> {
        let text = text.trim();
        let mut setup = Self { key: Zeroizing::default(), hash: Hash::Sha1, digits: 6, period: 30 };
        let is_address = text.get(..10).is_some_and(|start| start.eq_ignore_ascii_case("otpauth://"));
        if !is_address {
            setup.key = key(text)?;
            return Ok(setup);
        }
        if !text.get(10..15).is_some_and(|kind| kind.eq_ignore_ascii_case("totp/")) {
            return Err(wrong());
        }
        for (name, value) in
            text.split_once('?').map_or("", |(_, query)| query).split('&').filter_map(|pair| pair.split_once('='))
        {
            match name.to_ascii_lowercase().as_str() {
                "secret" => setup.key = key(value)?,
                "digits" => {
                    setup.digits = value.parse().ok().filter(|digits| (6..=8).contains(digits)).ok_or_else(wrong)?
                }
                "period" => {
                    setup.period = value.parse().ok().filter(|period| (10..=300).contains(period)).ok_or_else(wrong)?
                }
                "algorithm" => {
                    setup.hash = match value.to_ascii_uppercase().as_str() {
                        "SHA1" => Hash::Sha1,
                        "SHA256" => Hash::Sha256,
                        "SHA512" => Hash::Sha512,
                        _ => return Err(wrong()),
                    }
                }
                _ => {}
            }
        }
        if setup.key.is_empty() { Err(wrong()) } else { Ok(setup) }
    }

    pub fn code(&self, seconds: u64) -> Result<VaultCode, CoreError> {
        let period = u64::from(self.period);
        let step = (seconds / period).to_be_bytes();
        let digest = match self.hash {
            Hash::Sha1 => digest::<Hmac<Sha1>>(&self.key, &step),
            Hash::Sha256 => digest::<Hmac<Sha256>>(&self.key, &step),
            Hash::Sha512 => digest::<Hmac<Sha512>>(&self.key, &step),
        }?;
        let at = usize::from(digest[digest.len() - 1] & 0xf);
        let number = u32::from_be_bytes([digest[at] & 0x7f, digest[at + 1], digest[at + 2], digest[at + 3]]);
        Ok(VaultCode {
            code: format!("{:0width$}", number % 10_u32.pow(self.digits), width = self.digits as usize),
            seconds_left: (period - seconds % period) as u32,
            period: self.period,
        })
    }
}

fn digest<M: Mac + KeyInit>(key: &[u8], message: &[u8]) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    let mut mac = <M as KeyInit>::new_from_slice(key).map_err(|_| wrong())?;
    mac.update(message);
    Ok(Zeroizing::new(mac.finalize().into_bytes().to_vec()))
}

/// Base 32 as sites show it: any case, in groups, with or without `=` at the end.
fn key(text: &str) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    let text = Zeroizing::new(text.replace("%3D", "").replace("%3d", "").replace("%20", ""));
    let mut key = Zeroizing::new(Vec::with_capacity(text.len()));
    let (mut bits, mut count) = (0_u32, 0);
    for letter in text.bytes().filter(|letter| !matches!(letter, b' ' | b'-' | b'=')) {
        let value = LETTERS.iter().position(|known| *known == letter.to_ascii_uppercase()).ok_or_else(wrong)?;
        bits = (bits << 5) | value as u32;
        count += 5;
        if count >= 8 {
            count -= 8;
            key.push((bits >> count) as u8);
            bits &= (1 << count) - 1;
        }
    }
    if key.is_empty() { Err(wrong()) } else { Ok(key) }
}

fn wrong() -> CoreError {
    CoreError::invalid("That isn't a key for one-time codes. Paste the key or the otpauth:// address the site shows.")
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

    #[test]
    fn codes_are_those_of_the_standard() {
        // RFC 6238, appendix B.
        let long = |hash: &str, key: &str| {
            Setup::parse(&format!("otpauth://totp/A:b?secret={key}&digits=8&algorithm={hash}")).unwrap()
        };
        let sha256 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA====";
        let sha512 = format!("{}GEZDGNA", KEY.repeat(3));
        for (at, one, two, three) in [
            (59, "94287082", "46119246", "90693936"),
            (1_111_111_109, "07081804", "68084774", "25091201"),
            (20_000_000_000, "65353130", "77737706", "47863826"),
        ] {
            assert_eq!(long("SHA1", KEY).code(at).unwrap().code, one);
            assert_eq!(long("SHA256", sha256).code(at).unwrap().code, two);
            assert_eq!(long("sha512", &sha512).code(at).unwrap().code, three);
        }
        let code = Setup::parse("gezd gnbv gy3t qojq gezd gnbv gy3t qojq").unwrap().code(59).unwrap();
        assert_eq!(code, VaultCode { code: "287082".into(), seconds_left: 1, period: 30 });
    }

    #[test]
    fn other_text_is_refused() {
        for text in [
            "",
            "  ",
            "not a key!",
            "otpauth://hotp/a?secret=GEZDGNBV",
            "otpauth://totp/a",
            "otpauth://totp/a?secret=GEZDGNBV&digits=99",
            "otpauth://totp/a?secret=GEZDGNBV&period=0",
            "отпауз",
        ] {
            assert!(Setup::parse(text).is_err(), "{text}");
        }
    }
}
