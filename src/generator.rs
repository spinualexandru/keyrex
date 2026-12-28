//! Random password generation from the operating system's CSPRNG.

use crate::crypto::CryptoError;
use rand::{rngs::SysRng, TryRng};
use zeroize::Zeroizing;

pub const MIN_LENGTH: usize = 8;
pub const MAX_LENGTH: usize = 128;

const LOWERCASE: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
const UPPERCASE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS: &[u8] = b"0123456789";
const SYMBOLS: &[u8] = b"!@#$%^&*()-_=+[]{};:,.?";

/// What a generated password contains. Lowercase letters are always included.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PasswordRecipe {
    pub length: usize,
    pub uppercase: bool,
    pub digits: bool,
    pub symbols: bool,
}

impl Default for PasswordRecipe {
    fn default() -> Self {
        Self {
            length: 24,
            uppercase: true,
            digits: true,
            symbols: true,
        }
    }
}

impl PasswordRecipe {
    fn classes(&self) -> impl Iterator<Item = &'static [u8]> {
        [
            (true, LOWERCASE),
            (self.uppercase, UPPERCASE),
            (self.digits, DIGITS),
            (self.symbols, SYMBOLS),
        ]
        .into_iter()
        .filter_map(|(enabled, class)| enabled.then_some(class))
    }

    /// Generate a password holding at least one character of every enabled class. Lengths
    /// outside `MIN_LENGTH..=MAX_LENGTH` are clamped.
    pub fn generate(&self) -> Result<Zeroizing<String>, CryptoError> {
        let length = self.length.clamp(MIN_LENGTH, MAX_LENGTH);
        let alphabet: Vec<u8> = self.classes().flatten().copied().collect();
        // Redrawing the whole password, rather than patching in missing classes, keeps
        // every acceptable password equally likely.
        loop {
            let mut password = Zeroizing::new(String::with_capacity(length));
            for _ in 0..length {
                password.push(char::from(pick(&alphabet)?));
            }
            if self
                .classes()
                .all(|class| password.bytes().any(|byte| class.contains(&byte)))
            {
                return Ok(password);
            }
        }
    }
}

/// Pick uniformly: bytes past the largest multiple of the alphabet length would favor its
/// first characters, so they are drawn again.
fn pick(alphabet: &[u8]) -> Result<u8, CryptoError> {
    let limit = 256 - 256 % alphabet.len();
    loop {
        let mut byte = [0u8; 1];
        SysRng
            .try_fill_bytes(&mut byte)
            .map_err(|_| CryptoError::RandomUnavailable)?;
        let index = usize::from(byte[0]);
        if index < limit {
            return Ok(alphabet[index % alphabet.len()]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passwords_have_the_requested_length_and_every_enabled_class() {
        for length in [MIN_LENGTH, 24, MAX_LENGTH] {
            let recipe = PasswordRecipe {
                length,
                ..PasswordRecipe::default()
            };
            for _ in 0..50 {
                let password = recipe.generate().unwrap();
                assert_eq!(password.len(), length);
                for class in recipe.classes() {
                    assert!(password.bytes().any(|byte| class.contains(&byte)));
                }
            }
        }
    }

    #[test]
    fn disabled_classes_never_appear() {
        let recipe = PasswordRecipe {
            length: 64,
            uppercase: false,
            digits: false,
            symbols: false,
        };
        let password = recipe.generate().unwrap();
        assert!(password.bytes().all(|byte| byte.is_ascii_lowercase()));
    }

    #[test]
    fn lengths_are_clamped() {
        let with_length = |length| PasswordRecipe {
            length,
            ..PasswordRecipe::default()
        };
        assert_eq!(with_length(0).generate().unwrap().len(), MIN_LENGTH);
        assert_eq!(with_length(9_999).generate().unwrap().len(), MAX_LENGTH);
    }

    #[test]
    fn default_passwords_meet_the_vault_password_rules_and_differ() {
        let first = PasswordRecipe::default().generate().unwrap();
        let second = PasswordRecipe::default().generate().unwrap();
        assert_ne!(*first, *second);
        crate::crypto::validate_password_strength(&first).unwrap();
    }
}
