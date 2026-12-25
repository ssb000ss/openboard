//! New random passwords.

use zeroize::Zeroizing;

use crate::error::CoreError;
use crate::keys::fill_random;

const LOWERCASE: &str = "abcdefghijklmnopqrstuvwxyz";
const UPPERCASE: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS: &str = "0123456789";
const SYMBOLS: &str = "!#$%&()*+,-./:;<=>?@[]^_{}~";
const LOOK_ALIKE: &str = "Il1O0o";
const SHORTEST: u32 = 8;
const LONGEST: u32 = 128;

#[derive(Debug, Clone, uniffi::Record)]
pub struct PasswordRules {
    pub length: u32,
    pub uppercase: bool,
    pub digits: bool,
    pub symbols: bool,
    /// Leaves out letters and digits that are easy to misread.
    pub readable: bool,
}

/// A random password with at least one of each chosen kind of character.
#[uniffi::export]
pub fn generate_password(rules: PasswordRules) -> Result<String, CoreError> {
    if !(SHORTEST..=LONGEST).contains(&rules.length) {
        return Err(CoreError::invalid(format!("A password has {SHORTEST} to {LONGEST} characters.")));
    }
    let kinds: Vec<Vec<char>> =
        [(true, LOWERCASE), (rules.uppercase, UPPERCASE), (rules.digits, DIGITS), (rules.symbols, SYMBOLS)]
            .into_iter()
            .filter(|(is_chosen, _)| *is_chosen)
            .map(|(_, kind)| kind.chars().filter(|letter| !rules.readable || !LOOK_ALIKE.contains(*letter)).collect())
            .collect();
    let all = kinds.concat();
    // Drawn again as a whole when a kind is missing, so every password that fits is equally likely.
    loop {
        let mut password = Zeroizing::new(String::with_capacity(rules.length as usize));
        for _ in 0..rules.length {
            password.push(all[random_below(all.len())?]);
        }
        if kinds.iter().all(|kind| password.chars().any(|letter| kind.contains(&letter))) {
            return Ok(password.to_string());
        }
    }
}

/// Evenly from 0 up to `end` (at most 256): bytes that would favor the first ones are drawn again.
fn random_below(end: usize) -> Result<usize, CoreError> {
    let even = 256 - 256 % end;
    loop {
        let mut byte = [0];
        fill_random(&mut byte)?;
        if usize::from(byte[0]) < even {
            return Ok(usize::from(byte[0]) % end);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    #[test]
    fn passwords_follow_the_rules_and_never_repeat() {
        let rules = PasswordRules { length: 12, uppercase: true, digits: true, symbols: true, readable: true };
        let passwords: HashSet<String> = (0..300).map(|_| generate_password(rules.clone()).unwrap()).collect();
        assert_eq!(passwords.len(), 300);
        for password in &passwords {
            assert_eq!(password.chars().count(), 12);
            for kind in [LOWERCASE, UPPERCASE, DIGITS, SYMBOLS] {
                assert!(password.chars().any(|letter| kind.contains(letter)), "{password}");
            }
            assert!(!password.chars().any(|letter| LOOK_ALIKE.contains(letter)), "{password}");
        }
        let plain = PasswordRules { length: 40, uppercase: false, digits: false, symbols: false, readable: false };
        assert!(generate_password(plain.clone()).unwrap().chars().all(|letter| LOWERCASE.contains(letter)));
        for length in [0, 7, 129, u32::MAX] {
            assert!(generate_password(PasswordRules { length, ..plain.clone() }).is_err());
        }
    }
}
