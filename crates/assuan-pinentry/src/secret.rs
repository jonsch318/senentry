//! Zeroized, `mlock`-backed secret string buffer and fallback quality estimator.

use std::fmt;
use zeroize::Zeroize;

/// A heap-allocated UTF-8 secret buffer that:
/// - attempts to `mlock` its backing pages on Unix to prevent swapping to disk,
/// - explicitly zeroes all memory on drop via `zeroize`,
/// - never prints its contents in `Debug` output,
/// - supports constant-time comparison.
pub struct SecureString {
    inner: String,
    #[cfg(unix)]
    locked_ptr: *const u8,
    #[cfg(unix)]
    locked_len: usize,
}

// SAFETY: `SecureString` owns its `String` exclusively; `locked_ptr` is only
// an address derived from `inner` for matching `munlock` on drop.
unsafe impl Send for SecureString {}

impl SecureString {
    /// Creates an empty `SecureString`.
    pub fn new() -> Self {
        Self {
            inner: String::new(),
            #[cfg(unix)]
            locked_ptr: std::ptr::null(),
            #[cfg(unix)]
            locked_len: 0,
        }
    }

    /// Takes ownership of an existing `String` and attempts to `mlock` its
    /// backing memory on Unix targets.
    pub fn from_string(mut s: String) -> Self {
        s.shrink_to_fit();
        let mut sec = Self {
            inner: s,
            #[cfg(unix)]
            locked_ptr: std::ptr::null(),
            #[cfg(unix)]
            locked_len: 0,
        };
        sec.try_mlock();
        sec
    }

    #[cfg(unix)]
    fn try_mlock(&mut self) {
        let cap = self.inner.capacity();
        if cap == 0 {
            return;
        }
        let ptr = self.inner.as_ptr();
        // SAFETY: `ptr` points to a valid allocation of `cap` bytes owned by `self.inner`.
        let rc = unsafe { libc::mlock(ptr.cast::<libc::c_void>(), cap) };
        if rc == 0 {
            self.locked_ptr = ptr;
            self.locked_len = cap;
        }
    }

    #[cfg(not(unix))]
    fn try_mlock(&mut self) {}

    #[cfg(unix)]
    fn try_munlock(&mut self) {
        if !self.locked_ptr.is_null() && self.locked_len > 0 {
            // SAFETY: Matches a prior successful `mlock` on the same allocation
            // before `self.inner` is dropped or reallocated.
            unsafe {
                libc::munlock(self.locked_ptr.cast::<libc::c_void>(), self.locked_len);
            }
            self.locked_ptr = std::ptr::null();
            self.locked_len = 0;
        }
    }

    #[cfg(not(unix))]
    fn try_munlock(&mut self) {}

    pub fn as_str(&self) -> &str {
        &self.inner
    }

    pub fn as_bytes(&self) -> &[u8] {
        self.inner.as_bytes()
    }

    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    pub fn len(&self) -> usize {
        self.inner.len()
    }

    /// Constant-time equality comparison for passphrase repeat verification.
    pub fn ct_eq(&self, other: &Self) -> bool {
        let a = self.as_bytes();
        let b = other.as_bytes();
        if a.len() != b.len() {
            return false;
        }
        let mut diff: u8 = 0;
        for (&x, &y) in a.iter().zip(b.iter()) {
            diff |= x ^ y;
        }
        // Volatile read prevents the compiler from short-circuiting the loop.
        // SAFETY: `diff` is a valid local variable.
        unsafe { std::ptr::read_volatile(&diff) == 0 }
    }
}

impl Default for SecureString {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for SecureString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecureString([REDACTED])")
    }
}

impl Drop for SecureString {
    fn drop(&mut self) {
        // Zero all bytes (including spare capacity) BEFORE unlocking and freeing.
        self.inner.zeroize();
        self.try_munlock();
    }
}

/// Local fallback passphrase quality estimator (0..=100), used when
/// `gpg-agent` does not supply a quality score via `INQUIRE QUALITY`.
pub fn estimate_passphrase_quality(secret: &str) -> i32 {
    if secret.is_empty() {
        return 0;
    }

    let mut has_lower = false;
    let mut has_upper = false;
    let mut has_digit = false;
    let mut has_symbol = false;
    let mut char_count = 0usize;

    for ch in secret.chars() {
        char_count += 1;
        if ch.is_ascii_lowercase() {
            has_lower = true;
        } else if ch.is_ascii_uppercase() {
            has_upper = true;
        } else if ch.is_ascii_digit() {
            has_digit = true;
        } else {
            has_symbol = true;
        }
    }

    let mut pool: f64 = 0.0;
    if has_lower {
        pool += 26.0;
    }
    if has_upper {
        pool += 26.0;
    }
    if has_digit {
        pool += 10.0;
    }
    if has_symbol {
        pool += 33.0;
    }

    let entropy_bits = (char_count as f64) * pool.max(1.0).log2();
    // Map ~80 bits of estimated entropy to 100%.
    ((entropy_bits / 80.0) * 100.0).round().clamp(0.0, 100.0) as i32
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secure_string_redacts_debug() {
        let s = SecureString::from_string("super-secret-pin".to_string());
        assert_eq!(format!("{s:?}"), "SecureString([REDACTED])");
        assert!(!format!("{s:?}").contains("super-secret"));
    }

    #[test]
    fn secure_string_ct_eq() {
        let a = SecureString::from_string("123456".to_string());
        let b = SecureString::from_string("123456".to_string());
        let c = SecureString::from_string("123457".to_string());
        let d = SecureString::from_string("12345".to_string());

        assert!(a.ct_eq(&b));
        assert!(!a.ct_eq(&c));
        assert!(!a.ct_eq(&d));
    }

    #[test]
    fn quality_estimator_scales_with_complexity() {
        assert_eq!(estimate_passphrase_quality(""), 0);
        let weak = estimate_passphrase_quality("1234");
        let medium = estimate_passphrase_quality("correcthorse");
        let strong = estimate_passphrase_quality("C0rr3ct-H0rs3!B@ttery");
        assert!(weak < medium);
        assert!(medium < strong);
        assert!(strong >= 90);
    }
}
