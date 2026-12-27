//! Reads the access control list of macOS, which can open a file whose mode says
//! that it is closed. On Linux the mode shows what a list adds.

/// Whether a list, as `acl_to_text` writes it, lets anybody but `owner` read or
/// take over the file. `None` means that it is not understood.
#[cfg_attr(
    not(any(target_os = "macos", test)),
    expect(dead_code, reason = "only macOS has these lists")
)]
fn opens(list: &str, owner: u32) -> Option<bool> {
    const HARMFUL: [&str; 5] = ["read", "write", "append", "writesecurity", "chown"];
    let mut lines = list.lines();
    lines.next()?.strip_prefix("!#acl ")?;
    let mut is_open = false;
    for line in lines.filter(|line| !line.is_empty()) {
        let fields: Vec<&str> = line.split(':').collect();
        let [kind, _, _, number, rule, rights] = fields[..] else {
            return None;
        };
        let mut rule = rule.split(',');
        let is_allowed = rule.next()? == "allow";
        let is_for_others = !(kind == "user" && number.parse() == Ok(owner));
        let is_here = rule.all(|flag| flag != "only_inherit");
        let is_harmful = rights.split(',').any(|right| HARMFUL.contains(&right));
        is_open |= is_allowed && is_for_others && is_here && is_harmful;
    }
    Some(is_open)
}

#[cfg(target_os = "macos")]
#[expect(
    unsafe_code,
    reason = "the access control list of macOS is only reachable through its C library"
)]
mod macos {
    use std::ffi::{CStr, c_char, c_int, c_uint, c_void};
    use std::fs::File;
    use std::io;
    use std::os::fd::AsRawFd;
    use std::ptr;

    /// `ACL_TYPE_EXTENDED` in `sys/acl.h`, the only type macOS supports.
    const EXTENDED: c_uint = 0x100;
    /// `ENOENT` and `ENOTSUP`: no list, or a file system without them.
    const NONE: [i32; 2] = [2, 45];

    unsafe extern "C" {
        fn acl_get_fd_np(file: c_int, kind: c_uint) -> *mut c_void;
        fn acl_to_text(list: *mut c_void, length: *mut isize) -> *mut c_char;
        fn acl_free(object: *mut c_void) -> c_int;
    }

    /// An object that `acl_free` has to release.
    struct Owned(*mut c_void);

    impl Drop for Owned {
        fn drop(&mut self) {
            // SAFETY: the pointer came from a function that hands over an object
            // for `acl_free`, is not null, and is released only here.
            unsafe { acl_free(self.0) };
        }
    }

    pub(super) fn read(file: &File) -> io::Result<Option<String>> {
        // SAFETY: the descriptor is open for the whole call, and the function
        // takes no pointer.
        let list = unsafe { acl_get_fd_np(file.as_raw_fd(), EXTENDED) };
        if list.is_null() {
            let error = io::Error::last_os_error();
            let has_none = error
                .raw_os_error()
                .is_some_and(|code| NONE.contains(&code));
            return if has_none { Ok(None) } else { Err(error) };
        }
        let list = Owned(list);
        // SAFETY: `list` is a valid list, and a null length means that the length
        // is not wanted.
        let text = unsafe { acl_to_text(list.0, ptr::null_mut()) };
        if text.is_null() {
            return Err(io::Error::last_os_error());
        }
        let text = Owned(text.cast());
        // SAFETY: the function returned a string that ends in a null byte, which
        // lives until `text` is dropped after the copy.
        let text = unsafe { CStr::from_ptr(text.0.cast()) };
        Ok(Some(text.to_string_lossy().into_owned()))
    }
}

/// Whether the list of a file opens it to anybody but its owner.
#[cfg(target_os = "macos")]
pub(crate) fn is_open(file: &std::fs::File, owner: u32) -> std::io::Result<bool> {
    match macos::read(file)? {
        None => Ok(false),
        Some(list) => opens(&list, owner)
            .ok_or_else(|| std::io::Error::other("its access control list is not understood")),
    }
}

#[cfg(not(target_os = "macos"))]
#[expect(clippy::unnecessary_wraps, reason = "the signature is that of macOS")]
pub(crate) fn is_open(_: &std::fs::File, _: u32) -> std::io::Result<bool> {
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_right_for_others_opens_a_file() {
        for (entry, expected) in [
            ("group:ID:everyone:12:allow:read", Some(true)),
            ("user:ID:me:501:allow:read,write", Some(false)),
            ("user:ID:you:502:allow,inherited:execute,write", Some(true)),
            ("group:ID:everyone:12:deny:read,delete", Some(false)),
            ("group:ID:everyone:12:allow,only_inherit:read", Some(false)),
            ("group:ID:everyone:12:allow:readattr", Some(false)),
            ("everyone allow read", None),
        ] {
            assert_eq!(
                opens(&format!("!#acl 1\n{entry}\n"), 501),
                expected,
                "{entry}"
            );
        }
        assert_eq!(opens("", 501), None);
    }
}
