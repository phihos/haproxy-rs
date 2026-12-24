//! Messages are byte strings: they quote configuration files, which need not
//! be UTF-8.

/// Concatenates the parts of a message.
pub fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

/// The bytes before the first NUL, as C sees a string.
pub fn c_str(bytes: &[u8]) -> &[u8] {
    bytes.split(|&c| c == 0).next().unwrap_or_default()
}

/// The text of an I/O error as `strerror()` words it.
pub fn os_error(error: &std::io::Error) -> String {
    let text = error.to_string();
    match text.rfind(" (os error ") {
        Some(end) => text[..end].to_string(),
        None => text,
    }
}
