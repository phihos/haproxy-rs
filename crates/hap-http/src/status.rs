//! Reason phrases and the default error messages, verbatim.
//! C: http.c: http_err_msgs, http_get_reason, http_get_status_idx

/// Status codes that have a default error message.
pub const ERROR_CODES: [u16; 22] = [
    200, 400, 401, 403, 404, 405, 407, 408, 410, 411, 413, 414, 421, 422, 425, 429, 431, 500, 501,
    502, 503, 504,
];

/// The place of `status` in [`ERROR_CODES`]; that of 500 for an unknown one.
/// C: http_get_status_idx
pub fn error_index(status: u16) -> usize {
    let find = |code| ERROR_CODES.iter().position(|&c| c == code);
    find(status).or_else(|| find(500)).unwrap_or_default()
}

/// The default response sent for `status`; unknown codes get the 500 one.
pub fn error_message(status: u16) -> &'static [u8] {
    match status {
        200 => b"HTTP/1.1 200 OK\r\n\
            Content-length: 58\r\n\
            Cache-Control: no-cache\r\n\
            Content-Type: text/html\r\n\
            \r\n\
            <html><body><h1>200 OK</h1>\nService ready.\n</body></html>\n",
        400 => b"HTTP/1.1 400 Bad request\r\n\
            Content-length: 90\r\n\
            Cache-Control: no-cache\r\n\
            Connection: close\r\n\
            Content-Type: text/html\r\n\
            \r\n\
            <html><body><h1>400 Bad request</h1>\nYour browser sent an invalid request.\n</body></html>\n",
        401 => b"HTTP/1.1 401 Unauthorized\r\n\
            Content-length: 112\r\n\
            Cache-Control: no-cache\r\n\
            Content-Type: text/html\r\n\
            \r\n\
            <html><body><h1>401 Unauthorized</h1>\nYou need a valid user and password to access this content.\n</body></html>\n",
        403 => b"HTTP/1.1 403 Forbidden\r\n\
            Content-length: 93\r\n\
            Cache-Control: no-cache\r\n\
            Content-Type: text/html\r\n\
            \r\n\
            <html><body><h1>403 Forbidden</h1>\nRequest forbidden by administrative rules.\n</body></html>\n",
        404 => b"HTTP/1.1 404 Not Found\r\n\
            Content-length: 83\r\n\
            Cache-Control: no-cache\r\n\
            Content-Type: text/html\r\n\
            \r\n\
            <html><body><h1>404 Not Found</h1>\nThe resource could not be found.\n</body></html>\n",
        405 => b"HTTP/1.1 405 Method Not Allowed\r\n\
            Content-length: 147\r\n\
            Cache-Control: no-cache\r\n\
            Content-Type: text/html\r\n\
            \r\n\
            <html><body><h1>405 Method Not Allowed</h1>\nA request was made of a resource using a request method not supported by that resource.\n</body></html>\n",
        407 => b"HTTP/1.1 407 Unauthorized\r\n\
            Content-length: 112\r\n\
            Cache-Control: no-cache\r\n\
            Content-Type: text/html\r\n\
            \r\n\
            <html><body><h1>407 Unauthorized</h1>\nYou need a valid user and password to access this content.\n</body></html>\n",
        408 => b"HTTP/1.1 408 Request Time-out\r\n\
            Content-length: 110\r\n\
            Cache-Control: no-cache\r\n\
            Connection: close\r\n\
            Content-Type: text/html\r\n\
            \r\n\
            <html><body><h1>408 Request Time-out</h1>\nYour browser didn't send a complete request in time.\n</body></html>\n",
        410 => b"HTTP/1.1 410 Gone\r\n\
            Content-length: 114\r\n\
            Cache-Control: no-cache\r\n\
            Content-Type: text/html\r\n\
            \r\n\
            <html><body><h1>410 Gone</h1>\nThe resource is no longer available and will not be available again.\n</body></html>\n",
        411 => b"HTTP/1.1 411 Length Required\r\n\
            Content-length: 115\r\n\
            Cache-Control: no-cache\r\n\
            Content-Type: text/html\r\n\
            \r\n\
            <html><body><h1>411 Length Required</h1>\nThe request was sent without a required length indication.\n</body></html>\n",
        413 => b"HTTP/1.1 413 Payload Too Large\r\n\
            Content-length: 106\r\n\
            Cache-Control: no-cache\r\n\
            Content-Type: text/html\r\n\
            \r\n\
            <html><body><h1>413 Payload Too Large</h1>\nThe request entity exceeds the maximum allowed.\n</body></html>\n",
        414 => b"HTTP/1.1 414 URI Too Long\r\n\
            Content-length: 110\r\n\
            Cache-Control: no-cache\r\n\
            Content-Type: text/html\r\n\
            \r\n\
            <html><body><h1>414 URI Too Long</h1>\nThe URI provided was too long for the server to process.\n</body></html>\n",
        421 => b"HTTP/1.1 421 Misdirected Request\r\n\
            Content-length: 104\r\n\
            Cache-Control: no-cache\r\n\
            Content-Type: text/html\r\n\
            \r\n\
            <html><body><h1>421 Misdirected Request</h1>\nRequest sent to a non-authoritative server.\n</body></html>\n",
        422 => b"HTTP/1.1 422 Unprocessable Content\r\n\
            Content-length: 116\r\n\
            Cache-Control: no-cache\r\n\
            Content-Type: text/html\r\n\
            \r\n\
            <html><body><h1>422 Unprocessable Content</h1>\nThe server cannot process the contained instructions.\n</body></html>\n",
        425 => b"HTTP/1.1 425 Too Early\r\n\
            Content-length: 80\r\n\
            Cache-Control: no-cache\r\n\
            Content-Type: text/html\r\n\
            \r\n\
            <html><body><h1>425 Too Early</h1>\nYour browser sent early data.\n</body></html>\n",
        429 => b"HTTP/1.1 429 Too Many Requests\r\n\
            Content-length: 117\r\n\
            Cache-Control: no-cache\r\n\
            Content-Type: text/html\r\n\
            \r\n\
            <html><body><h1>429 Too Many Requests</h1>\nYou have sent too many requests in a given amount of time.\n</body></html>\n",
        431 => b"HTTP/1.1 431 Request Header Fields Too Large\r\n\
            Content-length: 105\r\n\
            Cache-Control: no-cache\r\n\
            Content-Type: text/html\r\n\
            \r\n\
            <html><body><h1>431 Request Header Fields Too Large</h1>\nRequest Header Fields Too Large.\n</body></html>\n",
        501 => b"HTTP/1.1 501 Not Implemented\r\n\
            Content-length: 135\r\n\
            Cache-Control: no-cache\r\n\
            Content-Type: text/html\r\n\
            \r\n\
            <html><body><h1>501 Not Implemented</h1>\nThe server does not support the functionality required to fulfill the request.\n</body></html>\n",
        502 => b"HTTP/1.1 502 Bad Gateway\r\n\
            Content-length: 107\r\n\
            Cache-Control: no-cache\r\n\
            Content-Type: text/html\r\n\
            \r\n\
            <html><body><h1>502 Bad Gateway</h1>\nThe server returned an invalid or incomplete response.\n</body></html>\n",
        503 => b"HTTP/1.1 503 Service Unavailable\r\n\
            Content-length: 107\r\n\
            Cache-Control: no-cache\r\n\
            Content-Type: text/html\r\n\
            \r\n\
            <html><body><h1>503 Service Unavailable</h1>\nNo server is available to handle this request.\n</body></html>\n",
        504 => b"HTTP/1.1 504 Gateway Time-out\r\n\
            Content-length: 92\r\n\
            Cache-Control: no-cache\r\n\
            Content-Type: text/html\r\n\
            \r\n\
            <html><body><h1>504 Gateway Time-out</h1>\nThe server didn't respond in time.\n</body></html>\n",
        _ => b"HTTP/1.1 500 Internal Server Error\r\n\
            Content-length: 97\r\n\
            Cache-Control: no-cache\r\n\
            Content-Type: text/html\r\n\
            \r\n\
            <html><body><h1>500 Internal Server Error</h1>\nAn internal server error occurred.\n</body></html>\n",
    }
}

/// The reason phrase used when a message carries none.
pub fn reason(status: u16) -> &'static str {
    match status {
        100 => "Continue",
        101 => "Switching Protocols",
        102 => "Processing",
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        203 => "Non-Authoritative Information",
        204 => "No Content",
        205 => "Reset Content",
        206 => "Partial Content",
        207 => "Multi-Status",
        210 => "Content Different",
        226 => "IM Used",
        300 => "Multiple Choices",
        301 => "Moved Permanently",
        302 => "Found",
        303 => "See Other",
        304 => "Not Modified",
        305 => "Use Proxy",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        310 => "Too many Redirects",
        400 => "Bad Request",
        401 => "Unauthorized",
        402 => "Payment Required",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        406 => "Not Acceptable",
        407 => "Proxy Authentication Required",
        408 => "Request Time-out",
        409 => "Conflict",
        410 => "Gone",
        411 => "Length Required",
        412 => "Precondition Failed",
        413 => "Request Entity Too Large",
        414 => "Request-URI Too Long",
        415 => "Unsupported Media Type",
        416 => "Requested range unsatisfiable",
        417 => "Expectation failed",
        418 => "I'm a teapot",
        421 => "Misdirected Request",
        422 => "Unprocessable Content",
        423 => "Locked",
        424 => "Method failure",
        425 => "Too Early",
        426 => "Upgrade Required",
        428 => "Precondition Required",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        449 => "Retry With",
        450 => "Blocked by Windows Parental Controls",
        451 => "Unavailable For Legal Reasons",
        456 => "Unrecoverable Error",
        499 => "client has closed connection",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        502 => "Bad Gateway or Proxy Error",
        503 => "Service Unavailable",
        504 => "Gateway Time-out",
        505 => "HTTP Version not supported",
        506 => "Variant also negotiate",
        507 => "Insufficient storage",
        508 => "Loop detected",
        509 => "Bandwidth Limit Exceeded",
        510 => "Not extended",
        511 => "Network authentication required",
        520 => "Web server is returning an unknown error",
        _ => match status {
            100..=199 => "Informational",
            200..=299 => "Success",
            300..=399 => "Redirection",
            400..=499 => "Client Error",
            500..=599 => "Server Error",
            _ => "Other",
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_messages_declare_their_body_length() {
        for code in ERROR_CODES {
            let msg = error_message(code);
            assert!(msg.starts_with(format!("HTTP/1.1 {code} ").as_bytes()));
            let text = std::str::from_utf8(msg).unwrap_or_default();
            let (head, body) = text.split_once("\r\n\r\n").unwrap_or_default();
            assert!(
                head.contains(&format!("Content-length: {}\r\n", body.len())),
                "{code}"
            );
        }
        assert_eq!(error_message(418), error_message(500));
    }

    #[test]
    fn reasons_fall_back_to_the_class() {
        assert_eq!(reason(408), "Request Time-out");
        assert_eq!(reason(299), "Success");
        assert_eq!(reason(700), "Other");
    }
}
