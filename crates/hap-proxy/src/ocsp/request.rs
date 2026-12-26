//! The request to a responder: a `GET` with the request in the URL while that
//! stays short, else a `POST`.
//! C: ssl_ocsp.c: ssl_ocsp_create_request_details()

use hap_tls::ocsp::{Job, request_der};

use crate::httpclient::{Body, Request};
use crate::runtime::Shared;

/// What the URI and the request may have together for a `GET`.
const GET_LIMIT: usize = 0xff;

/// The URL of a `GET`: the request in base64 after `uri`, encoded for a query.
fn get_url(uri: &[u8], der: &[u8]) -> Vec<u8> {
    let mut url = [uri, b"/"].concat();
    for byte in hap_core::base64::encode(der) {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            url.push(byte);
        } else {
            url.extend_from_slice(format!("%{byte:02X}").as_bytes());
        }
    }
    url
}

/// A request for the certificate `id` names to the responder at `uri`.
pub(crate) fn to(uri: &[u8], id: &[u8]) -> Request {
    let der = request_der(id);
    if der.len() + uri.len() < GET_LIMIT {
        return Request::new(b"GET", &get_url(uri, &der));
    }
    let mut request = Request::new(b"POST", uri);
    let content = (
        b"Content-Type".to_vec(),
        b"application/ocsp-request".to_vec(),
    );
    request.headers.push(content);
    request.body = Body::Whole(der);
    request
}

/// The request of an update, with `ocsp-update.timeout` and
/// `ocsp-update.httpproxy`.
pub(super) fn of(shared: &Shared, job: &Job) -> Option<Request> {
    let mut request = to(&job.source.uri, &job.id);
    let ocsp = &shared.global.ocsp;
    request.server_timeout = u32::try_from(ocsp.timeout_ms).unwrap_or(0);
    if let Some(proxy) = &ocsp.proxy {
        request.destination = Some((proxy.address.clone(), proxy.port as u16));
        request.absolute = true;
    }
    Some(request)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_short_request_is_in_the_url() {
        let request = to(b"http://h/ocsp", &[0x30, 0]);
        assert_eq!(request.method, b"GET");
        // 30 08 30 06 30 04 30 02 30 00
        assert_eq!(request.url, b"http://h/ocsp/MAgwBjAEMAIwAA%3D%3D");
        let long = [b"http://h/".to_vec(), vec![b'a'; 236]].concat();
        let request = to(&long, &[0x30, 0]);
        assert_eq!(request.method, b"POST");
        assert_eq!(request.url, long);
    }
}
