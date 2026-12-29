//! What `trace ssl` says of the lists of a ClientHello.
//! C: ssl_clienthello.c: ssl_sock_switchctx_cbk(), ssl_trace.c: ssl_trace()

use std::fmt::Write as _;

use hap_tls::x509::{cipher_name, curve_name, signature_scheme_name};

use crate::runtime::Shared;
use crate::trace::ssl::{self as trace, Detail, event, level};

/// The extensions read.
const SIGNATURE_ALGORITHMS: u16 = 13;
const SUPPORTED_GROUPS: u16 = 10;

/// The lines of the lists of the ClientHello in `received`.
pub(super) fn lists(shared: &Shared, conn: trace::Conn<'_>, received: &[u8]) {
    let Some(hello) = hap_tls::hello::client_hello(received) else {
        return;
    };
    signature_algorithms(shared, conn, &hello);
    // Below `advanced` these two are not written at all.
    if shared.logs.trace.verbosity(trace::SOURCE) < 4 {
        return;
    }
    if let Some(suites) = cipher_suites(&hello) {
        let value = named(suites, ",", |id| match cipher_name(id) {
            Some(name) => name.to_string(),
            None => format!("UNKNOWN({id:04x})"),
        });
        data(
            shared,
            conn,
            event::CIPHERS_EXT,
            "src/ssl_clienthello.c:360",
            "Ciphers value",
            &value,
        );
    }
    if let Some(groups) = hap_tls::hello::client_extension(&hello, SUPPORTED_GROUPS)
        && !groups.is_empty()
    {
        // C counts the two bytes of the list's length in.
        let value = named(groups, ":", |id| numbered(curve_name(id), id));
        data(
            shared,
            conn,
            event::CURVES_EXT,
            "src/ssl_clienthello.c:375",
            "Elliptic curves",
            &value,
        );
    }
}

fn signature_algorithms(shared: &Shared, conn: trace::Conn<'_>, hello: &[u8]) {
    let devel = |at, message| {
        let at = (event::SWITCHCTX, at);
        let function = Some("ssl_sock_switchctx_cbk");
        trace::step(shared, conn, at, function, message);
    };
    let extension = hap_tls::hello::client_extension(hello, SIGNATURE_ALGORITHMS);
    let Some(list) = extension.and_then(|content| content.get(2..)) else {
        devel(
            "src/ssl_clienthello.c:345",
            "Sigalg parsing: has_rsa_sig (default)",
        );
        return;
    };
    let value = named(list, ":", |id| numbered(signature_scheme_name(id), id));
    data(
        shared,
        conn,
        event::SIGALG_EXT,
        "src/ssl_clienthello.c:310",
        "Sigalg extension value",
        &value,
    );
    let (mut rsa, mut ecdsa) = (false, false);
    for &[hash, sign] in list.as_chunks::<2>().0 {
        match sign {
            1 => {
                devel("src/ssl_clienthello.c:316", "Sigalg parsing: has_rsa_sig");
                rsa = true;
            }
            3 => {
                devel("src/ssl_clienthello.c:320", "Sigalg parsing: has_ecdsa_sig");
                ecdsa = true;
            }
            4..=6 | 9..=11 => {
                if hash == 8 {
                    let message = "Sigalg parsing: has_rsa_sig (RSA-PSS)";
                    devel("src/ssl_clienthello.c:333", message);
                    rsa = true;
                }
            }
            _ => continue,
        }
        if rsa && ecdsa {
            break;
        }
    }
}

/// The suites of a ClientHello, which follow its session id.
fn cipher_suites(hello: &[u8]) -> Option<&[u8]> {
    let rest = hello.get(38..)?;
    let rest = rest.get(1 + usize::from(*rest.first()?)..)?;
    let length = usize::from(u16::from_be_bytes([*rest.first()?, *rest.get(1)?]));
    rest.get(2..2 + length)
}

/// A name with the two bytes of its number, or those alone.
fn numbered(name: Option<&str>, id: u16) -> String {
    let [high, low] = id.to_be_bytes();
    match name {
        Some(name) => format!("{name}(0x{high:02X}{low:02X})"),
        None => format!("0x{high:02X}{low:02X}"),
    }
}

fn named(list: &[u8], separator: &str, name: impl Fn(u16) -> String) -> String {
    let mut value = String::new();
    for (at, &pair) in list.as_chunks::<2>().0.iter().enumerate() {
        let separator = if at == 0 { "" } else { separator };
        let _ = write!(value, "{separator}{}", name(u16::from_be_bytes(pair)));
    }
    value
}

fn data(
    shared: &Shared,
    conn: trace::Conn<'_>,
    events: u64,
    at: &'static str,
    message: &str,
    value: &str,
) {
    let conn = trace::Conn {
        detail: Detail::Value(value),
        ..conn
    };
    trace::line(shared, (level::DATA, events, at, None), conn, message);
}
