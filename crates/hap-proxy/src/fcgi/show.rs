//! What `show sess` and `show fd` say of a FastCGI connection and one of its
//! requests.
//! C: mux_fcgi.c: fcgi_dump_fcgi_conn_info, fcgi_dump_fcgi_strm_info

use std::cell::RefCell;

use super::{Conn, Phase, Stream};
use crate::cli::muxes::{Carrier, Shown, Which};
use crate::h2::left;
use crate::stream::registry::Mux;

impl Carrier for RefCell<Conn> {
    fn shown(&self, which: Which) -> Option<Shown> {
        let conn = self.try_borrow().ok()?;
        let stream = match which {
            Which::Id(id) => {
                let id = u16::try_from(id).ok()?;
                conn.streams.get(id).map(|stream| (id, stream))
            }
            Which::OfFd => conn.streams.iter().next(),
        };
        Some(Shown {
            mux: Mux::Fcgi,
            fd: -1,
            of: (0, stream.map_or(0, |(id, _)| id.into())),
            stream: stream.map(|(id, stream)| line(id, stream)),
            connection: connection(&conn, std::ptr::from_ref(self).addr()),
        })
    }
}

/// `%u@%p+%u/%u`
fn buffer(held: usize, at: usize, size: usize) -> String {
    match held {
        0 => "0@(nil)+0/0".to_owned(),
        held => format!("{}@{at:#x}+0/{size}", held.min(size)),
    }
}

fn line(id: u16, stream: &Stream) -> String {
    // FCGI_SF_*: the request has gone out as a whole but for its body, whose
    // end is told apart.
    let flags = 0x0304
        | u32::from(stream.received_end || stream.closed)
        | if stream.sent_end { 2 } else { 0 };
    let held = buffer(
        stream.rx.len(),
        std::ptr::from_ref(stream).addr(),
        stream.rx.len().max(stream.rx.capacity()),
    );
    format!(".id={id} .flg=0x{flags:04x} .rxbuf={held}")
}

fn connection(conn: &Conn, at: usize) -> Vec<String> {
    let state = match (conn.phase, &conn.record) {
        (Phase::Values, _) => 1,
        (Phase::Open, None) => 2,
        (Phase::Open, Some(_)) => 3,
        (Phase::Closed, _) => 5,
    };
    // FCGI_CF_*
    let flags = [
        (conn.mpxs, 0x100),
        (conn.aborted, 0x200),
        (conn.keep_conn, 0x1000),
        (conn.app.get_values, 0x2000),
        (conn.ended, 0x4000),
        (conn.failed_write, 0x8000),
        // Records have been taken until none was left.
        (conn.current >= 0, 0x0002_0000),
    ]
    .iter()
    .fold(0, |all, &(set, flag)| all | if set { flag } else { 0 });
    let size = conn.bufsize;
    let waiting = conn.writing + conn.out.len();
    vec![
        format!(
            "fconn.st0={state} .maxid={} .flg=0x{flags:04x} .nbst={} .nbcs={} .evts=",
            conn.max_id,
            conn.streams.len(),
            conn.attached,
        ),
        format!(
            ".send_cnt=0 .tree_cnt={} .orph_cnt={}  .sub={} .dsi={} .dbuf={}",
            conn.streams.len(),
            conn.streams.len().saturating_sub(conn.attached as usize),
            1 | if waiting > 0 { 2 } else { 0 },
            conn.current,
            buffer(conn.unread, at, size),
        ),
        format!(
            ".mbuf=[1..1|32],h=[{}],t=[{}] .task={at:#x} .exp={}",
            buffer(waiting, at, size),
            buffer(waiting, at, size),
            left(conn.expires),
        ),
    ]
}
