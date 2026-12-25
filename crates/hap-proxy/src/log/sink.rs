//! The event sinks: standard output and error, the two built-in rings, those of
//! the `ring` sections and those made for `log` lines to stream servers.
//! C: sink.c

use std::io::Write as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use hap_config::proxy::logging::WireFormat;
use hap_config::sections::ring::{Ring as Section, SinkKind, Sinks as Declared};

use super::header::{self, Clock, Metadata};
use crate::ring::Ring;

/// The longest message a built-in sink takes (`sink->maxlen`, `BUFSIZE`).
const MAX_MESSAGE: usize = 16384;
/// What the storage of the built-in rings holds, and of one made for a server.
const BUILT_IN_SIZE: u64 = 1_048_576 - 192;
pub(crate) const IMPLICIT_SIZE: u64 = 16384 - 192;
/// `LOG_NOTICE`
const NOTICE: u8 = 5;

/// What a message has in front of it, apart from what the sink decides.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Header<'a> {
    pub format: WireFormat,
    pub facility: u8,
    pub level: u8,
    pub meta: Metadata<'a>,
    pub clock: Clock,
}

#[derive(Debug)]
pub(crate) enum Out {
    Fd(i32),
    Ring(Arc<Ring>),
}

#[derive(Debug)]
pub(crate) struct Sink {
    pub name: Vec<u8>,
    pub description: Vec<u8>,
    pub out: Out,
    /// What the header is made like; `Unset` is as the sender says.
    format: WireFormat,
    max_len: usize,
    /// Twice the messages lost since the last announcement, and one while
    /// that is made (`ctx.dropped`).
    dropped: AtomicU32,
}

impl Sink {
    fn new(name: &[u8], description: &[u8], out: Out, format: WireFormat) -> Sink {
        Sink {
            name: name.to_vec(),
            description: description.to_vec(),
            out,
            format,
            max_len: usize::MAX,
            dropped: AtomicU32::new(0),
        }
    }

    /// The count as `show events` shows it, which is C's: twice the lost ones.
    pub fn dropped(&self) -> u32 {
        self.dropped.load(Ordering::Relaxed)
    }

    pub fn ring(&self) -> Option<&Arc<Ring>> {
        match &self.out {
            Out::Ring(ring) => Some(ring),
            Out::Fd(_) => None,
        }
    }

    /// `__sink_write()`: false if the message is lost.
    fn emit(&self, header: &Header<'_>, longest: usize, message: &[u8]) -> bool {
        let mut front = Vec::new();
        if self.format != WireFormat::Raw {
            let format = match self.format {
                WireFormat::Unset => header.format,
                own => own,
            };
            let priority = (header.facility, header.level);
            header::build(&mut front, format, priority, &header.meta, &header.clock);
        }
        let longest = longest.min(self.max_len);
        match &self.out {
            Out::Ring(ring) => ring.write(&[&front, message], longest),
            Out::Fd(fd) => {
                let mut line = [&front[..], message].concat();
                line.truncate(longest);
                line.push(b'\n');
                match fd {
                    1 => {
                        let mut out = std::io::stdout();
                        out.write_all(&line).and_then(|()| out.flush()).is_ok()
                    }
                    _ => std::io::stderr().write_all(&line).is_ok(),
                }
            }
        }
    }

    /// Says how many messages were lost, ahead of the next one
    /// (`sink_announce_dropped()`). False while that cannot be done.
    fn announce(&self, header: &Header<'_>) -> bool {
        let mut dropped = self.dropped.load(Ordering::Acquire);
        loop {
            if dropped & 1 != 0 {
                return false;
            }
            match self.dropped.compare_exchange_weak(
                dropped,
                dropped | 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(now) => dropped = now,
            }
        }
        let header = Header {
            level: NOTICE,
            ..*header
        };
        let mut retries = 10;
        let mut last = 0;
        let mut count = dropped >> 1;
        let mut text = String::new();
        let done = loop {
            while count > last && retries > 0 {
                retries -= 1;
                last = count;
                text = match count {
                    1 => "1 event dropped".to_string(),
                    n => format!("{n} events dropped"),
                };
                count = self.dropped.load(Ordering::Acquire) >> 1;
            }
            if count == 0 {
                break true;
            }
            last = 0;
            if !self.emit(&header, usize::MAX, text.as_bytes()) {
                break false;
            }
            self.dropped.fetch_sub(count << 1, Ordering::AcqRel);
            // What was just said is what C starts over from, so the next
            // message can say more than was lost.
            if retries == 0 {
                break true;
            }
        };
        self.dropped.fetch_and(!1, Ordering::AcqRel);
        done
    }

    /// `sink_write()`
    pub fn write(&self, header: &Header<'_>, longest: usize, message: &[u8]) {
        let dropped = self.dropped.load(Ordering::Relaxed);
        let announced = dropped == 0 || (dropped & 1 == 0 && self.announce(header));
        if !announced || !self.emit(header, longest, message) {
            self.dropped.fetch_add(2, Ordering::AcqRel);
        }
    }
}

/// All sinks, in the order `show events` lists them.
#[derive(Debug, Default)]
pub(crate) struct Sinks {
    list: Vec<Sink>,
}

impl Sinks {
    /// The built-in ones and those the configuration declares.
    pub fn new(declared: &Declared, sections: &[Section]) -> Sinks {
        let mut list = Vec::new();
        for sink in declared.list() {
            let (out, format, max_len) = match sink.kind {
                SinkKind::Descriptor(fd) => (Out::Fd(fd.into()), WireFormat::Raw, MAX_MESSAGE),
                SinkKind::Buffer => (
                    Out::Ring(Arc::new(Ring::new(BUILT_IN_SIZE))),
                    WireFormat::Timed,
                    MAX_MESSAGE,
                ),
                SinkKind::Ring(at) => {
                    let section = &sections[at];
                    let max_len = match section.max_len {
                        u32::MAX => usize::MAX,
                        length => length as usize,
                    };
                    (
                        {
                            let ring = Ring::new(section.size);
                            if let Some(file) = &section.backing {
                                ring.back(file.clone());
                            }
                            Out::Ring(Arc::new(ring))
                        },
                        section.format,
                        max_len,
                    )
                }
                // The start has refused one nothing defines.
                SinkKind::Forward => continue,
            };
            let mut made = Sink::new(&sink.name, &sink.description, out, format);
            made.max_len = max_len;
            list.push(made);
        }
        Sinks { list }
    }

    pub fn position(&self, name: &[u8]) -> Option<usize> {
        self.list.iter().position(|s| s.name == name)
    }

    /// The ring a `log` line to a stream server gets, made for the first of its
    /// copies (`sink_new_from_logger()`).
    pub fn implicit(&mut self, name: &[u8], file: &[u8], line: u32) -> usize {
        self.position(name).unwrap_or_else(|| {
            let mut description = b"created from log directive declared into '".to_vec();
            description.extend_from_slice(file);
            description.extend(format!("' at line {line}").into_bytes());
            self.add(name, &description, IMPLICIT_SIZE)
        })
    }

    /// A ring of `size` bytes for one server, which takes the headers of
    /// whoever writes (`sink_new_from_srv()`).
    pub fn add(&mut self, name: &[u8], description: &[u8], size: u64) -> usize {
        let out = Out::Ring(Arc::new(Ring::new(size)));
        self.list
            .push(Sink::new(name, description, out, WireFormat::Unset));
        self.list.len() - 1
    }

    pub fn list(&self) -> &[Sink] {
        &self.list
    }

    pub fn get(&self, at: usize) -> Option<&Sink> {
        self.list.get(at)
    }

    pub fn find(&self, name: &[u8]) -> Option<&Sink> {
        self.position(name).and_then(|at| self.get(at))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header() -> Header<'static> {
        Header {
            format: WireFormat::Unset,
            facility: 0,
            level: 0,
            meta: Metadata::default(),
            clock: Clock {
                seconds: 0,
                micros: 0,
                local: crate::utc,
            },
        }
    }

    #[test]
    fn lost_messages_are_announced() {
        let ring = Arc::new(Ring::new(60));
        let sink = Sink::new(b"r", b"r", Out::Ring(ring.clone()), WireFormat::Raw);
        let mut reader = crate::ring::Reader::attach(&ring).unwrap();
        reader.read(false, |_| crate::ring::Took::Message);
        for _ in 0..6 {
            sink.write(&header(), usize::MAX, &[b'x'; 20]);
        }
        assert_eq!(sink.dropped(), 8);
        let mut got = Vec::new();
        let mut take = |m: &[u8]| {
            got.push(m.to_vec());
            crate::ring::Took::Message
        };
        reader.read(false, &mut take);
        sink.write(&header(), usize::MAX, b"y");
        reader.read(false, &mut take);
        assert_eq!(got.len(), 4);
        assert_eq!(got[2], b"4 events dropped");
        assert_eq!(got[3], b"y");
        assert_eq!(sink.dropped(), 0);
    }
}
