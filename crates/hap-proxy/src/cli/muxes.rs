//! What the multiplexers of HTTP/2, QUIC and FastCGI say of their connections
//! and streams to `show sess` and `show fd`.
//! C: the `show_sd` and `show_fd` callbacks of mux_h2.c, mux_quic.c and
//! mux_fcgi.c
//!
//! A connection belongs to the tasks of its thread. Each thread which has one
//! has a task of its own which answers the command line from the connections
//! as they are then: a connection does nothing for it but to note itself once.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::future::Future;
use std::ops::Range;
use std::os::fd::RawFd;
use std::rc::{Rc, Weak};

use parking_lot::Mutex;
use tokio::sync::{mpsc, oneshot};

use crate::stream::registry::Mux;

/// What a connection says of itself and of one of its streams.
#[derive(Debug, Clone)]
pub(crate) struct Shown {
    pub mux: Mux,
    /// -1 where the connection has no socket of its own.
    pub fd: RawFd,
    /// The connection and the stream `stream` is of, as a stream of the proxy
    /// knows them.
    pub of: (usize, u64),
    /// The line of the stream, if there is one, without what the stream of the
    /// proxy knows of it.
    pub stream: Option<String>,
    /// The parts of the connection, each on a line of its own in `show sess`.
    pub connection: Vec<String>,
}

/// Which stream of a connection is asked about.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Which {
    Id(u64),
    /// The one `show fd` shows of a connection.
    OfFd,
}

/// A connection which can be asked.
pub(crate) trait Carrier {
    /// Nothing if it is being worked on.
    fn shown(&self, which: Which) -> Option<Shown>;
}

/// The address of a connection, which is what its streams know it by.
pub(crate) fn carrier<T>(link: &Rc<T>) -> usize {
    Rc::as_ptr(link).addr()
}

/// Which connections and streams are asked about.
#[derive(Debug, Clone)]
pub(crate) enum Question {
    /// By [`carrier`] and stream.
    Streams(Vec<(usize, u64)>),
    /// Those whose socket has a number of the range.
    Descriptors(Range<RawFd>),
}

/// What was asked about: the carrier and stream, or the descriptor.
pub(crate) type Answers = HashMap<(usize, u64), Shown>;

struct Ask {
    question: Question,
    reply: oneshot::Sender<Vec<((usize, u64), Shown)>>,
}

/// The threads which have had a connection.
static ASKED: Mutex<Vec<mpsc::UnboundedSender<Ask>>> = Mutex::new(Vec::new());

type Entry = (RawFd, Weak<dyn Carrier>);

thread_local! {
    static HERE: RefCell<HashMap<usize, Entry>> = RefCell::default();
    static ANSWERS: Cell<bool> = const { Cell::new(false) };
}

/// A connection's place among those of its thread, which it leaves when
/// dropped.
#[must_use]
pub(crate) struct Listed(usize);

impl Drop for Listed {
    fn drop(&mut self) {
        // The thread may be ending.
        let _ = HERE.try_with(|here| here.borrow_mut().remove(&self.0));
    }
}

/// Notes a connection of this thread, whose socket is `fd` or which has none
/// (-1). Within a `LocalSet`.
pub(crate) fn list<T: Carrier + 'static>(fd: RawFd, link: &Rc<T>) -> Listed {
    if !ANSWERS.replace(true) {
        let (sender, asks) = mpsc::unbounded_channel();
        ASKED.lock().push(sender);
        tokio::task::spawn_local(answer(asks));
    }
    let key = carrier(link);
    let link: Weak<T> = Rc::downgrade(link);
    let link: Weak<dyn Carrier> = link;
    HERE.with_borrow_mut(|here| here.insert(key, (fd, link)));
    Listed(key)
}

async fn answer(mut asks: mpsc::UnboundedReceiver<Ask>) {
    while let Some(Ask { question, reply }) = asks.recv().await {
        let found = HERE.with_borrow(|here| {
            let shown = |key: &usize, which| {
                let (fd, link) = here.get(key)?;
                let mut shown = link.upgrade()?.shown(which)?;
                shown.fd = *fd;
                shown.of.0 = *key;
                Some(shown)
            };
            match question {
                Question::Streams(streams) => streams
                    .into_iter()
                    .filter_map(|(key, id)| Some(((key, id), shown(&key, Which::Id(id))?)))
                    .collect(),
                Question::Descriptors(range) => here
                    .iter()
                    .filter(|(_, (fd, _))| range.contains(fd))
                    .filter_map(|(key, (fd, _))| {
                        let at = usize::try_from(*fd).ok()?;
                        Some(((at, 0), shown(key, Which::OfFd)?))
                    })
                    .collect(),
            }
        });
        let _ = reply.send(found);
    }
}

/// Asks the threads and waits for their answers. Nothing to wait for where no
/// thread has had such a connection.
pub(crate) fn ask(question: &Question) -> Option<impl Future<Output = Answers> + use<>> {
    let replies: Vec<_> = ASKED
        .lock()
        .iter()
        .filter_map(|thread| {
            let (reply, answered) = oneshot::channel();
            let question = question.clone();
            thread.send(Ask { question, reply }).ok()?;
            Some(answered)
        })
        .collect();
    (!replies.is_empty()).then_some(async move {
        let mut answers = Answers::new();
        for answered in replies {
            answers.extend(answered.await.unwrap_or_default());
        }
        answers
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    struct One;

    impl Carrier for One {
        fn shown(&self, which: Which) -> Option<Shown> {
            let id = match which {
                Which::Id(id) => id,
                Which::OfFd => 7,
            };
            Some(Shown {
                mux: Mux::H2,
                fd: -1,
                of: (0, id),
                stream: None,
                connection: Vec::new(),
            })
        }
    }

    #[test]
    fn a_connection_answers_until_it_is_gone() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("runtime");
        tokio::task::LocalSet::new().block_on(&runtime, async {
            let link = Rc::new(One);
            let listed = list(900_001, &link);
            let key = carrier(&link);
            let by_stream = Question::Streams(vec![(key, 3), (key + 1, 3)]);
            let answers = ask(&by_stream).expect("a thread").await;
            assert_eq!(answers.len(), 1);
            assert_eq!(answers[&(key, 3)].of, (key, 3));
            let by_fd = Question::Descriptors(900_000..900_002);
            let answers = ask(&by_fd).expect("a thread").await;
            assert_eq!(answers[&(900_001, 0)].of, (key, 7));
            drop(listed);
            assert!(ask(&by_stream).expect("a thread").await.is_empty());
        });
    }
}
