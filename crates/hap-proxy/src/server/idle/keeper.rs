//! The idle connections of one request and response at a time which a thread
//! holds: one table and one task watch them all, so that putting a connection
//! away and taking it back on the same thread costs no task, no channel and no
//! turn of the scheduler.

use std::cell::RefCell;
use std::future::poll_fn;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, Wake, Waker};

use hap_net::Transport;
use parking_lot::Mutex;
use tokio::sync::oneshot;
use tokio::task::spawn_local;

use super::{Handed, Lease, pool};

/// What other threads, and the sockets, tell the task of a thread.
#[derive(Default)]
struct Mailbox {
    inbox: Mutex<Inbox>,
}

#[derive(Default)]
struct Inbox {
    messages: Vec<Message>,
    /// The places whose sockets have news.
    heard: Vec<usize>,
    task: Option<Waker>,
}

impl Mailbox {
    fn tell(&self, add: impl FnOnce(&mut Inbox)) {
        let task = {
            let mut inbox = self.inbox.lock();
            add(&mut inbox);
            inbox.task.take()
        };
        if let Some(task) = task {
            task.wake();
        }
    }
}

enum Message {
    /// Another thread takes the connection.
    Claim(Place, oneshot::Sender<Handed>),
    /// It is to be closed.
    Close(Place),
}

/// A place in the table, and which of its uses.
#[derive(Clone, Copy)]
struct Place {
    at: usize,
    serial: u64,
}

/// Wakes the task for the socket of one place.
struct Bell {
    mailbox: Arc<Mailbox>,
    at: usize,
    /// Already on the list of those heard.
    rung: AtomicBool,
}

impl Wake for Bell {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        if !self.rung.swap(true, Ordering::AcqRel) {
            self.mailbox.tell(|inbox| inbox.heard.push(self.at));
        }
    }
}

struct Held {
    transport: Transport,
    /// Boxed from when the connection is made until it is closed, so that
    /// putting it away and taking it does not copy it.
    lease: Box<Lease>,
    /// Its name in the server's lists.
    id: u64,
}

struct Slot {
    serial: u64,
    held: Option<Held>,
    bell: Arc<Bell>,
    waker: Waker,
}

/// The table of one thread.
struct Table {
    thread: usize,
    mailbox: Arc<Mailbox>,
    slots: Vec<Slot>,
    free: Vec<usize>,
}

impl Table {
    /// Takes what is at `place` out, unless it has gone.
    fn take(&mut self, place: Place) -> Option<Held> {
        let slot = self.slots.get_mut(place.at)?;
        if slot.serial != place.serial {
            return None;
        }
        let held = slot.held.take()?;
        slot.serial += 1;
        self.free.push(place.at);
        Some(held)
    }
}

thread_local! {
    static TABLE: RefCell<Option<Table>> = const { RefCell::new(None) };
}

/// What names a connection in the table of a thread: an entry of the server's
/// lists has it. Dropping it has the connection closed.
pub(super) struct Ticket {
    mailbox: Arc<Mailbox>,
    place: Place,
    armed: bool,
}

impl Ticket {
    /// A place in the table of this thread for the connection which
    /// [`Ticket::hold`] puts there.
    pub(super) fn reserve(thread: usize) -> Ticket {
        TABLE.with_borrow_mut(|table| {
            let table = table.get_or_insert_with(|| {
                let mailbox = Arc::<Mailbox>::default();
                spawn_local(watch(mailbox.clone()));
                Table {
                    thread,
                    mailbox,
                    slots: Vec::new(),
                    free: Vec::new(),
                }
            });
            let at = table.free.pop().unwrap_or_else(|| {
                let bell = Arc::new(Bell {
                    mailbox: table.mailbox.clone(),
                    at: table.slots.len(),
                    rung: AtomicBool::new(false),
                });
                table.slots.push(Slot {
                    serial: 0,
                    held: None,
                    waker: Waker::from(bell.clone()),
                    bell,
                });
                table.slots.len() - 1
            });
            Ticket {
                mailbox: table.mailbox.clone(),
                place: Place {
                    at,
                    serial: table.slots[at].serial,
                },
                armed: true,
            }
        })
    }

    /// Puts the connection listed as `id` into the place, and listens to it.
    pub(super) fn hold(place: Holding, transport: Transport, lease: Box<Lease>, id: u64) {
        let gone = TABLE.with_borrow_mut(|table| {
            let table = table.as_mut()?;
            let slot = &mut table.slots[place.0.at];
            let held = slot.held.insert(Held {
                transport,
                lease,
                id,
            });
            let disturbed = held.transport.disturbed_already()
                || held
                    .transport
                    .poll_disturbed(&mut Context::from_waker(&slot.waker))
                    .is_ready();
            disturbed.then(|| (table.thread, table.take(place.0)))
        });
        if let Some((thread, Some(held))) = gone {
            forget(thread, held);
        }
    }

    /// Where the connection is to be put.
    pub(super) fn place(&self) -> Holding {
        Holding(self.place)
    }

    /// Takes the connection if it is of this thread: `Ok(None)` if it has
    /// ended. The ticket is given back where another thread has it.
    pub(super) fn take_here(mut self) -> Result<Option<(Transport, Box<Lease>)>, Ticket> {
        let held = TABLE.with_borrow_mut(|table| {
            let table = table
                .as_mut()
                .filter(|table| Arc::ptr_eq(&table.mailbox, &self.mailbox))?;
            Some(table.take(self.place))
        });
        match held {
            Some(held) => {
                self.armed = false;
                Ok(held.map(|held| (held.transport, held.lease)))
            }
            None => Err(self),
        }
    }

    /// Asks the thread which has it to hand it over.
    pub(super) fn claim(mut self) -> oneshot::Receiver<Handed> {
        let (reply, handed) = oneshot::channel();
        self.armed = false;
        let place = self.place;
        self.mailbox
            .tell(|inbox| inbox.messages.push(Message::Claim(place, reply)));
        handed
    }
}

/// The place of a [`Ticket`].
#[derive(Clone, Copy)]
pub(super) struct Holding(Place);

impl Drop for Ticket {
    fn drop(&mut self) {
        if self.armed {
            let place = self.place;
            self.mailbox
                .tell(|inbox| inbox.messages.push(Message::Close(place)));
        }
    }
}

/// Takes a connection which its server has closed, or written to, off the
/// lists and closes it.
fn forget(thread: usize, held: Held) {
    let entry = pool(&held.lease.open.shared, held.lease.place)
        .lists
        .lock()
        .remove_id(thread, held.id);
    drop(entry);
}

/// Empties the table when the thread's runtime ends.
struct Emptied;

impl Drop for Emptied {
    fn drop(&mut self) {
        let table = TABLE.with_borrow_mut(Option::take);
        drop(table);
    }
}

/// The task of a thread's table.
async fn watch(mailbox: Arc<Mailbox>) {
    let _emptied = Emptied;
    let (mut messages, mut heard) = (Vec::new(), Vec::new());
    poll_fn(|cx| {
        {
            let mut inbox = mailbox.inbox.lock();
            match &mut inbox.task {
                Some(task) => task.clone_from(cx.waker()),
                none => *none = Some(cx.waker().clone()),
            }
            std::mem::swap(&mut inbox.messages, &mut messages);
            std::mem::swap(&mut inbox.heard, &mut heard);
        }
        // Nothing of a connection is dropped or told while the table is held,
        // as that may come back here.
        for message in messages.drain(..) {
            match message {
                Message::Claim(place, reply) => {
                    let held = TABLE.with_borrow_mut(|t| t.as_mut()?.take(place));
                    if let Some(held) = held {
                        // Nobody waits any more: it goes with the reply.
                        let moved = Box::new((held.transport.detach(), held.lease));
                        let _ = reply.send(Handed::Moved(moved));
                    }
                }
                Message::Close(place) => {
                    let held = TABLE.with_borrow_mut(|t| t.as_mut()?.take(place));
                    drop(held);
                }
            }
        }
        for at in heard.drain(..) {
            let gone = TABLE.with_borrow_mut(|table| {
                let table = table.as_mut()?;
                let slot = &mut table.slots[at];
                slot.bell.rung.store(false, Ordering::Release);
                let held = slot.held.as_mut()?;
                let mut context = Context::from_waker(&slot.waker);
                let place = Place {
                    at,
                    serial: slot.serial,
                };
                held.transport
                    .poll_disturbed(&mut context)
                    .is_ready()
                    .then(|| (table.thread, table.take(place)))
            });
            if let Some((thread, Some(held))) = gone {
                forget(thread, held);
            }
        }
        Poll::<()>::Pending
    })
    .await;
}
