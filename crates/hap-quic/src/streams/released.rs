//! Streams which were released before the final size of what they receive was
//! known. The connection is still credited up to that size, as the peer counts
//! it against the connection's limit; the data itself is not kept.

use std::collections::BTreeMap;

use super::{Mux, Step};
use crate::connection::Refused;
use crate::error::{FINAL_SIZE_ERROR, FLOW_CONTROL_ERROR};

/// How many are remembered: the oldest makes room for a further one.
pub(super) const MOST: usize = 128;

/// What is kept of one.
#[derive(Clone, Copy, Debug)]
struct Record {
    /// The connection is credited up to here.
    credited: u64,
    /// The stream's flow control limit.
    limit: u64,
}

#[derive(Debug, Default)]
pub(super) struct Released {
    /// By stream ID.
    records: BTreeMap<u64, Record>,
    /// For the replay of recorded cases, whose figures are without this.
    #[cfg(test)]
    pub(super) off: bool,
}

impl Released {
    /// Remembers `id`, of which `credited` bytes are credited.
    pub(super) fn keep(&mut self, id: u64, credited: u64, limit: u64) {
        #[cfg(test)]
        if self.off {
            return;
        }
        if self.records.len() >= MOST {
            self.records.pop_first();
        }
        self.records.insert(id, Record { credited, limit });
    }

    /// Whether what is unread is credited when a stream is released: a
    /// RESET_STREAM has done that already.
    pub(super) fn credits_unread(&self, reset: bool, _complete: bool) -> bool {
        #[cfg(test)]
        if self.off && _complete {
            return false;
        }
        !reset
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.records.len()
    }
}

impl Mux {
    /// A frame for the released stream `id`: data up to `end`, which is the
    /// final size if `last`, told by RESET_STREAM if `reset`. The sizes come
    /// from the peer and are checked as those of a stream which is still
    /// there.
    pub(super) fn credit_released(
        &mut self,
        id: u64,
        end: Option<u64>,
        last: bool,
        reset: bool,
    ) -> Result<(), Refused> {
        let Some(&Record { credited, limit }) = self.released.records.get(&id) else {
            return Ok(());
        };
        let Some(end) = end else {
            return Err(self.fail(FLOW_CONTROL_ERROR));
        };
        if last && end < credited {
            let step = if reset {
                Step::ResetFinalSize
            } else {
                Step::FinalSize
            };
            self.tell(step, Some(id));
            return Err(self.fail(FINAL_SIZE_ERROR));
        }
        let more = end.saturating_sub(credited);
        if more != 0
            && (end > limit || self.local.received.saturating_add(more) > self.local.max_data)
        {
            let step = if reset {
                Step::ResetFlowControl
            } else {
                Step::FlowControl
            };
            self.tell(step, Some(id));
            return Err(self.fail(FLOW_CONTROL_ERROR));
        }
        if last {
            self.released.records.remove(&id);
        } else if let Some(record) = self.released.records.get_mut(&id) {
            record.credited = credited + more;
        }
        if more != 0 {
            self.local.received += more;
            self.account_connection(more);
        }
        Ok(())
    }
}
