//! Mark and sweep, with weak tables, ephemerons and finalizers as the manual and `lgc.c` have them.
//!
//! A small heap is collected in one piece. A large one is collected in steps while the script allocates, as C does it:
//! the marking goes on a little at a time, and an object which was looked at and is written to afterwards is noted
//! ([`Heap::written`]). One step (the atomic one) ends the marking: it looks at the roots, the threads, the upvalues and
//! the noted objects again, and deals with weak tables and finalizers. Then the sweep goes a run of slots at a time;
//! what is made meanwhile is made marked. Where all of it is asked for (`collectgarbage()`, a memory limit) a cycle
//! under way is dropped and a whole one is done.

use std::sync::atomic::Ordering;

use crate::bytecode::Proto;
use crate::heap::{Arena, Function, Heap, Upvalue, UserData, WHITE};
use crate::table::Table;
use crate::value::{TableRef, ThreadRef, Value};
use crate::vm::thread::{FrameKind, THREAD_BYTES, Thread};
use crate::vm::{Event, Lua, PINNED_KEPT, Working};

/// Smallest size at which a collection starts.
const MIN_THRESHOLD: usize = 256 * 1024;

/// From this many bytes in use on, a collection is done in steps.
const STEPS_FROM: usize = 4 << 20;
/// What may be allocated between two steps.
const STEP: usize = 64 << 10;
/// What a step marks, in the bytes of the objects it looks at: enough more than [`STEP`] that a cycle is over before
/// the heap has grown by much, and little enough to be done within a millisecond.
const WORK: usize = 256 << 10;
/// How many arenas the sweep goes through.
const ARENAS: usize = 6;

/// The collection which is done in steps.
#[derive(Default)]
pub(crate) struct Cycle {
    phase: Phase,
    /// Marked and not yet traversed.
    gray: Vec<Value>,
    /// To be traversed (once more) by the atomic step: written to after it was marked, or a weak table.
    pub again: Vec<Value>,
    /// Bytes of the prototypes seen.
    protos: usize,
    /// Bytes in use when the cycle began.
    start: usize,
}

#[derive(Default)]
enum Phase {
    #[default]
    Idle,
    Mark,
    Sweep(Sweeping),
}

#[derive(Default, Clone, Copy)]
struct Sweeping {
    arena: usize,
    at: usize,
    /// The slots each arena had when the marking ended: those added since are marked.
    ends: [usize; ARENAS],
    /// Bytes of what stays.
    live: usize,
    /// Bytes in use when the marking ended.
    base: usize,
}

/// Whether the collector manages what `v` refers to.
fn is_object(v: Value) -> bool {
    matches!(
        v,
        Value::Str(_)
            | Value::Table(_)
            | Value::Function(_)
            | Value::UserData(_)
            | Value::Thread(_)
    )
}

#[derive(Clone, Copy)]
struct Weak {
    table: TableRef,
    keys: bool,
    values: bool,
}

struct Marker<'a> {
    heap: &'a mut Heap,
    gray: Vec<Value>,
    weak: Vec<Weak>,
    /// Bytes of the prototypes seen.
    protos: usize,
    mode: Value,
    working: Working,
    /// A step before the atomic one: weak tables are left to that one.
    stepping: bool,
}

impl Marker<'_> {
    /// Whether a value in a weak table refers to an object nothing else reached.
    fn is_dead(&self, v: Value) -> bool {
        match v {
            Value::Table(t) => !self.heap.tables.marked(t.index()),
            Value::Function(f) => !self.heap.functions.marked(f.index()),
            Value::UserData(u) => !self.heap.userdata.marked(u.index()),
            Value::Thread(t) => !self.heap.threads.marked(t.index()),
            // Strings are values, not objects, to weak tables.
            _ => false,
        }
    }

    fn mark(&mut self, v: Value) {
        let new = match v {
            Value::Str(s) => {
                self.heap.strings.mark(s.index());
                false
            }
            Value::Table(t) => self.heap.tables.mark(t.index()),
            Value::Function(f) => self.heap.functions.mark(f.index()),
            Value::UserData(u) => self.heap.userdata.mark(u.index()),
            Value::Thread(t) => self.heap.threads.mark(t.index()),
            _ => false,
        };
        if new {
            self.gray.push(v);
        }
    }

    fn mark_proto(&mut self, proto: &Proto) {
        if proto.mark.swap(self.heap.epoch, Ordering::Relaxed) == self.heap.epoch {
            return;
        }
        self.protos += proto.size_bytes();
        for &k in &proto.constants {
            self.mark(k);
        }
        for up in &proto.upvalues {
            self.mark(Value::Str(up.name));
        }
        for child in &proto.protos {
            self.mark_proto(child);
        }
    }

    /// Marks what a thread can still reach and clears the rest of its stack.
    fn mark_thread(&mut self, thread: &mut Thread) {
        let top = thread
            .collect_top
            .take()
            .unwrap_or_else(|| thread.live_top());
        thread.shrink();
        let top = top.min(thread.stack.len());
        for &v in &thread.stack[..top] {
            self.mark(v);
        }
        thread.stack[top..].fill(Value::Nil);
        if let Some(function) = thread.script.as_ref().and_then(|s| s.function) {
            self.mark(function);
        }
        for frame in &thread.frames {
            match &frame.kind {
                FrameKind::Lua(f) => {
                    self.mark(Value::Function(f.closure));
                }
                FrameKind::Host(f) => {
                    self.mark(Value::Function(f.function));
                    if let Some(e) = f.protect.as_ref().and_then(|p| p.unwinding.as_deref()) {
                        self.mark(e.value);
                    }
                }
            }
        }
        if let crate::vm::thread::ThreadState::Error(value, _) = thread.state {
            self.mark(value);
        }
        if let Some(resumer) = thread.resumer {
            self.mark(Value::Thread(resumer));
        }
    }

    fn weakness(&self, t: TableRef) -> Option<Weak> {
        let metatable = self.heap.table(t)?.metatable?;
        let Value::Str(mode) = self.heap.raw_get(metatable, self.mode) else {
            return None;
        };
        let mode = self.heap.str(mode);
        let weak = Weak {
            table: t,
            keys: mode.contains(&b'k'),
            values: mode.contains(&b'v'),
        };
        (weak.keys || weak.values).then_some(weak)
    }

    fn traverse_table(&mut self, t: TableRef) {
        let weak = self.weakness(t);
        if weak.is_some() && self.stepping {
            self.heap.cycle.again.push(Value::Table(t));
            return;
        }
        let Some(mut table) = self.heap.tables.get_mut(t.index()).map(std::mem::take) else {
            return;
        };
        if let Some(mt) = table.metatable {
            self.mark(Value::Table(mt));
        }
        let (weak_keys, weak_values) = weak.map_or((false, false), |w| (w.keys, w.values));
        if !weak_values {
            for &v in &table.array {
                self.mark(v);
            }
        }
        for node in &mut table.nodes {
            if node.value.is_nil() {
                // The entry is gone; its key only serves `next`.
                node.dead |= is_object(node.key());
                continue;
            }
            let key = node.key();
            if !weak_keys {
                self.mark(key);
            } else if let Value::Str(_) = key {
                self.mark(key);
            }
            // With weak keys, a value is only reached through a key reached otherwise.
            if !weak_values && !(weak_keys && self.is_dead(key)) {
                self.mark(node.value);
            } else if let Value::Str(_) = node.value {
                self.mark(node.value);
            }
        }
        if let Some(slot) = self.heap.tables.get_mut(t.index()) {
            *slot = table;
        }
        if let Some(weak) = weak {
            self.weak.push(weak);
        }
    }

    fn traverse(&mut self, v: Value) {
        match v {
            Value::Table(t) => self.traverse_table(t),
            Value::Function(f) => {
                let Some(function) = self.heap.functions.slots.get_mut(f.index()) else {
                    return;
                };
                let Some(function) = function.take() else {
                    return;
                };
                match &function {
                    Function::Lua { proto, upvalues } => {
                        self.mark_proto(proto);
                        for &up in upvalues.iter() {
                            if self.heap.upvalues.mark(up.index()) {
                                self.mark_upvalue(up.index());
                            }
                        }
                    }
                    Function::Host { upvalues, .. } => {
                        for &u in upvalues {
                            self.mark(u);
                        }
                    }
                }
                self.heap.functions.slots[f.index()] = Some(function);
            }
            Value::UserData(u) => {
                let Some(ud) = self.heap.userdata.get(u.index()) else {
                    return;
                };
                let (metatable, values) = (ud.metatable, ud.user_values.clone());
                if let Some(mt) = metatable {
                    self.mark(Value::Table(mt));
                }
                for v in values {
                    self.mark(v);
                }
            }
            Value::Thread(t) => {
                let Some(mut thread) = self.heap.threads.get_mut(t.index()).map(std::mem::take)
                else {
                    return;
                };
                self.mark_thread(&mut thread);
                if let Some(slot) = self.heap.threads.get_mut(t.index()) {
                    *slot = thread;
                }
            }
            _ => {}
        }
    }

    fn mark_upvalue(&mut self, i: usize) {
        match self.heap.upvalues.get(i) {
            Some(&Upvalue::Closed(v)) => self.mark(v),
            Some(&Upvalue::Open(thread, slot)) => {
                let value = self
                    .heap
                    .threads
                    .get(thread.index())
                    .and_then(|t| t.stack.get(slot))
                    .copied();
                if let Some(v) = value {
                    self.mark(v);
                }
            }
            None => {}
        }
    }

    fn drain(&mut self) {
        let mut done = 0;
        while let Some(v) = self.gray.pop() {
            self.working.at(done);
            done += 1;
            self.traverse(v);
        }
    }

    /// How large the object is which a step has just looked at.
    fn weight(&self, v: Value) -> usize {
        let weight = match v {
            Value::Table(t) => self.heap.table(t).map(Table::size_bytes),
            Value::Function(f) => self.heap.functions.get(f.index()).map(Function::size_bytes),
            Value::UserData(u) => self.heap.userdata.get(u.index()).map(UserData::size_bytes),
            Value::Thread(t) => self.heap.threads.get(t.index()).map(Thread::size_bytes),
            _ => None,
        };
        weight.unwrap_or(0).max(32)
    }

    /// Traverses until `budget` bytes have been looked at; true when nothing is left to do.
    fn some(&mut self, mut budget: usize) -> bool {
        while let Some(v) = self.gray.pop() {
            self.traverse(v);
            let weight = self.weight(v);
            if weight >= budget {
                return self.gray.is_empty();
            }
            budget -= weight;
        }
        true
    }

    /// Propagates, including values of weak-keyed tables whose keys turned out to be reachable.
    fn propagate(&mut self) {
        loop {
            self.drain();
            let mut found = Vec::new();
            for w in &self.weak {
                if !w.keys || w.values {
                    continue;
                }
                let Some(table) = self.heap.table(w.table) else {
                    continue;
                };
                found.extend(
                    table
                        .iter()
                        .filter(|&(k, v)| !self.is_dead(k) && self.is_dead(v))
                        .map(|(_, v)| v),
                );
            }
            if found.is_empty() {
                return;
            }
            for v in found {
                self.mark(v);
            }
        }
    }

    /// Removes entries of weak tables, from the `from`th, whose value (`values`) or key was collected.
    fn clear(&mut self, from: usize, values: bool) {
        for i in from..self.weak.len() {
            let w = self.weak[i];
            if !(if values { w.values } else { w.keys }) {
                continue;
            }
            let Some(mut table) = self
                .heap
                .tables
                .get_mut(w.table.index())
                .map(std::mem::take)
            else {
                continue;
            };
            table.remove_if(|k, v| self.is_dead(if values { v } else { k }));
            for node in &mut table.nodes {
                node.dead |= node.value.is_nil() && is_object(node.key());
            }
            if let Some(slot) = self.heap.tables.get_mut(w.table.index()) {
                *slot = table;
            }
        }
    }
}

/// The slots swept between two looks at the budget.
const RUN: usize = 512;

/// Frees the unmarked objects among the slots `from..to` and returns the bytes of the others. Stops before `to` once
/// `budget` is used up; gives the slot it has come to.
fn sweep<T>(
    arena: &mut Arena<T>,
    (mut from, to): (usize, usize),
    budget: &mut usize,
    size: impl Fn(&T) -> usize,
    mut freed: impl FnMut(T, usize),
    working: &Working,
) -> (usize, usize) {
    let mut total = 0;
    let to = to.min(arena.slots.len());
    while from < to && *budget != 0 {
        let end = to.min(from + RUN);
        working.at(from);
        let before = total;
        let mut gone = 0;
        let slots = arena.slots[from..end].iter_mut();
        for (at, (slot, mark)) in slots.zip(&arena.marks[from..end]).enumerate() {
            let marked = mark.replace(WHITE) != WHITE;
            match slot {
                Some(object) if marked => total += size(object),
                Some(_) => {
                    if let Some(object) = slot.take() {
                        freed(object, from + at);
                    }
                    arena.free.push((from + at) as u32);
                    gone += 1;
                }
                None => {}
            }
        }
        *budget = budget.saturating_sub(total - before + gone * 64 + (end - from) * 8);
        from = end;
    }
    (from, total)
}

impl Lua {
    /// A full collection cycle. Finalizers found due are queued, not run.
    pub(crate) fn collect_garbage(&mut self) {
        self.begin_cycle();
        self.atomic();
        self.sweep_some(usize::MAX);
        // Only here: a cycle in steps would have one long step for it.
        self.heap.cut();
    }

    /// What is done when more has been allocated than the threshold: all of a collection while the heap is small,
    /// else a step of one.
    pub(crate) fn collect_some(&mut self) {
        let total = self.heap.total;
        // Near a limit the garbage has to go as soon as it can.
        if self.heap.limit != 0 && total >= self.heap.limit / 2 {
            return self.collect_garbage();
        }
        // What one call into a library has allocated past the threshold is paid for now: a collection which only
        // counted the steps taken would fall behind.
        let owed = total.saturating_sub(self.heap.threshold);
        let budget = WORK.saturating_add(owed.saturating_mul(WORK / STEP));
        match self.heap.cycle.phase {
            Phase::Idle if total < STEPS_FROM => return self.collect_garbage(),
            Phase::Idle => {
                self.begin_cycle();
                self.start_marking();
                self.mark_some(budget);
            }
            // The script allocates faster than the steps keep up with.
            _ if total / 3 > self.heap.cycle.start => return self.collect_garbage(),
            Phase::Mark => self.mark_some(budget),
            Phase::Sweep(_) => self.sweep_some(budget.saturating_add(WORK)),
        }
        if !matches!(self.heap.cycle.phase, Phase::Idle) {
            self.heap.threshold = self.heap.total.saturating_add(STEP);
        }
    }

    /// Drops whatever cycle is under way and makes everything white.
    fn begin_cycle(&mut self) {
        let heap = &mut self.heap;
        heap.epoch = heap.epoch.wrapping_add(1).max(1);
        heap.cycle = Cycle {
            start: heap.total,
            ..Cycle::default()
        };
        heap.marking = false;
        // A whole cycle leaves every mark white.
        if std::mem::take(&mut heap.stale) {
            heap.tables.whiten();
            heap.functions.whiten();
            heap.upvalues.whiten();
            heap.userdata.whiten();
            heap.threads.whiten();
            heap.strings.whiten();
        }
    }

    /// Runs `mark` with a marker which goes on where the last step stopped.
    fn marking<R>(&mut self, stepping: bool, mark: impl FnOnce(&mut Marker<'_>) -> R) -> R {
        let mode = self.event_names[Event::Mode as usize];
        let gray = std::mem::take(&mut self.heap.cycle.gray);
        let protos = self.heap.cycle.protos;
        let mut marker = Marker {
            heap: &mut self.heap,
            gray,
            weak: Vec::new(),
            protos,
            mode,
            working: self.working.clone(),
            stepping,
        };
        let done = mark(&mut marker);
        let (gray, protos) = (marker.gray, marker.protos);
        self.heap.cycle.gray = gray;
        self.heap.cycle.protos = protos;
        done
    }

    fn roots(&self) -> Vec<Value> {
        let mut roots = vec![
            Value::Table(self.globals),
            Value::Table(self.loaded),
            Value::Table(self.registry),
            self.memory_message,
        ];
        roots.extend(self.refs.iter().copied());
        roots.extend(
            self.type_metatables
                .iter()
                .flatten()
                .map(|&t| Value::Table(t)),
        );
        roots.extend(self.event_names.iter().copied());
        roots.extend(self.heap.to_finalize.iter().copied());
        roots.extend(self.pinned.iter().copied());
        roots.push(Value::Thread(self.root));
        roots
    }

    /// Marks the roots, the running threads among them.
    fn mark_roots(&mut self, stepping: bool) {
        let mut current = std::mem::take(&mut self.thread);
        let current_ref: ThreadRef = self.thread_ref;
        let roots = self.roots();
        self.marking(stepping, |marker| {
            // The running thread is not in its slot: mark the slot and traverse the thread here.
            marker.heap.threads.mark(current_ref.index());
            marker.heap.threads.mark(0);
            marker.mark_thread(&mut current);
            if current_ref.index() != 0 {
                marker.traverse(Value::Thread(ThreadRef(0)));
            }
            for v in roots {
                marker.mark(v);
            }
        });
        self.thread = current;
    }

    fn start_marking(&mut self) {
        self.heap.cycle.phase = Phase::Mark;
        self.heap.marking = true;
        self.heap.stale = true;
        self.mark_roots(true);
    }

    fn mark_some(&mut self, budget: usize) {
        if self.marking(true, |marker| marker.some(budget)) {
            self.atomic();
        }
    }

    /// Ends the marking and prepares the sweep.
    fn atomic(&mut self) {
        let stepped = self.heap.marking;
        self.mark_roots(false);
        // A host function which made many values leaves their room behind.
        if self.pinned.capacity() > 4096 && self.pinned.len() < self.pinned.capacity() / 4 {
            self.pinned.shrink_to(self.pinned.len().max(PINNED_KEPT));
        }
        let current = self.thread_ref.index();
        let again = std::mem::take(&mut self.heap.cycle.again);
        self.marking(false, |marker| {
            if stepped {
                // Stacks change without being noted, and so do upvalues.
                for i in 0..marker.heap.threads.slots.len() {
                    if i != current && marker.heap.threads.marked(i) {
                        marker.traverse(Value::Thread(ThreadRef(i as u32)));
                    }
                }
                for i in 0..marker.heap.upvalues.slots.len() {
                    if marker.heap.upvalues.marked(i) {
                        marker.mark_upvalue(i);
                    }
                }
            }
            for v in again {
                marker.traverse(v);
            }
            marker.propagate();
            marker.clear(0, true);
            let cleared = marker.weak.len();
            // Unreachable objects with finalizers are resurrected and queued, the newest first.
            let mut due = Vec::new();
            let finalizable = std::mem::take(&mut marker.heap.finalizable);
            let mut kept = Vec::with_capacity(finalizable.len());
            for object in finalizable {
                if marker.is_dead(object) {
                    due.push(object);
                } else {
                    kept.push(object);
                }
            }
            marker.heap.finalizable = kept;
            for &object in due.iter().rev() {
                marker.heap.set_finalizable(object, false);
                marker.heap.to_finalize.push_back(object);
                marker.mark(object);
            }
            marker.propagate();
            marker.clear(0, false);
            marker.clear(cleared, true);
        });
        self.begin_sweep();
    }

    fn begin_sweep(&mut self) {
        // Upvalues still open on a thread that dies keep their last value.
        for i in 0..self.heap.upvalues.slots.len() {
            if let Some(&Upvalue::Open(thread, slot)) = self.heap.upvalues.get(i)
                && self.heap.upvalues.marked(i)
                && !self.heap.threads.marked(thread.index())
            {
                let value = self
                    .heap
                    .threads
                    .get(thread.index())
                    .and_then(|t| t.stack.get(slot))
                    .copied()
                    .unwrap_or_default();
                self.heap.upvalues.slots[i] = Some(Upvalue::Closed(value));
            }
        }
        // Upvalues nothing refers to are forgotten by their threads.
        let upvalues = &self.heap.upvalues;
        self.thread
            .open
            .retain(|&(_, u)| upvalues.marked(u.index()));
        for (i, thread) in self.heap.threads.slots.iter_mut().enumerate() {
            if let Some(thread) = thread
                && self.heap.threads.marks[i].get() != WHITE
            {
                thread.open.retain(|&(_, u)| upvalues.marked(u.index()));
            }
        }
        let heap = &mut self.heap;
        let ends = [
            heap.tables.slots.len(),
            heap.functions.slots.len(),
            heap.upvalues.slots.len(),
            heap.userdata.slots.len(),
            heap.threads.slots.len(),
            heap.strings.slots.len(),
        ];
        heap.tables.black = true;
        heap.functions.black = true;
        heap.upvalues.black = true;
        heap.userdata.black = true;
        heap.threads.black = true;
        heap.strings.black = true;
        // The slot of the running thread holds an empty placeholder.
        let live =
            heap.cycle.protos + self.thread.size_bytes() + self.refs.len() * 16 - THREAD_BYTES;
        heap.marking = false;
        heap.cycle.phase = Phase::Sweep(Sweeping {
            ends,
            live,
            base: heap.total,
            ..Sweeping::default()
        });
    }

    fn sweep_some(&mut self, mut budget: usize) {
        let working = self.working.clone();
        let heap = &mut self.heap;
        let Phase::Sweep(mut at) = heap.cycle.phase else {
            return;
        };
        while at.arena < ARENAS && budget != 0 {
            let run = (at.at, at.ends[at.arena]);
            let budget = &mut budget;
            let (to, bytes) = match at.arena {
                0 => sweep(
                    &mut heap.tables,
                    run,
                    budget,
                    Table::size_bytes,
                    |_, _| {},
                    &working,
                ),
                1 => sweep(
                    &mut heap.functions,
                    run,
                    budget,
                    Function::size_bytes,
                    |_, _| {},
                    &working,
                ),
                2 => sweep(&mut heap.upvalues, run, budget, |_| 40, |_, _| {}, &working),
                3 => sweep(
                    &mut heap.userdata,
                    run,
                    budget,
                    UserData::size_bytes,
                    |_, _| {},
                    &working,
                ),
                4 => sweep(
                    &mut heap.threads,
                    run,
                    budget,
                    Thread::size_bytes,
                    |_, _| {},
                    &working,
                ),
                _ => {
                    let interned = &mut heap.interned;
                    sweep(
                        &mut heap.strings,
                        run,
                        budget,
                        |s| 25 + s.len(),
                        |s, i| {
                            interned.remove(&s, i);
                        },
                        &working,
                    )
                }
            };
            at.live += bytes;
            at.at = to;
            if to
                >= at.ends[at.arena].min(match at.arena {
                    0 => heap.tables.slots.len(),
                    1 => heap.functions.slots.len(),
                    2 => heap.upvalues.slots.len(),
                    3 => heap.userdata.slots.len(),
                    4 => heap.threads.slots.len(),
                    _ => heap.strings.slots.len(),
                })
            {
                match at.arena {
                    0 => heap.tables.black = false,
                    1 => heap.functions.black = false,
                    2 => heap.upvalues.black = false,
                    3 => heap.userdata.black = false,
                    4 => heap.threads.black = false,
                    _ => heap.strings.black = false,
                }
                (at.arena, at.at) = (at.arena + 1, 0);
            }
        }
        if at.arena < ARENAS {
            heap.cycle.phase = Phase::Sweep(at);
            return;
        }
        heap.cycle = Cycle::default();
        // What stays, and what was allocated while the sweep went on.
        heap.total = (at.live + heap.total)
            .saturating_sub(at.base)
            .min(heap.total);
        heap.check_limit();
        self.set_threshold();
        // As C does it (`setpause`), the next cycle goes by what was found alive, not by what has been added
        // while the sweep went on.
        let heap = &mut self.heap;
        let due = at.live.saturating_mul(2).max(heap.total + STEP);
        heap.threshold = heap.threshold.min(due);
    }

    pub(crate) fn set_threshold(&mut self) {
        let total = self.heap.total;
        let mut threshold = total.saturating_mul(2).max(MIN_THRESHOLD);
        if self.heap.limit != 0 {
            // Near the limit, collect often enough not to hit it with garbage.
            let room = self.heap.limit.saturating_sub(total);
            threshold = threshold.min(total + (room / 2).max(1024));
        }
        self.heap.threshold = threshold;
    }
}
