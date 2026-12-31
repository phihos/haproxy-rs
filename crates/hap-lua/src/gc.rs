//! Mark and sweep, with weak tables, ephemerons and finalizers as the manual and `lgc.c` have them.

use std::sync::atomic::Ordering;

use crate::bytecode::Proto;
use crate::heap::{Arena, Function, Heap, Upvalue, UserData};
use crate::table::Table;
use crate::value::{TableRef, ThreadRef, Value};
use crate::vm::thread::{FrameKind, THREAD_BYTES, Thread};
use crate::vm::{Event, Lua, Working};

/// Smallest size at which a collection starts.
const MIN_THRESHOLD: usize = 256 * 1024;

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
                node.dead |= is_object(node.key);
                continue;
            }
            if !weak_keys {
                self.mark(node.key);
            } else if let Value::Str(_) = node.key {
                self.mark(node.key);
            }
            // With weak keys, a value is only reached through a key reached otherwise.
            if !weak_values && !(weak_keys && self.is_dead(node.key)) {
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
                node.dead |= node.value.is_nil() && is_object(node.key);
            }
            if let Some(slot) = self.heap.tables.get_mut(w.table.index()) {
                *slot = table;
            }
        }
    }
}

/// Frees the unmarked objects of an arena and returns the bytes of the others.
fn sweep<T>(
    arena: &mut Arena<T>,
    size: impl Fn(&T) -> usize,
    mut freed: impl FnMut(T, usize),
    working: &Working,
) -> usize {
    let mut total = 0;
    for i in 0..arena.slots.len() {
        working.at(i);
        let marked = std::mem::replace(&mut arena.marks[i], false);
        match &arena.slots[i] {
            Some(object) if marked => total += size(object),
            Some(_) => {
                if let Some(object) = arena.slots[i].take() {
                    freed(object, i);
                }
                arena.free.push(i as u32);
            }
            None => {}
        }
    }
    total
}

impl Lua {
    /// A full collection cycle. Finalizers found due are queued, not run.
    pub(crate) fn collect_garbage(&mut self) {
        self.heap.epoch = self.heap.epoch.wrapping_add(1).max(1);
        let mode = self.event_names[Event::Mode as usize];
        let mut current = std::mem::take(&mut self.thread);
        let current_ref: ThreadRef = self.thread_ref;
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
        let mut marker = Marker {
            heap: &mut self.heap,
            gray: Vec::new(),
            weak: Vec::new(),
            protos: 0,
            mode,
            working: self.working.clone(),
        };
        // The running thread is not in its slot: mark the slot and traverse the thread here.
        marker.heap.threads.mark(current_ref.index());
        marker.heap.threads.mark(0);
        marker.mark_thread(&mut current);
        if current_ref.index() != 0 {
            marker.traverse(Value::Thread(ThreadRef(0)));
        }
        roots.push(Value::Thread(self.root));
        for v in roots {
            marker.mark(v);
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
        let protos = marker.protos;
        self.thread = current;
        self.sweep(protos);
    }

    fn sweep(&mut self, protos: usize) {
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
                && self.heap.threads.marks[i]
            {
                thread.open.retain(|&(_, u)| upvalues.marked(u.index()));
            }
        }
        // The slot of the running thread holds an empty placeholder.
        let mut total = protos + self.thread.size_bytes() + self.refs.len() * 16 - THREAD_BYTES;
        let heap = &mut self.heap;
        total += sweep(&mut heap.tables, Table::size_bytes, |_, _| {}, &self.working);
        total += sweep(&mut heap.functions, Function::size_bytes, |_, _| {}, &self.working);
        total += sweep(&mut heap.upvalues, |_| 40, |_, _| {}, &self.working);
        total += sweep(&mut heap.userdata, UserData::size_bytes, |_, _| {}, &self.working);
        total += sweep(&mut heap.threads, Thread::size_bytes, |_, _| {}, &self.working);
        let interned = &mut heap.interned;
        total += sweep(
            &mut heap.strings,
            |s| 25 + s.len(),
            |s, i| {
                interned.remove(&s, i);
            },
            &self.working,
        );
        self.heap.total = total;
        self.heap.check_limit();
        self.set_threshold();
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
