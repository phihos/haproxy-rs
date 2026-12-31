//! The virtual machine and the public face of a Lua state.

pub(crate) mod call;
pub(crate) mod debug;
pub(crate) mod direct;
pub(crate) mod exec;
pub(crate) mod hooks;
pub(crate) mod ops;
pub(crate) mod thread;

use std::sync::Arc;

use crate::api::{Host, NoHost};
use crate::compiler;
use crate::error::{ErrorKind, LuaError};
use crate::heap::{Function, Heap, OutOfMemory, Upvalue};
use crate::stdlib::base::GcParams;
use crate::system::{NoSystem, System};
use crate::table::{KeyError, Table};
use crate::value::{FuncRef, StrRef, TableRef, ThreadRef, Type, Value};
pub use call::{Action, CallStatus, Continuation, HostCall, HostStep, ProtectedBy};
pub(crate) use thread::Thread;
use thread::{THREAD_BYTES, ThreadState};

/// A function which keeps something of its own.
pub type SharedFn = dyn Fn(&mut Lua) -> Result<Action, LuaError> + Send + Sync;

/// A function implemented by the host. It finds its arguments with [`Lua::arg`] and says what to do next.
#[derive(Clone)]
pub enum HostFn {
    /// A function of a library, which is copied to be called: no count of
    /// holders to keep.
    Plain(fn(&mut Lua) -> Result<Action, LuaError>),
    Shared(Arc<SharedFn>),
    /// A function of a library which mostly only computes: the second one is tried first, see [`Leaf`].
    Leaf(fn(&mut Lua) -> Result<Action, LuaError>, Leaf),
    /// The same for a function whose one value is a part of a string it was given.
    Slice(fn(&mut Lua) -> Result<Action, LuaError>, SliceLeaf),
    /// The same for a function which makes a short string of its arguments.
    Make(fn(&mut Lua) -> Result<Action, LuaError>, MakeLeaf),
}

/// A [`Leaf`] which may intern a string of at most [`SHORT_RESULT`] bytes. It does not collect: the call
/// instruction has just been a safe point, and a result which does not fit under the memory limit is left to the
/// full function. It gets the first three arguments at most.
pub type MakeLeaf = fn(&mut Lua, &[Value]) -> Option<Value>;

/// What a [`MakeLeaf`] builds on the stack.
pub const SHORT_RESULT: usize = 256;

/// A [`Leaf`] whose value is these bytes of this string.
pub type SliceLeaf = fn(&Lua, &[Value]) -> Option<(StrRef, std::ops::Range<usize>)>;

/// What a function of a library which returns at once makes of its arguments, if that is one value got without
/// allocating, failing or calling anything. No frame is made for it then; `None` calls the function as usual, which says what is wrong or does the rest.
pub type Leaf = fn(&Lua, &[Value]) -> Option<Value>;

impl HostFn {
    #[inline]
    pub(crate) fn call(&self, lua: &mut Lua) -> Result<Action, LuaError> {
        match self {
            HostFn::Plain(f) | HostFn::Leaf(f, _) | HostFn::Slice(f, _) | HostFn::Make(f, _) => {
                f(lua)
            }
            HostFn::Shared(f) => f(lua),
        }
    }
}

/// What the instruction hook decides.
pub enum Hook {
    Continue,
    /// Go on, and be called once more for the instruction after the next return of the root
    /// coroutine, where it may yield by then (`LUA_MASKRET` of haproxy's hook).
    Trap,
    /// Stop and return [`Resume::Preempted`] to the host. Ignored where the thread cannot yield.
    Yield,
    /// Raise this message as an error.
    Abort(Vec<u8>),
    /// Let this look at the running thread, and go on.
    Inspect(Look),
}

/// What [`Hook::Inspect`] does with the running thread.
pub type Look = Box<dyn FnOnce(&Lua, ThreadRef) + Send>;
type HookFn = Box<dyn FnMut(bool) -> Hook + Send>;
type PrintFn = Box<dyn FnMut(&[u8]) + Send>;

/// How many returned values a coroutine keeps under the function it runs next.
const MAX_LEFT: usize = 256;

/// The outcome of [`Lua::resume`].
#[derive(Debug, PartialEq)]
pub enum Resume {
    /// The function returned these values.
    Done(Vec<Value>),
    /// The coroutine yielded these values; resume it to go on.
    Yielded(Vec<Value>),
    /// The instruction hook asked to stop; resume to go on.
    Preempted,
    /// The coroutine died; its frames remain for [`Lua::traceback`].
    Error(LuaError),
}

/// A value the host keeps alive, from [`Lua::create_ref`].
#[derive(Debug, PartialEq, Eq)]
pub struct Ref(usize);

impl Ref {
    /// A second name for the reference, which is released once.
    pub(crate) fn copy(other: &Ref) -> Ref {
        Ref(other.0)
    }
}

macro_rules! metamethods {
    ($($variant:ident => $name:literal),*) => {
        #[derive(Clone, Copy, PartialEq, Eq, Debug)]
        pub(crate) enum Event { $($variant),* }

        const EVENT_NAMES: &[&str] = &[$($name),*];
    };
}

metamethods!(
    Index => "__index", NewIndex => "__newindex", Gc => "__gc", Mode => "__mode", Len => "__len", Eq => "__eq",
    Add => "__add", Sub => "__sub", Mul => "__mul", Mod => "__mod", Pow => "__pow", Div => "__div",
    IDiv => "__idiv", BAnd => "__band", BOr => "__bor", BXor => "__bxor", Shl => "__shl", Shr => "__shr",
    Unm => "__unm", BNot => "__bnot", Lt => "__lt", Le => "__le", Concat => "__concat", Call => "__call",
    Close => "__close", ToString => "__tostring", Name => "__name", Metatable => "__metatable", Pairs => "__pairs"
);

impl Event {
    /// The name without the underscores.
    pub fn name(self) -> &'static str {
        &EVENT_NAMES[self as usize][2..]
    }
}

/// Room for pinned values which is not worth giving back.
pub(crate) const PINNED_KEPT: usize = 64;

/// A Lua state: heap, globals and coroutines.
pub struct Lua {
    pub(crate) heap: Heap,
    /// The running thread, taken out of the heap.
    pub(crate) thread: Thread,
    pub(crate) thread_ref: ThreadRef,
    /// The thread `resume` was called on.
    pub(crate) root: ThreadRef,
    main: ThreadRef,
    pub(crate) globals: TableRef,
    /// The loaded libraries by name, as `package.loaded`.
    pub(crate) loaded: TableRef,
    /// What C keeps in the registry: `_LOADED`, `_PRELOAD`, the metatables and default files of `io`.
    pub(crate) registry: TableRef,
    system: Box<dyn System>,
    pub(crate) refs: Vec<Value>,
    /// Values the collector keeps although no Lua value reaches them yet: what the host has just made, and what an
    /// operation holds while it allocates. Emptied when instructions run again.
    pub(crate) pinned: Vec<Value>,
    /// Where `..` puts strings together, kept so that a loop does not allocate it again each time round.
    pub(crate) joined: Vec<u8>,
    free_refs: Vec<usize>,
    pub(crate) type_metatables: [Option<TableRef>; Type::COUNT],
    pub(crate) event_names: Vec<Value>,
    pub(crate) memory_message: Value,
    hook: Option<(u64, HookFn)>,
    /// Functions [`Lua::call_direct`] is running, one inside the other.
    directs: u8,
    /// The host's hook could not yield: C has it look at the next return of the root coroutine
    /// (`LUA_MASKRET`), and yield at the instruction after that one.
    return_trap: bool,
    /// The trap has set the host's count to 1, which it stays until the hook is set anew.
    short_count: bool,

    pub(crate) countdown: u64,
    /// The count of the host's hook while the running thread has a script's,
    /// which is looked at before every instruction.
    untrapped: Option<u64>,
    /// Asked to yield as soon as it can: what was left of the count then.
    pub(crate) soon: Option<u64>,
    pub(crate) print: PrintFn,
    /// `collectgarbage("stop")`.
    pub(crate) gc_stopped: bool,
    pub(crate) gc_params: GcParams,
    /// Finalizers being run by `collectgarbage`.
    pub(crate) finalizing: usize,
    /// Told now and then by work which takes long and ends by itself.
    pub(crate) working: Working,
}

/// What a long piece of the library or of the collector says it is still at work to.
#[derive(Clone, Default)]
pub(crate) struct Working(Option<std::sync::Arc<dyn Fn() + Send + Sync>>);

impl Working {
    /// Called with the number of things done; says so every [`Working::EVERY`] of them.
    #[inline]
    pub fn at(&self, done: usize) {
        if done % Working::EVERY == Working::EVERY - 1
            && let Some(say) = &self.0
        {
            say();
        }
    }

    const EVERY: usize = 4096;
}

/// C counts an instruction before it runs it, so the first call comes before the `count`th. One instruction
/// runs in any case: C does not call the hook again for the one it yielded at.
fn whole_count(count: u64) -> u64 {
    count.saturating_sub(1).max(1)
}

impl Default for Lua {
    fn default() -> Lua {
        Lua::new()
    }
}

impl Lua {
    /// A state with the base and coroutine libraries.
    pub fn new() -> Lua {
        let mut lua = Lua::empty();
        crate::stdlib::open_base(&mut lua);
        crate::stdlib::open_coroutine(&mut lua);
        lua
    }

    /// Has `say` called every now and then from work of the library and the collector which is long but ends.
    pub fn on_long_work(&mut self, say: impl Fn() + Send + Sync + 'static) {
        self.working = Working(Some(std::sync::Arc::new(say)));
    }

    /// A state with an empty global table.
    pub fn empty() -> Lua {
        let mut heap = Heap {
            threshold: 256 * 1024,
            ..Heap::default()
        };
        // Without a limit set, the first allocations cannot fail.
        heap.total = THREAD_BYTES + 3 * Table::size_for(0, 0);
        let main = ThreadRef(heap.threads.insert(Thread::default()));
        let globals = TableRef(heap.tables.insert(Table::default()));
        let loaded = TableRef(heap.tables.insert(Table::default()));
        let registry = TableRef(heap.tables.insert(Table::default()));
        let event_names = EVENT_NAMES
            .iter()
            .map(|n| Value::Str(heap.intern(n.as_bytes()).unwrap_or(crate::value::StrRef(0))))
            .collect();
        let memory_message = Value::Str(
            heap.intern(b"not enough memory")
                .unwrap_or(crate::value::StrRef(0)),
        );
        let mut lua = Lua {
            heap,
            thread: Thread {
                main: true,
                ..Thread::default()
            },
            thread_ref: main,
            root: main,
            main,
            globals,
            loaded,
            registry,
            system: Box::new(NoSystem),
            refs: Vec::new(),
            pinned: Vec::new(),
            joined: Vec::new(),
            free_refs: Vec::new(),
            type_metatables: [None; Type::COUNT],
            event_names,
            memory_message,
            hook: None,
            directs: 0,
            return_trap: false,
            short_count: false,
            countdown: u64::MAX,
            untrapped: None,
            soon: None,
            print: Box::new(|_| {}),
            gc_stopped: false,
            gc_params: GcParams::default(),
            finalizing: 0,
            working: Working::default(),
        };
        // A state without a memory limit cannot fail here.
        let _ = lua.fill_registry();
        lua
    }

    fn fill_registry(&mut self) -> Result<(), LuaError> {
        let (registry, loaded) = (self.registry, self.loaded);
        self.raw_set(registry, Value::Int(1), Value::Thread(self.main))?;
        self.raw_set(registry, Value::Int(2), Value::Table(self.globals))?;
        self.set_field(registry, "_LOADED", Value::Table(loaded))?;
        let preload = self.create_table(0, 0)?;
        self.set_field(registry, "_PRELOAD", Value::Table(preload))?;
        self.pinned.clear();
        Ok(())
    }

    /// What `os`, `io`, `package`, `dofile` and `loadfile` use; set before the libraries are opened.
    pub fn set_system(&mut self, system: impl System + 'static) {
        self.system = Box::new(system);
    }

    pub(crate) fn system(&mut self) -> &mut dyn System {
        &mut *self.system
    }

    /// A pivot for a lopsided sort (`l_randomizePivot`).
    pub(crate) fn random_pivot(&mut self) -> u32 {
        let clock = (self.system.clock() * 1e6) as u64;
        (clock.wrapping_add(self.system.time() as u64)) as u32
    }

    pub(crate) fn entropy(&mut self) -> u64 {
        self.system.entropy()
    }

    /// Where `print` writes; each call gets one line with its newline.
    pub fn set_print(&mut self, print: impl FnMut(&[u8]) + Send + 'static) {
        self.print = Box::new(print);
    }

    /// Calls `hook` after every `count` instructions; its argument says whether the thread can yield.
    pub fn set_hook(&mut self, count: u64, hook: impl FnMut(bool) -> Hook + Send + 'static) {
        let count = count.max(1);
        self.hook = Some((count, Box::new(hook)));
        self.countdown = whole_count(count);
        self.return_trap = false;
        self.short_count = false;

        self.untrapped = None;
        self.soon = None;
    }

    /// The instructions which run before the hook is next called, with its whole count to go.
    pub(crate) fn host_count(&self) -> Option<u64> {
        self.hook.as_ref().map(|(count, _)| whole_count(*count))
    }

    /// The host's hook has run in a coroutine of a script, which cannot yield: it is set anew on the
    /// root one, to look at its next return.
    pub(crate) fn trap_root(&mut self) {
        let root = self.root;
        let count = self.host_count();
        if let Some(thread) = self.heap.threads.get_mut(root.index()) {
            thread.host_left = count;
        }
        self.short_count = false;
    }

    /// Notes that the hook is installed on `thread`, which a script can ask about.
    pub fn mark_hooked(&mut self, thread: ThreadRef, count: u64) {
        if let Some(thread) = self.heap.threads.get_mut(thread.index()) {
            thread.hook_count = u32::try_from(count).unwrap_or(u32::MAX);
            thread.script = None;
        }
    }

    /// Lets the hook make the running coroutine yield before its next instruction which can
    /// (`hlua_yield_asap`).
    pub fn yield_soon(&mut self) {
        // It takes the place of a script's hook (`lua_sethook`).
        let root = self.root;
        if root == self.thread_ref {
            self.thread.script = None;
            self.countdown = self.untrapped.take().unwrap_or(self.countdown);
        } else if let Some(thread) = self.heap.threads.get_mut(root.index()) {
            thread.script = None;
            thread.host_left = self.hook.is_some().then_some(0);
        }
        self.return_trap = false;
        if root == self.thread_ref && self.hook.is_some() && self.soon.is_none() {
            self.soon = Some(self.countdown);
            self.countdown = 0;
        }
    }

    /// A function has returned (`rethook`): what a trap set by the hook waits for.
    #[inline]
    pub(crate) fn returned(&mut self) {
        if self.return_trap && self.thread_ref == self.root {
            self.return_trap = false;
            self.short_count = true;
            self.countdown = 0;
        }
    }

    pub fn clear_hook(&mut self) {
        self.return_trap = false;
        self.hook = None;
        self.countdown = u64::MAX;
        self.untrapped = None;
        self.soon = None;
    }

    pub(crate) fn run_hook(&mut self, yieldable: bool) -> Hook {
        match &mut self.hook {
            Some((count, hook)) => {
                self.countdown = *count;
                self.short_count = false;
                hook(yieldable)
            }
            None => {
                self.countdown = u64::MAX;
                Hook::Continue
            }
        }
    }

    /// Limits the bytes in use (`tune.lua.maxmem`); 0 removes the limit.
    pub fn set_memory_limit(&mut self, bytes: usize) {
        self.heap.limit = bytes;
        self.heap.floor = self.heap.total;
        self.set_threshold();
    }

    /// Changes the limit of a state which shares one with others, without moving the point of the next
    /// collection; 0 removes it.
    pub fn set_memory_ceiling(&mut self, bytes: usize) {
        self.heap.limit = bytes;
        // What is in use stays, even if the others have since taken more than their share.
        self.heap.floor = self.heap.total;
    }

    /// Gives back what the making of objects has reserved and does not use: for a state which now waits, as
    /// those of most threads do for as long as they live. Values the host holds are not kept any more.
    pub(crate) fn trim(&mut self) {
        self.pinned.clear();
        self.pinned.shrink_to(PINNED_KEPT);
        self.heap.trim();
    }

    /// Bytes in use, as counted for the limit.
    pub fn memory_used(&self) -> usize {
        self.heap.total
    }

    pub(crate) fn memory_error(&self) -> LuaError {
        LuaError {
            value: self.memory_message,
            kind: ErrorKind::Memory,
        }
    }

    pub fn globals(&self) -> TableRef {
        self.globals
    }

    // ---- memory ----

    /// Makes sure `bytes` more fit under the limit, collecting once if they do not. `keep` holds the values the
    /// caller needs that nothing else may reach.
    pub(crate) fn make_room(&mut self, bytes: usize, keep: &[Value]) -> Result<(), LuaError> {
        if bytes <= self.heap.room() {
            return Ok(());
        }
        let kept = self.pinned.len();
        self.pinned.extend_from_slice(keep);
        self.collect_garbage();
        self.pinned.truncate(kept);
        if bytes <= self.heap.room() {
            Ok(())
        } else {
            Err(self.memory_error())
        }
    }

    /// What C does at every allocation of its API: for a library function which makes many objects and runs
    /// no instructions. All that the caller still needs must be on the stack, pinned or in a table.
    ///
    /// Not from half of a memory limit on: every step there is a whole collection, and [`Lua::make_room`] does
    /// the one which is needed.
    pub(crate) fn collect_if_due(&mut self) {
        let near = self.heap.limit != 0 && self.heap.total >= self.heap.limit / 2;
        if self.heap.total > self.heap.threshold
            && !near
            && !self.gc_stopped
            && !self.in_finalizer()
        {
            self.collect_some();
        }
    }

    /// Runs the pending finalizers which are functions of the host: they need nothing of it, so they
    /// need not wait for the next instructions.
    pub(crate) fn finalize_host_objects(&mut self) {
        for _ in 0..self.heap.to_finalize.len() {
            let Some(object) = self.heap.to_finalize.pop_front() else {
                break;
            };
            let finalizer = self.metamethod(object, Event::Gc);
            if let Value::Function(f) = finalizer
                && matches!(self.function(f), Some(Function::Host { .. }))
            {
                // Errors in finalizers are only warnings.
                let _ = self.call(finalizer, &[object]);
            } else {
                self.heap.to_finalize.push_back(object);
            }
        }
    }

    /// Keeps a value the host has just been given until instructions run.
    fn pin(&mut self, value: Value) -> Value {
        self.pinned.push(value);
        value
    }

    // ---- values ----

    pub fn new_string(&mut self, bytes: impl AsRef<[u8]>) -> Result<Value, LuaError> {
        let value = self.intern_collecting(bytes.as_ref())?;
        Ok(self.pin(value))
    }

    /// The bytes of a string value.
    pub fn bytes(&self, value: Value) -> Option<&[u8]> {
        match value {
            Value::Str(s) => Some(self.heap.str(s)),
            _ => None,
        }
    }

    pub fn create_table(&mut self, array: usize, hash: usize) -> Result<TableRef, LuaError> {
        self.make_room(Table::size_for(array, hash), &[])?;
        let table = self
            .heap
            .new_table(Table::with_capacity(array, hash))
            .map_err(|OutOfMemory| self.memory_error())?;
        self.pin(Value::Table(table));
        Ok(table)
    }

    pub fn raw_get(&self, table: TableRef, key: Value) -> Value {
        self.heap.raw_get(table, key)
    }

    pub fn raw_set(&mut self, table: TableRef, key: Value, value: Value) -> Result<(), LuaError> {
        match self.heap.raw_set(table, key, value) {
            Ok(()) => Ok(()),
            Err(KeyError::Memory(bytes)) => {
                self.make_room(bytes, &[Value::Table(table), key, value])?;
                self.heap
                    .raw_set(table, key, value)
                    .map_err(|e| self.key_error(e))
            }
            Err(e) => Err(self.key_error(e)),
        }
    }

    /// `#t` without metamethods.
    pub fn raw_len(&self, table: TableRef) -> i64 {
        self.heap.table(table).map_or(0, Table::length)
    }

    /// The entry after `key` in `pairs` order.
    pub fn next_entry(
        &mut self,
        table: TableRef,
        key: Value,
    ) -> Result<Option<(Value, Value)>, LuaError> {
        let key = self.heap.key(key);
        match self.heap.table(table).map_or(Ok(None), |t| t.next(key)) {
            Ok(entry) => Ok(entry),
            Err(()) => Err(self.error("invalid key to 'next'")),
        }
    }

    pub fn get_field(&mut self, table: TableRef, name: &str) -> Result<Value, LuaError> {
        let key = self.new_string(name)?;
        Ok(self.raw_get(table, key))
    }

    /// `lua_getfield`: unlike [`Lua::get_field`] it follows `__index`, a function of which runs with `host`.
    pub fn index_field(
        &mut self,
        table: TableRef,
        name: &str,
        host: &mut dyn Host,
    ) -> Result<Value, LuaError> {
        let key = self.new_string(name)?;
        let mut at = Value::Table(table);
        // A longer chain of tables is taken for a loop.
        for _ in 0..2000 {
            if let Value::Table(table) = at {
                let value = self.raw_get(table, key);
                if !value.is_nil() {
                    return Ok(value);
                }
            }
            let handler = self.metamethod(at, Event::Index);
            if handler.is_function() {
                let results = self.call_hosted(handler, &[at, key], host)?;
                return Ok(results.first().copied().unwrap_or(Value::Nil));
            }
            if handler.is_nil() {
                return Ok(Value::Nil);
            }
            at = handler;
        }
        Err(self.error("'__index' chain too long; possible loop"))
    }

    pub fn set_field(&mut self, table: TableRef, name: &str, value: Value) -> Result<(), LuaError> {
        let key = self.new_string(name)?;
        self.raw_set(table, key, value)
    }

    pub fn set_global(&mut self, name: &str, value: Value) -> Result<(), LuaError> {
        self.set_field(self.globals, name, value)
    }

    pub fn global(&mut self, name: &str) -> Result<Value, LuaError> {
        self.get_field(self.globals, name)
    }

    pub fn metatable(&self, value: Value) -> Option<TableRef> {
        match value {
            Value::Table(_) | Value::UserData(_) => self.heap.metatable_of(value),
            _ => self.type_metatables[value.type_of() as usize],
        }
    }

    /// Sets the metatable of a table or userdata, or that of all values of another type.
    pub fn set_metatable(&mut self, value: Value, metatable: Option<TableRef>) {
        self.heap.written(value);
        match value {
            Value::Table(t) => {
                if let Some(table) = self.heap.tables.get_mut(t.index()) {
                    table.metatable = metatable;
                }
            }
            Value::UserData(u) => {
                if let Some(ud) = self.heap.userdata.get_mut(u.index()) {
                    ud.metatable = metatable;
                }
            }
            _ => self.type_metatables[value.type_of() as usize] = metatable,
        }
        // An object is finalized if `__gc` is present when the metatable is set.
        if matches!(value, Value::Table(_) | Value::UserData(_))
            && !self.metamethod(value, Event::Gc).is_nil()
            && !self.heap.set_finalizable(value, true)
        {
            self.heap.finalizable.push(value);
        }
    }

    pub(crate) fn metamethod(&self, value: Value, event: Event) -> Value {
        match self.metatable(value) {
            Some(mt) => self.heap.raw_get(mt, self.event_names[event as usize]),
            None => Value::Nil,
        }
    }

    /// The type name errors use: `__name` when the metatable has one.
    pub(crate) fn type_name(&self, value: Value) -> String {
        if matches!(value, Value::Table(_) | Value::UserData(_))
            && let Value::Str(s) = self.metamethod(value, Event::Name)
        {
            return String::from_utf8_lossy(self.heap.str(s)).into_owned();
        }
        value.type_name().to_string()
    }

    /// Creates a userdata holding `data`; `size` is what it counts for in the memory limit.
    pub fn create_userdata<T: std::any::Any + Send>(
        &mut self,
        data: T,
        size: usize,
    ) -> Result<Value, LuaError> {
        self.make_room(size.saturating_add(40), &[])?;
        let userdata = self
            .heap
            .new_userdata(crate::heap::UserData {
                data: Box::new(data),
                metatable: None,
                user_values: Vec::new(),
                size,
                finalizable: false,
            })
            .map_err(|OutOfMemory| self.memory_error())?;
        Ok(self.pin(Value::UserData(userdata)))
    }

    /// What a userdata counts for in the memory limit.
    pub(crate) fn userdata_size(&self, value: Value) -> Option<usize> {
        match value {
            Value::UserData(u) => self.heap.userdata.get(u.index()).map(|u| u.size),
            _ => None,
        }
    }

    /// Changes what a userdata counts for, for data that grows.
    pub(crate) fn resize_userdata(&mut self, value: Value, size: usize) -> Result<(), LuaError> {
        let Value::UserData(u) = value else {
            return Ok(());
        };
        let have = self.userdata_size(value).unwrap_or(0);
        if size > have {
            self.make_room(size - have, &[value])?;
            self.heap
                .charge(size - have)
                .map_err(|OutOfMemory| self.memory_error())?;
        } else {
            self.heap.total = self.heap.total.saturating_sub(have - size);
        }
        if let Some(u) = self.heap.userdata.get_mut(u.index()) {
            u.size = size;
        }
        Ok(())
    }

    pub fn userdata<T: std::any::Any>(&self, value: Value) -> Option<&T> {
        let Value::UserData(u) = value else {
            return None;
        };
        self.heap.userdata.get(u.index())?.data.downcast_ref()
    }

    pub fn userdata_mut<T: std::any::Any>(&mut self, value: Value) -> Option<&mut T> {
        let Value::UserData(u) = value else {
            return None;
        };
        self.heap.userdata.get_mut(u.index())?.data.downcast_mut()
    }

    /// The `index`th (from 0) of the values a userdata keeps alive; nil when there is none.
    pub fn user_value(&self, userdata: Value, index: usize) -> Value {
        let Value::UserData(u) = userdata else {
            return Value::Nil;
        };
        let userdata = self.heap.userdata.get(u.index());
        userdata
            .and_then(|u| u.user_values.get(index).copied())
            .unwrap_or_default()
    }

    /// Stores a value that lives as long as the userdata.
    pub fn set_user_value(
        &mut self,
        userdata: Value,
        index: usize,
        value: Value,
    ) -> Result<(), LuaError> {
        let Value::UserData(u) = userdata else {
            return Ok(());
        };
        let have = self
            .heap
            .userdata
            .get(u.index())
            .map_or(0, |u| u.user_values.len());
        if index >= have {
            let bytes = (index - have).saturating_add(1).saturating_mul(16);
            self.make_room(bytes, &[userdata, value])?;
            self.heap
                .charge(bytes)
                .map_err(|OutOfMemory| self.memory_error())?;
        }
        self.heap.written(userdata);
        if let Some(u) = self.heap.userdata.get_mut(u.index()) {
            if index >= u.user_values.len() {
                u.user_values.resize(index + 1, Value::Nil);
            }
            u.user_values[index] = value;
        }
        Ok(())
    }

    /// A host function with upvalues, read by [`Lua::upvalue`].
    pub fn create_function(
        &mut self,
        upvalues: Vec<Value>,
        f: impl Fn(&mut Lua) -> Result<Action, LuaError> + Send + Sync + 'static,
    ) -> Result<Value, LuaError> {
        self.host_function(upvalues, HostFn::Shared(Arc::new(f)))
    }

    /// A function of a library, without upvalues.
    pub(crate) fn create_library_function(
        &mut self,
        f: fn(&mut Lua) -> Result<Action, LuaError>,
    ) -> Result<Value, LuaError> {
        self.host_function(Vec::new(), HostFn::Plain(f))
    }

    /// The string value of `bytes`, if there is one already.
    pub(crate) fn existing_string(&self, bytes: &[u8]) -> Option<Value> {
        self.heap.existing(bytes).map(Value::Str)
    }

    /// Gives a function of a library its short way.
    pub(crate) fn shorten(
        &mut self,
        function: Value,
        short: impl FnOnce(fn(&mut Lua) -> Result<Action, LuaError>) -> HostFn,
    ) {
        if let Value::Function(f) = function
            && let Some(Some(Function::Host { f, .. })) =
                self.heap.functions.slots.get_mut(f.index())
            && let HostFn::Plain(full) = *f
        {
            *f = short(full);
        }
    }

    /// The string of `part` of the string `of`, if it can be had without collecting.
    pub(crate) fn part_of(&mut self, of: StrRef, part: std::ops::Range<usize>) -> Option<Value> {
        let whole = self.heap.shared_str(of);
        self.heap.intern(whole.get(part)?).ok().map(Value::Str)
    }

    fn host_function(&mut self, upvalues: Vec<Value>, f: HostFn) -> Result<Value, LuaError> {
        self.make_room(32 + 16 * upvalues.len(), &upvalues)?;
        let function = self
            .heap
            .new_function(Function::Host {
                f,
                upvalues: upvalues.into_boxed_slice(),
            })
            .map_err(|OutOfMemory| self.memory_error())?;
        Ok(self.pin(Value::Function(function)))
    }

    /// Keeps a value alive until [`Lua::release`].
    pub fn create_ref(&mut self, value: Value) -> Result<Ref, LuaError> {
        if let Some(i) = self.free_refs.pop() {
            self.refs[i] = value;
            return Ok(Ref(i));
        }
        self.make_room(16, &[value])?;
        self.heap
            .charge(16)
            .map_err(|OutOfMemory| self.memory_error())?;
        self.refs.push(value);
        Ok(Ref(self.refs.len() - 1))
    }

    pub fn deref_ref(&self, reference: &Ref) -> Value {
        self.refs.get(reference.0).copied().unwrap_or_default()
    }

    pub fn release(&mut self, reference: Ref) {
        if let Some(slot) = self.refs.get_mut(reference.0) {
            *slot = Value::Nil;
            self.free_refs.push(reference.0);
        }
    }

    // ---- code ----

    /// Compiles a chunk into a function. `name` is as for `lua_load`: `@file`, `=label` or the source itself.
    /// Binary chunks are not accepted.
    pub fn load(&mut self, source: &[u8], name: &[u8]) -> Result<Value, LuaError> {
        // A host that loads a chunk is done building values: they are on a stack, in a table or referenced.
        self.pinned.clear();
        let globals = Value::Table(self.globals);
        self.load_with_env(source, name, globals)
    }

    /// Like [`Lua::load`] for the contents of a file, as `luaL_loadfile` reads them: a byte order mark and a first line
    /// starting with `#` are skipped.
    pub fn load_file(&mut self, contents: &[u8], name: &[u8]) -> Result<Value, LuaError> {
        let text = contents.strip_prefix(b"\xef\xbb\xbf").unwrap_or(contents);
        let text = match text.first() {
            // The newline stays, so that lines keep their numbers.
            Some(b'#') => {
                let end = text.iter().position(|&c| c == b'\n');
                end.map_or(&b""[..], |end| &text[end..])
            }
            _ => text,
        };
        self.load(text, name)
    }

    pub(crate) fn load_with_env(
        &mut self,
        source: &[u8],
        name: &[u8],
        env: Value,
    ) -> Result<Value, LuaError> {
        match self.try_load(source, name, env) {
            Err(e) if e.kind == ErrorKind::Memory => {
                let kept = self.pinned.len();
                self.pinned.push(env);
                self.collect_garbage();
                self.pinned.truncate(kept);
                self.try_load(source, name, env)
            }
            done => done,
        }
        .map(|function| self.pin(function))
    }

    fn try_load(&mut self, source: &[u8], name: &[u8], env: Value) -> Result<Value, LuaError> {
        let proto = match compiler::compile(&mut self.heap, source, name, self.thread.c_depth + 1) {
            Ok(proto) => proto,
            Err(e) if e.memory => return Err(self.memory_error()),
            Err(e) => {
                return Err(LuaError {
                    value: self.new_string(e.message)?,
                    kind: ErrorKind::Syntax,
                });
            }
        };
        let proto = Arc::new(proto);
        let upvalues = (0..proto.upvalues.len())
            .map(|i| {
                let value = if i == 0 { env } else { Value::Nil };
                self.heap.new_upvalue(Upvalue::Closed(value))
            })
            .collect::<Result<Box<[_]>, _>>()
            .map_err(|OutOfMemory| self.memory_error())?;
        self.heap
            .new_function(Function::Lua { proto, upvalues })
            .map(Value::Function)
            .map_err(|OutOfMemory| self.memory_error())
    }

    // ---- threads ----

    /// A coroutine that will run `function`.
    pub fn create_thread(&mut self, function: Value) -> Result<ThreadRef, LuaError> {
        let mut thread = Thread {
            hook_count: self.thread.hook_count,
            // One made while there is no hook is never given one.
            host_left: self.hook.is_none().then_some(u64::MAX),
            script: self.thread.script.as_ref().map(|s| Box::new(s.inherited())),
            ..Thread::default()
        };
        thread.stack.push(function);
        thread.top = 1;
        self.make_room(thread.size_bytes(), &[function])?;
        self.heap
            .charge(thread.size_bytes())
            .map_err(|OutOfMemory| self.memory_error())?;
        let thread = ThreadRef(self.heap.threads.insert(thread));
        self.pin(Value::Thread(thread));
        Ok(thread)
    }

    /// Makes a coroutine whose function has returned ready to run `function`, with the stack it has
    /// grown, as `lua_resume` takes up a thread again. With `keep_values` what the functions before have
    /// returned stays below. False if it has not ended that way.
    pub fn rearm_thread(&mut self, thread: ThreadRef, function: Value, keep_values: bool) -> bool {
        let Some(thread) = self.heap.threads.get_mut(thread.index()) else {
            return false;
        };
        let ended = matches!(thread.state, ThreadState::Dead)
            && thread.frames.is_empty()
            && thread.open.is_empty()
            && thread.to_close.is_empty()
            && !thread.stack.is_empty();
        if !ended {
            return false;
        }
        let mut kept = if keep_values { thread.top } else { 0 };
        // A loop of rules must not pile them up without end.
        if kept > MAX_LEFT {
            thread.stack.copy_within(kept - MAX_LEFT..kept, 0);
            kept = MAX_LEFT;
        }
        if kept == thread.stack.len() {
            thread.stack.push(Value::Nil);
        }
        thread.stack[kept..].fill(Value::Nil);
        thread.stack[kept] = function;
        thread.top = kept + 1;
        thread.state = ThreadState::Start;
        true
    }

    /// Puts `value` below the function a new coroutine is about to run, as if an earlier one had returned it.
    pub fn leave_below(&mut self, thread: ThreadRef, value: Value) {
        if let Some(thread) = self.heap.threads.get_mut(thread.index())
            && matches!(thread.state, ThreadState::Start)
        {
            thread.stack.insert(0, value);
            thread.top += 1;
        }
    }

    /// Whether the coroutine is suspended in a function, to be resumed.
    pub fn thread_waits(&self, thread: ThreadRef) -> bool {
        self.state_of(thread)
            .is_some_and(|t| matches!(t.state, ThreadState::Suspended | ThreadState::Preempted))
    }

    /// The value on top of the stack of a coroutine which has ended.
    pub fn top_value(&self, thread: ThreadRef) -> Option<Value> {
        let thread = self.state_of(thread)?;
        thread.stack[..thread.top].last().copied()
    }

    /// Takes that value off the stack.
    pub fn pop_value(&mut self, thread: ThreadRef) -> Option<Value> {
        let thread = self.heap.threads.get_mut(thread.index())?;
        let value = thread.stack[..thread.top].last().copied()?;
        thread.top -= 1;
        Some(value)
    }

    /// The running coroutine.
    pub fn current_thread(&self) -> ThreadRef {
        self.thread_ref
    }

    /// Starts or continues a coroutine. The thread is kept alive by the host: hold it with [`Lua::create_ref`]
    /// while it is suspended. Returned values are valid until the next call into the state.
    pub fn resume(&mut self, thread: ThreadRef, args: &[Value]) -> Resume {
        self.resume_hosted(thread, args, &mut NoHost)
    }

    /// [`Lua::resume`] with a host which answers [`Action::Host`].
    pub fn resume_hosted(
        &mut self,
        thread: ThreadRef,
        args: &[Value],
        host: &mut dyn Host,
    ) -> Resume {
        debug_assert_eq!(self.thread_ref, self.main, "resume is not reentrant");
        self.run_thread(thread, args, host)
    }

    /// Calls a function to completion; it cannot yield.
    pub fn call(&mut self, function: Value, args: &[Value]) -> Result<Vec<Value>, LuaError> {
        self.call_hosted(function, args, &mut NoHost)
    }

    /// [`Lua::call`] with a host which answers [`Action::Host`].
    pub fn call_hosted(
        &mut self,
        function: Value,
        args: &[Value],
        host: &mut dyn Host,
    ) -> Result<Vec<Value>, LuaError> {
        let thread = self.create_thread(function)?;
        if let Some(t) = self.heap.threads.get_mut(thread.index()) {
            t.main = true;
        }
        let anchor = self.create_ref(Value::Thread(thread))?;
        let mut outcome = self.run_thread(thread, args, host);
        while outcome == Resume::Preempted {
            outcome = self.run_thread(thread, &[], host);
        }
        // As `lua_pcall`, and unlike `lua_resume`, an error closes what the call still has open.
        if let Resume::Error(e) = outcome
            && e.kind != ErrorKind::Panic
        {
            outcome = Resume::Error(self.close_failed(thread, e, host));
        }
        self.release(anchor);
        match outcome {
            Resume::Done(values) | Resume::Yielded(values) => Ok(values),
            Resume::Error(e) => Err(e),
            Resume::Preempted => Ok(Vec::new()),
        }
    }

    /// Calls the `__close` methods of a thread which `error` has ended, and returns the error left.
    fn close_failed(
        &mut self,
        thread: ThreadRef,
        error: LuaError,
        host: &mut dyn Host,
    ) -> LuaError {
        let open = self
            .heap
            .threads
            .get(thread.index())
            .is_some_and(|t| !t.to_close.is_empty());
        if !open {
            return error;
        }
        let left = self
            .create_function(Vec::new(), close_thread)
            .and_then(|close| self.call_hosted(close, &[Value::Thread(thread)], host));
        left.err().unwrap_or(error)
    }

    /// Runs the pending finalizers of all objects, as closing a state does.
    pub fn close(mut self) {
        let pending: Vec<Value> = self.heap.finalizable.drain(..).rev().collect();
        for object in pending {
            let finalizer = self.metamethod(object, Event::Gc);
            if finalizer.is_function() {
                // Errors in finalizers are only warnings.
                let _ = self.call(finalizer, &[object]);
            }
        }
    }

    /// Whether a finalizer is running.
    pub(crate) fn in_finalizer(&self) -> bool {
        self.finalizing > 0 || self.thread.finalizers > 0
    }

    /// The function of a frame, for introspection.
    pub(crate) fn function(&self, f: FuncRef) -> Option<&Function> {
        self.heap.functions.get(f.index())
    }
}

/// Closes the thread given as argument, and raises what is left of its error.
fn close_thread(lua: &mut Lua) -> Result<Action, LuaError> {
    let Value::Thread(thread) = lua.arg(1) else {
        return Ok(Action::Return(0));
    };
    Ok(Action::Close {
        thread,
        then: Box::new(|lua, status| match status {
            CallStatus::Error(kind) => Err(LuaError {
                value: lua.arg(lua.top()),
                kind,
            }),
            _ => Ok(Action::Return(0)),
        }),
    })
}
