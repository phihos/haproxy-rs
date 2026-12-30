//! Lua values and the handles of heap objects.

macro_rules! handle {
    ($(#[$doc:meta] $name:ident),*) => {$(
        #[$doc]
        #[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
        pub struct $name(pub(crate) u32);

        impl $name {
            pub(crate) fn index(self) -> usize {
                self.0 as usize
            }
        }
    )*};
}

/// Handle of a string. It says whether the string is long (`heap::MAX_HASHED`): only a long one may have an
/// equal under another handle, and that is asked at every `==` and every table lookup.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct StrRef(pub(crate) u32);

impl StrRef {
    const LONG: u32 = 1 << 31;

    pub(crate) fn long(index: u32) -> StrRef {
        StrRef(index | StrRef::LONG)
    }

    pub(crate) fn is_long(self) -> bool {
        self.0 & StrRef::LONG != 0
    }

    pub(crate) fn index(self) -> usize {
        (self.0 & !StrRef::LONG) as usize
    }
}

handle!(
    /// Handle of a table.
    TableRef,
    /// Handle of a function (Lua closure or host function).
    FuncRef,
    /// Handle of a userdata.
    UserDataRef,
    /// Handle of a coroutine.
    ThreadRef,
    /// Handle of an upvalue cell.
    UpvalRef
);

/// A Lua value. Collectable values are handles into the heap of one [`crate::Lua`].
///
/// A handle is only valid while the object is reachable from the Lua state: loading, creating a thread and running
/// code may collect. Host code keeps values alive by leaving them on the stack of the running function, or with
/// [`crate::Lua::create_ref`].
#[derive(Clone, Copy, PartialEq, Debug, Default)]
pub enum Value {
    #[default]
    Nil,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(StrRef),
    Table(TableRef),
    Function(FuncRef),
    UserData(UserDataRef),
    Thread(ThreadRef),
    LightUserData(usize),
}

/// The basic type of a value, as `type()` reports it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Type {
    Nil,
    Boolean,
    LightUserData,
    Number,
    String,
    Table,
    Function,
    UserData,
    Thread,
}

impl Type {
    pub const COUNT: usize = 9;

    pub fn name(self) -> &'static str {
        match self {
            Type::Nil => "nil",
            Type::Boolean => "boolean",
            Type::LightUserData | Type::UserData => "userdata",
            Type::Number => "number",
            Type::String => "string",
            Type::Table => "table",
            Type::Function => "function",
            Type::Thread => "thread",
        }
    }
}

impl Value {
    pub fn type_of(self) -> Type {
        match self {
            Value::Nil => Type::Nil,
            Value::Bool(_) => Type::Boolean,
            Value::Int(_) | Value::Float(_) => Type::Number,
            Value::Str(_) => Type::String,
            Value::Table(_) => Type::Table,
            Value::Function(_) => Type::Function,
            Value::UserData(_) => Type::UserData,
            Value::Thread(_) => Type::Thread,
            Value::LightUserData(_) => Type::LightUserData,
        }
    }

    pub fn type_name(self) -> &'static str {
        self.type_of().name()
    }

    /// Everything but `nil` and `false` is true.
    pub fn truthy(self) -> bool {
        !matches!(self, Value::Nil | Value::Bool(false))
    }

    pub fn is_nil(self) -> bool {
        matches!(self, Value::Nil)
    }

    pub fn is_function(self) -> bool {
        matches!(self, Value::Function(_))
    }
}

impl From<bool> for Value {
    fn from(b: bool) -> Value {
        Value::Bool(b)
    }
}

impl From<i64> for Value {
    fn from(i: i64) -> Value {
        Value::Int(i)
    }
}

impl From<f64> for Value {
    fn from(f: f64) -> Value {
        Value::Float(f)
    }
}

/// `stack[to] = stack[from]`, a number as its tag and its value: what arithmetic and a call have just
/// written is in the processor's store buffer, from where a copy of the whole slot at once cannot be
/// read, and waiting for it takes longer than the instruction.
#[inline]
pub(crate) fn copy_slot(stack: &mut [Value], from: usize, to: usize) {
    match stack[from] {
        Value::Int(i) => stack[to] = Value::Int(i),
        Value::Float(f) => stack[to] = Value::Float(f),
        other => stack[to] = other,
    }
}
