//! `table.sort`: the quicksort of `ltablib.c`, with the same comparisons in the same order, so that an order function
//! sees the same calls and an invalid one fails in the same way. Recursion is a list of ranges still to do.

use super::{LENGTH, Outcome, READ, WRITE, check_table};
use crate::error::LuaError;
use crate::stdlib::task::{self, Request, Task};
use crate::value::{Type, Value};
use crate::vm::exec::Protos;
use crate::vm::{Action, Lua};

/// Ranges longer than this may get a random pivot.
const RANDOM_LIMIT: i64 = 100;

// Stack slots, above the table and the order function.
const A: usize = 3;
const B: usize = 4;
const PIVOT: usize = 5;

#[derive(Clone, Copy)]
enum Op {
    Read(i64, usize),
    Write(i64, usize),
    /// Ask whether the first slot is less than the second.
    Less(usize, usize),
}

/// The operations still to do, in order: never more than a partition's swaps and the comparison after them.
struct Queue {
    ops: [Op; 16],
    first: usize,
    len: usize,
}

impl Queue {
    fn push_back(&mut self, op: Op) {
        self.ops[(self.first + self.len) % 16] = op;
        self.len += 1;
    }

    fn pop_front(&mut self) -> Option<Op> {
        if self.len == 0 {
            return None;
        }
        let op = self.ops[self.first];
        self.first = (self.first + 1) % 16;
        self.len -= 1;
        Some(op)
    }
}

/// Which comparison the answer belongs to.
#[derive(Clone, Copy)]
enum Wait {
    Ends,
    Low,
    High,
    Left,
    Right,
}

struct Range {
    low: i64,
    up: i64,
    random: u32,
}

struct Sort {
    range: Range,
    /// The longer side of each partition above this one, and the length of the shorter side.
    pending: Vec<(Range, i64)>,
    ops: Queue,
    wait: Wait,
    pivot: i64,
    i: i64,
    j: i64,
    /// Where the answer of the running `Read` goes.
    reading: usize,
    /// The next answer is that of a comparison.
    asking: bool,
    /// Comparisons so far.
    compared: usize,
    /// What `l_randomizePivot` would give now.
    randomness: u32,
}

impl Sort {
    fn swap_in(&mut self, first: (i64, usize), second: (i64, usize)) {
        self.ops.push_back(Op::Write(first.0, first.1));
        self.ops.push_back(Op::Write(second.0, second.1));
    }

    /// Starts on the current range, or on the ones left.
    fn begin(&mut self) {
        loop {
            let Range { low, up, .. } = self.range;
            if low < up {
                self.ops.push_back(Op::Read(low, A));
                self.ops.push_back(Op::Read(up, B));
                self.ops.push_back(Op::Less(B, A));
                self.wait = Wait::Ends;
                return;
            }
            if !self.pop_range() {
                return;
            }
        }
    }

    /// Goes back to the longer side of the last partition.
    fn pop_range(&mut self) -> bool {
        let Some((range, shorter)) = self.pending.pop() else {
            return false;
        };
        self.range = range;
        // A partition this lopsided suggests picking pivots at random.
        if (self.range.up.wrapping_sub(self.range.low) as u32 / 128) > shorter as u32 {
            self.range.random = self.randomness;
        }
        true
    }

    /// The range is sorted.
    fn next_range(&mut self) {
        if self.pop_range() {
            self.begin();
        }
    }

    fn choose_pivot(&mut self) {
        let Range { low, up, random } = self.range;
        if up - low == 1 {
            return self.next_range();
        }
        self.pivot = if up - low < RANDOM_LIMIT || random == 0 {
            (low + up) / 2
        } else {
            let quarter = (up - low) / 4;
            i64::from(random) % (quarter * 2) + low + quarter
        };
        self.ops.push_back(Op::Read(self.pivot, A));
        self.ops.push_back(Op::Read(low, B));
        self.ops.push_back(Op::Less(A, B));
        self.wait = Wait::Low;
    }

    fn partition(&mut self) {
        let Range { low, up, .. } = self.range;
        if up - low == 2 {
            return self.next_range();
        }
        // Keep a copy of the pivot and swap it with the element before the last.
        self.ops.push_back(Op::Read(self.pivot, PIVOT));
        self.ops.push_back(Op::Read(up - 1, A));
        self.swap_in((self.pivot, A), (up - 1, PIVOT));
        self.i = low;
        self.j = up - 1;
        self.next_left();
    }

    fn next_left(&mut self) {
        self.i += 1;
        self.ops.push_back(Op::Read(self.i, A));
        self.ops.push_back(Op::Less(A, PIVOT));
        self.wait = Wait::Left;
    }

    fn next_right(&mut self) {
        self.j -= 1;
        self.ops.push_back(Op::Read(self.j, B));
        self.ops.push_back(Op::Less(PIVOT, B));
        self.wait = Wait::Right;
    }

    /// Both sides are partitioned around the element at `i`.
    fn split(&mut self, lua: &mut Lua) {
        let Range { low, up, random } = self.range;
        self.swap_in((up - 1, A), (self.i, PIVOT));
        let p = self.i;
        let below = Range {
            low,
            up: p - 1,
            random,
        };
        let above = Range {
            low: p + 1,
            up,
            random,
        };
        // The shorter side first.
        let (now, later, shorter) = if p - low < up - p {
            (below, above, p - low)
        } else {
            (above, below, up - p)
        };
        self.randomness = lua.random_pivot();
        self.pending.push((later, shorter));
        self.range = now;
        self.begin();
    }

    fn answered(&mut self, lua: &mut Lua, less: bool) -> Result<(), LuaError> {
        lua.working.at(self.compared);
        self.compared = self.compared.wrapping_add(1);
        let Range { low, up, .. } = self.range;
        match self.wait {
            Wait::Ends => {
                if less {
                    self.swap_in((low, B), (up, A));
                }
                self.choose_pivot();
            }
            Wait::Low => {
                if less {
                    self.swap_in((self.pivot, B), (low, A));
                    self.partition();
                } else {
                    self.ops.push_back(Op::Read(up, B));
                    self.ops.push_back(Op::Less(B, A));
                    self.wait = Wait::High;
                }
            }
            Wait::High => {
                if less {
                    self.swap_in((self.pivot, B), (up, A));
                }
                self.partition();
            }
            Wait::Left => {
                if !less {
                    self.next_right();
                } else if self.i == up - 1 {
                    return Err(lua.error_from_host("invalid order function for sorting"));
                } else {
                    self.next_left();
                }
            }
            Wait::Right => {
                if less {
                    if self.j < self.i {
                        return Err(lua.error_from_host("invalid order function for sorting"));
                    }
                    self.next_right();
                } else if self.j < self.i {
                    self.split(lua);
                } else {
                    self.swap_in((self.i, B), (self.j, A));
                    self.next_left();
                }
            }
        }
        Ok(())
    }
}

impl Task for Sort {
    fn step(&mut self, lua: &mut Lua, answer: Value) -> Result<Request, LuaError> {
        if self.reading != 0 {
            lua.set_arg(self.reading, answer);
            self.reading = 0;
        } else if self.asking {
            self.asking = false;
            self.answered(lua, answer.truthy())?;
        }
        let table = lua.arg(1);
        // Without a metatable nothing can be asked: the elements are read and written here. The
        // order function may give the table one at any call.
        let mut plain = task::plain(lua, table);
        let mut protos = Protos::default();
        let next = loop {
            match (self.ops.pop_front(), plain) {
                (Some(Op::Read(i, slot)), Some(table)) => {
                    let value = lua.raw_get(table, Value::Int(i));
                    lua.set_arg(slot, value);
                }
                (Some(Op::Write(i, slot)), Some(table)) => {
                    lua.raw_set(table, Value::Int(i), lua.arg(slot))?;
                }
                (Some(Op::Less(a, b)), _) if !lua.arg(2).is_nil() => {
                    let (order, a, b) = (lua.arg(2), lua.arg(a), lua.arg(b));
                    lua.push(order)?;
                    lua.push(a)?;
                    lua.push(b)?;
                    self.asking = true;
                    let less = match task::call(lua, &mut protos) {
                        Ok(less) => less.truthy(),
                        Err(request) => return Ok(request),
                    };
                    self.asking = false;
                    // As `drive` counts a step which follows a call.
                    self.answered(lua, less)?;
                    plain = task::plain(lua, table);
                }
                (next, _) => break next,
            }
        };
        match next {
            Some(Op::Read(i, slot)) => {
                self.reading = slot;
                Ok(Request::Get(table, Value::Int(i)))
            }
            Some(Op::Write(i, slot)) => Ok(Request::Set(table, Value::Int(i), lua.arg(slot))),
            // With an order function they are asked above.
            Some(Op::Less(a, b)) => {
                self.asking = true;
                Ok(Request::Less(lua.arg(a), lua.arg(b)))
            }
            None => Ok(Request::Done(0)),
        }
    }
}

pub(super) fn sort(lua: &mut Lua) -> Outcome {
    let table = check_table(lua, 1, READ | WRITE | LENGTH)?;
    task::with_length(lua, table, |lua, n| {
        if n <= 1 {
            return Ok(Action::Return(0));
        }
        if n >= i64::from(i32::MAX) {
            return Err(lua.arg_error(1, "array too big"));
        }
        if !lua.arg(2).is_nil() {
            lua.check_type(2, Type::Function)?;
        }
        lua.set_top(PIVOT)?;
        let mut sort = Sort {
            range: Range {
                low: 1,
                up: n,
                random: 0,
            },
            pending: Vec::new(),
            ops: Queue {
                ops: [Op::Less(0, 0); 16],
                first: 0,
                len: 0,
            },
            wait: Wait::Ends,
            pivot: 0,
            i: 0,
            j: 0,
            reading: 0,
            asking: false,
            compared: 0,
            randomness: 0,
        };
        sort.begin();
        task::run(lua, sort)
    })
}
