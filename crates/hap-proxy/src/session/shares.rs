//! What the streams of a connection share and most connections never come to need, made when it is first
//! asked for. C makes a session's variables and lists of its own, but holds them in the session.

use std::cell::{Cell, OnceCell};
use std::ops::Deref;
use std::rc::Rc;

/// An `Rc<T>` which is made when first used. A clone made before that would part the two:
/// [`Lazily::make`] comes before [`Clone::clone`].
#[derive(Debug, Default)]
pub struct Lazily<T>(OnceCell<Rc<T>>);

impl<T> Clone for Lazily<T> {
    fn clone(&self) -> Lazily<T> {
        Lazily(self.0.clone())
    }
}

impl<T: Default> Lazily<T> {
    pub fn make(&self) -> &Rc<T> {
        self.0.get_or_init(Rc::default)
    }
}

impl<T: Default> Deref for Lazily<T> {
    type Target = T;

    fn deref(&self) -> &T {
        self.make()
    }
}

impl Lazily<Cell<bool>> {
    /// Asking makes nothing.
    pub fn get(&self) -> bool {
        self.0.get().is_some_and(|flag| flag.get())
    }
}
