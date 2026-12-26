//! Stream filters: the `filter` lines, the filter instances of the `filter-*`
//! lines, and what becomes of both once everything has been read.
//! C: filters.c
//!
//! A proxy declares its filters in one of two ways, never both. `filter` lines
//! are configured where they stand and run in the order written. `filter-config`
//! lines declare instances of a [`FilterClass`], which are configured after
//! reading, switched on or off by `filter-enable` and `filter-disable`, and
//! ordered by the classes and `filter-sequence` lines. Both end up in
//! [`Filters::all`], [`Filters::request`] and [`Filters::response`].

pub mod bwlim;
pub mod cache;
pub mod compression;
pub mod decompression;
mod directives;
mod instances;
pub mod lua;
pub mod spoe;
pub mod trace;

#[cfg(test)]
mod tests;

use std::sync::Arc;

pub(crate) use directives::{FILTERS, KEYWORDS};
pub(crate) use instances::{Instance, Sequence, Toggle, finalize};

/// The classes of the reference, in their global order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FilterClass {
    Trace,
    DecompRequest,
    DecompResponse,
    CacheStore,
    Spoe,
    Lua,
    CompRequest,
    CompResponse,
    BwlimIn,
    BwlimOut,
    Fcgi,
}

/// Which of the three evaluation orders.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    /// For checks and initialization: every class is in it.
    Global,
    Request,
    Response,
}

impl Side {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Side::Global => "global",
            Side::Request => "request",
            Side::Response => "response",
        }
    }

    fn parse(word: &[u8]) -> Option<Side> {
        [Side::Global, Side::Request, Side::Response]
            .into_iter()
            .find(|side| side.name().as_bytes() == word)
    }
}

impl FilterClass {
    /// The classes of one order; a class has no existence on a side which does
    /// not list it.
    pub fn order(side: Side) -> &'static [FilterClass] {
        use FilterClass as C;
        match side {
            Side::Global => &[
                C::Trace,
                C::DecompRequest,
                C::DecompResponse,
                C::CacheStore,
                C::Spoe,
                C::Lua,
                C::CompRequest,
                C::CompResponse,
                C::BwlimIn,
                C::BwlimOut,
                C::Fcgi,
            ],
            Side::Request => &[
                C::Trace,
                C::DecompRequest,
                C::Lua,
                C::Spoe,
                C::CompResponse,
                C::DecompResponse,
                C::CompRequest,
                C::BwlimIn,
                C::Fcgi,
            ],
            Side::Response => &[
                C::Fcgi,
                C::Trace,
                C::DecompResponse,
                C::CacheStore,
                C::Spoe,
                C::Lua,
                C::CompResponse,
                C::DecompRequest,
                C::BwlimOut,
            ],
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            FilterClass::Trace => "trace",
            FilterClass::DecompRequest => "decomp-req",
            FilterClass::DecompResponse => "decomp-res",
            FilterClass::CacheStore => "cache-store",
            FilterClass::Spoe => "spoe",
            FilterClass::Lua => "lua",
            FilterClass::CompRequest => "http-comp-req",
            FilterClass::CompResponse => "http-comp-res",
            FilterClass::BwlimIn => "bwlim-in",
            FilterClass::BwlimOut => "bwlim-out",
            FilterClass::Fcgi => "fcgi",
        }
    }

    pub(crate) fn find(name: &[u8]) -> Option<FilterClass> {
        let classes = FilterClass::order(Side::Global).iter();
        classes.copied().find(|c| c.name().as_bytes() == name)
    }

    /// Whether `filter-config` can declare one here. The others are only
    /// anchors for `filter-sequence` until their filters exist.
    pub(crate) fn is_implemented(self) -> bool {
        matches!(
            self,
            FilterClass::Trace
                | FilterClass::DecompRequest
                | FilterClass::DecompResponse
                | FilterClass::CacheStore
                | FilterClass::Spoe
                | FilterClass::Lua
                | FilterClass::CompRequest
                | FilterClass::CompResponse
                | FilterClass::BwlimIn
                | FilterClass::BwlimOut
                | FilterClass::Fcgi
        )
    }

    /// Whether a proxy may have several instances (`FLT_CLS_FL_MULTI`).
    pub(crate) fn has_several(self) -> bool {
        !matches!(
            self,
            FilterClass::DecompRequest
                | FilterClass::DecompResponse
                | FilterClass::CompRequest
                | FilterClass::CompResponse
                | FilterClass::Fcgi
        )
    }
}

/// What a filter is configured to do.
#[derive(Debug, Clone)]
pub enum FilterConfig {
    Trace(trace::TraceFilter),
    Bwlim(Box<bwlim::BwlimFilter>),
    /// Compression of requests; what it does is in [`Proxy::compression`].
    ///
    /// [`Proxy::compression`]: crate::proxy::Proxy::compression
    CompRequest,
    /// Compression of responses.
    CompResponse,
    /// Decompression of requests; what it does is in [`Proxy::decompression`].
    ///
    /// [`Proxy::decompression`]: crate::proxy::Proxy::decompression
    DecompRequest,
    /// Decompression of responses.
    DecompResponse,
    /// Stores responses in the `cache` section of this name.
    Cache(Vec<u8>),
    /// The `spoe` filter.
    Spoe(Arc<spoe::SpoeFilter>),
    /// The `fcgi-app` filter.
    Fcgi(Box<crate::sections::fcgi_app::FcgiFilter>),
    /// A filter a script has registered.
    Lua(Box<lua::LuaFilter>),
}

impl FilterConfig {
    fn is_comp_request(&self) -> bool {
        matches!(self, FilterConfig::CompRequest)
    }

    fn is_comp_response(&self) -> bool {
        matches!(self, FilterConfig::CompResponse)
    }
}

/// A configured filter.
#[derive(Debug, Clone)]
pub struct Filter {
    pub config: FilterConfig,
    /// Attached to streams; `filter` lines always are.
    pub enabled: bool,
    /// Declared rather than implied by another line (`FLT_CFG_FL_EXPLICIT`).
    pub explicit: bool,
    pub file: Vec<u8>,
    pub line: u32,
    /// What `filter-config` or the line that implies it says, for `show filter`; none for a `filter` line.
    pub instance: Option<Box<InstanceInfo>>,
}

/// What the CLI shows of a filter instance.
#[derive(Debug, Clone)]
pub struct InstanceInfo {
    pub class: FilterClass,
    pub id: Vec<u8>,
    pub inherited: bool,
    pub args: Vec<Vec<u8>>,
}

/// A filter instance as `show filter instance` prints it.
#[derive(Debug, Clone)]
pub struct Listed<'a> {
    pub class: FilterClass,
    pub id: &'a [u8],
    pub enabled: bool,
    pub implicit: bool,
    pub inherited: bool,
    pub file: &'a [u8],
    pub line: u32,
    pub args: &'a [Vec<u8>],
}

/// The filters of a proxy or `defaults` section.
#[derive(Debug, Default, Clone)]
pub struct Filters {
    /// A `filter` line said so (`PR_FL_FILTER_LEGACY`).
    pub(crate) legacy: bool,
    /// What `filter-config`, `filter-enable`, `filter-disable` and
    /// `filter-sequence` declare, until [`finalize`].
    pub(crate) instances: Vec<Instance>,
    pub(crate) toggles: Vec<Toggle>,
    pub(crate) sequences: Vec<Sequence>,
    /// In the global order, the disabled ones included.
    pub all: Vec<Filter>,
    /// Positions in `all` in the order requests pass them.
    pub request: Vec<usize>,
    /// The same for responses, of the filters of this proxy alone.
    pub response: Vec<usize>,
}

impl Filters {
    /// Whether a `filter-*` line was read, here or in the defaults
    /// (`flt_has_explicit_config()`).
    pub(crate) fn has_directives(&self) -> bool {
        !self.toggles.is_empty()
            || !self.sequences.is_empty()
            || self.instances.iter().any(|i| !i.implicit)
    }

    /// Declares a filter another directive implies, which any declaration of
    /// its class and id wins over (`flt_add_implicit_instance()`).
    pub(crate) fn add_implicit(&mut self, class: FilterClass, id: &[u8], file: &[u8], line: u32) {
        let same = |i: &Instance| i.class == class && (!class.has_several() || i.id == id);
        if self.instances.iter().any(same) {
            return;
        }
        self.instances.push(Instance {
            class,
            id: id.to_vec(),
            enabled: true,
            inherited: false,
            implicit: true,
            args: Vec::new(),
            file: file.to_vec(),
            line,
        });
    }

    /// Takes over what the `defaults` section declares (`flt_copy_instances()`).
    pub(crate) fn inherit(&mut self, from: &Filters) {
        let inherited = from.instances.iter().cloned().map(Instance::inherited);
        self.instances.extend(inherited);
        self.toggles.extend(from.toggles.iter().cloned());
        self.sequences.extend(from.sequences.iter().cloned());
    }

    /// Puts the implied `fcgi-app` filter of a proxy with `filter` lines where
    /// it belongs: the last on requests, the first on responses
    /// (`flt_order_class()`).
    fn place_implied_fcgi(&mut self) {
        let implied = |f: &Filter| !f.explicit && matches!(f.config, FilterConfig::Fcgi(_));
        let Some(at) = self.all.iter().position(implied) else {
            return;
        };
        let filter = self.all.remove(at);
        let last = self.all.len();
        self.all.push(filter);
        for position in self.request.iter_mut().chain(&mut self.response) {
            *position = match *position {
                p if p == at => last,
                p if p > at => p - 1,
                p => p,
            };
        }
        for (order, front) in [(&mut self.request, false), (&mut self.response, true)] {
            order.retain(|&p| p != last);
            order.insert(if front { 0 } else { order.len() }, last);
        }
    }

    /// Removes the filter at `at` in `all`.
    fn remove(&mut self, at: usize) {
        self.all.remove(at);
        for order in [&mut self.request, &mut self.response] {
            order.retain(|&p| p != at);
            order.iter_mut().filter(|p| **p > at).for_each(|p| *p -= 1);
        }
    }

    /// Adds the filter another directive implies to a proxy with `filter`
    /// lines.
    pub(crate) fn push_implicit(&mut self, config: FilterConfig, file: &[u8], line: u32) {
        self.push(config, file, line);
        if let Some(filter) = self.all.last_mut() {
            filter.explicit = false;
        }
    }

    /// Adds the filter of a `filter` line.
    fn push(&mut self, config: FilterConfig, file: &[u8], line: u32) {
        let at = self.all.len();
        self.request.push(at);
        self.response.push(at);
        self.all.push(Filter {
            config,
            enabled: true,
            explicit: true,
            file: file.to_vec(),
            line,
            instance: None,
        });
    }

    /// The filter instances in the order of `side`. Those of a `defaults` section are in the order of their
    /// classes: sequences apply to the proxies which inherit them.
    pub fn listed(&self, side: Side) -> Vec<Listed<'_>> {
        if !self.instances.is_empty() {
            let classes = FilterClass::order(side).iter();
            let of = |class: FilterClass| self.instances.iter().filter(move |i| i.class == class);
            return classes.flat_map(|&c| of(c)).map(Instance::listed).collect();
        }
        let listed = |at: usize| {
            let filter = self.all.get(at)?;
            let instance = filter.instance.as_deref()?;
            FilterClass::order(side)
                .contains(&instance.class)
                .then(|| Listed {
                    class: instance.class,
                    id: &instance.id,
                    enabled: filter.enabled,
                    implicit: !filter.explicit,
                    inherited: instance.inherited,
                    file: &filter.file,
                    line: filter.line,
                    args: &instance.args,
                })
        };
        match side {
            Side::Global => (0..self.all.len()).filter_map(listed).collect(),
            Side::Request => self.request.iter().copied().filter_map(listed).collect(),
            Side::Response => self.response.iter().copied().filter_map(listed).collect(),
        }
    }

    /// The bandwidth limit of that name; a `defaults` section has none.
    pub(crate) fn bwlim(&self, name: &[u8]) -> Option<&bwlim::BwlimFilter> {
        self.all.iter().find_map(|filter| match &filter.config {
            FilterConfig::Bwlim(bwlim) if bwlim.name == name => Some(bwlim.as_ref()),
            _ => None,
        })
    }
}
