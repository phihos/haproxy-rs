//! What happens to filter instances once everything has been read: they are
//! configured, switched on and off, and ordered.
//! C: filters.c: flt_preinit_instances_all()

use hap_core::msg;
use std::collections::HashMap;

use hap_sample::expr::{ArgContext, Expr};

use super::bwlim::{self, Direction};
use super::{
    Filter, FilterClass, FilterConfig, InstanceInfo, Listed, Side, cache, compression,
    decompression, lua, trace,
};
use crate::diag::Diagnostics;
use crate::proxy::Proxy;
use crate::proxy::sample::{SampleState, Surroundings};

/// A `filter-config` line.
#[derive(Debug, Clone)]
pub(crate) struct Instance {
    pub class: FilterClass,
    pub id: Vec<u8>,
    pub enabled: bool,
    /// From the `defaults` section, so that a later line may replace it.
    pub inherited: bool,
    /// Implied by another directive, which a `filter-config` line replaces.
    pub implicit: bool,
    pub args: Vec<Vec<u8>>,
    pub file: Vec<u8>,
    pub line: u32,
}

impl Instance {
    pub fn inherited(self) -> Instance {
        Instance {
            inherited: true,
            ..self
        }
    }

    pub fn listed(&self) -> Listed<'_> {
        Listed {
            class: self.class,
            id: &self.id,
            enabled: self.enabled,
            implicit: self.implicit,
            inherited: self.inherited,
            file: &self.file,
            line: self.line,
            args: &self.args,
        }
    }
}

/// An entry of `filter-enable` or `filter-disable`.
#[derive(Debug, Clone)]
pub(crate) struct Toggle {
    pub class: FilterClass,
    pub id: Option<Vec<u8>>,
    pub enable: bool,
    pub file: Vec<u8>,
    pub line: u32,
}

/// An entry of `filter-sequence`: the instance `class/id` moves before or after
/// `anchor/anchor_id` in the order of `side`.
#[derive(Debug, Clone)]
pub(crate) struct Sequence {
    pub side: Side,
    pub before: bool,
    pub class: Vec<u8>,
    pub id: Option<Vec<u8>>,
    pub anchor: Vec<u8>,
    pub anchor_id: Option<Vec<u8>>,
    pub file: Vec<u8>,
    pub line: u32,
}

/// Reads the file of a `spoe` instance, which needs what only the parser has
/// (see [`spoe::Loader`]).
pub(crate) type SpoeReader<'a> = dyn FnMut(
        &mut Proxy,
        &[&[u8]],
        &mut SampleState,
        &mut Diagnostics,
    ) -> Result<FilterConfig, Option<Vec<u8>>>
    + 'a;

/// `"config: <type> '<name>' : <rest> (from <file>:<line>).\n"`
fn alert_from(diag: &mut Diagnostics, proxy: &Proxy, parts: &[&[u8]], file: &[u8], line: u32) {
    let place = msg!(":{}).", line);
    let mut message = head(proxy);
    message.extend(parts.concat());
    message.extend([b" (from ", file, place.as_slice()].concat());
    diag.alert(message);
}

fn head(proxy: &Proxy) -> Vec<u8> {
    let kind = proxy.type_name().as_bytes();
    [b"config: ", kind, b" '", &proxy.name, b"' : "].concat()
}

/// Turns the instances of all frontends and backends into filters. False ends
/// the checks: the messages are out.
pub(crate) fn finalize(
    proxies: &mut [Proxy],
    surroundings: &Surroundings,
    state: &mut SampleState,
    diag: &mut Diagnostics,
    downgraded: bool,
    spoe: &mut SpoeReader,
) -> bool {
    for proxy in proxies {
        if proxy.disabled {
            continue;
        }
        // `filter-api downgrade-to-legacy` is for proxies which say nothing.
        let directives = proxy.filters.has_directives();
        if proxy.filters.legacy || downgraded && !directives {
            // The implied instances stay, which `show filter` lists and
            // nothing runs.
            cache::add_to_filter_lines(proxy);
            compression::add_to_filter_lines(proxy);
            decompression::add_to_filter_lines(proxy);
            proxy.filters.place_implied_fcgi();
            continue;
        }
        if !directives && proxy.filters.instances.is_empty() {
            continue;
        }
        let Some(configs) = configure(proxy, surroundings, state, diag, spoe) else {
            failed(diag, proxy, state.running, "parse the filter instances");
            return false;
        };
        if !switch(proxy, diag) {
            failed(
                diag,
                proxy,
                state.running,
                "apply the filter-enable/filter-disable directives",
            );
            return false;
        }
        let Some(orders) = order(proxy, diag) else {
            failed(diag, proxy, state.running, "apply the filter sequences");
            return false;
        };
        flatten(proxy, configs, orders);
    }
    true
}

fn failed(diag: &mut Diagnostics, proxy: &Proxy, running: bool, what: &str) {
    // A backend added at run time has one message for all steps
    // (`flt_start_new_proxy()`).
    let what = if running {
        "finalize the filter instances"
    } else {
        what
    };
    let head = msg!("Failed to {} of proxy '", what);
    diag.alert([head.as_slice(), &proxy.name, b"'."].concat());
}

/// The configuration of every instance, or the messages about those in the
/// global order of the classes.
fn configure(
    proxy: &mut Proxy,
    surroundings: &Surroundings,
    state: &mut SampleState,
    diag: &mut Diagnostics,
    spoe: &mut SpoeReader,
) -> Option<Vec<Option<FilterConfig>>> {
    let instances = proxy.filters.instances.clone();
    let mut configs: Vec<Option<FilterConfig>> = instances.iter().map(|_| None).collect();
    let mut ok = true;
    for &class in FilterClass::order(Side::Global) {
        let of_class = || instances.iter().filter(move |i| i.class == class);
        if !class.has_several() && of_class().count() > 1 {
            ok = false;
            for instance in of_class() {
                let what = msg!(
                    "several instances of filter class '{}', but only one is allowed (see ",
                    class.name()
                );
                let place = msg!(":{}).", instance.line);
                let parts = [
                    &head(proxy),
                    what.as_slice(),
                    &instance.file,
                    place.as_slice(),
                ];
                diag.alert(parts.concat());
            }
            continue;
        }
        for (at, instance) in instances.iter().enumerate() {
            if instance.class != class {
                continue;
            }
            match configure_one(proxy, instance, &instances, surroundings, state, diag, spoe) {
                Ok(config) => configs[at] = Some(config),
                Err(error) => {
                    ok = false;
                    let from = msg!(":{} : ", instance.line);
                    let parts = [
                        &head(proxy),
                        &b"error in instance of filter class '"[..],
                        class.name().as_bytes(),
                        b"' from ",
                        &instance.file,
                        from.as_slice(),
                        &error,
                        b".",
                    ];
                    diag.alert(parts.concat());
                }
            }
        }
    }
    ok.then_some(configs)
}

fn configure_one(
    proxy: &mut Proxy,
    instance: &Instance,
    instances: &[Instance],
    surroundings: &Surroundings,
    state: &mut SampleState,
    diag: &mut Diagnostics,
    spoe: &mut SpoeReader,
) -> Result<FilterConfig, Vec<u8>> {
    let class = instance.class;
    let args = instance.args.iter().map(Vec::as_slice);
    let leftover = |word: &[u8]| {
        let head = msg!("'filter-config {}' : unknown keyword '", class.name());
        [head.as_slice(), word, b"'"].concat()
    };
    let (direction, other) = match class {
        FilterClass::CompRequest | FilterClass::CompResponse => {
            return compression::instance(proxy, class, instance.implicit, &instance.args);
        }
        FilterClass::DecompRequest | FilterClass::DecompResponse => {
            return decompression::instance(proxy, class, instance.inherited, &instance.args);
        }
        FilterClass::CacheStore => return cache::instance(instance),
        FilterClass::Lua => return lua::instance(instance, &state.lua_filters),
        FilterClass::Fcgi => return fcgi(instance),
        FilterClass::Spoe => {
            let words: Vec<&[u8]> = [b"spoe".as_slice()].into_iter().chain(args).collect();
            return spoe(proxy, &words, state, diag)
                .map_err(|error| error.unwrap_or_else(|| b"unknown error".to_vec()));
        }
        FilterClass::BwlimIn => (Direction::In, FilterClass::BwlimOut),
        FilterClass::BwlimOut => (Direction::Out, FilterClass::BwlimIn),
        FilterClass::Trace => {
            // The id is the name of a `trace` filter.
            let words: Vec<&[u8]> = [b"name", instance.id.as_slice()]
                .into_iter()
                .chain(args)
                .collect();
            let (filter, used) = trace::parse(&words)?;
            return match words.get(used) {
                Some(word) => Err(leftover(word)),
                None => Ok(FilterConfig::Trace(filter)),
            };
        }
    };
    if instances
        .iter()
        .any(|i| i.class == other && i.id == instance.id)
    {
        let parts = [
            b"bwlim filter '",
            &instance.id[..],
            b"' already declared for proxy '",
            &proxy.name,
            b"'\n",
        ];
        return Err(parts.concat());
    }
    let words: Vec<&[u8]> = [class.name().as_bytes(), instance.id.as_slice()]
        .into_iter()
        .chain(args)
        .collect();
    let proxy_name = proxy.name.clone();
    let at = Surroundings {
        file: &instance.file,
        line: instance.line,
        ..*surroundings
    };
    let mut expression = |words: &[&[u8]], index: &mut usize| {
        at.run(state, diag, proxy, ArgContext::Acl, |env| {
            Expr::parse(words, index, env)
        })
        .map(Box::new)
    };
    // Instances are told apart by their ids, so none is taken.
    let mut warnings = Vec::new();
    let parsed = bwlim::parse_filter(
        direction,
        &words,
        &|_| false,
        &proxy_name,
        &mut expression,
        &mut warnings,
    );
    for warning in warnings {
        diag.warning(warning);
    }
    let (filter, used) = parsed?;
    match words.get(used) {
        Some(word) => Err(leftover(word)),
        None => Ok(FilterConfig::Bwlim(Box::new(filter))),
    }
}

/// The instance of `filter-config fcgi`, whose id is the application's name.
fn fcgi(instance: &Instance) -> Result<FilterConfig, Vec<u8>> {
    if instance.id.is_empty() {
        let message = b"'filter-config fcgi' : missing filter instance id, the fcgi-app name is \
                        expected";
        return Err(message.to_vec());
    }
    if let Some(word) = instance.args.first().filter(|w| !w.is_empty()) {
        let head = b"'filter-config fcgi' : unexpected argument '";
        return Err([&head[..], word, b"'"].concat());
    }
    let config = crate::sections::fcgi_app::FcgiFilter::new(&instance.id);
    Ok(FilterConfig::Fcgi(std::sync::Arc::new(config)))
}

/// `filter-enable` and `filter-disable`, in the order written.
fn switch(proxy: &mut Proxy, diag: &mut Diagnostics) -> bool {
    let toggles = std::mem::take(&mut proxy.filters.toggles);
    let mut ok = true;
    for toggle in &toggles {
        let mut found = false;
        let wanted = |i: &&mut Instance| {
            i.class == toggle.class && toggle.id.as_ref().is_none_or(|id| *id == i.id)
        };
        for instance in proxy.filters.instances.iter_mut().filter(wanted) {
            instance.enabled = toggle.enable;
            found = true;
        }
        if !found {
            ok = false;
            let word = if toggle.enable { "enable" } else { "disable" };
            let what = msg!(
                "'filter-{}' : no instance of filter class '{}'",
                word,
                toggle.class.name()
            );
            let id = toggle.id.as_ref();
            let id = id.map_or_else(Vec::new, |id| [b" with id '", &id[..], b"'"].concat());
            let parts = [what.as_slice(), &id];
            alert_from(diag, proxy, &parts, &toggle.file, toggle.line);
        }
    }
    ok
}

/// Where instances stand in one order: a list of each class and lists of those
/// moved before or after a class or an instance.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Place {
    Before(Anchor),
    Class(FilterClass),
    After(Anchor),
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Anchor {
    Class(FilterClass),
    Instance(usize),
}

struct Order {
    lists: HashMap<Place, Vec<usize>>,
    /// The list each instance of a class on this side is in.
    place: Vec<Option<Place>>,
}

impl Order {
    fn new(side: Side, instances: &[Instance]) -> Order {
        let mut order = Order {
            lists: HashMap::new(),
            place: vec![None; instances.len()],
        };
        for (at, instance) in instances.iter().enumerate() {
            if FilterClass::order(side).contains(&instance.class) {
                let place = Place::Class(instance.class);
                order.lists.entry(place).or_default().push(at);
                order.place[at] = Some(place);
            }
        }
        order
    }

    /// Moves `instance` to the end of `to`, unless that would cut it loose from
    /// the classes in a loop.
    fn shift(&mut self, instance: usize, to: Place) -> bool {
        let mut next = to;
        while let Place::Before(Anchor::Instance(up)) | Place::After(Anchor::Instance(up)) = next {
            if up == instance {
                return false;
            }
            match self.place[up] {
                Some(place) => next = place,
                None => break,
            }
        }
        if let Some(from) = self.place[instance].replace(to)
            && let Some(list) = self.lists.get_mut(&from)
        {
            list.retain(|&i| i != instance);
        }
        self.lists.entry(to).or_default().push(instance);
        true
    }

    /// The instances in the order of `side`.
    fn flat(&self, side: Side) -> Vec<usize> {
        enum Step {
            Take(Place),
            Emit(usize),
        }
        let mut found = Vec::new();
        let list = |place| self.lists.get(&place).map_or(&[][..], Vec::as_slice);
        for &class in FilterClass::order(side) {
            let anchor = Anchor::Class(class);
            // A stack, last step first, however deep the sequences nest.
            let mut steps = vec![
                Step::Take(Place::After(anchor)),
                Step::Take(Place::Class(class)),
                Step::Take(Place::Before(anchor)),
            ];
            while let Some(step) = steps.pop() {
                match step {
                    Step::Emit(at) => found.push(at),
                    Step::Take(place) => {
                        for &at in list(place).iter().rev() {
                            let anchor = Anchor::Instance(at);
                            steps.push(Step::Take(Place::After(anchor)));
                            steps.push(Step::Emit(at));
                            steps.push(Step::Take(Place::Before(anchor)));
                        }
                    }
                }
            }
        }
        found
    }
}

/// `filter-sequence`, in the order written.
fn order(proxy: &mut Proxy, diag: &mut Diagnostics) -> Option<[Vec<usize>; 3]> {
    let sides = [Side::Global, Side::Request, Side::Response];
    let sequences = std::mem::take(&mut proxy.filters.sequences);
    let instances = &proxy.filters.instances;
    let mut orders = sides.map(|side| Order::new(side, instances));
    let mut ok = true;
    for sequence in &sequences {
        let matches = |class: FilterClass, id: &Option<Vec<u8>>| {
            let mut found = instances.iter().enumerate();
            let first =
                found.find(|(_, i)| i.class == class && id.as_ref().is_none_or(|id| *id == i.id));
            first.map(|(at, _)| at)
        };
        // An instance to move which does not exist is no error.
        let Some(class) = FilterClass::find(&sequence.class) else {
            continue;
        };
        let Some(moved) = matches(class, &sequence.id) else {
            continue;
        };
        let mut say = |parts: &[&[u8]], diag: &mut Diagnostics| {
            ok = false;
            let mut all = vec![&b"'filter-sequence' : "[..]];
            all.extend_from_slice(parts);
            alert_from(diag, proxy, &all, &sequence.file, sequence.line);
        };
        let several = instances.iter().filter(|i| i.class == class).count() > 1;
        if sequence.id.is_none() && several {
            let what = [
                b"several instances of filter class '",
                &sequence.class[..],
                b"', an id is required",
            ];
            say(&what, diag);
            continue;
        }
        let side = sequence.side;
        if !FilterClass::order(side).contains(&class) {
            continue;
        }
        let Some(anchor) = FilterClass::find(&sequence.anchor) else {
            let what = [b"unknown filter class '", &sequence.anchor[..], b"'"];
            say(&what, diag);
            continue;
        };
        if !FilterClass::order(side).contains(&anchor) {
            let tail = msg!("' has no {} side", side.name());
            let what = [b"filter class '", &sequence.anchor[..], tail.as_slice()];
            say(&what, diag);
            continue;
        }
        let anchor = match &sequence.anchor_id {
            None => Anchor::Class(anchor),
            Some(id) => match matches(anchor, &sequence.anchor_id) {
                Some(at) => Anchor::Instance(at),
                None => {
                    let what = [
                        b"no instance of filter class '",
                        &sequence.anchor[..],
                        b"' with id '",
                        id,
                        b"'",
                    ];
                    say(&what, diag);
                    continue;
                }
            },
        };
        let to = if sequence.before {
            Place::Before(anchor)
        } else {
            Place::After(anchor)
        };
        let at = sides.iter().position(|&s| s == side).unwrap_or_default();
        if !orders[at].shift(moved, to) {
            let instance = &instances[moved];
            let what = [
                b"a loop is detected around instance '",
                class.name().as_bytes(),
                b"/",
                &instance.id,
                b"'",
            ];
            say(&what, diag);
        }
    }
    ok.then(|| {
        let [global, request, response] = orders;
        [
            global.flat(Side::Global),
            request.flat(Side::Request),
            response.flat(Side::Response),
        ]
    })
}

fn flatten(proxy: &mut Proxy, mut configs: Vec<Option<FilterConfig>>, orders: [Vec<usize>; 3]) {
    let [global, request, response] = orders;
    let instances = std::mem::take(&mut proxy.filters.instances);
    let mut position = vec![0; instances.len()];
    for (at, &instance) in global.iter().enumerate() {
        position[instance] = at;
    }
    let filters = &mut proxy.filters;
    filters.all = global
        .iter()
        .filter_map(|&i| {
            let instance = &instances[i];
            Some(Filter {
                config: configs[i].take()?,
                enabled: instance.enabled,
                explicit: !instance.implicit,
                file: instance.file.clone(),
                line: instance.line,
                instance: Some(Box::new(InstanceInfo {
                    class: instance.class,
                    id: instance.id.clone(),
                    inherited: instance.inherited,
                    args: instance.args.clone(),
                })),
            })
        })
        .collect();
    filters.request = request.iter().map(|&i| position[i]).collect();
    filters.response = response.iter().map(|&i| position[i]).collect();
}
