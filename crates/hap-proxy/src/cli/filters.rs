//! `show filter classes`, `show filter instances` and `show filter instance`.
//! C: filters.c: cli_parse_show_flt_classes, cli_parse_show_flt_instances, cli_parse_show_flt_instance

use std::sync::LazyLock;

use hap_config::bind::AccessLevel;
use hap_config::filters::{FilterClass, Filters, Listed, Side};
use hap_config::proxy::Caps;
use hap_core::number::atol;

use super::command::{Answer, Args, Client, Command, error, info};
use super::proxies;

pub(super) const COMMANDS: &[Command] = &[
    Command::new(
        &["show", "filter", "classes"],
        "show filter classes [global|request|response] : display all filter classes",
        classes,
    ),
    Command::new(
        &["show", "filter", "instance"],
        "show filter instance <px> <class[/id]> : display a filter instance of a proxy",
        instance,
    ),
    Command::new(
        &["show", "filter", "instances"],
        "show filter instances <px> [global|request|response] : display the filter instances of a proxy",
        instances,
    ),
];

const SIDES: [(Side, &str); 3] = [
    (Side::Global, "global"),
    (Side::Request, "request"),
    (Side::Response, "response"),
];

const NO_SUCH_SIDE: &str = "'global', 'request' or 'response' expected\n";

/// The sides `word` asks for: all of them without one.
fn sides(word: &[u8]) -> Option<impl Iterator<Item = (Side, &'static str)>> {
    let wanted = SIDES.iter().find(|(_, name)| name.as_bytes() == word);
    if wanted.is_none() && !word.is_empty() {
        return None;
    }
    let wanted = wanted.map(|(side, _)| *side);
    Some(
        SIDES
            .into_iter()
            .filter(move |(side, _)| wanted.is_none_or(|w| w == *side)),
    )
}

/// One line for each side: the names `of` gives it.
fn lines(
    out: &mut Vec<u8>,
    sides: impl Iterator<Item = (Side, &'static str)>,
    of: impl Fn(Side) -> Vec<Vec<u8>>,
) {
    for (side, name) in sides {
        let names = of(side);
        out.extend([name.as_bytes(), b": "].concat());
        if names.is_empty() {
            out.extend_from_slice(b"<none>");
        }
        out.extend(names.join(&b" > "[..]));
        out.push(b'\n');
    }
}

fn classes(client: &mut Client, args: &Args<'_>) -> Answer {
    client.require(AccessLevel::Operator)?;
    let sides = sides(args.get(3)).ok_or_else(|| error(NO_SUCH_SIDE))?;
    let mut out = Vec::new();
    lines(&mut out, sides, |side| {
        let order = FilterClass::order(side).iter();
        order.map(|class| class.name().into()).collect()
    });
    Ok(info(out))
}

/// The filters of the proxy, asked for by name or `#<number>`, or, without one
/// of that name, of the `defaults` section.
fn find<'a>(client: &'a Client, name: &[u8]) -> Option<&'a Filters> {
    // C: an internal proxy, which has no filters, has the number 0.
    static INTERNAL: LazyLock<Filters> = LazyLock::new(Filters::default);
    if name
        .strip_prefix(b"#")
        .is_some_and(|number| atol(number) == 0)
    {
        return Some(&INTERNAL);
    }
    let proxy = proxies::find(&client.shared, name, Caps::empty())
        .and_then(|at| client.shared.proxies.get(at));
    let defaults = client.shared.default_filters.iter();
    proxy
        .map(|p| &p.filters)
        .or_else(|| defaults.into_iter().find(|(n, _)| n == name).map(|d| &d.1))
}

fn instances(client: &mut Client, args: &Args<'_>) -> Answer {
    client.require(AccessLevel::Operator)?;
    if args.get(3).is_empty() {
        return Err(error("a proxy name is expected\n"));
    }
    let filters = find(client, args.get(3)).ok_or_else(|| error("unknown proxy\n"))?;
    let sides = sides(args.get(4)).ok_or_else(|| error(NO_SUCH_SIDE))?;
    let mut out = Vec::new();
    lines(&mut out, sides, |side| {
        let listed = filters.listed(side).into_iter();
        listed
            .map(|i| match i.id {
                b"" => i.class.name().into(),
                id => [i.class.name().as_bytes(), b"/", id].concat(),
            })
            .collect()
    });
    Ok(info(out))
}

fn describe(found: &Listed<'_>) -> Vec<u8> {
    let id: &[u8] = if found.id.is_empty() {
        b"<none>"
    } else {
        found.id
    };
    let mut out = [
        b"class:      ",
        found.class.name().as_bytes(),
        b"\nid:         ",
        id,
        b"\nstate:      ",
    ]
    .concat();
    out.extend_from_slice(if found.enabled {
        b"enabled"
    } else {
        b"disabled"
    });
    if found.implicit {
        out.extend_from_slice(b", implicit");
    }
    if found.inherited {
        out.extend_from_slice(b", inherited");
    }
    out.extend_from_slice(b"\nsides:      global");
    for (side, name) in &SIDES[1..] {
        if FilterClass::order(*side).contains(&found.class) {
            out.extend([b" ", name.as_bytes()].concat());
        }
    }
    out.extend_from_slice(b"\ndefined at: ");
    out.extend_from_slice(found.file);
    out.extend_from_slice(format!(":{}\nargs:      ", found.line).as_bytes());
    if found.args.is_empty() {
        out.extend_from_slice(b" <none>");
    }
    for arg in found.args {
        out.extend([b" ", &arg[..]].concat());
    }
    out.push(b'\n');
    out
}

fn instance(client: &mut Client, args: &Args<'_>) -> Answer {
    client.require(AccessLevel::Operator)?;
    if args.get(3).is_empty() || args.get(4).is_empty() {
        return Err(error(
            "a proxy name and a instance (class[/id]) are expected\n",
        ));
    }
    let filters = find(client, args.get(3)).ok_or_else(|| error("unknown proxy\n"))?;
    let mut parts = args.get(4).splitn(2, |&c| c == b'/');
    let class = parts.next().unwrap_or_default();
    let id = parts.next();
    let order = FilterClass::order(Side::Global).iter();
    let class = order
        .copied()
        .find(|c| c.name().as_bytes() == class)
        .ok_or_else(|| error("unknown filter class\n"))?;
    let listed = filters.listed(Side::Global);
    let mut matching = listed
        .iter()
        .filter(|i| i.class == class && id.is_none_or(|id| i.id == id));
    let found = matching.next();
    if id.is_none() && matching.next().is_some() {
        return Err(error(
            "several instances of this class, an id is required\n",
        ));
    }
    let missing = match id {
        Some(_) => "unknown instance\n",
        None => "no instance of this class for this proxy\n",
    };
    let found = found.ok_or_else(|| error(missing))?;
    Ok(info(describe(found)))
}
