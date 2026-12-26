use super::compression::{Algorithm, Compression};
use super::{FilterClass, FilterConfig, Side, bwlim};
use crate::proxy::tests::{accepted, messages};

const HEAD: &str = "defaults\n mode http\n timeout client 1s\n timeout server 2s\n \
                    timeout connect 3s\n";

#[test]
fn every_class_is_in_the_global_order() {
    for side in [Side::Request, Side::Response] {
        for class in FilterClass::order(side) {
            assert!(FilterClass::order(Side::Global).contains(class));
        }
    }
    assert_eq!(FilterClass::order(Side::Global).len(), 11);
}

#[test]
fn filter_lines_keep_their_order() {
    let config = format!(
        "{HEAD}frontend f\n bind :1\n \
         filter bwlim-out b default-limit 1k default-period 1s min-size 7\n \
         filter trace name t quiet max-fwd 9\n"
    );
    let proxies = accepted(&config);
    let filters = &proxies.list[0].filters;
    assert_eq!(filters.request, [0, 1]);
    assert_eq!(filters.response, [0, 1]);
    let FilterConfig::Bwlim(limit) = &filters.all[0].config else {
        panic!("bwlim");
    };
    assert_eq!((limit.limit, limit.min_size), (1024, 7));
    assert!(matches!(
        limit.sharing,
        bwlim::Sharing::PerStream {
            default_period: 1000
        }
    ));
    let FilterConfig::Trace(trace) = &filters.all[1].config else {
        panic!("trace");
    };
    assert_eq!(
        (trace.name.as_deref(), trace.max_forward),
        (Some(&b"t"[..]), 9)
    );
}

fn names(filters: &super::Filters, order: &[usize]) -> Vec<(String, bool)> {
    order
        .iter()
        .map(|&at| {
            let filter = &filters.all[at];
            let name = match &filter.config {
                FilterConfig::Bwlim(limit) => &limit.name,
                FilterConfig::Trace(trace) => trace.name.as_ref().unwrap(),
                other => panic!("{other:?}"),
            };
            (String::from_utf8_lossy(name).into_owned(), filter.enabled)
        })
        .collect()
}

#[test]
fn instances_are_ordered_by_class_and_sequence() {
    let limit = "default-limit 1 default-period 1";
    let config = format!(
        "{HEAD}defaults d\n mode http\n timeout client 1s\n \
         filter-config bwlim-out id out {limit}\n filter-config trace id a enabled\n \
         filter-enable bwlim-out\n\
         frontend f from d\n bind :1\n \
         filter-config bwlim-in id in {limit}\n filter-config trace id b enabled\n \
         filter-config trace id c\n \
         filter-sequence request trace/a:after(bwlim-in)\n \
         filter-sequence response trace/b:before(trace/a) trace:before(spoe)\n \
         filter-sequence global trace/c:before(trace/a)\n"
    );
    // `trace` is ambiguous without an id.
    let said = messages(&config);
    assert!(
        said[0].contains("several instances of filter class 'trace'"),
        "{said:?}"
    );
    let config = config.replace(" trace:before(spoe)", "");
    let proxies = accepted(&config);
    let filters = &proxies.list[0].filters;
    let all: Vec<usize> = (0..filters.all.len()).collect();
    let on = |name: &str, enabled| (name.to_string(), enabled);
    assert_eq!(
        names(filters, &all),
        [
            on("c", false),
            on("a", true),
            on("b", true),
            on("in", false),
            on("out", true),
        ]
    );
    assert_eq!(
        names(filters, &filters.request),
        [
            on("b", true),
            on("c", false),
            on("in", false),
            on("a", true)
        ]
    );
    assert_eq!(
        names(filters, &filters.response),
        [
            on("b", true),
            on("a", true),
            on("c", false),
            on("out", true)
        ]
    );
}

#[test]
fn a_loop_and_a_deep_chain() {
    let config = format!(
        "{HEAD}frontend f\n bind :1\n filter-config trace id a\n filter-config trace id b\n \
         filter-sequence global trace/a:after(trace/b) trace/b:before(trace/a)\n"
    );
    let said = messages(&config);
    assert!(
        said[0].contains("a loop is detected around instance 'trace/b'"),
        "{said:?}"
    );

    let mut config = format!("{HEAD}frontend f\n bind :1\n filter-config trace id i0\n");
    for i in 1..3000 {
        config.push_str(&format!(
            " filter-config trace id i{i}\n filter-sequence global trace/i{i}:after(trace/i{})\n",
            i - 1
        ));
    }
    assert_eq!(accepted(&config).list[0].filters.all.len(), 3000);
}

#[test]
fn what_an_override_and_the_two_modes_refuse() {
    let config = format!(
        "{HEAD}frontend f\n bind :1\n filter trace\n filter-enable trace\n\
         frontend g\n bind :2\n filter-config trace id a\n filter trace\n \
         filter-config trace id a\n"
    );
    let said = messages(&config);
    assert!(said[0].contains("cannot be used together"), "{said:?}");
    assert!(said[1].contains("cannot be used together"), "{said:?}");
    assert!(
        said[2].ends_with("already declared at t.cfg:12."),
        "{said:?}"
    );
}

#[test]
fn rules_name_a_limit_of_their_proxy() {
    let config = format!(
        "{HEAD}frontend f\n bind :1\n \
         filter bwlim-out o default-limit 1k default-period 1s\n \
         http-request set-bandwidth-limit o limit 10k period res.hdr(x)\n \
         http-response set-bandwidth-limit p\n"
    );
    let said = messages(&config);
    assert_eq!(
        said[0],
        "Proxy 'f': set-bandwidth-limit rule uses a period extracting information from \
         'HTTP response headers', none of which is available here."
    );
    assert_eq!(said.len(), 2, "{said:?}");
}

fn compression_of(config: &str) -> (Compression, Vec<&'static str>) {
    let proxies = accepted(config);
    let proxy = &proxies.list[0];
    let of = |&at: &usize| match proxy.filters.all[at].config {
        FilterConfig::CompRequest => "req",
        FilterConfig::CompResponse => "res",
        FilterConfig::Trace(_) => "trace",
        FilterConfig::Bwlim(_) => "bwlim",
        FilterConfig::Cache(_) => "cache",
        FilterConfig::Lua(_) => "lua",
        FilterConfig::DecompRequest => "decomp-req",
        FilterConfig::Fcgi(_) => "fcgi",
        FilterConfig::Spoe(_) => "spoe",
        FilterConfig::DecompResponse => "decomp-res",
    };
    let mut order: Vec<_> = proxy.filters.request.iter().map(of).collect();
    order.push("/");
    order.extend(proxy.filters.response.iter().map(of));
    (proxy.compression.clone().unwrap(), order)
}

#[test]
fn compression_lines_add_up() {
    let config = format!(
        "{HEAD} compression algo gzip\n compression type text/\n\
         frontend f\n bind :1\n compression algo deflate identity\n \
         compression algo-req gzip\n compression minsize-res 2k\n"
    );
    let (comp, order) = compression_of(&config);
    // The last algorithm written is tried first, before the inherited ones.
    let (identity, deflate, gzip) = (Algorithm::Identity, Algorithm::Deflate, Algorithm::Gzip);
    assert_eq!(comp.algorithms, [identity, deflate, gzip]);
    assert_eq!(comp.request_algorithm, Some(gzip));
    assert_eq!((comp.types.len(), comp.min_size), (1, 2048));
    assert!(comp.requests && comp.responses && !comp.forced);
    assert_eq!(order, ["res", "req", "/", "res"]);
}

#[test]
fn compression_filters_of_filter_lines() {
    let trace = "filter trace name t\n";
    let config = format!(
        "{HEAD}frontend f\n bind :1\n {trace} compression algo gzip\n \
         compression algo-req gzip\n"
    );
    // The implicit ones are after all others, the response's first on requests.
    let (_, order) = compression_of(&config);
    assert_eq!(order, ["trace", "res", "req", "/", "trace", "req", "res"]);
    let config = format!("{HEAD}frontend f\n bind :1\n filter compression\n {trace}");
    let (comp, order) = compression_of(&config);
    assert!(!comp.responses);
    assert_eq!(order, ["res", "req", "trace", "/", "res", "req", "trace"]);
}

#[test]
fn a_direction_takes_its_filter_back() {
    let config = format!(
        "{HEAD}compression algo gzip\nfrontend f\n bind :1\n compression direction request\n"
    );
    let (comp, order) = compression_of(&config);
    assert!(comp.requests && !comp.responses && comp.forced);
    // Both filters are declared; the response one will not attach.
    assert_eq!(order, ["res", "req", "/", "res"]);
}

#[test]
fn filter_lines_keep_the_implied_instances() {
    let config = format!(
        "{HEAD}frontend f\n bind :1\n filter trace name t\n compression algo gzip\n \
         decompression algo-req gzip\n"
    );
    let proxies = accepted(&config);
    let filters = &proxies.list[0].filters;
    // The order of the classes; `filter` lines are no instances.
    let listed: Vec<_> = (filters.listed(Side::Request).iter())
        .map(|i| (i.class, i.enabled, i.implicit))
        .collect();
    assert_eq!(
        listed,
        [
            (FilterClass::DecompRequest, true, true),
            (FilterClass::CompResponse, true, true)
        ]
    );
}
