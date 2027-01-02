use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use hap_sample::args::Arg;
use hap_sample::{Context, Data, Objects};

use super::*;
use crate::system::{File, SysError};

#[derive(Default)]
struct Fake {
    printed: Mutex<Vec<u8>>,
    /// Whether the calls of the script are wanted, and what it has written.
    wanted: std::sync::atomic::AtomicBool,
    traced: Mutex<Vec<u8>>,
    files: HashMap<Vec<u8>, Vec<u8>>,
}

struct Contents(Vec<u8>);

impl File for Contents {
    fn read(&mut self, buffer: &mut [u8]) -> Result<usize, SysError> {
        let n = buffer.len().min(self.0.len());
        buffer[..n].copy_from_slice(&self.0[..n]);
        self.0.drain(..n);
        Ok(n)
    }
    fn write(&mut self, _: &[u8]) -> Result<(), SysError> {
        Err(SysError::unsupported())
    }
    fn seek(&mut self, _: std::io::SeekFrom) -> Result<u64, SysError> {
        Err(SysError::unsupported())
    }
}

struct FakeSystem(HashMap<Vec<u8>, Vec<u8>>);

impl System for FakeSystem {
    fn open(&mut self, path: &[u8], _: &[u8]) -> Result<Box<dyn File>, SysError> {
        match self.0.get(path) {
            Some(text) => Ok(Box::new(Contents(text.clone()))),
            None => Err(SysError::new(2, "No such file or directory")),
        }
    }
}

struct Plat(Arc<Fake>);

impl Platform for Plat {
    fn traceback_wanted(&self) -> bool {
        self.0
            .wanted
            .swap(false, std::sync::atomic::Ordering::Relaxed)
    }
    fn traceback(&self, lines: Vec<u8>) {
        *self.0.traced.lock().unwrap_or_else(|e| e.into_inner()) = lines;
    }
    fn system(&self) -> Box<dyn System> {
        Box::new(FakeSystem(self.0.files.clone()))
    }
    fn print(&self, text: &[u8]) {
        self.0
            .printed
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .extend_from_slice(text);
    }
    fn cpu_ms(&self) -> u64 {
        static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
        START
            .get_or_init(std::time::Instant::now)
            .elapsed()
            .as_millis() as u64
    }
}

#[derive(Default)]
struct Stream {
    logs: Vec<String>,
    warnings: Vec<String>,
    vars: HashMap<Vec<u8>, Scalar>,
    done: Option<Option<Reply>>,
    edits: Vec<String>,
    /// The input of the request channel.
    input: Vec<u8>,
    context: Nothing,
    service: Fed,
    signal: Option<Arc<dyn Signal>>,
    subscribed: Vec<Subscribed>,
    connected: Vec<Arc<Socket>>,
}

/// A stream which knows nothing of itself.
#[derive(Default)]
struct Nothing;

impl Context for Nothing {}

impl Objects for Stream {
    fn has_backend(&self, name: &[u8]) -> bool {
        name == b"be"
    }
}

impl Host for Stream {
    fn log(&mut self, of_stream: bool, level: u8, message: &[u8]) {
        self.logs.push(format!(
            "{of_stream} {level} {}",
            String::from_utf8_lossy(message)
        ));
    }
    fn warning(&mut self, message: &[u8]) {
        self.warnings
            .push(String::from_utf8_lossy(message).into_owned());
    }
    fn now(&mut self) -> (i64, u32) {
        (7, 8)
    }
    fn signal(&mut self) -> Option<Arc<dyn Signal>> {
        self.signal.clone()
    }
    fn subscribe(&mut self, subscribed: Subscribed) {
        self.subscribed.push(subscribed);
    }
    fn sockets(&mut self) -> bool {
        true
    }
    fn connect_socket(&mut self, socket: Arc<Socket>, _: std::net::SocketAddr) {
        self.connected.push(socket);
    }
    fn txn(&mut self) -> Option<&mut dyn Txn> {
        Some(self)
    }
    fn applet(&mut self) -> Option<&mut dyn Applet> {
        Some(&mut self.service)
    }
}

impl Txn for Stream {
    fn is_http(&self) -> bool {
        true
    }
    fn get_var(&mut self, name: &[u8]) -> Option<Scalar> {
        if name == b"txn.boom" {
            panic!("on purpose");
        }
        self.vars.get(name).cloned()
    }
    fn set_var(&mut self, name: &[u8], value: Scalar, _: bool) -> bool {
        self.vars.insert(name.to_vec(), value);
        true
    }
    fn declare_var(&mut self, var: &hap_sample::vars::VarDesc) -> bool {
        self.edits.push(format!("declare {:?}", var.scope));
        &*var.name != b"full"
    }
    fn unset_var(&mut self, name: &[u8]) -> bool {
        self.vars.remove(name);
        true
    }
    fn done(&mut self, reply: Option<Reply>) -> bool {
        self.done = Some(reply);
        true
    }
    fn channel(&mut self, _: bool, _: bool) -> ChannelState {
        ChannelState {
            input: self.input.len(),
            room: 16 - self.input.len().min(16),
            size: 16,
            may_recv: true,
            ..ChannelState::default()
        }
    }
    fn channel_input(&mut self, _: bool, _: bool) -> Vec<u8> {
        self.input.clone()
    }
    fn channel_edit(&mut self, _: bool, _: bool, edit: ChannelEdit) {
        if let ChannelEdit::Splice { at, remove, insert } = edit {
            self.input.splice(at..at + remove, insert);
        }
    }
    fn sample(&mut self) -> Option<&mut dyn Context> {
        Some(&mut self.context)
    }
    fn headers(&mut self, _: bool) -> Vec<(Vec<u8>, Vec<u8>)> {
        let line = |value: &str| (b"x-a".to_vec(), value.into());
        vec![line("1"), line("2")]
    }
    fn edit(&mut self, response: bool, edit: Edit) -> bool {
        self.edits.push(format!("{response} {edit:?}"));
        true
    }
}

/// The states after loading `script` with `lua-load`, and what it said.
fn load(script: &str, settings: Settings) -> (Result<States, LoadError>, Stream, Arc<Fake>) {
    let fake = Arc::new(Fake {
        files: HashMap::from([(b"/s.lua".to_vec(), script.as_bytes().to_vec())]),
        ..Fake::default()
    });
    let mut stream = Stream::default();
    let loaded = States::new(settings, Arc::new(Plat(fake.clone()))).and_then(|mut states| {
        states.load(&[b"/s.lua".to_vec()], &mut stream)?;
        Ok(states)
    });
    (loaded, stream, fake)
}

fn message(loaded: Result<States, LoadError>) -> String {
    match loaded {
        Ok(_) => String::new(),
        Err(e) => String::from_utf8_lossy(e.message()).into_owned(),
    }
}

#[test]
fn loading_says_what_c_says() {
    let settings = Settings::default();
    let cases = [
        (
            "local x =",
            "error in Lua file '/s.lua': /s.lua:2: unexpected symbol near <eof>",
        ),
        ("error('boom')", "Lua runtime error: /s.lua:1: boom"),
        ("error({})", "Lua runtime error: (null)"),
        (
            "core.register_action('a', {'bad'}, print)",
            "Lua runtime error: /s.lua:1: Lua action environment 'bad' is unknown. 'tcp-req', 'tcp-res', \
             'http-req', 'http-res' or 'http-after-res' are expected.",
        ),
        (
            "core.Info()",
            "Lua runtime error: /s.lua:1: 'info' needs 1 arguments",
        ),
        (
            "core.log(9, 'x')",
            "Lua runtime error: /s.lua:1: bad argument #1 to 'log' (Invalid loglevel.)",
        ),
    ];
    for (script, expected) in cases {
        let script = if script == "local x =" {
            "local x =\n"
        } else {
            script
        };
        assert_eq!(message(load(script, settings).0), expected, "{script}");
    }
}

#[test]
fn memory_limit_stops_loading() {
    let settings = Settings {
        max_memory: 2 << 20,
        ..Settings::default()
    };
    let loaded = load(
        "local t = {} for i = 1, 1e7 do t[i] = i .. 'x' end",
        settings,
    )
    .0;
    assert_eq!(message(loaded), "Lua out of memory error");
}

#[test]
fn body_output_and_registration() {
    let script = "core.Info('a\\1b') print(core.thread, core.now().sec) core.sleep(1) core.yield()\n\
                  core.register_action('x', {'http-req', 'tcp-req'}, function() end, 2)\n\
                  core.register_action('x', {'http-req'}, function() end)";
    let (loaded, stream, fake) = load(script, Settings::default());
    let states = loaded.unwrap_or_else(|e| panic!("{}", String::from_utf8_lossy(e.message())));
    assert_eq!(stream.logs, ["false 6 a.b"]);
    assert_eq!(stream.warnings.len(), 1);
    assert_eq!(states.action(RuleKind::HttpRequest, b"x"), Some(2));
    assert_eq!(states.action(RuleKind::HttpResponse, b"x"), None);
    assert_eq!(&*fake.printed.lock().expect("lock"), b"0\t7\n");
}

/// Runs the action `a` of the script once per element of `steps`, returning the outcomes.
fn run(script: &str, settings: Settings, may_yield: bool) -> (Vec<Outcome>, Stream) {
    let (loaded, _, _) = load(script, settings);
    let states = loaded.unwrap_or_else(|e| panic!("{}", String::from_utf8_lossy(e.message())));
    finish(states, may_yield)
}

fn finish(states: States, may_yield: bool) -> (Vec<Outcome>, Stream) {
    let mut stream = Stream::default();
    let mut states = match states.post_init(1, &mut stream) {
        Ok(states) => states,
        Err(failed) => panic!("{failed:?}"),
    };
    let state = &mut states[0];
    let call = Call {
        args: vec![b"one".to_vec()],
        http: true,
        service: None,
    };
    let mut context = StreamContext::default();
    let mut coroutine = state
        .start(RuleKind::HttpRequest, b"a", call, &mut context)
        .expect("registered")
        .expect("memory");
    let mut outcomes = Vec::new();
    loop {
        let outcome = state.resume(&mut coroutine, &mut context, &mut stream, may_yield);
        let wake = match outcome {
            Outcome::Again(wake) => Some(wake),
            _ => None,
        };
        // Turns given up in a row count as one.
        if outcomes.last() != Some(&outcome) {
            outcomes.push(outcome);
        }
        match wake {
            Some(Wake::After(ms)) => std::thread::sleep(std::time::Duration::from_millis(ms)),
            Some(_) => {}
            None => break,
        }
    }
    state.finish(coroutine);
    state.release(context);
    (outcomes, stream)
}

fn action(body: &str) -> String {
    format!("core.register_action('a', {{'http-req'}}, function(txn, word) {body} end, 1)")
}

fn done(action: i64) -> Outcome {
    Outcome::Done { action, wake: None }
}

#[test]
fn variables_priv_and_values() {
    let script = action(
        "txn:set_var('txn.a', word) txn:set_priv({1, 2}) txn:set_var('txn.n', #txn:get_priv()) \
         txn:Info(tostring(txn:get_var('txn.none'))) return act.DENY",
    );
    let (outcomes, stream) = run(&script, Settings::default(), true);
    assert_eq!(outcomes, [done(act::DENY)]);
    assert_eq!(
        stream.vars.get(&b"txn.a"[..]),
        Some(&Scalar::Bytes(b"one".to_vec()))
    );
    assert_eq!(stream.vars.get(&b"txn.n"[..]), Some(&Scalar::Int(2)));
    assert_eq!(stream.logs, ["true 6 nil"]);
}

#[test]
fn yields_sleeps_and_turns() {
    let script =
        action("core.yield() core.msleep(1) local t = 0 for i = 1, 100000 do t = t + i end");
    let (outcomes, _) = run(&script, Settings::default(), true);
    assert_eq!(outcomes[0], Outcome::Again(Wake::Now));
    assert!(
        matches!(outcomes[1], Outcome::Again(Wake::After(_))),
        "{outcomes:?}"
    );
    assert_eq!(outcomes.last(), Some(&done(act::CONTINUE)));
    // A sleep where the rules cannot wait.
    let (outcomes, _) = run(&script, Settings::default(), false);
    assert_eq!(outcomes, [Outcome::NotAllowed]);
}

#[test]
fn loops_end_by_the_timeouts() {
    let script = action("while true do end");
    let settings = Settings {
        session_ms: 30,
        ..Settings::default()
    };
    let (outcomes, _) = run(&script, settings, true);
    assert_eq!(outcomes.last(), Some(&Outcome::Timeout));
    let settings = Settings {
        burst_ms: 30,
        ..Settings::default()
    };
    let (outcomes, _) = run(&script, settings, false);
    assert_eq!(outcomes, [Outcome::BurstTimeout]);
}

#[test]
fn a_script_says_its_calls_when_asked() {
    let script = action("local function f() for _ = 1, 100000 do end end f()");
    let (loaded, _, fake) = load(&script, Settings::default());
    fake.wanted
        .store(true, std::sync::atomic::Ordering::Relaxed);
    let states = loaded.unwrap_or_else(|e| panic!("{}", String::from_utf8_lossy(e.message())));
    let outcomes = finish(states, true);
    assert!(matches!(outcomes.0.last(), Some(Outcome::Done { .. })));
    let traced = fake.traced.lock().unwrap_or_else(|e| e.into_inner());
    assert_eq!(
        String::from_utf8_lossy(&traced),
        "/s.lua:1: in local 'f'\n/s.lua:1: in function line 1"
    );
}

#[test]
fn errors_carry_a_traceback() {
    let script = action("local function f() error('deep') end f()");
    let (outcomes, _) = run(&script, Settings::default(), true);
    let expected = b"[state-id 0] runtime error: /s.lua:1: deep from [C]: in global 'error', \
                     /s.lua:1: in local 'f', /s.lua:1: in function line 1";
    assert_eq!(outcomes, [Outcome::Error(expected.to_vec())]);
}

#[test]
fn done_leaves_with_a_reply() {
    let script = action(
        "local r = txn:reply{status=403, reason='No', body='b', headers={['x-a']={'1', '2'}, \
         ['content-length']='9'}} txn:done(r) error('not reached')",
    );
    let (outcomes, stream) = run(&script, Settings::default(), true);
    assert_eq!(outcomes, [done(act::ABORT)]);
    let reply = stream.done.flatten().expect("reply");
    assert_eq!(
        (reply.status, reply.reason.as_slice()),
        (403, &b"Forbidden"[..])
    );
    assert_eq!(reply.headers.len(), 2);
}

#[test]
fn coroutines_are_refused_to_streams() {
    let (outcomes, _) = run(
        &action("coroutine.create(print)"),
        Settings::default(),
        true,
    );
    let Outcome::Error(text) = &outcomes[0] else {
        panic!("{outcomes:?}");
    };
    assert!(String::from_utf8_lossy(text).contains("Creating coroutine from sub context"));
}

#[test]
fn functions_must_be_in_all_threads() {
    let fake = Arc::new(Fake {
        files: HashMap::from([(
            b"/s.lua".to_vec(),
            b"if core.thread == 1 then core.register_action('a', {'http-req'}, print) end".to_vec(),
        )]),
        ..Fake::default()
    });
    let mut stream = Stream::default();
    let mut states =
        States::new(Settings::default(), Arc::new(Plat(fake))).unwrap_or_else(|_| panic!("states"));
    states
        .load_per_thread(&[b"/s.lua".to_vec()], &mut stream)
        .unwrap_or_else(|_| panic!("load"));
    let Err(failed) = states.post_init(2, &mut stream) else {
        panic!("accepted");
    };
    assert_eq!(failed.errors.len(), 1);
}

#[test]
fn fetches_and_converters_of_the_transaction() {
    let (outcomes, stream) = run(
        &action(
            "local function err(...) local ok, e = pcall(...) core.Info(tostring(e)) end
             core.Info(txn.c:upper('ab') .. ',' .. txn.sc:add(2, '3') .. ',' .. txn.c:sdbm(true))
             core.Info(tostring(txn.f:req_hdr_cnt()) .. '<' .. txn.sf:req_hdr('x') .. '>')
             err(txn.c.ipmask, txn.c, '1.2.3.4', 'x')
             err(txn.c.add, txn.c, 3, 4)
             err(txn.c.map, txn.c, 'a', '/nowhere')
             err(txn.f.be_conn, txn.f, 'no')
             err(txn.f.path, txn.c)",
        ),
        Settings::default(),
        true,
    );
    assert_eq!(outcomes, [done(act::CONTINUE)]);
    let said: Vec<&str> = stream.logs.iter().map(|l| &l["false 6 ".len()..]).collect();
    assert_eq!(said[0], "AB,5,1");
    assert_eq!(said[1], "nil<>");
    assert_eq!(said[2], "bad argument #3 to '?' (invalid IPv4 mask)");
    assert_eq!(
        said[3],
        "bad argument #3 to '?' (unable to duplicate string arg)"
    );
    assert_eq!(
        said[4],
        "error in arguments: map: cannot load map at runtime"
    );
    assert_eq!(said[5], "bad argument #2 to '?' (backend doesn't exist)");
    assert_eq!(said[6], "bad argument #1 to '?' ((null))");
}

/// The list of a call is used again by the next, which sees nothing of it.
#[test]
fn a_call_sees_its_own_arguments_alone() {
    let (outcomes, stream) = run(
        &action(
            "local c = txn.c
             core.Info(c:concat('i', '<', 'txn.v', '>'))
             core.Info(c:concat('i', 'a'))
             core.Info(c:concat('i', 'long enough to be kept', '', 'z'))
             core.Info(c:concat('i', 'b'))
             core.Info(tostring(c:add('5', '2')) .. c:concat('i', '', 'txn.v') .. c:bytes('abcdef', '1', '2'))",
        ),
        Settings::default(),
        true,
    );
    assert_eq!(outcomes, [done(act::CONTINUE)]);
    let said: Vec<&str> = stream.logs.iter().map(|l| &l["false 6 ".len()..]).collect();
    assert_eq!(
        said,
        ["i<>", "ia", "ilong enough to be keptz", "ib", "7ibc"]
    );
}

#[test]
fn http_edits_and_sides() {
    let (outcomes, stream) = run(
        &action(
            "local h = txn.http
             local all = h:req_get_headers()
             core.Info(all['x-a'][0] .. all['x-a'][1])
             h:req_set_header('a', 'b')
             core.Info(tostring(h:req_set_path('/p')))
             local ok, e = pcall(h.res_add_header, h, 'a', 'b') core.Info(tostring(e))
             local ok, e = pcall(h.req_add_header, h, 'a', 'b\\n') core.Info(tostring(ok))",
        ),
        Settings::default(),
        true,
    );
    assert_eq!(outcomes, [done(act::CONTINUE)]);
    let said: Vec<&str> = stream.logs.iter().map(|l| &l["false 6 ".len()..]).collect();
    // C raises what is on top of the stack, here the last argument.
    assert_eq!(said, ["12", "true", "b", "false"]);
    assert_eq!(stream.edits.len(), 3);
    assert!(stream.edits[0].starts_with("false DelHeaders"));
}

#[test]
fn registered_keywords_run_without_waiting() {
    let script = "
        core.register_fetches('f', function(txn, a) return a .. tostring(txn.http ~= nil) end)
        core.register_fetches('end', function(txn) txn:done() return 'no' end)
        core.register_fetches('nap', function(txn) core.msleep(5) return 1 end)
        core.register_converters('c', function(v, a) return type(v) .. v .. tostring(a) end)
    ";
    let (loaded, mut stream, _) = load(script, Settings::default());
    let states = loaded.expect("loaded");
    let keywords = states.keywords();
    assert!(keywords.find_fetch(b"lua.f").is_some());
    assert!(keywords.find_conv(b"lua.c").is_some());
    let mut states = states.post_init(1, &mut stream).expect("post init");
    let mut context = StreamContext::default();
    let mut call = |kind, name: &str, input: Option<Data>, args: &[Arg]| {
        states[0].call_keyword(
            (kind, name.as_bytes()),
            input,
            args,
            (true, false),
            &mut context,
            &mut stream,
        )
    };
    let text = |t: &str| Some(Data::Str(t.into()));
    let fetch = KeywordKind::Fetch;
    let conv = KeywordKind::Converter;
    let word = [Arg::Str(b"w".to_vec())];
    assert_eq!(call(fetch, "f", None, &word), Some(Ok(text("wtrue"))));
    assert_eq!(call(fetch, "end", None, &[]), Some(Ok(Some(Data::Sint(0)))));
    assert_eq!(
        call(fetch, "nap", None, &[]),
        Some(Err(Outcome::NotAllowed))
    );
    assert_eq!(
        call(conv, "c", text("v"), &word),
        Some(Ok(text("stringvw")))
    );
    assert_eq!(call(conv, "none", None, &[]), None);
}

#[test]
fn a_stream_has_one_coroutine_whose_values_stay() {
    let script = "
        local co
        core.register_action('a', {'http-req'}, function(txn)
            co = coroutine.running()
            core.Info(table.concat({debug.gethook()}, ',', 1, 1) .. select('#', debug.gethook()))
            return 0, 'left'
        end)
        core.register_fetches('same', function(txn) return tostring(coroutine.running() == co) end)
        core.register_fetches('nothing', function(txn) end)
    ";
    let (loaded, mut stream, _) = load(script, Settings::default());
    let states = loaded.expect("loaded");
    let mut states = states.post_init(1, &mut stream).expect("post init");
    let state = &mut states[0];
    let mut context = StreamContext::default();
    let call = Call {
        args: Vec::new(),
        http: true,
        service: None,
    };
    let mut coroutine = state
        .start(RuleKind::HttpRequest, b"a", call, &mut context)
        .expect("registered")
        .expect("memory");
    state.resume(&mut coroutine, &mut context, &mut stream, true);
    state.finish(coroutine);
    assert_eq!(stream.logs, ["false 6 external hook3"]);
    let mut fetch = |name: &str| {
        let kind = KeywordKind::Fetch;
        let ran = state.call_keyword(
            (kind, name.as_bytes()),
            None,
            &[],
            (true, false),
            &mut context,
            &mut stream,
        );
        ran.expect("registered").expect("ran")
    };
    let text = |t: &str| Some(Data::Str(t.into()));
    assert_eq!(fetch("same"), text("true"));
    assert_eq!(fetch("nothing"), text("left"));
    assert_eq!(fetch("nothing"), Some(Data::Sint(0)));
    assert_eq!(fetch("nothing"), None);
}

#[test]
fn channels_show_and_change_the_input_and_wait_for_more() {
    let script = action(
        "local r = txn.req
         r:append('ab\\ncd')
         core.Info(r:data() .. '|' .. r:line() .. '|' .. r:data(-2) .. '|' .. r:data(0, 0))
         core.Info(r:set('X', 0, 1) .. ' ' .. r:remove(1, 1) .. ' ' .. r:insert('YY', 1) .. ' ' .. r:data())
         core.Info(tostring(r:append(string.rep('z', 20))))
         local ok, e = pcall(r.data, r, 0, -2) core.Info(e)
         core.Info(r:data(0, 10))",
    );
    let (loaded, mut stream, _) = load(&script, Settings::default());
    let mut states = loaded
        .expect("loaded")
        .post_init(1, &mut stream)
        .expect("post init");
    let call = Call {
        args: Vec::new(),
        http: false,
        service: None,
    };
    let mut context = StreamContext::default();
    let mut coroutine = states[0]
        .start(RuleKind::HttpRequest, b"a", call, &mut context)
        .expect("registered")
        .expect("started");
    let outcome = states[0].resume(&mut coroutine, &mut context, &mut stream, true);
    // Ten bytes are not there yet.
    assert_eq!(outcome, Outcome::Again(Wake::Event));
    stream.input.extend_from_slice(b"0123456");
    let outcome = states[0].resume(&mut coroutine, &mut context, &mut stream, true);
    assert_eq!(outcome, done(act::CONTINUE));
    let said: Vec<&str> = stream.logs.iter().map(|l| &l["false 6 ".len()..]).collect();
    assert_eq!(
        said,
        [
            "ab.cd|ab.|cd|",
            "1 1 2 XYY.cd",
            "-1",
            "length out of range.",
            "XYY.cd0123"
        ]
    );
}

/// The buffers of a service: `pieces` of the request come one a turn.
#[derive(Default)]
struct Fed {
    input: Vec<u8>,
    pieces: Vec<&'static str>,
    ended: bool,
    output: Vec<u8>,
    head: Option<ResponseHead>,
}

impl Applet for Fed {
    fn input(&self) -> &[u8] {
        &self.input
    }
    fn consume(&mut self, count: usize) {
        self.input.drain(..count);
    }
    fn input_ended(&self) -> bool {
        self.ended
    }
    fn input_full(&self) -> bool {
        self.input.len() >= 8
    }
    fn write(&mut self, data: &[u8]) -> usize {
        // Three bytes a turn.
        let count = data.len().min(3);
        self.output.extend_from_slice(&data[..count]);
        count
    }
    fn respond(&mut self, head: ResponseHead) -> bool {
        self.head = Some(head);
        true
    }
    fn responded(&self) -> bool {
        self.head.is_some()
    }
}

/// Runs the service `s` of the script, feeding it `pieces`, and ends the input after them.
fn serve(body: &str, http: bool, pieces: &[&'static str]) -> (Outcome, Stream) {
    serve_within(Settings::default(), body, http, pieces)
}

fn serve_within(
    settings: Settings,
    body: &str,
    http: bool,
    pieces: &[&'static str],
) -> (Outcome, Stream) {
    let mode = if http { "http" } else { "tcp" };
    let script = format!("core.register_service('s', '{mode}', function(applet) {body} end)");
    let (loaded, _, _) = load(&script, settings);
    let states = loaded.unwrap_or_else(|e| panic!("{}", String::from_utf8_lossy(e.message())));
    let mut stream = Stream::default();
    let mut states = match states.post_init(1, &mut stream) {
        Ok(states) => states,
        Err(failed) => panic!("{failed:?}"),
    };
    stream.service.pieces = pieces.iter().rev().copied().collect();
    let state = &mut states[0];
    let request = http.then(|| RequestHead {
        method: b"GET".to_vec(),
        version: b"HTTP/1.1".to_vec(),
        headers: vec![(b"x-a".to_vec(), b"1".to_vec())],
        target: Some((b"/p".to_vec(), b"q".to_vec())),
        length: 0,
    });
    let call = Call {
        args: Vec::new(),
        http,
        service: Some(Box::new(ServiceCall {
            name: b"<lua.s>".to_vec(),
            request,
        })),
    };
    let mut coroutine = state
        .start_service(b"s", call)
        .expect("registered")
        .expect("memory");
    let mut context = StreamContext::default();
    let outcome = loop {
        let outcome = state.resume(&mut coroutine, &mut context, &mut stream, true);
        match outcome {
            Outcome::Again(_) => match stream.service.pieces.pop() {
                Some(piece) => stream.service.input.extend_from_slice(piece.as_bytes()),
                None => stream.service.ended = true,
            },
            other => break other,
        }
    };
    state.finish(coroutine);
    state.release(context);
    (outcome, stream)
}

fn written(stream: &Stream) -> String {
    String::from_utf8_lossy(&stream.service.output).into_owned()
}

#[test]
fn an_http_service_reads_the_request_and_frames_its_response() {
    let body = "local l = applet:getline() local r = applet:receive(4) local rest = applet:receive() \
                applet:add_header('x-b', applet.path .. applet.qs .. applet.headers['x-a'][0]) \
                applet:start_response() applet:send(l .. '|' .. r .. '|' .. rest .. applet:receive())";
    let (outcome, stream) = serve(body, true, &["ab", "c\nde", "fghij", "k"]);
    assert_eq!(outcome, done(act::CONTINUE));
    assert_eq!(written(&stream), "abc\n|defg|hijk");
    let head = stream.service.head.expect("head");
    assert!(head.transfer_encoding && head.length_known && !head.chunked);
    let header = |name: &str, value: &str| (name.as_bytes().into(), value.as_bytes().into());
    assert_eq!(
        head.headers,
        [
            header("x-b", "/pq1"),
            header("transfer-encoding", "chunked")
        ]
    );
}

#[test]
fn a_response_is_refused_as_c_refuses_it() {
    let cases = [
        (
            "applet:add_header('content-length', 'x') applet:start_response()",
            "Invalid 'content-length' header.",
        ),
        (
            "applet:set_status(100) applet:start_response()",
            "interim responses are not supported.",
        ),
        (
            "applet:send('x')",
            "Lua: 'send' you must call start_response() before sending data.",
        ),
        (
            "applet.response['a'] = 'b' applet:start_response()",
            "AppletHTTP['response']['a'] element must be an table. got string.",
        ),
    ];
    for (body, expected) in cases {
        let (outcome, _) = serve(body, true, &[]);
        let Outcome::Error(message) = outcome else {
            panic!("{body}: {outcome:?}");
        };
        let message = String::from_utf8_lossy(&message).into_owned();
        assert!(message.contains(expected), "{body}: {message}");
    }
    let body = "applet:add_header('content-length', '2') applet:add_header('content-length', '2') \
                applet:start_response()";
    let (_, stream) = serve(body, true, &[]);
    let head = stream.service.head.expect("head");
    assert!(head.content_length && !head.bodyless);
    assert_eq!(head.headers.len(), 1);
}

#[test]
fn a_command_keeps_no_private_value() {
    let script = "core.register_cli({'t'}, 'usage', function(applet) \
                  applet:set_priv('p') applet:send(tostring(applet:get_priv())) end)";
    let (loaded, _, _) = load(script, Settings::default());
    let states = loaded.unwrap_or_else(|e| panic!("{}", String::from_utf8_lossy(e.message())));
    let mut stream = Stream::default();
    let mut states = match states.post_init(1, &mut stream) {
        Ok(states) => states,
        Err(failed) => panic!("{failed:?}"),
    };
    let call = Call {
        args: vec![b"t".to_vec()],
        http: false,
        service: Some(Box::new(ServiceCall {
            name: b"<lua.cli.t>".to_vec(),
            request: None,
        })),
    };
    let state = &mut states[0];
    let mut coroutine = state
        .start_command(&[b"t".to_vec()], call)
        .expect("registered")
        .expect("memory");
    let mut context = StreamContext::default();
    let outcome = state.resume(&mut coroutine, &mut context, &mut stream, true);
    assert_eq!(outcome, done(act::CONTINUE));
    assert_eq!(written(&stream), "nil");
    state.finish(coroutine);
    state.release(context);
}

#[test]
fn a_tcp_service_gathers_what_it_asks_for() {
    let body = "applet:send(tostring(applet:try_receive())) applet:send(applet:getline()) \
                applet:send(applet:receive(5)) applet:send(applet:getline()) \
                applet:send('[' .. applet:receive() .. ']')";
    let (outcome, stream) = serve(body, false, &["ab\ncd", "efg", "hi"]);
    assert_eq!(outcome, done(act::CONTINUE));
    assert_eq!(written(&stream), "nilab\ncdefghi[]");
    // A line which fills the buffer is given as it is.
    let (_, stream) = serve("applet:send(applet:getline())", false, &["12345", "6789"]);
    assert_eq!(written(&stream), "123456789");
}

#[test]
fn what_a_service_gathers_counts_against_the_memory_limit() {
    let settings = Settings {
        max_memory: 1 << 20,
        ..Settings::default()
    };
    let body = "applet:send(tostring(select(2, pcall(applet.receive, applet))))";
    let piece: &'static str = "x".repeat(64 << 10).leak();
    let (_, stream) = serve_within(settings, body, false, &[piece; 32]);
    assert_eq!(written(&stream), "not enough memory");
}

#[test]
fn a_hook_sees_the_calls_which_read_an_uncaught_error() {
    let body = "local n = 0 debug.sethook(function(e) n = n + 1 core.Info(e .. ' ' .. n) end, 'c') \
                error('boom')";
    let (outcome, stream) = serve(body, false, &[]);
    assert!(matches!(outcome, Outcome::Error(_)), "{outcome:?}");
    // `error` itself, then the message, the two levels of the trace and the line made of them.
    assert_eq!(stream.logs.len(), 5, "{:?}", stream.logs);
}

#[test]
fn tasks_of_the_load_wait_for_the_threads() {
    let script =
        "core.register_task(function(a, b) core.Info(a .. tostring(b)) core.msleep(1) end, 'x', 2)";
    let (loaded, _, _) = load(script, Settings::default());
    let states = loaded.unwrap_or_else(|e| panic!("{}", String::from_utf8_lossy(e.message())));
    let mut stream = Stream::default();
    let mut states = match states.post_init(1, &mut stream) {
        Ok(states) => states,
        Err(failed) => panic!("{failed:?}"),
    };
    let state = &mut states[0];
    let mut tasks = state.take_tasks();
    let [task] = &mut tasks[..] else {
        panic!("one task");
    };
    let mut context = StreamContext::default();
    let outcome = state.resume(task, &mut context, &mut stream, true);
    assert_eq!(outcome, Outcome::Again(Wake::After(1)));
    assert_eq!(stream.logs, ["false 6 x2"]);
    assert!(state.take_tasks().is_empty());
}

#[test]
fn a_filter_is_registered_parsed_and_run() {
    let script = "
        local base = { flags = filter.FLT_CFG_FL_HTX }
        function base:http_payload(txn, msg) return 3 end
        local F = setmetatable({ id = 'f' }, { __index = base })
        function F:new() return setmetatable({ tag = self.tag }, { __index = self }) end
        function F:start_analyze(txn, chn)
            filter.register_data_filter(self, chn)
            filter.wake_time(7)
            return filter.WAIT
        end
        function F:http_headers() error('boom') end
        core.register_filter('f', F, function(conf, args) conf.tag = args[1] end)
        core.register_filter('f', F, function(conf, args) conf.tag = args[1] end)
    ";
    let (states, mut stream, _) = load(script, Settings::default());
    let mut states = states.expect("loads");
    assert_eq!(states.filter_names(), [b"f".to_vec()]);
    assert_eq!(
        stream.warnings,
        [
            "Trying to register filter 'lua.f' more than once. This will become a hard error in version 2.5."
        ]
    );
    // What a class inherits counts as its own.
    let info = states.filter(b"f").expect("registered");
    assert!(info.htx);
    assert!(info.callbacks.has(Callback::StartAnalyze));
    assert!(info.callbacks.has(Callback::HttpPayload));
    assert!(!info.callbacks.has(Callback::TcpPayload));

    let mut all = states.post_init(1, &mut stream).expect("starts");
    let state = &mut all[0];
    let conf = state
        .init_filter(b"f", &[b"x".to_vec()], &mut stream)
        .expect("parsed");
    let mut context = StreamContext::default();
    let object = state
        .new_filter(&conf, &mut context, &mut stream)
        .expect("runs")
        .expect("an instance");
    let call = |state: &mut State, callback, stream: &mut Stream| {
        let mut context = StreamContext::default();
        state.call_filter(&object, callback, (true, false), &mut context, stream)
    };
    let started = call(state, Callback::StartAnalyze, &mut stream)
        .expect("a function")
        .expect("runs");
    assert_eq!(started.value, Some(0));
    assert_eq!(started.wake, Some(7));
    assert_eq!(started.data, [Some(true), None]);
    // The copy which instances are made of has no metatable, as C's: what was inherited is not found.
    assert!(call(state, Callback::HttpPayload, &mut stream).is_none());
    let failed = call(state, Callback::HttpHeaders, &mut stream).expect("a function");
    assert!(
        matches!(failed, Err(FilterError::Error(text)) if text.windows(4).any(|w| w == b"boom"))
    );
    assert!(call(state, Callback::HttpEnd, &mut stream).is_none());
    state.release_filter(object);
}

#[derive(Debug)]
struct Raised(std::sync::atomic::AtomicUsize);

impl Signal for Raised {
    fn raise(&self) {
        self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
}

#[test]
fn a_queue_gives_in_order_and_wakes_who_waits() {
    let script = "
        local q = core.queue()
        core.register_task(function()
            core.Info(tostring(q))
            core.Info(tostring(q:pop()))
            core.Info(tostring(q:push(1)) .. q:size())
            q:push({ 2 })
            core.Info(q:pop() .. ' ' .. q:pop()[1] .. ' ' .. q:size())
            core.Info(select(2, pcall(q.push, q, nil)))
            core.Info(select(2, pcall(q.push, {}, 1)))
            core.Info(q:pop_wait())
        end)
        core.register_task(function() q:push('woken') end)
        core.Info(select(2, pcall(q.pop_wait, q)))
    ";
    let (states, mut stream, _) = load(script, Settings::default());
    let states = states.expect("loads");
    assert!(
        stream.logs[0]
            .ends_with("pop_wait() may only be used within task context (requires yielding)")
    );
    stream.logs.clear();
    let mut all = states.post_init(1, &mut stream).expect("starts");
    let state = &mut all[0];
    let mut tasks = state.take_tasks();
    let [waiter, pusher] = &mut tasks[..] else {
        panic!("two tasks");
    };
    let raised = Arc::new(Raised(Default::default()));
    stream.signal = Some(raised.clone());
    let mut context = StreamContext::default();
    let outcome = state.resume(waiter, &mut context, &mut stream, true);
    assert_eq!(outcome, Outcome::Again(Wake::Event));
    assert_eq!(
        stream.logs[..4],
        [
            "false 6 HAProxy class Queue",
            "false 6 nil",
            "false 6 true1",
            "false 6 1 2 0",
        ]
    );
    assert!(stream.logs[4].ends_with("unexpected argument"));
    assert!(stream.logs[5].ends_with("bad argument #1 to '?' ((null))"));
    stream.logs.clear();
    assert_eq!(raised.0.load(std::sync::atomic::Ordering::Relaxed), 0);
    state.resume(pusher, &mut StreamContext::default(), &mut stream, true);
    assert_eq!(raised.0.load(std::sync::atomic::Ordering::Relaxed), 1);
    let outcome = state.resume(waiter, &mut context, &mut stream, true);
    assert!(matches!(outcome, Outcome::Done { .. }));
    assert_eq!(stream.logs, ["false 6 woken"]);
}

struct OneServer;

impl World for OneServer {
    fn proxies(&self) -> Vec<usize> {
        vec![0]
    }
    fn proxy(&self, _: usize) -> Option<ProxyInfo> {
        Some(ProxyInfo {
            name: b"be".to_vec(),
            uuid: 2,
            backend: true,
            mode: "http",
            active: 1,
            ..ProxyInfo::default()
        })
    }
    fn servers(&self, _: usize) -> Vec<usize> {
        vec![0]
    }
    fn server(&self, _: usize, _: usize) -> Option<ServerInfo> {
        Some(ServerInfo {
            name: b"s1".to_vec(),
            puid: 1,
            weight: 3,
            present: true,
            ..ServerInfo::default()
        })
    }
    fn mailers(&self, _: usize) -> Option<Arc<MailersInfo>> {
        Some(Arc::new(MailersInfo {
            level: 1,
            servers: vec![(b"m2".to_vec(), b"127.0.0.1:2".to_vec())],
            timeout: 10000,
            ..MailersInfo::default()
        }))
    }
}

fn state_event(kind: u32) -> Arc<ServerEvent> {
    Arc::new(ServerEvent {
        kind,
        server: (0, 0),
        name: b"s1".to_vec(),
        puid: 1,
        rid: 0,
        proxy_name: b"be".to_vec(),
        proxy_uuid: 2,
        detail: Detail::State {
            admin: false,
            check: Some(CheckResult {
                agent: false,
                result: Some("FAILED"),
                duration: 3,
                short: "L4CON",
                description: "Layer4 connection problem",
                code: None,
                health: 0,
                rise: 2,
                fall: 3,
            }),
            cause: "",
            old: "RUNNING",
            new: "STOPPED",
            requeued: 0,
        },
        when: 100,
    })
}

#[test]
fn events_reach_the_functions_which_asked_for_them() {
    let script = "
        core.register_init(function()
            for _, proxy in pairs(core.backends) do
                local m = proxy:get_mailers()
                core.Info(proxy:get_name() .. ' ' .. proxy:get_srv_act() .. ' ' .. m.mailservers.m2)
                for name, server in pairs(proxy.servers) do
                    core.Info(name .. ' ' .. server:get_weight() .. ' ' .. server:get_proxy():get_cap())
                end
            end
            core.backends.be.servers.s1:event_sub({'SERVER_STATE', 'PAT_REF'}, function(event, data, sub, when)
                core.Info(event .. ' ' .. data.name .. ' ' .. data.state.old_state .. ' '
                    .. data.state.check.reason.short .. ' ' .. data.reference:get_name() .. ' ' .. when)
                sub:unsub()
            end)
            core.event_sub({'SERVER'}, function() end)
            core.Info(select(2, pcall(core.event_sub, {'NONE'}, print)))
            core.Info(select(2, pcall(core.event_sub, {}, print)))
        end)
    ";
    let (states, mut stream, _) = load(script, Settings::default());
    let mut states = states.expect("loads");
    states.set_world(Arc::new(OneServer));
    let mut all = states.post_init(1, &mut stream).expect("starts");
    let state = &mut all[0];
    assert_eq!(
        stream.logs[..2],
        ["false 6 be 1 127.0.0.1:2", "false 6 s1 3 backend",]
    );
    assert!(stream.logs[2].contains("'NONE' event type is unknown"));
    assert!(stream.logs[3].ends_with("event_sub: no valid event types were provided"));
    stream.logs.clear();
    let subscriptions = state.take_subscriptions();
    let [one, all_servers] = &subscriptions[..] else {
        panic!("two subscriptions");
    };
    assert_eq!(one.subscription.target, Target::Server(0, 0));
    assert_eq!(all_servers.subscription.target, Target::Global);
    one.subscription.publish(&state_event(kind::SERVER_UP));
    assert!(one.subscription.next().is_none());
    for _ in 0..=QUEUE_LIMIT + 5 {
        one.subscription.publish(&state_event(kind::SERVER_STATE));
    }
    assert_eq!(one.subscription.take_overflow(), Some(QUEUE_LIMIT + 1));
    assert_eq!(one.subscription.take_overflow(), None);
    let Some(Queued::Event(event)) = one.subscription.next() else {
        panic!("an event");
    };
    let mut call = state.start_event(one, &event).expect("a coroutine");
    let outcome = state.resume(&mut call, &mut StreamContext::default(), &mut stream, true);
    assert!(matches!(outcome, Outcome::Done { .. }), "{outcome:?}");
    assert_eq!(
        stream.logs,
        ["false 6 SERVER_STATE s1 RUNNING L4CON s1 100"]
    );
    // The function unsubscribed: what waited comes, then the end.
    let mut left = 0;
    loop {
        match one.subscription.next() {
            Some(Queued::Event(_) | Queued::Proxy(_) | Queued::Patref { .. }) => left += 1,
            Some(Queued::End) => break,
            Some(Queued::Acme(_)) => panic!("not subscribed"),
            None => panic!("no end"),
        }
    }
    assert_eq!(left, QUEUE_LIMIT);
}

#[test]
fn sockets_give_lines_and_counts_and_send_within_their_room() {
    let script = "
        core.register_task(function()
            local s = core.tcp()
            core.Info(tostring(s:settimeout(0.5)) .. tostring(s:receive()))
            core.Info(tostring(s:connect('127.0.0.1', 25)))
            core.Info(s:receive())
            core.Info(s:receive('*l', 'pre-'))
            core.Info(s:receive(3))
            core.Info(s:receive())
            core.Info(select(2, s:receive()))
            core.Info(s:send('hello', 2, 3) .. ' ' .. s:send('hi', 5, 9) .. ' ' .. s:send('hello', -2))
            core.Info(tostring(s:send('0123456789')))
            s:close()
            core.Info(s:send('x'))
        end)
    ";
    let (states, mut stream, _) = load(script, Settings::default());
    let mut all = states
        .expect("loads")
        .post_init(1, &mut stream)
        .expect("starts");
    let state = &mut all[0];
    let mut task = state.take_tasks().pop().expect("a task");
    stream.signal = Some(Arc::new(Raised(Default::default())));
    let mut context = StreamContext::default();
    let mut resume = |state: &mut State, stream: &mut Stream| {
        state.resume(&mut task, &mut context, stream, true)
    };
    assert_eq!(resume(state, &mut stream), Outcome::Again(Wake::Event));
    assert_eq!(stream.logs, ["false 6 1nil"]);
    stream.logs.clear();
    let socket = stream.connected.pop().expect("connecting");
    {
        let mut shared = socket.lock();
        shared.room = 8;
        shared.phase = Phase::Connected;
        shared.peer = Some("127.0.0.1:25".to_string());
        shared.input.extend(b"one\r\ntwo\nabc");
    }
    assert_eq!(resume(state, &mut stream), Outcome::Again(Wake::Event));
    assert_eq!(
        stream.logs,
        ["false 6 1", "false 6 one", "false 6 pre-two", "false 6 abc"]
    );
    stream.logs.clear();
    socket.lock().input.extend(b"rest");
    // Without an end of line it waits for one, or for the end.
    assert_eq!(resume(state, &mut stream), Outcome::Again(Wake::Event));
    socket.lock().input_over = true;
    assert_eq!(resume(state, &mut stream), Outcome::Again(Wake::Event));
    assert_eq!(
        stream.logs,
        [
            "false 6 rest",
            "false 6 connection closed.",
            "false 6 2 1 2"
        ]
    );
    stream.logs.clear();
    // "el", the byte after the end of "hi", "lo", and the first of the last string fill the room.
    assert_eq!(socket.lock().output, b"el\0lo012");
    socket.lock().output.clear();
    let outcome = resume(state, &mut stream);
    assert!(matches!(outcome, Outcome::Done { .. }), "{outcome:?}");
    assert_eq!(stream.logs, ["false 6 10", "false 6 -1"]);
    assert_eq!(socket.lock().output, b"3456789");
    assert!(socket.lock().closed);
}

#[test]
fn a_socket_nothing_holds_is_closed_with_its_task() {
    let script = "
        core.register_task(function() core.tcp():connect('127.0.0.1', 25) end)
    ";
    let (states, mut stream, _) = load(script, Settings::default());
    let mut all = states
        .expect("loads")
        .post_init(1, &mut stream)
        .expect("starts");
    let state = &mut all[0];
    let mut task = state.take_tasks().pop().expect("a task");
    stream.signal = Some(Arc::new(Raised(Default::default())));
    let mut context = StreamContext::default();
    state.resume(&mut task, &mut context, &mut stream, true);
    let socket = stream.connected.pop().expect("connecting");
    socket.lock().phase = Phase::Gone;
    let outcome = state.resume(&mut task, &mut context, &mut stream, true);
    assert!(matches!(outcome, Outcome::Done { .. }), "{outcome:?}");
    state.finish(task);
    state.release(context);
    assert!(socket.lock().closed);
}

/// A task of `script` resumed once: it waits for the connection it has asked for.
fn connecting(script: &str) -> (State, Coroutine, Stream, Arc<Socket>) {
    let (states, mut stream, _) = load(script, Settings::default());
    let mut all = states
        .expect("loads")
        .post_init(1, &mut stream)
        .expect("starts");
    let mut state = all.remove(0);
    let mut task = state.take_tasks().pop().expect("a task");
    stream.signal = Some(Arc::new(Raised(Default::default())));
    state.resume(&mut task, &mut StreamContext::default(), &mut stream, true);
    let socket = stream.connected.pop().expect("connecting");
    (state, task, stream, socket)
}

#[test]
fn all_of_a_socket_ends_where_the_end_has_already_come() {
    let script = "
        core.register_task(function()
            local s = core.tcp()
            s:connect('127.0.0.1', 25)
            core.Info(s:receive('*a'))
        end)
    ";
    let (mut state, mut task, mut stream, socket) = connecting(script);
    {
        let mut shared = socket.lock();
        shared.room = 8;
        shared.phase = Phase::Connected;
        shared.input.extend(b"last");
        shared.input_over = true;
    }
    let outcome = state.resume(&mut task, &mut StreamContext::default(), &mut stream, true);
    assert!(matches!(outcome, Outcome::Done { .. }), "{outcome:?}");
    assert_eq!(stream.logs, ["false 6 last"]);
}

#[test]
fn connect_ssl_leaves_the_socket_one_of_tls() {
    let script = "
        core.register_task(function()
            local s = core.tcp()
            s:connect_ssl('127.0.0.1', 25)
        end)
    ";
    let (_state, _task, _stream, socket) = connecting(script);
    assert!(socket.lock().tls);
}

/// A server which has been removed, and one which answers a command with a line.
struct Commanded;

impl World for Commanded {
    fn proxies(&self) -> Vec<usize> {
        vec![0]
    }
    fn proxy(&self, _: usize) -> Option<ProxyInfo> {
        OneServer.proxy(0)
    }
    fn servers(&self, _: usize) -> Vec<usize> {
        vec![0, 1]
    }
    fn server(&self, proxy: usize, server: usize) -> Option<ServerInfo> {
        let mut info = OneServer.server(proxy, server)?;
        if server == 1 {
            info.name = b"gone".to_vec();
            info.present = false;
        }
        Some(info)
    }
    fn mailers(&self, _: usize) -> Option<Arc<MailersInfo>> {
        None
    }
    fn command(&self, _: usize, _: usize, command: ServerCommand<'_>) -> Option<Option<Vec<u8>>> {
        match command {
            ServerCommand::Weight(text) => Some(Some([b" \t", text, b"\r\n\n"].concat())),
            _ => Some(None),
        }
    }
}

#[test]
fn servers_answer_commands_with_stripped_messages_and_removed_ones_with_nil() {
    let script = "
        core.register_init(function()
            local s = core.backends.be.servers
            core.Info(s.s1:set_weight('50 %') .. '|' .. tostring(s.s1:set_maxconn(3)))
            core.Info(select('#', s.s1:set_drain()) .. '')
            local gone = s.gone
            core.Info(tostring(gone:get_name()) .. tostring(gone:set_weight('1')))
            core.Info(select('#', gone:set_drain()) .. select('#', gone:get_trackers()) .. select('#', gone:tracking()))
        end)
    ";
    let (states, mut stream, _) = load(script, Settings::default());
    let mut states = states.expect("loads");
    states.set_world(Arc::new(Commanded));
    states.post_init(1, &mut stream).expect("starts");
    assert_eq!(
        stream.logs,
        [
            "false 6 50 %|nil",
            "false 6 0",
            "false 6 nilnil",
            "false 6 000"
        ]
    );
}

/// One proxy with a table of integers, of which 300 is one.
struct Tabled(Arc<hap_stick::Table>);

impl World for Tabled {
    fn proxies(&self) -> Vec<usize> {
        vec![0]
    }
    fn proxy(&self, _: usize) -> Option<ProxyInfo> {
        OneServer.proxy(0)
    }
    fn servers(&self, _: usize) -> Vec<usize> {
        Vec::new()
    }
    fn server(&self, _: usize, _: usize) -> Option<ServerInfo> {
        None
    }
    fn mailers(&self, _: usize) -> Option<Arc<MailersInfo>> {
        None
    }
    fn stick_table(&self, _: usize) -> Option<(Arc<hap_stick::Table>, u32)> {
        Some((self.0.clone(), 1))
    }
}

#[test]
fn stick_tables_are_dumped_by_the_first_byte_of_an_integer_key_and_filtered() {
    let script = "
        core.register_init(function()
            local t = core.backends.be.stktable
            core.Info(t:info().type .. ' ' .. t:info().data.gpc0)
            local key, held = next(t:dump())
            core.Info(key .. ' ' .. held.gpc0 .. ' ' .. t:lookup(300).use)
            core.Info(tostring(next(t:dump({{'gpc0', 'gt', 5}}))))
            core.Info(select(2, t:dump({{'gpc0', 'near', 5}})))
        end)
    ";
    let mut settings = hap_stick::Settings::new(b"be".to_vec(), hap_stick::KeyType::Integer, 4);
    settings.stores = vec![hap_stick::Store::one(hap_stick::DataType::Gpc0)];
    let table = hap_stick::Table::new(settings);
    let key = table.key(hap_stick::KeyValue::Integer(300)).expect("a key");
    let entry = table.entry(&key, 1).expect("room");
    entry.values_mut().set_uint(hap_stick::DataType::Gpc0, 0, 5);
    drop(entry);
    let (states, mut stream, _) = load(script, Settings::default());
    let mut states = states.expect("loads");
    states.set_world(Arc::new(Tabled(table)));
    states.post_init(1, &mut stream).expect("starts");
    assert_eq!(
        stream.logs,
        [
            "false 6 integer -1",
            "false 6 44 5 0",
            "false 6 nil",
            "false 6 Unknown operator in filter table (entry #1)"
        ]
    );
}

#[test]
fn address_date_and_regex_helpers_answer_as_c() {
    let (loaded, _, fake) = load(
        r#"
        local mask = core.parse_addr("10.0.0.0/8")
        local _, re = Regex.new("(a+)(b)?(c)", false)
        print(core.match_addr(core.parse_addr("10.1.2.3"), mask), core.match_addr(core.parse_addr("11.0.0.1"), mask))
        print(core.parse_addr("nonsense/99"), core.http_date("nonsense"))
        print(core.imf_date("Sun, 06 Nov 1994 08:49:37 GMT"))
        local ok, found = re:match("xAACx")
        print(ok, #found, (Regex.new("(", true)))
        "#,
        Settings::default(),
    );
    loaded.expect("loads");
    assert_eq!(
        String::from_utf8_lossy(&fake.printed.lock().expect("lock")),
        "true\tfalse\nnil\tnil\n784111777\ntrue\t2\tfalse\n"
    );
}

#[test]
fn a_command_of_the_cli_is_kept_once() {
    let (loaded, _, _) = load(
        r#"
        core.register_cli({"a", "b"}, "first", function() end)
        core.register_cli({"a", "b"}, "second", function() end)
        core.register_cli({"c"}, "", function() end)
        "#,
        Settings::default(),
    );
    let states = loaded.expect("loads");
    let commands = states.post_init(1, &mut Stream::default()).expect("starts")[0].commands();
    let words: Vec<_> = commands.iter().map(|(words, _)| words.len()).collect();
    assert_eq!(words, [2, 1]);
}

#[test]
fn a_panic_under_a_keyword_or_an_action_is_an_error_of_that_call() {
    let script = "
        core.register_fetches('boom', function(txn) return txn:get_var('txn.boom') end)
        core.register_fetches('ok', function() return 'fine' end)
    ";
    let (loaded, mut stream, _) = load(script, Settings::default());
    let states = loaded.expect("loaded");
    let mut states = states.post_init(1, &mut stream).expect("post init");
    let mut context = StreamContext::default();
    for _ in 0..3 {
        let mut call = |name: &[u8]| {
            states[0].call_keyword(
                (KeywordKind::Fetch, name),
                None,
                &[],
                (true, false),
                &mut context,
                &mut stream,
            )
        };
        let ran = call(b"boom");
        let Some(Err(Outcome::Panic(message))) = ran else {
            panic!("no panic: {ran:?}");
        };
        assert!(message.ends_with(b"on purpose"), "{message:?}");
        assert_eq!(call(b"ok"), Some(Ok(Some(Data::Str("fine".into())))));
    }
    // No `pcall` of the script sees it.
    let (outcomes, stream) = run(
        &action("pcall(txn.get_var, txn, 'txn.boom') core.Info('after')"),
        Settings::default(),
        true,
    );
    assert!(matches!(outcomes[..], [Outcome::Panic(_)]), "{outcomes:?}");
    assert!(stream.logs.is_empty());
}

/// `vars_check_arg` fails where the process has no room, and its caller says so in its own words.
#[test]
fn a_process_variable_without_room_fails_the_check_of_the_argument() {
    let (_, stream) = run(
        &action(
            "core.log(1, tostring(select(2, pcall(txn.c.concat, txn.c, 'x', '', 'proc.full'))))",
        ),
        Settings::default(),
        true,
    );
    assert_eq!(stream.edits, ["declare Proc"]);
}

/// `vars_check_arg`
#[test]
fn a_process_variable_named_by_an_argument_reaches_the_stream() {
    let (_, stream) = run(
        &action("txn.c:add(1, 'proc.a') txn.c:add(1, 'txn.a')"),
        Settings::default(),
        true,
    );
    assert_eq!(stream.edits, ["declare Proc"]);
}
