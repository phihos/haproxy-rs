use std::cell::RefCell;
use std::collections::BTreeMap;
use std::io::{self, Cursor, ErrorKind, Read};

use super::*;

const CA: &[u8] = include_bytes!("testdata/ca.crt");
const CRL: &[u8] = include_bytes!("testdata/crl.pem");
const LEAF: &[u8] = include_bytes!("testdata/leaf.crt");
const LEAF_KEY: &[u8] = include_bytes!("testdata/leaf.key");
const RSA: &[u8] = include_bytes!("testdata/rsa.crt");
const RSA_KEY: &[u8] = include_bytes!("testdata/rsa.key");

/// Files in memory; a name ending in `/` is a directory.
#[derive(Default)]
struct Files {
    files: BTreeMap<Vec<u8>, Vec<u8>>,
    /// What the pass phrase command prints, and how often it ran.
    phrase: Vec<u8>,
    ran: RefCell<Vec<Vec<u8>>>,
}

impl Files {
    fn new(files: &[(&str, &[u8])]) -> Self {
        Self {
            files: files
                .iter()
                .map(|(name, content)| (name.as_bytes().to_vec(), content.to_vec()))
                .collect(),
            ..Self::default()
        }
    }

    fn directory(&self, path: &[u8]) -> Vec<u8> {
        [path, b"/"].concat()
    }
}

impl Environment for Files {
    fn open(&self, path: &[u8]) -> io::Result<Box<dyn Read + '_>> {
        match self.files.get(path) {
            Some(content) => Ok(Box::new(Cursor::new(content))),
            None => Err(ErrorKind::NotFound.into()),
        }
    }

    fn seekable(&self, path: &[u8]) -> bool {
        path != b"pipe"
    }

    fn is_dir(&self, path: &[u8]) -> io::Result<bool> {
        let end = path.iter().rposition(|&c| c != b'/').map_or(0, |at| at + 1);
        if self.files.contains_key(&self.directory(&path[..end])) {
            Ok(true)
        } else if self.files.contains_key(path) {
            Ok(false)
        } else {
            Err(ErrorKind::NotFound.into())
        }
    }

    fn read_dir(&self, path: &[u8]) -> io::Result<Vec<Vec<u8>>> {
        let prefix = self.directory(path);
        Ok(self
            .files
            .keys()
            .filter_map(|name| name.strip_prefix(&prefix[..]))
            .filter(|name| !name.is_empty())
            .rev()
            .map(<[u8]>::to_vec)
            .collect())
    }

    fn error_text(&self, _: &io::Error) -> String {
        "No such file or directory".to_string()
    }

    fn passphrase(&self, _: &[Vec<u8>], key_path: &[u8]) -> (u8, Vec<u8>) {
        self.ran.borrow_mut().push(key_path.to_vec());
        (0, self.phrase.clone())
    }

    fn system_ca_dir(&self) -> Vec<u8> {
        b"system".to_vec()
    }
}

fn join(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

/// Loads `path` as a server's certificate and gives its alerts as text.
fn server(store: &mut Store, files: &Files, path: &str) -> Result<Arc<CertificateData>, String> {
    let mut reports = Vec::new();
    let result = store.server_certificate(files, path.as_bytes(), &mut reports);
    let mut said: Vec<u8> = reports.into_iter().flat_map(|r| r.message).collect();
    result.map_err(|e| {
        said.extend(e);
        String::from_utf8_lossy(&said).into_owned()
    })
}

fn load(files: &[(&str, &[u8])], path: &str) -> Result<Arc<CertificateData>, String> {
    server(&mut Store::default(), &Files::new(files), path)
}

fn error(files: &[(&str, &[u8])], path: &str) -> String {
    load(files, path).expect_err("an error")
}

#[test]
fn certificate_with_key() {
    let whole = join(&[LEAF, LEAF_KEY, CA]);
    let data = load(&[("a", &whole)], "a").expect("loaded");
    assert_eq!(data.chain.len(), 1);
    assert!(data.key.can_sign());
    // The key may come first, or be in its own file.
    load(&[("a", &join(&[LEAF_KEY, LEAF]))], "a").expect("key first");
    load(&[("a", LEAF), ("a.key", LEAF_KEY)], "a").expect("own file");
    // The key is not printed.
    let printed = format!("{data:?}");
    assert!(!printed.contains("der"), "{printed}");
}

#[test]
fn a_pipe_cannot_be_read_twice() {
    let whole = join(&[LEAF, LEAF_KEY]);
    assert_eq!(
        error(&[("pipe", &whole)], "pipe"),
        "an error occurred while reading the file 'pipe'.\n"
    );
}

#[test]
fn every_kind_of_key() {
    for (certificate, key) in [
        (LEAF, LEAF_KEY),
        (RSA, RSA_KEY),
        (
            &include_bytes!("testdata/ed.crt")[..],
            &include_bytes!("testdata/ed.key")[..],
        ),
        (
            include_bytes!("testdata/p384.crt"),
            include_bytes!("testdata/p384.key"),
        ),
    ] {
        load(&[("a", &join(&[certificate, key]))], "a").expect("loaded");
    }
    for key in [RSA_KEY, include_bytes!("testdata/ed.key")] {
        assert_eq!(
            error(&[("a", &join(&[LEAF, key]))], "a"),
            "inconsistencies between private key and certificate loaded 'a'.\n"
        );
    }
}

#[test]
fn what_is_wrong_with_the_files() {
    let directory: &[(&str, &[u8])] = &[("d/", b"")];
    for (files, path, said) in [
        (
            &[][..],
            "a",
            "unable to stat SSL certificate from file 'a' : No such file or directory.\n",
        ),
        (
            directory,
            "d",
            "unable to stat SSL certificate from file 'd' : No such file or directory.\n",
        ),
        (
            &[("a", b"")],
            "a",
            "unable to load certificate from file 'a': no start line.\n",
        ),
        (
            &[("a", &LEAF[..200])],
            "a",
            "unable to load certificate from file 'a': bad end line.\n",
        ),
        (&[("a", LEAF)], "a", "No Private Key found in 'a.key'.\n"),
        (
            &[(
                "a",
                b"-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n",
            )],
            "a",
            "unable to load certificate from file 'a': (null).\nNo Private Key found in 'a.key'.\n",
        ),
        (
            &[("a", LEAF), ("a.key", b"junk")],
            "a",
            "unable to load private key from file 'a.key' \
             (error:1E08010C:DECODER routines::unsupported).\n \
             'a.key' is present but cannot be read or parsed'.\n",
        ),
        (
            &[("a", &join(&[LEAF, LEAF_KEY])), ("a.sctl", b"")],
            "a",
            " 'a.sctl.sctl' is present but cannot be read or parsed'.\n",
        ),
        (
            &[
                ("a", &join(&[LEAF, LEAF_KEY])),
                ("a.ocsp", b"x"),
                ("a.issuer", b"x"),
            ],
            "a",
            "'a.issuer' cannot be read or parsed'.\n",
        ),
        (
            &[
                ("a", &join(&[LEAF, LEAF_KEY])),
                ("a.ocsp", b"x"),
                ("a.issuer", RSA),
            ],
            "a",
            " 'a.issuer' is not an issuer'.\n",
        ),
        (
            &[(
                "a",
                &join(&[
                    include_bytes!("testdata/weak.crt"),
                    include_bytes!("testdata/weak.key"),
                ]),
            )],
            "a",
            "unable to load SSL certificate into SSL Context 'a': ee key too small.\n",
        ),
    ] {
        assert_eq!(error(files, path), said);
    }
}

#[test]
fn extra_files() {
    let pem = join(&[LEAF, LEAF_KEY]);
    let sctl = [0, 4, 0, 2, b'a', b'b'];
    let files = [
        ("a.crt", &pem[..]),
        ("a.sctl", &sctl),
        ("a.ocsp", b"der"),
        ("a.issuer", CA),
    ];
    let mut store = Store::default();
    store.options.extra_files_noext = true;
    let data = server(&mut store, &Files::new(&files), "a.crt").expect("loaded");
    assert_eq!(data.sctl.as_deref(), Some(&sctl[..]));
    assert_eq!(data.ocsp.response().as_deref(), Some(&b"der"[..]));
    assert!(data.ocsp_issuer.is_some());
    let mut store = Store::new(Options {
        extra_files: ExtraFiles::NONE,
        ..Options::default()
    });
    let files = [("a", LEAF), ("a.key", LEAF_KEY)];
    assert_eq!(
        server(&mut store, &Files::new(&files), "a").err(),
        Some("No Private Key found in 'a'.\n".to_string())
    );
}

#[test]
fn chain_from_the_issuers() {
    let mut store = Store::default();
    assert_eq!(store.add_issuer_chain(b"ca", CA), None);
    let twice = store.add_issuer_chain(b"again", CA).expect("a warning");
    assert_eq!(
        twice,
        b"duplicate issuers-chain again: ca already in store\n"
    );
    let pem = join(&[LEAF, LEAF_KEY]);
    let data = server(&mut store, &Files::new(&[("a", &pem)]), "a").expect("loaded");
    assert_eq!(data.chain.len(), 1);
}

#[test]
fn pass_phrases() {
    let encrypted = [
        &include_bytes!("testdata/rsa.encrypted.key")[..],
        include_bytes!("testdata/rsa.traditional.key"),
    ];
    let without = load(&[("a", &join(&[RSA, encrypted[0]]))], "a").err();
    assert_eq!(
        without.as_deref(),
        Some(
            "Trying to load a passphrase-protected private key without an \
             'ssl-passphrase-cmd' defined.\nNo Private Key found in 'a.key'.\n"
        )
    );
    let mut files = Files::new(&[]);
    files
        .files
        .insert(b"a".to_vec(), join(&[RSA, encrypted[0]]));
    files
        .files
        .insert(b"b".to_vec(), join(&[RSA, encrypted[1]]));
    files.phrase = b"secret".to_vec();
    let mut store = Store::default();
    store.options.passphrase_command = Some(vec![b"cmd".to_vec()]);
    server(&mut store, &files, "a").expect("PKCS#8");
    server(&mut store, &files, "b").expect("traditional");
    // The second key is opened by the cached phrase.
    assert_eq!(*files.ran.borrow(), [b"a".to_vec()]);
    // A wrong phrase ends in an error, not in a loop.
    let mut store = Store::default();
    store.options.passphrase_command = Some(vec![b"cmd".to_vec()]);
    files.phrase = b"wrong\n".to_vec();
    files.files.insert(b"c".to_vec(), RSA.to_vec());
    files.files.insert(b"c.key".to_vec(), encrypted[1].to_vec());
    assert_eq!(
        server(&mut store, &files, "c").err().as_deref(),
        Some(
            "unable to load private key from file 'c.key' \
             (error:04800065:PEM routines::bad decrypt).\n \
             'c.key' is present but cannot be read or parsed'.\n"
        )
    );
}

#[test]
fn ca_files() {
    let files = Files::new(&[
        ("ca", CA),
        ("both", &join(&[CA, CRL, CA])),
        ("key", RSA_KEY),
        ("d/", b""),
        ("d/b.pem", b"junk"),
        ("d/a.pem", b"junk"),
        ("d/c.crt", CA),
        ("d/d.txt", b"junk"),
        ("d/.e.pem", b"junk"),
        ("empty/", b""),
    ]);
    let mut store = Store::default();
    let mut load = |path: &str| {
        let mut reports = Vec::new();
        let kind = CaKind::Certificates;
        let loaded = store.load_ca_file(&files, path.as_bytes(), kind, &mut reports);
        let said: Vec<String> = reports
            .iter()
            .map(|r| String::from_utf8_lossy(&r.message).into_owned())
            .collect();
        let found = store
            .ca_file(path.as_bytes())
            .map(|f| (f.certificates.len(), f.revocation_lists.len()));
        (loaded, found, said.concat())
    };
    assert_eq!(load("ca"), (true, Some((1, 0)), String::new()));
    assert_eq!(load("both"), (true, Some((1, 1)), String::new()));
    let why = "Couldn't open the ca-file 'key' (no certificate or crl found).\n";
    assert_eq!(load("key"), (false, None, why.to_string()));
    let why = "Couldn't open the ca-file 'no' (No such file or directory).\n";
    assert_eq!(load("no"), (false, None, why.to_string()));
    let why = "ca-file: 'd' couldn't load 'd/a.pem' (no certificate or crl found)\n\
               ca-file: 'd' couldn't load 'd/b.pem' (no certificate or crl found)\n";
    assert_eq!(load("d"), (true, Some((1, 0)), why.to_string()));
    let why = "ca-file: 0 CA were loaded from 'empty'\n";
    assert_eq!(load("empty"), (true, Some((0, 0)), why.to_string()));
}

/// Files broken at random must be refused or loaded, never crash.
#[test]
fn damaged_files() {
    let seeds = [
        join(&[LEAF, LEAF_KEY, CA, CRL]),
        join(&[RSA, include_bytes!("testdata/rsa.traditional.key")]),
        join(&[RSA, include_bytes!("testdata/rsa.encrypted.key")]),
    ];
    // Also the DER itself, without the base64 that hides most damage.
    let objects: Vec<Vec<u8>> = seeds
        .iter()
        .flat_map(|seed| {
            let mut reader = crate::pem::Reader::new(seed);
            std::iter::from_fn(move || reader.next_block().ok().map(|b| b.data))
        })
        .collect();
    let mut state = 0x2545_f491_4f6c_dd1du64;
    let mut random = |below: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state % below.max(1) as u64) as usize
    };
    let mut damage = |mut data: Vec<u8>| {
        for _ in 0..1 + random(6) {
            if data.is_empty() {
                break;
            }
            let at = random(data.len());
            match random(5) {
                0 => data[at] ^= 1 << random(8),
                1 => data[at] = [0, 0x30, 0x80, 0x84, 0xff, b'-', b'\n'][random(7)],
                2 => data.truncate(at),
                3 => {
                    data.remove(at);
                }
                _ => {
                    let end = at + random(data.len() - at);
                    let part = data[at..end].to_vec();
                    data.splice(at..at, part);
                }
            }
        }
        data
    };
    for round in 0..600 {
        let content = damage(seeds[round % seeds.len()].clone());
        let files = Files::new(&[("a", &content)]);
        let mut store = Store::default();
        let _ = server(&mut store, &files, "a");
        store.load_ca_file(&files, b"a", CaKind::Certificates, &mut Vec::new());
        store.add_issuer_chain(b"a", &content);

        let der = damage(objects[round % objects.len()].clone());
        let _ = crate::x509::Certificate::parse_with_trust(&der);
        let _ = crate::x509::check_crl(&der);
        let mut pem = b"-----BEGIN PRIVATE KEY-----\n".to_vec();
        for line in der.chunks(3).collect::<Vec<_>>().chunks(16) {
            pem.extend(crate::store::cafile::content_of(&line.concat()));
        }
        pem.extend_from_slice(b"-----END PRIVATE KEY-----\n");
        let files = Files::new(&[("a", LEAF), ("a.key", &pem)]);
        let _ = server(&mut Store::default(), &files, "a");
    }
}

/// Takes `alpn <list>` and `no-ca-names`, and refuses `verify maybe`.
struct Bind;

impl BindOptions for Bind {
    type Settings = Vec<Vec<u8>>;

    fn keyword(
        &mut self,
        _: &mut Store,
        _: &mut Vec<Report>,
        args: &[&[u8]],
        at: usize,
        settings: &mut Self::Settings,
    ) -> Option<Keyword> {
        let skip = match args[at] {
            b"alpn" => 1,
            b"no-ca-names" => 0,
            b"verify" => {
                return Some(Keyword {
                    skip: 1,
                    message: Some(b"bad verify".to_vec()),
                    fatal: true,
                });
            }
            _ => return None,
        };
        settings.extend(args[at..=at + skip].iter().map(|a| a.to_vec()));
        Some(Keyword {
            skip,
            message: None,
            fatal: false,
        })
    }
}

fn list_files(list: &[u8]) -> Files {
    let pem = join(&[LEAF, LEAF_KEY]);
    let rsa = join(&[RSA, RSA_KEY]);
    Files::new(&[
        ("list", list),
        ("a", &pem),
        ("base/a", &pem),
        ("b", RSA),
        ("b.key", RSA_KEY),
        ("bundle.rsa", &rsa),
        ("bundle.ecdsa", &pem),
        ("dir/", b""),
        ("dir/two", &rsa),
        ("dir/one", &pem),
        ("dir/one.key", b"junk"),
        ("dir/.hidden.pem", b"junk"),
    ])
}

type List = Vec<Entry<Vec<Vec<u8>>>>;

fn crt_list(list: &[u8]) -> Result<List, String> {
    Store::default()
        .crt_list(&list_files(list), b"list", None, &mut Bind, &mut Vec::new())
        .map(|(entries, _, _)| entries)
        .map_err(|e| String::from_utf8_lossy(&e).into_owned())
}

#[test]
fn crt_list_lines() {
    let list = b"# a comment\n\na\nb [alpn h2 no-ca-names] *.example.com !no.example.com\n\
                 bundle[alpn h2]x.test\n";
    let entries = crt_list(list).expect("a list");
    let shown: Vec<(u32, &[u8], usize)> = entries
        .iter()
        .map(|e| (e.line, &e.path[..], e.filters.len()))
        .collect();
    let expected: [(u32, &[u8], usize); 4] = [
        (3, b"a", 0),
        (4, b"b", 2),
        (5, b"bundle.ecdsa", 1),
        (8, b"bundle.rsa", 1),
    ];
    assert_eq!(shown, expected);
    let settings = entries[1].settings.as_deref().expect("options");
    assert_eq!(settings.len(), 3);
    assert_eq!(entries[1].filters[1], b"!no.example.com");
    assert!(entries[0].settings.is_none());
}

#[test]
fn crt_list_errors() {
    for (list, said) in [
        (
            &b"a [alpn h2] x\na ] x\n"[..],
            "parsing [list:2]: missing '['",
        ),
        (b"[a]\n", "parsing [list:1]: file must start with a cert"),
        (b"a [[\n", "parsing [list:1]: too many '['"),
        (
            b"a [bogus]\n",
            "parsing [list:1]: unknown ssl keyword bogus",
        ),
        (b"a [verify maybe]\n", "bad verify"),
        (
            b"a [alpn]\n",
            "parsing [list:1]: ssl args out of '[]' for alpn",
        ),
        (
            b"none\n",
            "unable to stat SSL certificate from file 'none' : No such file or directory.\n",
        ),
        (
            b"a\nx\0y\nz\n",
            "unable to stat SSL certificate from file 'x' : No such file or directory.\n",
        ),
        (
            b"a",
            "parsing [list:1]: Missing LF on last line, file might have been truncated at position 2.\n",
        ),
        (
            b"a\0\na\n",
            "parsing [list:1]: Stray NUL character at position 2.\n",
        ),
        (
            b"a\na [key b.key]\n",
            "'a' in crt-list 'list' line 2, is already defined with incompatible parameters:\n \
             Can't use the certificate previously defined without any keyword with these keywords:\n\
             - different parameter 'key' : previously '(null)' vs 'b.key'\n",
        ),
        (
            b"bundle [jwt on]\n",
            "Can't load 'bundle'. Using crt-store keyword is not compatible with multi certificates bundle.\nCan't load 'bundle'. Using crt-store keyword is not compatible with multi certificates bundle.\n",
        ),
        (b"b [key none]\n", " 'none' cannot be read or parsed."),
    ] {
        let found = crt_list(list).err();
        assert_eq!(found.as_deref(), Some(said), "{}", list.escape_ascii());
    }
}

#[test]
fn crt_base_and_named_files() {
    let files = list_files(b"a [key b.key]\n");
    let mut store = Store::default();
    let mut reports = Vec::new();
    // The key of another certificate is accepted here, as OpenSSL takes it.
    let found = store.crt_list(&files, b"list", None, &mut Bind, &mut reports);
    assert_eq!(found.map(|f| f.0.len()).ok(), Some(1));
    let base = store.crt_list(
        &list_files(b"a\n"),
        b"list",
        Some(b"base"),
        &mut Bind,
        &mut reports,
    );
    assert_eq!(
        base.map(|f| f.0[0].path.clone()).ok(),
        Some(b"base/a".to_vec())
    );
    let again = store.bind_certificates::<()>(&files, b"a", &mut reports, &mut |_, _, _| Ok(()));
    let Ok(Named::Incompatible(said)) = again else {
        panic!("a clash");
    };
    assert!(
        said.starts_with(b"Can't load 'a', is already defined with incompatible parameters:\n ")
    );
}

#[test]
fn crt_store_load_names_and_bases() {
    let files = list_files(b"");
    let mut store = Store::default();
    let line = CertificateOptions {
        certificate: Some(b"a".to_vec()),
        ..CertificateOptions::default()
    };
    let mut load = |name: &[u8], line: &CertificateOptions, base: Option<&[u8]>| {
        let bases = Bases {
            crt: base,
            key: None,
        };
        let (mut notices, mut reports) = (Vec::new(), Vec::new());
        store.crt_store_load(&files, name, line, bases, &mut notices, &mut reports)
    };
    assert_eq!(load(b"@s/a", &line, None), Ok(true));
    assert_eq!(load(b"@s/a", &line, None), Ok(false));
    let why = load(b"@s/b", &line, Some(b"nowhere")).expect_err("no file");
    assert!(why.ends_with(b" 'a' cannot be read or parsed."));
    // `generate-dummy` reads no file.
    let dummy = CertificateOptions {
        generate_dummy: true,
        key_type: Some(b"ECDSA".to_vec()),
        ..line.clone()
    };
    assert_eq!(load(b"@s/c", &dummy, Some(b"nowhere")), Ok(true));
    assert_eq!(store.jwt_key(b"@s/c"), JwtKey::Unavailable);
    assert_eq!(store.jwt_key(b"@s/d"), JwtKey::Unknown);
}

#[test]
fn directories_and_bundles() {
    let files = list_files(b"");
    let load = |path: &str| {
        let mut found = Vec::new();
        let named = Store::default().bind_certificates::<()>(
            &files,
            path.as_bytes(),
            &mut Vec::new(),
            &mut |_, entry, _| {
                found.push(entry.path);
                Ok(())
            },
        );
        named.map(|named| (named, found))
    };
    assert_eq!(load("dir").ok(), Some((Named::Directory, Vec::new())));
    let listed = Store::default().directory::<()>(&files, b"dir", &mut Vec::new());
    let paths: Vec<_> = listed
        .expect("a directory")
        .into_iter()
        .map(|e| e.path)
        .collect();
    assert_eq!(paths, [b"dir/one".to_vec(), b"dir/two".to_vec()]);
    assert_eq!(
        load("bundle").ok(),
        Some((
            Named::Certificates,
            vec![b"bundle.ecdsa".to_vec(), b"bundle.rsa".to_vec()]
        ))
    );
    assert_eq!(
        load("nothing").err().as_deref(),
        Some(
            &b"unable to stat SSL certificate from file 'nothing' : No such file or directory.\n"[..]
        )
    );
}

#[test]
fn names_of_a_certificate() {
    let data = load(&[("a", &join(&[LEAF, LEAF_KEY]))], "a").expect("loaded");
    let names = certificate_names(&data.certificate);
    let expected: [&[u8]; 3] = [b"www.example.com", b"*.Example.ORG", b"www.example.com"];
    assert_eq!(names, expected);

    let mut sni = SniNames::default();
    assert!(sni.add(&1, &data.certificate, &[], true, b"a").is_empty());
    // The repeated common name is entered once.
    assert_eq!(sni.exact(b"www.example.com").len(), 1);
    assert_eq!(sni.wildcard(b".example.org")[0].target, 1);
    assert_eq!(sni.wildcard(b"")[0].target, 1);

    let filters = [
        b"!a.test".to_vec(),
        b"!*.b.test".to_vec(),
        b"B.test".to_vec(),
    ];
    let warnings = sni.add(&2, &data.certificate, &filters, false, b"a");
    let said: Vec<_> = warnings
        .iter()
        .map(|w| String::from_utf8_lossy(w))
        .collect();
    assert_eq!(
        said,
        [
            "crt-list: Unsupported exclusion (!) on a wildcard filter \"!*.b.test\"",
            "crt-list: negative filters on crt-list line \"a\" without a positive wildcard \
             filter won't do anything!",
        ]
    );
    assert!(sni.exact(b"a.test")[0].negated);
    assert_eq!(sni.exact(b"b.test")[0].order, 0);
}

#[test]
fn damaged_lists() {
    let seed = b"a [alpn h2 jwt on key b.key] *.a.test !b.test\nbundle\n";
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut random = |below: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state % below as u64) as usize
    };
    for _ in 0..400 {
        let mut list = seed.to_vec();
        for _ in 0..1 + random(5) {
            let at = random(list.len());
            match random(3) {
                0 => list[at] = b" []!*#\n\0\r\x80ab"[random(12)],
                1 => list.insert(at, b" []\n"[random(4)]),
                _ => list.truncate(at + 1),
            }
        }
        let _ = crt_list(&list);
    }
}

#[test]
fn payloads_change_the_part_they_name() {
    let files = list_files(b"");
    let mut store = Store::default();
    let mut parts = Parts::default();
    let payload = |store: &mut Store, kind, content: &[u8], parts: &mut Parts| {
        store
            .load_payload(&files, b"x", kind, content, parts, &mut Vec::new())
            .map_err(|e| String::from_utf8_lossy(&e).into_owned())
    };
    payload(&mut store, PayloadKind::Pem, LEAF, &mut parts).expect("a certificate");
    assert!(parts.certificate.is_some() && parts.key.is_none());
    assert!(!parts.inconsistent() && parts.complete().is_none());
    payload(&mut store, PayloadKind::Key, RSA_KEY, &mut parts).expect("a key");
    assert!(parts.inconsistent());
    payload(&mut store, PayloadKind::Key, LEAF_KEY, &mut parts).expect("a key");
    assert!(!parts.inconsistent() && parts.complete().is_some());
    // A new certificate comes without the key before.
    payload(&mut store, PayloadKind::Pem, RSA, &mut parts).expect("a certificate");
    assert!(parts.key.is_none());
    let refused = payload(&mut store, PayloadKind::Pem, b"junk", &mut parts);
    assert_eq!(
        refused,
        Err("unable to load certificate from file 'x': no start line.\n".to_string())
    );
    assert!(payload(&mut store, PayloadKind::Sctl, b"\0", &mut parts).is_err());
}

#[test]
fn ca_payloads_keep_the_order_of_their_objects() {
    let mut file = CaFile::new(CaKind::Certificates);
    assert!(file.add_payload(CRL));
    assert!(file.add_payload(CA));
    assert!(file.add_payload(CA));
    assert_eq!(
        file.objects,
        [CaObject::RevocationList(0), CaObject::Certificate(0)]
    );
    assert!(!file.add_payload(b"junk"));
    assert!(CaFile::new(CaKind::Certificates).add_payload(LEAF_KEY));
}

#[test]
fn a_certificate_comes_before_the_list_of_its_entry() {
    let mut file = CaFile::new(CaKind::Certificates);
    assert!(file.add_payload(&[CRL, CA].concat()));
    assert_eq!(
        file.objects,
        [CaObject::Certificate(0), CaObject::RevocationList(0)]
    );
}

#[test]
fn keys_are_written_as_pkcs8() {
    let mut phrases = Vec::new();
    for key in [LEAF_KEY, RSA_KEY, include_bytes!("testdata/ed.key")] {
        let read = key::read(key, &mut NoPhrases(&mut phrases)).expect("a key");
        let written = read.pem().expect("PEM");
        assert!(written.starts_with(b"-----BEGIN PRIVATE KEY-----\n"));
        let again = key::read(&written, &mut NoPhrases(&mut phrases)).expect("a key");
        assert_eq!(again.pem(), Some(written));
    }
}

struct NoPhrases<'a>(&'a mut Vec<usize>);

impl key::PassPhrases for NoPhrases<'_> {
    fn next(&mut self, attempt: usize) -> Option<Vec<u8>> {
        self.0.push(attempt);
        None
    }
}

#[test]
fn headers_and_key_blocks() {
    // The decoders of OpenSSL ignore a header of ten bytes, and the code that
    // reads the first key block runs when a longer one stops them.
    for header in ["X: yyy", "X: yyyyyyyyyyyyyy"] {
        let block = format!(
            "-----BEGIN CERTIFICATE-----\n{header}\n\naGVsbG8=\n-----END CERTIFICATE-----\n"
        );
        let file = join(&[block.as_bytes(), LEAF_KEY]);
        assert!(
            key::read(&file, &mut NoPhrases(&mut Vec::new())).is_ok(),
            "{header}"
        );
    }
    let broken = b"-----BEGIN CERTIFICATE-----\nX: yyyyyyyyyyyyyy\n\naGVsbG8=\n\
                   -----END CERTIFICATE-----\n";
    let none = key::read(broken, &mut NoPhrases(&mut Vec::new())).map(drop);
    assert_eq!(none, Err(key::KeyError::NotProcType));
}

#[test]
fn ciphers_that_dek_info_names() {
    let header = |name: &str| format!("Proc-Type: 4,ENCRYPTED\nDEK-Info: {name}\n").into_bytes();
    let said = |name: &str| crate::pem::cipher_info(&header(name)).map(drop);
    let iv = "00112233445566778899aabbccddeeff";
    assert_eq!(said(&format!("aes-128-cbc,{iv}")), Ok(()));
    assert_eq!(
        said(&format!("AES-128-CB,{iv}")),
        Err("unsupported encryption")
    );
    assert_eq!(said("des-ede3-ecb,00"), Err("unexpected dek iv"));
}

/// The parameters of an elliptic curve key which OpenSSL has no curve for.
#[test]
fn a_curve_that_is_none() {
    use key::KeyError;
    let value = |tag: u8, content: &[u8]| [&[tag, content.len() as u8], content].concat();
    let version = value(0x02, &[1]);
    let scalar = value(0x04, &[1; 32]);
    let p256 = value(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]);
    let read = |parameters: &[u8], pkcs8: bool| {
        let (name, der) = if pkcs8 {
            let inner = value(0x30, &[&version[..], &scalar].concat());
            let oid = value(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]);
            let algorithm = value(0x30, &[&oid[..], parameters].concat());
            let zero = value(0x02, &[0]);
            let fields = [zero, algorithm, value(0x04, &inner)].concat();
            (&b"PRIVATE KEY"[..], value(0x30, &fields))
        } else {
            let curve = if parameters.is_empty() {
                Vec::new()
            } else {
                value(0xa0, parameters)
            };
            let fields = [&version[..], &scalar, &curve].concat();
            (&b"EC PRIVATE KEY"[..], value(0x30, &fields))
        };
        key::read(&pem(name, &der), &mut NoPhrases(&mut Vec::new())).map(|_| ())
    };
    let (null, sequence) = (value(0x05, &[]), value(0x30, &[]));
    let unknown = value(0x06, &[0x2a, 0x03]);
    let constructed = [&[0x22][..], &p256[1..]].concat();
    for (parameters, sec1, pkcs8) in [
        (&p256, None, None),
        (&null, Some(KeyError::Malformed), Some(KeyError::Point)),
        (&sequence, Some(KeyError::Malformed), Some(KeyError::Point)),
        (
            &Vec::new(),
            Some(KeyError::Malformed),
            Some(KeyError::Point),
        ),
        (
            &unknown,
            Some(KeyError::Malformed),
            Some(KeyError::UnknownGroup),
        ),
        (
            &constructed,
            Some(KeyError::Malformed),
            Some(KeyError::Malformed),
        ),
    ] {
        assert_eq!(read(parameters, false).err(), sec1, "{parameters:?}");
        assert_eq!(read(parameters, true).err(), pkcs8, "{parameters:?}");
    }
}

/// What a PKCS#8 key wraps is complained of by the kind of key.
#[test]
fn a_broken_key_inside_pkcs8() {
    use key::KeyError;
    let value = |tag: u8, content: &[u8]| [&[tag, content.len() as u8], content].concat();
    for (algorithm, inner, said) in [
        (
            &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01][..],
            2,
            KeyError::RsaKey,
        ),
        (&[0x2b, 0x65, 0x70], 31, KeyError::EdKey),
        (&[0x2b, 0x65, 0x71], 32, KeyError::EdKey),
    ] {
        let identifier = value(0x30, &value(0x06, algorithm));
        let inner = value(0x04, &value(0x04, &vec![1; inner]));
        let fields = [value(0x02, &[0]), identifier, inner].concat();
        let pem = pem(b"PRIVATE KEY", &value(0x30, &fields));
        let read = key::read(&pem, &mut NoPhrases(&mut Vec::new()));
        assert_eq!(read.map(|_| ()).err(), Some(said));
    }
}

#[test]
fn what_the_outside_of_a_key_is_complained_of() {
    use key::KeyError;
    for (name, der, said) in [
        // A version there is none of, and an algorithm nobody knows.
        (
            &b"PRIVATE KEY"[..],
            &[0x30, 10, 2, 1, 2, 0x30, 3, 6, 1, 1, 4, 0][..],
            KeyError::Version,
        ),
        (
            b"PRIVATE KEY",
            &[0x30, 10, 2, 1, 0, 0x30, 3, 6, 1, 1, 4, 0],
            KeyError::UnknownAlgorithm,
        ),
        // No end marker, and one that closes nothing.
        (b"RSA PRIVATE KEY", &[0x30, 0x80], KeyError::MissingEoc),
        (
            b"EC PRIVATE KEY",
            &[0x30, 0x80, 2, 1, 0],
            KeyError::MissingEoc,
        ),
        (b"PRIVATE KEY", &[0x30, 0x80, 0, 0], KeyError::MissingField),
    ] {
        let read = key::read(&pem(name, der), &mut NoPhrases(&mut Vec::new()));
        assert_eq!(read.map(|_| ()).err(), Some(said));
    }
}

/// A block that its pass phrase opens to something else than a key is passed
/// over, one that no pass phrase opens ends the reading.
#[test]
fn a_block_after_one_that_opens_to_no_key() {
    struct Phrase(&'static [u8]);
    impl key::PassPhrases for Phrase {
        fn next(&mut self, attempt: usize) -> Option<Vec<u8>> {
            (attempt == 0).then(|| self.0.to_vec())
        }
    }
    let file = b"-----BEGIN ENCRYPTED PRIVATE KEY-----
MIGbMFcGCSqGSIb3DQEFDTBKMCkGCSqGSIb3DQEFDDAcBAgP1tPC0yxvowICCAAw
DAYIKoZIhvcNAgkFADAdBglghkgBZQMEASoEEKH/4Utgwz8fco8ckMBHwsMEQMbQ
3oJLmQBiu5bCoGa6+0JfMqMYAEOUKQ7Hn1x2sWlvVuYl8nFDUkSpegYZQL2rgcvf
XceBOgGn+dTm8Pwbw5E=
-----END ENCRYPTED PRIVATE KEY-----
-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEIM+JNoyvyEw/57uTY/C24gRdKRoksgk0OJ0l0zo+HGZw
-----END PRIVATE KEY-----
";
    assert!(key::read(file, &mut Phrase(b"secret")).is_ok());
    assert!(key::read(file, &mut Phrase(b"wrong")).is_err());
}

/// The public point of a private key is one as OpenSSL decodes it.
#[test]
fn the_point_written_in_a_private_key() {
    use key::KeyError;
    // `ECPrivateKey` on prime256v1 with what is given as its public key.
    let file = |point: &[u8]| {
        let bits = [&[0x03, point.len() as u8 + 1, 0], point].concat();
        let public = [&[0xa1, bits.len() as u8][..], &bits].concat();
        let curve = [0xa0, 10, 6, 8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7];
        let fields = [&[2, 1, 1, 4, 1, 1][..], &curve, &public].concat();
        let der = [&[0x30, fields.len() as u8][..], &fields].concat();
        pem(b"EC PRIVATE KEY", &der)
    };
    let read = |point: &[u8]| {
        let file = file(point);
        key::read(&file, &mut NoPhrases(&mut Vec::new()))
            .map(|_| ())
            .err()
    };
    assert_eq!(read(&[0]), None);
    for bad in [&[][..], &[0, 0], &[5; 65], &[2; 34]] {
        assert_eq!(read(bad), Some(KeyError::Point), "{bad:?}");
    }
}
