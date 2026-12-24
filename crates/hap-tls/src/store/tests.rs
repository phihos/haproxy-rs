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

    fn is_dir(&self, path: &[u8]) -> io::Result<bool> {
        if self.files.contains_key(path) {
            Ok(false)
        } else if self.files.contains_key(&self.directory(path)) {
            Ok(true)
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
    assert_eq!(data.ocsp_response.as_deref(), Some(&b"der"[..]));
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
