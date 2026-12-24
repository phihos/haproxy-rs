#!/usr/bin/env python3
"""Builds the two sides of the list comparison in a work directory.

usage: oracle.py <repository> <reference dir> <work dir>

`<work>/openssl` asks the reference's OpenSSL, `<work>/dump` prints its tables
(the input of gen_tables.py), `<work>/rust/target/release/lists` asks hap-tls.
"""
import glob, os, subprocess, sys

PRELUDE = r'''
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include "ssl_local.h"
'''

# One case per line: the kind of list and the list in hex.
ORACLE = PRELUDE + r'''
static int hex(int c){return c<='9'?c-'0':c-'a'+10;}
int main(void){
  static char line[1<<20], list[1<<19];
  while (fgets(line, sizeof line, stdin)) {
    char kind=line[0]; size_t n=0;
    for (char *p=line+2; p[0] && p[0]!='\n' && p[1]; p+=2) list[n++]=hex(p[0])*16+hex(p[1]);
    list[n]=0;
    SSL_CTX *c=SSL_CTX_new(TLS_server_method());
    int ok=0;
    if (kind=='c') ok=SSL_CTX_set_cipher_list(c,list);
    if (kind=='s') ok=SSL_CTX_set_ciphersuites(c,list);
    if (kind=='g') ok=SSL_CTX_set1_groups_list(c,list);
    if (kind=='a') ok=SSL_CTX_set1_sigalgs_list(c,list);
    printf(ok?"ok":"err");
    if (ok && kind=='c') { STACK_OF(SSL_CIPHER)*k=SSL_CTX_get_ciphers(c);
      for (int i=0;i<sk_SSL_CIPHER_num(k);i++) { const SSL_CIPHER*s=sk_SSL_CIPHER_value(k,i);
        if (s->min_tls<TLS1_3_VERSION) printf(" %04x",s->id&0xffff); } }
    if (ok && kind=='s') for (int i=0;i<sk_SSL_CIPHER_num(c->tls13_ciphersuites);i++)
        printf(" %04x",sk_SSL_CIPHER_value(c->tls13_ciphersuites,i)->id&0xffff);
    if (ok && kind=='g') {
      printf(" g"); for (size_t i=0;i<c->ext.supportedgroups_len;i++) printf(" %04x",c->ext.supportedgroups[i]);
      printf(" t"); for (size_t i=0;i<c->ext.tuples_len;i++) printf(" %zu",c->ext.tuples[i]);
      printf(" k"); for (size_t i=0;i<c->ext.keyshares_len;i++) printf(" %04x",c->ext.keyshares[i]); }
    if (ok && kind=='a') for (size_t i=0;i<c->cert->conf_sigalgslen;i++) printf(" %04x",c->cert->conf_sigalgs[i]);
    printf("\n"); fflush(stdout);
    SSL_CTX_free(c); ERR_clear_error();
  }
  return 0;
}
'''

DUMP = PRELUDE + r'''
int main(void){
  SSL_CTX *c=SSL_CTX_new(TLS_server_method()); size_t i;
  for(i=0;i<c->group_list_len;i++) printf("group %04x %s %s\n",c->group_list[i].group_id,c->group_list[i].tlsname,c->group_list[i].realname);
  for(i=0;i<c->sigalg_lookup_cache_len;i++){const SIGALG_LOOKUP*s=&c->sigalg_lookup_cache[i];
    printf("sigalg %04x %s %s hash=%s sig=%s avail=%d\n",s->sigalg,s->name,s->name12?s->name12:"-",s->hash?OBJ_nid2sn(s->hash):"-",s->sig?OBJ_nid2sn(s->sig):"-",s->available);}
  for(i=0;i<c->method->num_ciphers();i++){const SSL_CIPHER*s=c->method->get_cipher(i); if(!s||!s->valid)continue;
    printf("cipher %08x %s %s mkey=%x auth=%x enc=%x mac=%x min=%x str=%x bits=%d disabled=%d\n",s->id,s->name,s->stdname,s->algorithm_mkey,s->algorithm_auth,s->algorithm_enc,s->algorithm_mac,s->min_tls,s->algo_strength,s->strength_bits,
     !!((s->algorithm_mkey&c->disabled_mkey_mask)||(s->algorithm_auth&c->disabled_auth_mask)||(s->algorithm_enc&c->disabled_enc_mask)||(s->algorithm_mac&c->disabled_mac_mask)));}
}
'''

LISTS = r'''
use hap_tls::algorithms as a;
use std::fmt::Write as _;
use std::io::{BufRead, Write};

fn main() {
    let out = std::io::stdout();
    let mut out = out.lock();
    for line in std::io::stdin().lock().lines() {
        let line = line.unwrap();
        let (kind, hex) = line.split_at(2);
        let list: Vec<u8> = (0..hex.len() / 2)
            .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
            .collect();
        let numbers = |v: Vec<u16>| {
            v.iter().fold(String::new(), |mut s, n| {
                let _ = write!(s, " {n:04x}");
                s
            })
        };
        let selected = match kind {
            "c " => a::ciphers(&list).map(|v| numbers(v.iter().map(|c| c.id).collect())),
            "s " => a::ciphersuites(&list).map(numbers),
            "g " => a::groups(&list).map(|g| {
                let tuples: String = g.tuples.iter().map(|n| format!(" {n}")).collect();
                format!(" g{} t{tuples} k{}", numbers(g.ids), numbers(g.key_shares))
            }),
            _ => a::sigalgs(&list).map(numbers),
        };
        match selected {
            Some(s) => writeln!(out, "ok{s}").unwrap(),
            None => writeln!(out, "err").unwrap(),
        }
        out.flush().unwrap();
    }
}
'''

repo, ref, work = (os.path.abspath(p) for p in sys.argv[1:4])
upstream = os.path.dirname(os.path.realpath(ref))
source = sorted(glob.glob(upstream + '/openssl-*-src'))[-1]
built = source[:-len('-src')]
os.makedirs(work + '/rust/src', exist_ok=True)
for name, code in (('openssl', ORACLE), ('dump', DUMP)):
    path = f'{work}/{name}.c'
    open(path, 'w').write(code)
    subprocess.run(['gcc', '-O1', '-o', f'{work}/{name}', path, f'-I{built}/include', f'-I{source}',
                    f'-I{source}/include', f'-I{source}/ssl', f'{built}/lib/libssl.a',
                    f'{built}/lib/libcrypto.a', '-ldl', '-lpthread'], check=True)
open(work + '/rust/Cargo.toml', 'w').write(
    '[package]\nname = "lists"\nversion = "0.0.0"\nedition = "2024"\n'
    f'[dependencies]\nhap-tls = {{ path = "{repo}/crates/hap-tls" }}\n[workspace]\n')
open(work + '/rust/src/main.rs', 'w').write(LISTS)
subprocess.run(['cargo', 'build', '--release', '--offline', '-q', '-j2'], cwd=work + '/rust', check=True)
