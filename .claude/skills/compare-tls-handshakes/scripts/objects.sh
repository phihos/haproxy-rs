#!/bin/sh
# Writes crates/hap-tls/src/x509/objects.rs from the reference's OpenSSL library.
# objects.sh <openssl install dir> <output file>
set -e
dir=$(mktemp -d)
cat > "$dir/gen.c" <<'C'
#include <stdio.h>
#include <string.h>
#include <openssl/objects.h>
#include <openssl/ssl.h>
int main(int argc, char **argv) {
	if (!strcmp(argv[1], "obj")) {
		for (int nid = 1; nid < 2000; nid++) {
			ASN1_OBJECT *o = OBJ_nid2obj(nid);
			if (!o || !OBJ_length(o))
				continue;
			const unsigned char *d = OBJ_get0_data(o);
			for (size_t i = 0; i < OBJ_length(o); i++)
				printf("%02x", d[i]);
			printf("\t%s\t%s\n", OBJ_nid2sn(nid), OBJ_nid2ln(nid));
		}
	} else {
		SSL *s = SSL_new(SSL_CTX_new(TLS_method()));
		for (int id = 0; id < 65536; id++) {
			unsigned char b[2] = { id >> 8, id & 255 };
			const SSL_CIPHER *c = SSL_CIPHER_find(s, b);
			if (c)
				printf("%04x\t%s\n", id, SSL_CIPHER_get_name(c));
		}
	}
	return 0;
}
C
cc -O1 "$dir/gen.c" -I"$1/include" "$1/lib/libssl.a" "$1/lib/libcrypto.a" -lpthread -ldl -o "$dir/gen"
"$dir/gen" obj 2>/dev/null > "$dir/obj.tsv"
"$dir/gen" cipher 2>/dev/null > "$dir/ciphers.tsv"
python3 -I - "$dir" "$2" <<'PY'
import sys
where, out_path = sys.argv[1:]
def lit(s): return '"' + s.replace('\\', '\\\\').replace('"', '\\"') + '"'
rows = sorted((l.rstrip('\n').split('\t') for l in open(where + '/obj.tsv')), key=lambda r: bytes.fromhex(r[0]))
out = ['//! The objects OpenSSL 3.5 knows, `OBJ_obj2nid()`: the content of the OBJECT',
       '//! IDENTIFIER, the short and the long name. Sorted by the former. Generated from',
       '//! its library by `.claude/skills/compare-tls-handshakes/scripts/objects.sh`.', '',
       '#[rustfmt::skip]', 'pub(super) const OBJECTS: &[(&[u8], &str, &str)] = &[']
for h, sn, ln in rows:
    der = ''.join('\\x' + h[i:i + 2] for i in range(0, len(h), 2))
    out.append('    (b"%s", %s, %s),' % (der, lit(sn), lit(ln)))
out += ['];', '', '/// `SSL_CIPHER_find()`: the suites by number.', '#[rustfmt::skip]',
        'pub(super) const CIPHERS: &[(u16, &str)] = &[']
for l in open(where + '/ciphers.tsv'):
    number, name = l.rstrip('\n').split('\t')
    out.append('    (0x%s, %s),' % (number, lit(name)))
out.append('];')
open(out_path, 'w').write('\n'.join(out) + '\n')
PY
rm -rf "$dir"
