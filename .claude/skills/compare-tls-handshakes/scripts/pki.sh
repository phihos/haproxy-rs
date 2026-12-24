#!/bin/sh
# Makes the certificates the handshake comparisons use, in the directory given.
set -e
cd "$1"
q() { openssl "$@" >/dev/null 2>&1; }
ext() { printf '%s\n' "$@" > ext.cnf; }

ca() { # name cn issuer days [extension]
    if [ -z "$3" ]; then
        q req -x509 -newkey rsa:2048 -nodes -keyout $1.key -out $1.crt -days $4 -subj /CN=$2 \
            -addext basicConstraints=critical,CA:TRUE ${5:+-addext "$5"}
    else
        q req -newkey rsa:2048 -nodes -keyout $1.key -out $1.csr -subj /CN=$2
        ext basicConstraints=critical,CA:TRUE ${5:+"$5"}
        q x509 -req -in $1.csr -CA $3.crt -CAkey $3.key -CAcreateserial -out $1.crt -days $4 -extfile ext.cnf
    fi
}
leaf() { # name key-type cn issuer extension...
    name=$1; type=$2; cn=$3; issuer=$4; shift 4
    case $type in
        ec) q ecparam -name prime256v1 -genkey -noout -out $name.key ;;
        ec384) q ecparam -name secp384r1 -genkey -noout -out $name.key ;;
        ed) q genpkey -algorithm ed25519 -out $name.key ;;
        small) q genrsa -out $name.key 1024 ;;
        *) q genrsa -out $name.key 2048 ;;
    esac
    q req -new -key $name.key -out $name.csr -subj /CN=$cn
    ext "$@"
    q x509 -req -in $name.csr -CA $issuer.crt -CAkey $issuer.key -CAcreateserial -out $name.crt -days 30 -extfile ext.cnf
    cat $name.crt $name.key > $name.pem
}

ca root Root "" 3650
ca inter Inter root 1000
ca other Other "" 3650
for n in default:rsa:default.example www:rsa:www.example.com wild:rsa:star.example.com \
         ecwww:ec:www.example.com p384:ec384:p384.example.com ed:ed:ed.example.com; do
    IFS=: read -r name type cn <<EOT
$n
EOT
    case $name in wild) san='DNS:*.example.com' ;; *) san="DNS:$cn" ;; esac
    leaf $name $type $cn root "subjectAltName=$san"
done
cat www.crt www.key > www.pem
cat root.crt > ca.crt
cat root.crt inter.crt > ca-inter.crt
leaf client rsa client root extendedKeyUsage=clientAuth
leaf clientec ec clientec root extendedKeyUsage=clientAuth
leaf client384 ec384 client384 root extendedKeyUsage=clientAuth
leaf clienti rsa clienti inter extendedKeyUsage=clientAuth
cat clienti.crt inter.crt > clienti.chain
leaf clientserver rsa serveronly root extendedKeyUsage=serverAuth
leaf clientother rsa stranger other extendedKeyUsage=clientAuth
leaf clientrev rsa revoked root extendedKeyUsage=clientAuth
leaf clientsmall small small root extendedKeyUsage=clientAuth
q req -x509 -newkey rsa:2048 -nodes -keyout self.key -out self.crt -days 30 -subj /CN=self

# Dates in the past and in the future.
dated() { # name from to
    q req -new -newkey rsa:2048 -nodes -keyout $1.key -out $1.csr -subj /CN=$1
    q ca -config ca.cnf -batch -startdate $2 -enddate $3 -in $1.csr -out $1.crt -cert root.crt -keyfile root.key
}
: > index.txt
echo 1000 > serial
cat > ca.cnf <<'EOT'
[ca]
default_ca = d
[d]
database = index.txt
serial = serial
new_certs_dir = .
default_md = sha256
policy = p
default_crl_days = 30
unique_subject = no
[p]
commonName = supplied
EOT
dated clientexp 200101000000Z 200102000000Z
dated clientfuture 400101000000Z 400102000000Z

# Revocation lists of the root, and one of the intermediate.
q ca -config ca.cnf -revoke clientrev.crt -cert root.crt -keyfile root.key
q ca -config ca.cnf -gencrl -cert root.crt -keyfile root.key -out root.crl
: > index.txt
q ca -config ca.cnf -gencrl -cert inter.crt -keyfile inter.key -out inter.crl
cat root.crl inter.crl > both.crl

printf '%s\n' \
    "$PWD/default.pem" \
    "$PWD/wild.pem [alpn h2,http/1.1] *.example.com !no.example.com" \
    "$PWD/www.pem" \
    "$PWD/ecwww.pem" \
    "$PWD/p384.pem [ssl-min-ver TLSv1.3]" \
    "$PWD/ed.pem [verify required ca-file $PWD/ca.crt] ed.example.com" \
    > list.txt
