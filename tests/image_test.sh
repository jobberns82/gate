#!/bin/sh
# Test van het echte image met de echte Nginx, zoals na het terugzetten van een back-up zonder symlinks:
# alleen de certificaatbestanden zelf zijn er nog, en van één app is de hostnaam niet te vinden.
# Gebruik: tests/image_test.sh <image>
set -e
data=$(mktemp -d)
archive=$data/letsencrypt/archive/voorbeeld.nl
mkdir -p "$archive"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 60 -subj /CN=voorbeeld.nl \
  -addext "subjectAltName=DNS:voorbeeld.nl,DNS:*.voorbeeld.nl" -keyout "$archive/privkey1.pem" -out "$archive/cert1.pem" 2>/dev/null
cp "$archive/cert1.pem" "$archive/fullchain1.pem"
cp "$archive/cert1.pem" "$archive/chain1.pem"
python3 - "$data/hosts.json" <<'EOF'
import json, sys, zlib
cert = zlib.crc32(b"voorbeeld.nl") & 0x7FFFFFFF
def host(number, name, target):
    return {"id": number, "domain_names": [name], "kind": "proxy", "certificate_id": cert, "ssl_forced": True,
            "http2_support": True, "enabled": True, "forward_host": target, "forward_port": 8080,
            "forward_scheme": "http", "allow_websocket_upgrade": False}
json.dump({"hosts": [host(1, "goed.voorbeeld.nl", "127.0.0.1"), host(2, "fout.voorbeeld.nl", "bestaat-niet.invalid")]},
          open(sys.argv[1], "w"))
EOF
chmod -R a+rX "$data"
docker run -d --name gate-test -p 8443:443 -v "$data:/data" "$1" >/dev/null
for i in $(seq 30); do
  code=$(curl -sk -o /dev/null -w '%{http_code}' --resolve goed.voorbeeld.nl:8443:127.0.0.1 https://goed.voorbeeld.nl:8443/ || true)
  [ "$code" = 200 ] && break
  sleep 1
done
other=$(curl -sk -o /dev/null -w '%{http_code}' --resolve vreemd.voorbeeld.nl:8443:127.0.0.1 https://vreemd.voorbeeld.nl:8443/ || true)
began=$(date +%s)
docker stop gate-test >/dev/null
took=$(($(date +%s) - began))
docker logs gate-test 2>&1 | tail -20
docker rm -f gate-test >/dev/null
[ "$code" = 200 ] || { echo "FOUT: https werkt niet (code $code)"; exit 1; }
[ "$other" = 000 ] || { echo "FOUT: een onbekende naam krijgt antwoord (code $other)"; exit 1; }
[ "$took" -lt 8 ] || { echo "FOUT: stoppen duurde $took seconden"; exit 1; }
echo "OK: https werkt weer, een onbekende naam krijgt niets en de container stopt in $took seconden"
