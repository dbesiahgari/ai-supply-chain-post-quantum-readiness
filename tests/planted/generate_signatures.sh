#!/bin/sh
# Runs inside pq-tls-lab:ai-supply-chain-post-quantum-readiness (docker run --rm). Writes real signatures and
# certificates with known algorithms to /out. Throwaway keys are generated in the
# container's /tmp and vanish with the container; no key is written to /out.
set -e
cd /tmp
echo "planted model weights" > payload.bin
for alg in ecp256 rsa ed25519 mldsa65 slhdsa; do
  case $alg in
    ecp256) opts="-newkey ec -pkeyopt ec_paramgen_curve:P-256";;
    rsa) opts="-newkey rsa:2048";;
    ed25519) opts="-newkey ed25519";;
    mldsa65) opts="-newkey mldsa65";;
    slhdsa) opts="-newkey slh-dsa-sha2-128s";;
  esac
  openssl req -x509 $opts -nodes -days 2 -subj "/CN=planted-$alg" -keyout $alg.key -out $alg.crt 2>/dev/null
  openssl x509 -in $alg.crt -outform DER -out /out/cert_$alg.der
  openssl pkeyutl -sign -inkey $alg.key -rawin -in payload.bin -out /out/rawsig_$alg.bin 2>/dev/null || \
    openssl dgst -sha256 -sign $alg.key -out /out/rawsig_$alg.bin payload.bin
done
openssl cms -sign -binary -in payload.bin -signer rsa.crt -inkey rsa.key -outform DER -out /out/pkcs7_rsa.p7s -nodetach
export GNUPGHOME=/tmp/gnupg
mkdir -m 700 $GNUPGHOME
gpg --batch --pinentry-mode loopback --passphrase '' --quick-gen-key "planted-rsa <rsa@example.invalid>" rsa3072 sign 1d 2>/dev/null
gpg --batch --pinentry-mode loopback --passphrase '' --quick-gen-key "planted-ed <ed@example.invalid>" ed25519 sign 1d 2>/dev/null
gpg --batch -u rsa@example.invalid --detach-sign -o /out/pgp_rsa.sig payload.bin
gpg --batch -u rsa@example.invalid --armor --detach-sign -o /out/pgp_rsa.asc payload.bin
gpg --batch -u ed@example.invalid --detach-sign -o /out/pgp_ed25519.sig payload.bin
gpg --batch -u ed@example.invalid --armor --detach-sign -o /out/pgp_ed25519.asc payload.bin
ls -la /out
