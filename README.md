# yubi_sign

`yubi_sign` is a C++23 command-line tool for offline DNSSEC key signing. It turns a public key into DNSKEY and DS records, or signs a Key Signing Request (KSR) with a key held by a PKCS#11 token and writes a Signed Key Response (SKR).

The signer supports **ECDSA P-256 with SHA-256** (DNSSEC algorithm 13). It uses OpenSSL 3 for signing and ldns for DNS record handling and verification. BIND is only needed for the optional reference comparison.

## Quick start

From the repository root, build with CMake 3.22+, a C++23 compiler and standard library, OpenSSL 3, ldns, pkg-config and GoogleTest. On Ubuntu 24.04 the build dependencies are available with the following command.

```sh
sudo apt install build-essential cmake pkg-config libssl-dev libldns-dev libgtest-dev
```

```sh
cmake -S . -B build -DBUILD_TESTING=ON
cmake --build build -j4
ctest --test-dir build --output-on-failure
./build/yubi_sign --help
```

To build just the CLI, configure with `-DBUILD_TESTING=OFF` and skip CTest.

### Sign the included request without a token

```sh
./build/yubi_sign demo tests/fixtures/request.ksr build/example.skr --until 1815407809
head -n 4 build/example.skr
```

Expect `Signed and verified 25 bundle(s) for offlineksk.example.` The [sample request](tests/fixtures/request.ksr) covers a key rollover. The response contains **52 DNSKEYs and 25 RRSIGs**. Each publication has one signature over the entire DNSKEY set, including the two publications where both zone-signing keys (ZSKs) are present.

`demo` generates a fresh, disposable signing key each time. Choose a new output filename for every run. The CLI refuses to overwrite an existing file.

## Publish a public key

Supply a PEM-encoded P-256 public key (`BEGIN PUBLIC KEY`), a fully qualified zone name ending in a dot, and a TTL in seconds.

```sh
./build/yubi_sign public ksk.pem example.net. 3600
```

The command prints two records to standard output. The key-signing key (KSK) becomes a DNSKEY with flags 257, protocol 3 and algorithm 13. The DS record contains its key tag and a SHA-256 digest (digest type 2). Publishing the DNSKEY in the zone and submitting the DS to the parent are separate steps.

## Sign with a PKCS#11 token

Use an existing P-256 signing key and its matching public PEM. Review the request’s zone name and DNSKEYs before signing. The program derives the owner and TTL from the first record in the request.

Install the OpenSSL `pkcs11` provider and the device’s PKCS#11 driver. With OpenSC’s `pkcs11-tool`, list the available slots first. Replace the example path, slot ID and key ID with the values for your token.

```sh
pkcs11-tool --module /usr/local/lib/softhsm/libsofthsm2.so --list-slots

./build/yubi_sign sign request.ksr response.skr ksk.pem \
    --module /usr/local/lib/softhsm/libsofthsm2.so \
    --slot 0x0e6f99f5 --key-id 01 --until 1815407809
```

| Option | Meaning |
|---|---|
| `--module` | Absolute path to a trusted vendor driver, such as `libsofthsm2.so` or Yubico’s `libykcs11.so`. OpenSSL loads its own `pkcs11.so` provider separately. |
| `--slot` | PKCS#11 slot ID in decimal or hexadecimal. Use the actual ID reported by the driver, which can differ from the list index. |
| `--key-id` | Hexadecimal byte pairs for the key’s `CKA_ID`, such as `01` or `01a2`. Optional when exactly one private key matches. |

Enter the PIN at the provider prompt if requested. Keep it out of command arguments and URIs. The CLI checks that the token key matches the public PEM before signing.

If your OpenSSL configuration already activates the providers and selects the driver, you can pass a [PKCS#11 URI](https://www.rfc-editor.org/rfc/rfc7512.html) directly.

```sh
./build/yubi_sign sign request.ksr response-uri.skr ksk.pem \
    'pkcs11:token=skr-lab;object=ksk;type=private' --until 1815407809
```

**Hardware status.** The PKCS#11 path has been tested with SoftHSM. Physical YubiKey signing, PIN and touch policies remain unverified. A YubiKey PIV key location such as `9c` is distinct from the PKCS#11 slot ID. See [Yubico’s YKCS11 key mapping](https://developers.yubico.com/yubico-piv-tool/YKCS11/).

## Choose a signing interval

Both `sign` and `demo` take time arguments last, in Unix seconds. Use dates appropriate for your request. The examples use the included fixture’s dates.

| Arguments | Behavior |
|---|---|
| `--until END` | Publish at each KSR bundle start and refresh every 9 days until the next bundle or `END`, whichever comes first. Writes scheduled SKR headers and a footer. |
| `INCEPTION EXPIRATION` | Sign every input bundle once with the same two timestamps. Writes DNS records only and checks each signature at the interval midpoint. |

In scheduled mode, inception is one hour before publication and expiration is 14 days after publication. Refresh happens five days before expiration. The cutoff excludes publications at or after `END`. The final signature can expire later.

## Compare against BIND

The [integration helper](tests/skr_lab.py) creates a disposable KSK shared by BIND and an isolated SoftHSM store. It requires `dnssec-keygen`, `dnssec-dsfromkey`, `dnssec-ksr`, `softhsm2-util`, the OpenSSL PKCS#11 provider, Python 3, dnspython and cryptography. The comparison uses BIND 9.20 and the included three-bundle fixture.

Run these **Fish** commands from the repository root after building. Adjust the driver path if needed. Keep the temporary directory private because it contains a test private key and PIN. Stop if preparation fails.

```fish
set repo "$PWD"
set app "$repo/build/yubi_sign"
set helper "$repo/tests/skr_lab.py"
set driver /usr/local/lib/softhsm/libsofthsm2.so
set lab (mktemp -d)
cd "$lab"
env DEMO_DRIVER="$driver" python3 "$helper" prepare "$repo/tests/fixtures/request.ksr"
```

```fish
"$app" public ksk.pem offlineksk.example. 3600 > public.rr
python3 "$helper" public public.rr

env SOFTHSM2_CONF="$lab/softhsm.conf" OPENSSL_CONF="$lab/openssl.cnf" \
    "$app" sign input.ksr ours.skr ksk.pem \
    --module "$driver" --slot (cat slot.id) --key-id 01 --until 1815407809

dnssec-ksr -K keys -k lab -l named.conf \
    -i 20261212155649 -e 20270712155649 \
    -f input.ksr sign offlineksk.example. > bind.skr

python3 "$helper" compare bind.skr ours.skr
cd "$repo"
```

A successful comparison verifies 25 signatures per file at their publication times and matches the timestamps, DNSKEYs, record counts and RRSIG metadata. Randomized ECDSA can produce different valid signature bytes. Add `--strict` to the comparison to require those bytes to match too. Remove the disposable directory in `$lab` after reviewing the results.

## Source map

| Start here | Responsibility |
|---|---|
| [main.cpp](main.cpp) | CLI, provider selection, key matching and output protection |
| [src/ksr/](src/ksr/) | Parse requests, schedule windows, sign each bundle and write responses |
| [src/dns/](src/dns/) | Build DNSKEY and DS records, serialize canonical signing data and verify RRSIGs |
| [src/crypto/](src/crypto/) | Read PEM keys, load token handles and convert ECDSA signatures to DNSSEC format |
| [tests/](tests/) | GoogleTest cases, the rollover fixture and the independent BIND comparison |

For the signing sequence, start with `KsrSigner::sign_bundle()` in [ksr_signer.cpp](src/ksr/ksr_signer.cpp). It builds the DNSKEY RRset, prepares the RRSIG metadata, signs the canonical bytes and verifies the completed record before it can be written.
