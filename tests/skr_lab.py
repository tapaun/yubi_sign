"""Manual BIND vs yubi_sign lab for the offlineksk.example. three-bundle fixture.

Use "prepare" only in a new empty directory. The generated KSK, PIN and token
are disposable. Signing is left to the user. No system configuration is edited.
"""
import argparse
import base64
from collections import Counter
import os
import re
from datetime import datetime, timezone
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile

import dns.dnssec
import dns.rrset
import dns.rdatatype
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric import ec

ZONE = 'offlineksk.example.'
POLICY = '''dnssec-policy "lab" {
    offline-ksk yes;
    cdnskey no;
    cds-digest-types { };
    keys {
        ksk lifetime unlimited algorithm ecdsap256sha256;
        zsk lifetime P6M algorithm ecdsap256sha256;
    };
    dnskey-ttl 3600;
    signatures-validity-dnskey P14D;
    signatures-refresh P5D;
    signatures-jitter 0;
};
'''


def prepare(fixture):
    os.umask(0o077)
    root = Path.cwd()
    if any(root.iterdir()) or root.stat().st_mode & 0o077:
        raise ValueError("Use a fresh private directory from mktemp -d")
    default_modules = subprocess.check_output(
        ['openssl', 'version', '-m'], text=True).split('"')[1]
    provider = Path(os.getenv('OPENSSL_MODULES', default_modules)) / 'pkcs11.so'
    driver = Path(os.getenv('DEMO_DRIVER', '/usr/local/lib/softhsm/libsofthsm2.so'))
    for file in (provider, driver):
        if not file.is_absolute() or not file.is_file():
            raise ValueError(f'Expected a library at {file}. Check OPENSSL_MODULES and DEMO_DRIVER.')
    if not fixture.read_text().startswith(';; KeySigningRequest 1.0 20261212155649 '):
        raise ValueError("Expected the original offlineksk.example. KSR fixture")
    shutil.copyfile(fixture, 'input.ksr')
    Path('named.conf').write_text(POLICY)
    Path('keys').mkdir()
    Path('tokens').mkdir()
    Path('softhsm.conf').write_text(f'directories.tokendir = {root}/tokens\n'
                                    'objectstore.backend = file\nlog.level = ERROR\n')
    env = os.environ.copy()
    for k in ('OPENSSL_CONF', 'OPENSSL_MODULES', 'PKCS11_PROVIDER_MODULE', 'PKCS11_PROVIDER_DEBUG'):
        env.pop(k, None)
    env['SOFTHSM2_CONF'] = str(root / 'softhsm.conf')

    def run(*cmd):
        p = subprocess.run(cmd, env=env, capture_output=True, text=True)
        if p.returncode:
            # The SoftHSM command line can contain the disposable PIN.
            raise ValueError(f'{cmd[0]} failed with exit status {p.returncode}')
        return p.stdout.strip()

    # Only ever convert the new lab key, never an existing token key.
    name = run('dnssec-keygen', '-K', 'keys', '-a', 'ECDSAP256SHA256', '-f', 'KSK',
               '-L', '3600', '-P', '20261201000000', '-A', '20261201000000', ZONE)
    fields = dict(line.split(': ', 1) for line in
                  (Path('keys') / (Path(name).name + '.private')).read_text().splitlines()
                  if ': ' in line)
    raw = base64.b64decode(fields['PrivateKey'], validate=True)
    key = ec.derive_private_key(int.from_bytes(raw, 'big'), ec.SECP256R1())
    Path('ksk.pem').write_bytes(key.public_key().public_bytes(
        ser.Encoding.PEM, ser.PublicFormat.SubjectPublicKeyInfo))
    slots = run('softhsm2-util', '--show-slots')
    states = [line.partition(':')[2].strip() for line in slots.splitlines()
              if line.strip().startswith('Initialized:')]
    if states != ['no']:
        raise ValueError('Expected a new, empty SoftHSM store')
    pin = secrets.token_hex(12)
    run('softhsm2-util', '--init-token', '--free', '--label', 'skr-lab',
        '--so-pin', secrets.token_hex(12), '--pin', pin)
    if not any(Path('tokens').iterdir()):
        raise ValueError('Isolated token was not created')
    with tempfile.NamedTemporaryFile(dir=root) as tmp:
        tmp.write(key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()))
        tmp.flush()
        run('softhsm2-util', '--import', tmp.name, '--token', 'skr-lab',
            '--label', 'ksk', '--id', '01', '--pin', pin)
    Path('lab.pin').write_text(pin + '\n')
    Path('openssl.cnf').write_text(f'''openssl_conf = init
config_diagnostics = 1
[init]
providers = providers
[providers]
default = standard
pkcs11 = token
[standard]
activate = 1
[token]
module = {provider}
pkcs11-module-path = {driver}
pkcs11-module-token-pin = file:{root}/lab.pin
activate = 1
''')
    listing = run('softhsm2-util', '--show-slots')
    slot_ids = [m.group(1) for m in re.finditer(r'^Slot (\d+)(.*?)(?=^Slot |\Z)',
                                               listing, re.M | re.S)
                if re.search(r'^\s*Label:\s+skr-lab\s*$', m.group(2), re.M)]
    if len(slot_ids) != 1:
        raise ValueError("Unable to locate the isolated slot")
    Path('slot.id').write_text(slot_ids[0] + '\n')
    print('Prepared a disposable P-256 KSK for both tools in', root)
    print('The folder contains a private test key and test PIN. Keep it local.')


def read(path):
    # A standalone DNSKEY has no header. In an SKR, preserve each publication group.
    grouped = ';; SignedKeyResponse 1.0 ' in path.read_text()
    groups, group = [], []
    for line in path.read_text().splitlines():
        if line.startswith(';; SignedKeyResponse 1.0 ') and group:
            groups.append(group)
            group = []
        line = line.partition(';')[0].strip()
        if not line:
            continue
        name, ttl, cls, kind, data = line.split(None, 4)
        rr = dns.rrset.from_text(name, int(ttl), cls, kind, data)
        group.append(rr)
        if not grouped and rr.rdtype == dns.rdatatype.RRSIG:
            groups.append(group)
            group = []
    if group:
        groups.append(group)
    if not groups:
        raise ValueError(f'{path} contains no records')
    return groups


def check(group, trusted, when):
    keys = [r for r in group if r.rdtype == dns.rdatatype.DNSKEY]
    sigs = [r for r in group if r.rdtype == dns.rdatatype.RRSIG]
    if not keys or len(sigs) != 1 or len(group) != len(keys) + 1:
        raise ValueError('Expected DNSKEYs and one RRSIG per bundle under the lab policy')
    if not any(r[0] == trusted[0] for r in keys):
        raise ValueError('Lab KSK missing from the bundle')
    if any((r.name, r.rdclass, r.ttl) != (trusted.name, trusted.rdclass, 3600) for r in group):
        raise ValueError('Owner, class or TTL mismatch')
    rrset = dns.rrset.from_rdata_list(trusted.name, 3600, [r[0] for r in keys])
    sig = sigs[0][0]
    if sig.type_covered != dns.rdatatype.DNSKEY or sig.signer != trusted.name:
        raise ValueError('Unexpected RRSIG type or signer')
    dns.dnssec.validate_rrsig(rrset, sig, {trusted.name: trusted},
                               now=when)
    # Preserve duplicate counts, owner, TTL, class and all fields except signature bytes.
    records = Counter((r.name.canonicalize().to_wire(), r.ttl, r.rdclass,
                       r.rdtype, r[0].to_digestable()) for r in keys)
    metadata = sig.replace(signature=b'').to_digestable()
    return (frozenset(records.items()), metadata), sig.signature


def check_public(path):
    keyfile, = Path('keys').glob('*.key')
    expected_key = read(keyfile)[0][0]
    reference = subprocess.check_output(
        ['dnssec-dsfromkey', '-2', '-T', '3600', str(keyfile)], text=True)
    Path('bind.ds').write_text(reference)
    expected_ds = read(Path('bind.ds'))[0][0]
    groups = read(path)
    if len(groups) != 1 or len(groups[0]) != 2:
        raise ValueError('Expected one DNSKEY and one DS')
    for got, expected in zip(groups[0], (expected_key, expected_ds)):
        if got != expected or got.ttl != expected.ttl:
            raise ValueError(f'Different public record: {got.name} {got.rdtype}')
    print('PASS: DNSKEY matches the generated key and SHA-256 DS matches dnssec-dsfromkey.')


def dates(path):
    rows = re.findall(r'^;; SignedKeyResponse 1\.0 (\d{14})(?=\s|$)',
                      path.read_text(), re.M)
    return [int(datetime.strptime(d, '%Y%m%d%H%M%S').replace(
        tzinfo=timezone.utc).timestamp()) for d in rows]


def compare(args):
    keyfile, = Path('keys').glob('*.key')
    trusted = read(keyfile)[0][0]
    results = []
    for path in (args.reference, args.candidate):
        groups = read(path)
        print(f'{path}: {len(groups)} bundles, {sum(map(len, groups))} records')
        publications = dates(path)
        if (len(groups) != 25 or sum(map(len, groups)) != 77 or
                len(publications) != 25 or publications != sorted(set(publications))):
            raise ValueError('Expected 25 increasing publication times and 77 records')

        checked = []
        for index, group in enumerate(groups, 1):
            try:
                fields, signature = check(group, trusted, publications[index - 1])
                checked.append(((publications[index - 1], fields), signature))
            except Exception as exc:
                raise ValueError(f'{path}, bundle {index}: {exc}') from exc
        print(f'  {len(checked)} signature(s) verified at their publication times')
        results.append(checked)
    a, b = results
    if [row[0] for row in a] != [row[0] for row in b]:
        raise ValueError('Different timestamps, counts, DNSKEYs, bundle membership or RRSIG fields')
    exact = a == b
    print('MATCH: all publication times, DNSKEYs and RRSIG metadata agree.')
    print('Identical signature bytes:', 'yes' if exact else 'no')
    if args.strict and not exact:
        raise ValueError('Strict comparison includes the ECDSA signature bytes')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest='action', required=True)
    actions.add_parser('prepare').add_argument('fixture', type=Path)
    comp = actions.add_parser('compare')
    comp.add_argument('reference', type=Path)
    comp.add_argument('candidate', type=Path)
    actions.add_parser('public').add_argument('records', type=Path)
    comp.add_argument('--strict', action='store_true')
    args = parser.parse_args()
    try:
        if args.action == 'prepare':
            prepare(args.fixture)
        elif args.action == 'public':
            check_public(args.records)
        else:
            compare(args)
    except (OSError, ValueError, subprocess.CalledProcessError, dns.exception.DNSException) as exc:
        sys.exit(f'FAIL: {exc}')
