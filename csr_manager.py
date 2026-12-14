"""Create encrypted RSA CSRs locally using OpenSSL; never install certificates."""
import argparse
import getpass
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile


def dns_name(value):
    name = value.strip().lower().rstrip('.')
    bare = name[2:] if name.startswith('*.') else name
    labels = bare.split('.')
    if len(bare) > 253 or len(labels) < 2 or any(not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', x) for x in labels):
        raise ValueError('Expected a DNS name or a leftmost wildcard (ASCII/punycode).')
    return name


def run_openssl(args, password=None):
    result = subprocess.run(['openssl', *args], input=(password + '\n').encode() if password is not None else None,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
    if result.returncode:
        raise RuntimeError(result.stderr.decode(errors='replace').strip() or 'OpenSSL failed')
    return result.stdout.decode(errors='replace')


def generate(domain, sans, bits, destination, password):
    domain = dns_name(domain)
    names = list(dict.fromkeys([domain, *(dns_name(s) for s in sans)]))
    if bits not in (2048, 4096):
        raise ValueError('RSA size must be 2048 or 4096.')
    if len(password) < 12 or '\n' in password or '\r' in password:
        raise ValueError('Use a passphrase of at least 12 characters without line breaks.')
    destination = Path(destination).resolve()
    destination.mkdir(parents=True, exist_ok=True)
    target = destination / domain.replace('*.', 'wildcard.')
    # Exclusive creation avoids replacing an existing key or request.
    target.mkdir(mode=0o700)
    try:
        key = target / 'private-key.pem'
        csr = target / 'request.csr'
        run_openssl(['genpkey', '-algorithm', 'RSA', '-pkeyopt', f'rsa_keygen_bits:{bits}', '-aes-256-cbc', '-pass', 'stdin', '-out', str(key)], password)
        if os.name != 'nt':
            key.chmod(0o600)
        run_openssl(['req', '-new', '-sha256', '-key', str(key), '-passin', 'stdin', '-subj', f'/CN={domain}', '-addext', 'subjectAltName=' + ','.join('DNS:' + x for x in names), '-out', str(csr)], password)
        run_openssl(['req', '-in', str(csr), '-noout', '-verify'])
        return csr
    except BaseException:
        shutil.rmtree(target)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('domain', help='Certificate common name, e.g. app.example.com')
    parser.add_argument('--san', action='append', default=[], help='Additional DNS SAN; repeat as needed')
    parser.add_argument('--bits', type=int, choices=[2048,4096], default=4096)
    parser.add_argument('--out', default='csr-output')
    args = parser.parse_args()
    try:
        first = getpass.getpass('New private-key passphrase: ')
        if first != getpass.getpass('Confirm passphrase: '):
            raise ValueError('Passphrases do not match.')
        csr = generate(args.domain, args.san, args.bits, args.out, first)
        print(f'CSR: {csr}\nSend only the CSR to your CA. Keep the encrypted private key private.')
    except (OSError, ValueError, RuntimeError) as exc:
        parser.exit(1, f'Error: {exc}\n')


if __name__ == '__main__':
    main()
