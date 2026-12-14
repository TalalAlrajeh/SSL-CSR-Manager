import shutil
import tempfile
import unittest
from pathlib import Path
from csr_manager import dns_name, generate, run_openssl

class NameTests(unittest.TestCase):
    def test_normalize(self):
        self.assertEqual(dns_name('*.Example.COM.'), '*.example.com')
    def test_reject_invalid(self):
        for value in ['a', 'foo.*.example.com', 'a.example.com\nDNS:bad.com', '../a.com', '-a.example.com']:
            with self.subTest(value=value), self.assertRaises(ValueError):
                dns_name(value)

@unittest.skipUnless(shutil.which('openssl'), 'OpenSSL required')
class IntegrationTests(unittest.TestCase):
    def test_csr(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = generate('*.example.com', ['example.com'], 4096, tmp, 'test-only-passphrase')
            text = run_openssl(['req','-in',str(p),'-noout','-text'])
            self.assertIn('4096 bit', text)
            self.assertIn('DNS:*.example.com', text)
            self.assertIn('DNS:example.com', text)
            self.assertIn('BEGIN ENCRYPTED PRIVATE KEY', (p.parent/'private-key.pem').read_text())
            with self.assertRaises(FileExistsError):
                generate('*.example.com', [], 2048, tmp, 'test-only-passphrase')
            self.assertTrue(p.exists())

if __name__ == '__main__': unittest.main()
