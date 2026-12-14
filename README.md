# SSL CSR Manager

A small, local CLI for generating encrypted RSA private keys and PKCS#10 certificate requests with DNS SANs. No network discovery, certificate installation, or key upload. Intended for administrators who have authorization to request certificates for their service names.

## Requirements
Python 3.10+ and OpenSSL 1.1.1+ (OpenSSL 3 recommended). Run on the intended TLS host, in a directory whose permissions restrict access to administrators. On Windows, set restrictive NTFS ACLs on the output parent first; POSIX mode bits are not Windows ACLs. This tool generates PEM keys, not Windows certificate-store keys; use `certreq` instead if machine-store keys or non-exportable keys are mandatory.

```sh
python csr_manager.py app.example.com --san www.example.com --out csr-output
python csr_manager.py '*.example.com' --san example.com --bits 4096
```

You will be prompted for a new passphrase. Output contains `request.csr` and `private-key.pem` in a new subdirectory. Send only the CSR to the certificate authority. Back up the encrypted key through an approved process and keep the passphrase separately. Existing directories are not overwritten. A wildcard does not cover the apex or deeper subdomains automatically. CA policies may impose further constraints.

Verify the request with `openssl req -in request.csr -noout -verify -text`. Run tests from the repository root with `python -m unittest discover -s tests -v`.

## Status
Initial implementation. No Windows certificate store integration, remote execution or automatic certificate installation. Contributions and bug reports welcome; do not attach actual private keys or passphrases.

## بالعربية
أداة محلية لإنشاء CSR بمفتاح RSA مشفر وحقول SAN، مع دعم Wildcard. لا ترسل المفتاح الخاص ولا تعدل IIS. تتطلب Python وOpenSSL. عند الحاجة إلى مفتاح غير قابل للتصدير داخل Windows Certificate Store استخدم أداة certreq المعتمدة.
