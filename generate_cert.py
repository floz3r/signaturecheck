
from datetime import datetime, timedelta, timezone

import os

from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import rsa, ec, ed25519


def _new_key(key_type):
    """Создать закрытый ключ нужного типа."""
    if key_type == "rsa":
        return rsa.generate_private_key(public_exponent=65537, key_size=2048)
    if key_type == "ec":
        return ec.generate_private_key(ec.SECP256R1())
    if key_type == "ed25519":
        return ed25519.Ed25519PrivateKey.generate()
    raise ValueError(f"Неизвестный тип ключа: {key_type}")


def _key_format(key_type):
    """Ed25519 сохраняется только в формате PKCS#8; для RSA/EC оставляем классический."""
    if key_type == "ed25519":
        return serialization.PrivateFormat.PKCS8
    return serialization.PrivateFormat.TraditionalOpenSSL


def build(key_type, key_file, cert_file, trusted_dir="trusted_certs"):
    key = _new_key(key_type)

    # Для самоподписанного сертификата subject (кому) и issuer (кто выдал) совпадают.
    name = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, u"RU"),
        x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, u"Moscow"),
        x509.NameAttribute(NameOID.LOCALITY_NAME, u"Moscow"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, u"Demo"),
        x509.NameAttribute(NameOID.COMMON_NAME, f"Signer-{key_type}"),
    ])

    now = datetime.now(timezone.utc)

    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + timedelta(days=365))
        .add_extension(
            x509.BasicConstraints(ca=True, path_length=None),
            critical=True,
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=True,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,        # сам подписывает свой сертификат
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
    )

    # Алгоритм хеша при подписи сертификата: для Ed25519 он не задаётся (None).
    sign_hash = None if key_type == "ed25519" else hashes.SHA256()
    cert = builder.sign(key, sign_hash)

    with open(key_file, "wb") as f:
        f.write(key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=_key_format(key_type),
            encryption_algorithm=serialization.NoEncryption(),
        ))
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    with open(cert_file, "wb") as f:
        f.write(cert_pem)

    # Регистрируем сертификат как доверенный корень (аналог добавления своего
    # CA в системное хранилище). Тогда на этапе 3 проверка доверия проходит и
    # не зависит от случайных старых файлов в папке trusted_certs.
    os.makedirs(trusted_dir, exist_ok=True)
    with open(os.path.join(trusted_dir, os.path.basename(cert_file)), "wb") as f:
        f.write(cert_pem)

    print(f"OK [{key_type:8}] -> {key_file}, {cert_file}")


def main():
    build("rsa",     "private_key.pem",    "signer_cert.pem")
    build("ec",      "private_key_ec.pem", "signer_cert_ec.pem")
    build("ed25519", "private_key_ed.pem", "signer_cert_ed.pem")


if __name__ == "__main__":
    main()
