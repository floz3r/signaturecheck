
import os
import sys

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa, ec, ed25519, ed448
from cryptography.hazmat.primitives.serialization import pkcs7, Encoding


def _sign(private_key, data, use_pss=False):
    if isinstance(private_key, rsa.RSAPrivateKey):
        if use_pss:
            return private_key.sign(
                data,
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH,
                ),
                hashes.SHA256(),
            )
        return private_key.sign(data, padding.PKCS1v15(), hashes.SHA256())
    if isinstance(private_key, ec.EllipticCurvePrivateKey):
        return private_key.sign(data, ec.ECDSA(hashes.SHA256()))
    if isinstance(private_key, (ed25519.Ed25519PrivateKey, ed448.Ed448PrivateKey)):
        return private_key.sign(data)
    raise ValueError("Неподдерживаемый тип ключа для подписи")


def sign_file(file_path, key_path, signature_path, use_pss=False):
    """Создать «сырую» открепленную подпись (алгоритм — по типу ключа)."""
    with open(key_path, "rb") as f:
        private_key = serialization.load_pem_private_key(f.read(), password=None)

    with open(file_path, "rb") as f:
        data = f.read()

    signature = _sign(private_key, data, use_pss=use_pss)

    with open(signature_path, "wb") as f:
        f.write(signature)

    print(f"OK (сырая): {file_path} -> {signature_path} ({len(signature)} байт)")


def sign_file_cms(file_path, key_path, cert_path, signature_path):
    """Создать настоящую открепленную подпись формата CMS/PKCS#7 (.p7s)."""
    with open(key_path, "rb") as f:
        private_key = serialization.load_pem_private_key(f.read(), password=None)

    with open(cert_path, "rb") as f:
        cert = x509.load_pem_x509_certificate(f.read())

    with open(file_path, "rb") as f:
        data = f.read()

    options = [pkcs7.PKCS7Options.DetachedSignature, pkcs7.PKCS7Options.Binary]
    signature = (
        pkcs7.PKCS7SignatureBuilder()
        .set_data(data)
        .add_signer(cert, private_key, hashes.SHA256())
        .sign(Encoding.DER, options)
    )

    with open(signature_path, "wb") as f:
        f.write(signature)

    print(f"OK (CMS):   {file_path} -> {signature_path} ({len(signature)} байт)")


def sign_all(folder=".", out_dir="signatures",
             key_path="private_key.pem", cert_path="signer_cert.pem"):
    sign_exts = (".docx", ".pdf", ".txt")
    skip_names = {"requirements.txt"}

    out_path = os.path.join(folder, out_dir)
    os.makedirs(out_path, exist_ok=True)

    count = 0
    for name in sorted(os.listdir(folder)):
        path = os.path.join(folder, name)
        if not os.path.isfile(path):
            continue                      # пропускаем папки (signatures, trusted_certs)
        if not name.lower().endswith(sign_exts):
            continue                      # не документ — пропускаем
        if name in skip_names:
            continue                      # служебный файл
        sign_file(path, key_path, os.path.join(out_path, name + ".sig"))
        sign_file_cms(path, key_path, cert_path, os.path.join(out_path, name + ".p7s"))
        count += 1

    if count:
        print(f"\nГотово: подписано документов — {count}. Подписи в папке '{out_dir}'.")
    else:
        print("\nВ папке не найдено документов (.docx, .pdf, .txt) для подписи.")
    return count


if __name__ == "__main__":
    # Режимы запуска:
    #   python sign_document.py                                  -> подписать ВСЕ документы в папке
    #   python sign_document.py <файл> <ключ> <подпись>          -> один файл (сырая подпись)
    #   python sign_document.py cms <файл> <ключ> <серт> <p7s>   -> один файл (CMS)
    if len(sys.argv) == 4:
        sign_file(sys.argv[1], sys.argv[2], sys.argv[3])
    elif len(sys.argv) == 6 and sys.argv[1] == "cms":
        sign_file_cms(sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5])
    else:
        # По умолчанию — автоматически подписать ВСЕ документы в текущей папке.
        sign_all()
        # Дополнительно — подписи разными алгоритмами для демонстрации в отчёте.
        if os.path.exists("document.txt"):
            if os.path.exists("private_key.pem"):
                sign_file("document.txt", "private_key.pem", "document_pss.sig", use_pss=True)
            if os.path.exists("private_key_ec.pem"):
                sign_file("document.txt", "private_key_ec.pem", "document_ec.sig")
            if os.path.exists("private_key_ed.pem"):
                sign_file("document.txt", "private_key_ed.pem", "document_ed.sig")
