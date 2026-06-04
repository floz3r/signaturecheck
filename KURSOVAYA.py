

import os
import subprocess
from datetime import datetime, timezone

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa, ec, ed25519, ed448
from cryptography.x509 import load_pem_x509_certificate
from cryptography.x509.oid import ExtensionOID
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.serialization.pkcs7 import (
    load_der_pkcs7_certificates,
)


class DigitalSignatureModule:

    def __init__(self, trusted_cert_dir=None):
        # Список доверенных сертификатов (корней). Может быть пустым.
        self.trusted_certs = []
        if trusted_cert_dir and os.path.exists(trusted_cert_dir):
            self._load_trusted_certificates(trusted_cert_dir)

    def _load_trusted_certificates(self, directory):
        """Загрузить все сертификаты из папки доверенных."""
        for filename in os.listdir(directory):
            if filename.lower().endswith((".pem", ".crt", ".cer")):
                path = os.path.join(directory, filename)
                with open(path, "rb") as f:
                    self.trusted_certs.append(load_pem_x509_certificate(f.read()))

    # ---------- проверка собственной подписи сертификата ----------
    @staticmethod
    def _verify_cert_signature(cert, issuer_public_key):
        """
        Проверяет, что сертификат действительно подписан ключом издателя.
        Подписывается tbs_certificate_bytes — «тело» сертификата.
        """
        try:
            if isinstance(issuer_public_key, rsa.RSAPublicKey):
                issuer_public_key.verify(
                    cert.signature,
                    cert.tbs_certificate_bytes,
                    padding.PKCS1v15(),
                    cert.signature_hash_algorithm,
                )
            elif isinstance(issuer_public_key, ec.EllipticCurvePublicKey):
                issuer_public_key.verify(
                    cert.signature,
                    cert.tbs_certificate_bytes,
                    ec.ECDSA(cert.signature_hash_algorithm),
                )
            elif isinstance(
                issuer_public_key,
                (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey),
            ):
                # Подписи Эдвардса (EdDSA) хешируют данные внутри себя,
                # поэтому отдельный алгоритм хеша не передаётся.
                issuer_public_key.verify(cert.signature, cert.tbs_certificate_bytes)
            else:
                return False, "Неподдерживаемый тип ключа издателя"
            return True, ""
        except InvalidSignature:
            return False, "Подпись сертификата не соответствует ключу издателя"

    def _check_certificate(self, cert):
        errors = []

        now = datetime.now(timezone.utc)
        if not (cert.not_valid_before_utc <= now <= cert.not_valid_after_utc):
            errors.append("Срок действия сертификата истёк или ещё не наступил")

        if cert.issuer == cert.subject:
            # Самоподписанный — проверяем его собственным открытым ключом.
            ok, err = self._verify_cert_signature(cert, cert.public_key())
            if not ok:
                errors.append("Самоподписанный сертификат: " + err)
        else:
            # Ищем издателя среди доверенных и проверяем его ключом.
            issuer_cert = next(
                (c for c in self.trusted_certs if c.subject == cert.issuer), None
            )
            if issuer_cert is None:
                errors.append("Издатель сертификата не найден среди доверенных")
            else:
                ok, err = self._verify_cert_signature(cert, issuer_cert.public_key())
                if not ok:
                    errors.append(err)

        if self.trusted_certs:
            trusted = (
                any(cert == ca for ca in self.trusted_certs)
                or any(cert.issuer == ca.subject for ca in self.trusted_certs)
            )
            if not trusted:
                errors.append("Сертификат не входит в список доверенных")

        # г) Назначение ключа — пригоден ли сертификат для подписи.
        try:
            ku = cert.extensions.get_extension_for_oid(ExtensionOID.KEY_USAGE).value
            if not (ku.digital_signature or ku.content_commitment):
                errors.append("Сертификат не предназначен для электронной подписи")
        except Exception:
            # Расширения KeyUsage нет — для учебного примера это не ошибка.
            pass

        return (len(errors) == 0), errors

    # ---------- проверка подписи документа ----------
    def _verify_document_signature(self, document_bytes, signature_bytes, cert):
        """
        Проверяет подпись документа, автоматически выбирая алгоритм по типу
        открытого ключа из сертификата:
          - RSA       — пробуем оба стандартных паддинга: PKCS#1 v1.5, затем PSS;
          - ECDSA     — проверка на эллиптической кривой с SHA-256;
          - Ed25519/Ed448 — подпись Эдвардса (хеширует данные сама).
        Благодаря этому модуль универсален и не привязан к одному алгоритму.
        """
        public_key = cert.public_key()
        try:
            if isinstance(public_key, rsa.RSAPublicKey):
                # У «сырой» подписи нет метаданных о паддинге, поэтому проверяем
                # сначала наиболее распространённый PKCS#1 v1.5, а затем PSS.
                try:
                    public_key.verify(
                        signature_bytes, document_bytes,
                        padding.PKCS1v15(), hashes.SHA256(),
                    )
                except InvalidSignature:
                    public_key.verify(
                        signature_bytes, document_bytes,
                        padding.PSS(
                            mgf=padding.MGF1(hashes.SHA256()),
                            salt_length=padding.PSS.MAX_LENGTH,
                        ),
                        hashes.SHA256(),
                    )
            elif isinstance(public_key, ec.EllipticCurvePublicKey):
                public_key.verify(
                    signature_bytes, document_bytes, ec.ECDSA(hashes.SHA256()),
                )
            elif isinstance(
                public_key, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)
            ):
                public_key.verify(signature_bytes, document_bytes)
            else:
                return False, "Неподдерживаемый тип ключа в сертификате"
            return True, ""
        except InvalidSignature:
            return False, "Подпись документа недействительна (документ изменён или ключ не тот)"

    # ---------- основной метод ----------
    def check_file(self, file_path, signature_path, cert_path):
        result = {"signature_valid": False, "certificate_valid": False, "errors": []}

        try:
            with open(file_path, "rb") as f:
                document_bytes = f.read()
        except Exception as e:
            result["errors"].append(f"Ошибка загрузки файла: {e}")
            return result

        try:
            with open(signature_path, "rb") as f:
                signature_bytes = f.read()
        except Exception as e:
            result["errors"].append(f"Ошибка загрузки подписи: {e}")
            return result

        # Загрузка сертификата.
        try:
            with open(cert_path, "rb") as f:
                cert = load_pem_x509_certificate(f.read())
        except Exception as e:
            result["errors"].append(f"Ошибка загрузки сертификата: {e}")
            return result

        # 1) Подпись документа.
        sig_valid, sig_err = self._verify_document_signature(
            document_bytes, signature_bytes, cert
        )
        result["signature_valid"] = sig_valid
        if sig_err:
            result["errors"].append(sig_err)

        # 2) Подлинность сертификата.
        cert_valid, cert_errs = self._check_certificate(cert)
        result["certificate_valid"] = cert_valid
        result["errors"].extend(cert_errs)

        return result

    # ---------- проверка реальной подписи формата CMS/PKCS#7 ----------
    def check_cms(self, file_path, p7s_path, ca_path=None):

        result = {"signature_valid": False, "certificate_valid": False, "errors": []}

        # Шаг 1 — проверка подписи средствами openssl.
        cmd = [
            "openssl", "cms", "-verify", "-binary",
            "-in", p7s_path, "-inform", "DER",
            "-content", file_path, "-out", os.devnull,
        ]
        if ca_path:
            cmd += ["-CAfile", ca_path]          # проверять и цепочку доверия
        else:
            cmd += ["-noverify"]                 # проверить подпись, но не цепочку
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True)
            result["signature_valid"] = (proc.returncode == 0)
            if proc.returncode != 0:
                msg = proc.stderr.strip() or "подпись CMS недействительна"
                result["errors"].append("CMS: " + msg)
        except FileNotFoundError:
            result["errors"].append("Не найден openssl для проверки CMS")
            return result

        # Шаг 2 — извлечение и анализ встроенного сертификата.
        try:
            with open(p7s_path, "rb") as f:
                certs = load_der_pkcs7_certificates(f.read())
            if certs:
                cert_valid, cert_errs = self._check_certificate(certs[0])
                result["certificate_valid"] = cert_valid
                result["errors"].extend(cert_errs)
            else:
                result["errors"].append("В подписи CMS нет встроенного сертификата")
        except Exception as e:
            result["errors"].append(f"Ошибка разбора сертификата из CMS: {e}")

        return result

    def check_folder(self, folder=".", sig_dir="signatures", cert_path="signer_cert.pem"):

        sig_path = os.path.join(folder, sig_dir)
        if not os.path.isdir(sig_path):
            print(f"\nПапка '{sig_dir}' не найдена — сначала запустите sign_document.py.")
            return
        names = sorted(os.listdir(sig_path))
        if not names:
            print(f"\nВ папке '{sig_dir}' нет подписей.")
            return

        print("\n--- Автоматическая проверка всех подписанных документов ---")
        for sig_name in names:
            if sig_name.endswith(".sig"):
                doc = sig_name[:-4]
                r = self.check_file(
                    os.path.join(folder, doc),
                    os.path.join(sig_path, sig_name), cert_path,
                )
                self.print_report(f"{doc}  [сырая .sig]", r)
            elif sig_name.endswith(".p7s"):
                doc = sig_name[:-4]
                r = self.check_cms(
                    os.path.join(folder, doc),
                    os.path.join(sig_path, sig_name), ca_path=cert_path,
                )
                self.print_report(f"{doc}  [CMS .p7s]", r)

    @staticmethod
    def print_report(title, result):
        print(f"\n=== {title} ===")
        sig = "ПОДЛИННА" if result["signature_valid"] else "НЕ ПОДТВЕРЖДЕНА"
        crt = "ПОДЛИНЕН" if result["certificate_valid"] else "НЕ ПОДТВЕРЖДЁН"
        print(f"  Подпись документа : {sig}")
        print(f"  Сертификат        : {crt}")
        if result["errors"]:
            print("  Замечания:")
            for e in result["errors"]:
                print(f"    - {e}")
        else:
            print("  Замечания: нет")



if __name__ == "__main__":
    print("=== Демонстрация работы модуля анализа ЭЦП ===")

    module = DigitalSignatureModule(trusted_cert_dir="trusted_certs")

    # 1) Автоматическая проверка ВСЕХ подписанных документов из папки signatures.
    module.check_folder()

    # 2) Контрольный опыт: меняем документ и убеждаемся, что подпись «ломается».
    sig_doc = os.path.join("signatures", "document.txt.sig")
    if os.path.exists("document.txt") and os.path.exists(sig_doc):
        print("\n--- Контрольная проверка: имитация подделки ---")
        with open("document.txt", "rb") as f:
            original = f.read()
        try:
            with open("tampered.txt", "wb") as f:
                f.write(original + b" [tampered]")
            # Подделанный документ проверяем подписью оригинала — должно НЕ подтвердиться.
            r = module.check_file("tampered.txt", sig_doc, "signer_cert.pem")
            module.print_report("Изменённый документ (ожидается НЕ ПОДТВЕРЖДЕНА)", r)
        finally:
            if os.path.exists("tampered.txt"):
                os.remove("tampered.txt")

    # 3) Демонстрация разных алгоритмов подписи (если соответствующие файлы созданы).
    algo_cases = [
        ("document_pss.sig", "signer_cert.pem", "RSA-PSS"),
        ("document_ec.sig", "signer_cert_ec.pem", "ECDSA (P-256)"),
        ("document_ed.sig", "signer_cert_ed.pem", "Ed25519"),
    ]
    shown = False
    for sig_name, cert_name, algo in algo_cases:
        if os.path.exists(sig_name) and os.path.exists(cert_name):
            if not shown:
                print("\n--- Проверка подписей разных алгоритмов ---")
                shown = True
            r = module.check_file("document.txt", sig_name, cert_name)
            module.print_report(f"Документ, подпись {algo}", r)
