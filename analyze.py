"""
analyze.py
Модуль АНАЛИЗА электронных цифровых подписей и сертификатов.

В отличие от простой проверки «подлинна/не подлинна», этот модуль выполняет
полноценный анализ: разбирает подпись и сертификат на параметры, оценивает
криптографическую стойкость каждого параметра, выявляет риски и несоответствия
и формирует структурированный аналитический отчёт с итоговым выводом.

Анализ опирается на проверку из модуля KURSOVAYA (валидность подписи и
сертификата), но добавляет к ней аналитический слой:
  - извлечение всех параметров (алгоритм, длина ключа, хеш, срок, расширения);
  - оценку стойкости (длина ключа, алгоритм хеширования, уровень стойкости в битах);
  - выявление рисков и аномалий (слабый алгоритм, истёкший срок, самоподписанность);
  - сравнительный анализ алгоритмов подписи по стойкости, размеру и скорости.

Запуск:  python analyze.py
"""

import os
import sys
import time
import hashlib
import subprocess
from datetime import datetime, timezone, timedelta

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa, ec, ed25519, ed448
from cryptography.hazmat.primitives.serialization import pkcs7
from cryptography.exceptions import InvalidSignature

from KURSOVAYA import DigitalSignatureModule


# ---------------------------------------------------------------------------
# Справочные данные для оценки стойкости (по рекомендациям NIST SP 800-57).
# ---------------------------------------------------------------------------

def _rsa_security_bits(key_size):
    """Оценка стойкости ключа RSA в битах симметричной стойкости."""
    if key_size < 1024:
        return 0
    if key_size < 2048:
        return 80
    if key_size < 3072:
        return 112
    if key_size < 7680:
        return 128
    return 192


# Стойкость распространённых хеш-функций (бит) и пометка устаревших.
HASH_INFO = {
    "md5": (0, "устаревший, взломан"),
    "sha1": (0, "устаревший, найдены коллизии"),
    "sha224": (112, "приемлемый"),
    "sha256": (128, "стойкий"),
    "sha384": (192, "высокостойкий"),
    "sha512": (256, "высокостойкий"),
    "sha3_256": (128, "стойкий"),
}


def _rating(bits):
    """Словесная оценка по уровню стойкости в битах."""
    if bits == 0:
        return "НЕДОПУСТИМО"
    if bits < 112:
        return "слабый"
    if bits < 128:
        return "приемлемый"
    if bits < 192:
        return "стойкий"
    return "высокостойкий"


def build_demo_hierarchy():
    """Сгенерировать тестовую иерархию: корневой УЦ -> промежуточный -> конечный.
    Возвращает (цепочку [конечный, промежуточный, корневой], корневой сертификат)."""
    from cryptography.x509.oid import NameOID
    def nm(cn): return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.now(timezone.utc)

    def mk(subj, subj_key, iss, iss_key, ca, pathlen=None):
        b = (x509.CertificateBuilder().subject_name(subj).issuer_name(iss)
             .public_key(subj_key.public_key()).serial_number(x509.random_serial_number())
             .not_valid_before(now).not_valid_after(now + timedelta(days=365))
             .add_extension(x509.BasicConstraints(ca=ca, path_length=pathlen), critical=True))
        if not ca:
            b = b.add_extension(x509.KeyUsage(
                digital_signature=True, content_commitment=True, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=False,
                crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
        return b.sign(iss_key, hashes.SHA256())

    rk = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ik = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    lk = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    root = mk(nm("Root CA"), rk, nm("Root CA"), rk, ca=True, pathlen=1)
    inter = mk(nm("Intermediate CA"), ik, nm("Root CA"), rk, ca=True, pathlen=0)
    leaf = mk(nm("End Entity"), lk, nm("Intermediate CA"), ik, ca=False)
    return [leaf, inter, root], root


class SignatureAnalyzer:
    """Анализатор подписей и сертификатов."""

    def __init__(self, trusted_cert_dir="trusted_certs"):
        # Переиспользуем проверку валидности из основного модуля.
        self.verifier = DigitalSignatureModule(trusted_cert_dir=trusted_cert_dir)

    # АНАЛИЗ КЛЮЧА
    def _analyze_key(self, public_key):
        """Определить тип ключа, его размер и уровень стойкости."""
        if isinstance(public_key, rsa.RSAPublicKey):
            bits = public_key.key_size
            sec = _rsa_security_bits(bits)
            return {
                "type": "RSA",
                "size": f"{bits} бит",
                "security_bits": sec,
                "rating": _rating(sec),
            }
        if isinstance(public_key, ec.EllipticCurvePublicKey):
            curve = public_key.curve.name
            sec = {"secp256r1": 128, "secp384r1": 192, "secp521r1": 256}.get(curve, 128)
            return {
                "type": f"ECDSA ({curve})",
                "size": f"{public_key.curve.key_size} бит",
                "security_bits": sec,
                "rating": _rating(sec),
            }
        if isinstance(public_key, ed25519.Ed25519PublicKey):
            return {"type": "Ed25519", "size": "256 бит", "security_bits": 128, "rating": _rating(128)}
        if isinstance(public_key, ed448.Ed448PublicKey):
            return {"type": "Ed448", "size": "456 бит", "security_bits": 224, "rating": _rating(224)}
        return {"type": "неизвестный", "size": "—", "security_bits": 0, "rating": "НЕДОПУСТИМО"}

    # ===================================================================
    # АНАЛИЗ СЕРТИФИКАТА
    # ===================================================================
    def analyze_certificate(self, cert):
        """Разобрать сертификат на параметры, оценить и выявить риски."""
        from datetime import datetime, timezone
        now = datetime.now(timezone.utc)

        key = self._analyze_key(cert.public_key())

        # Алгоритм хеширования собственной подписи сертификата.
        try:
            hash_name = cert.signature_hash_algorithm.name if cert.signature_hash_algorithm else "встроенный (EdDSA)"
        except Exception:
            hash_name = "—"
        h_bits, h_note = HASH_INFO.get(hash_name, (128, "—"))

        not_before = cert.not_valid_before_utc
        not_after = cert.not_valid_after_utc
        days_left = (not_after - now).days
        self_signed = cert.issuer == cert.subject

        # Расширения.
        ku, bc = None, None
        try:
            ku = cert.extensions.get_extension_for_class(x509.KeyUsage).value
        except x509.ExtensionNotFound:
            pass
        try:
            bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
        except x509.ExtensionNotFound:
            pass

        info = {
            "Версия": cert.version.name,
            "Серийный номер": hex(cert.serial_number),
            "Владелец (subject)": cert.subject.rfc4514_string(),
            "Издатель (issuer)": cert.issuer.rfc4514_string(),
            "Самоподписанный": "да" if self_signed else "нет",
            "Действителен с": not_before.strftime("%d.%m.%Y"),
            "Действителен по": not_after.strftime("%d.%m.%Y"),
            "Осталось дней": days_left,
            "Тип ключа": key["type"],
            "Длина ключа": key["size"],
            "Уровень стойкости ключа": f"{key['security_bits']} бит ({key['rating']})",
            "Алгоритм хеширования": f"{hash_name} ({h_note})",
            "Отпечаток (SHA-256)": cert.fingerprint(hashes.SHA256()).hex(),
        }
        if ku is not None:
            flags = []
            if ku.digital_signature: flags.append("digital_signature")
            if ku.content_commitment: flags.append("content_commitment")
            if ku.key_cert_sign: flags.append("key_cert_sign")
            if ku.crl_sign: flags.append("crl_sign")
            info["Назначение ключа (KeyUsage)"] = ", ".join(flags) if flags else "не задано"
        if bc is not None:
            info["Удостоверяющий центр (CA)"] = "да" if bc.ca else "нет"

        # ---- Выявление рисков и аномалий ----
        findings = []
        if key["security_bits"] == 0:
            findings.append(("КРИТИЧНО", "длина/тип ключа недопустимы для надёжной подписи"))
        elif key["security_bits"] < 112:
            findings.append(("КРИТИЧНО", f"ключ слабый ({key['security_bits']} бит) — рекомендуется RSA ≥ 2048"))
        if h_bits == 0:
            findings.append(("КРИТИЧНО", f"алгоритм хеширования {hash_name} устарел и небезопасен"))
        if days_left < 0:
            findings.append(("КРИТИЧНО", "срок действия сертификата истёк"))
        elif days_left < 30:
            findings.append(("ПРЕДУПРЕЖДЕНИЕ", f"сертификат истекает скоро (осталось {days_left} дн.)"))
        if self_signed:
            findings.append(("ПРЕДУПРЕЖДЕНИЕ", "сертификат самоподписанный — доверие не подтверждено сторонним УЦ"))
        if ku is not None and not ku.digital_signature:
            findings.append(("ПРЕДУПРЕЖДЕНИЕ", "KeyUsage не разрешает электронную подпись"))
        if bc is not None and bc.ca:
            findings.append(("ИНФО", "сертификат помечен как удостоверяющий центр (CA)"))

        valid, errors = self.verifier._check_certificate(cert)
        return {"info": info, "findings": findings, "valid": valid, "errors": errors,
                "security_bits": key["security_bits"]}

    # ===================================================================
    # АНАЛИЗ ПОДПИСИ ДОКУМЕНТА
    # ===================================================================
    def analyze_signature(self, file_path, signature_path, cert_path):
        """Определить алгоритм подписи, её свойства и проверить валидность."""
        with open(cert_path, "rb") as f:
            cert = x509.load_pem_x509_certificate(f.read())
        with open(file_path, "rb") as f:
            data = f.read()
        with open(signature_path, "rb") as f:
            sig = f.read()

        pub = cert.public_key()
        algo, deterministic = "неизвестно", "—"
        if isinstance(pub, rsa.RSAPublicKey):
            # Различаем PKCS#1 v1.5 и PSS по тому, какой проверкой подпись сходится.
            try:
                pub.verify(sig, data, padding.PKCS1v15(), hashes.SHA256())
                algo, deterministic = "RSA (PKCS#1 v1.5)", "да (детерминированная)"
            except InvalidSignature:
                try:
                    pub.verify(sig, data, padding.PSS(mgf=padding.MGF1(hashes.SHA256()),
                                                      salt_length=padding.PSS.MAX_LENGTH), hashes.SHA256())
                    algo, deterministic = "RSA (PSS)", "нет (рандомизированная)"
                except InvalidSignature:
                    algo, deterministic = "RSA", "—"
        elif isinstance(pub, ec.EllipticCurvePublicKey):
            algo, deterministic = "ECDSA", "нет (рандомизированная)"
        elif isinstance(pub, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
            algo, deterministic = "Ed25519/Ed448", "да (детерминированная)"

        result = self.verifier.check_file(file_path, signature_path, cert_path)
        info = {
            "Алгоритм подписи": algo,
            "Хеш-функция": "SHA-256",
            "Размер подписи": f"{len(sig)} байт",
            "Тип подписи": deterministic,
            "Привязка к документу": "да (по хешу содержимого)",
        }
        return {"info": info, "valid": result["signature_valid"]}

    # ===================================================================
    # ПРОВЕРКА ЦЕЛОСТНОСТИ: СРАВНЕНИЕ ХЕШЕЙ
    # ===================================================================
    @staticmethod
    def _file_sha256(path):
        """SHA-256 содержимого файла (hex)."""
        return hashlib.sha256(open(path, "rb").read()).hexdigest()

    def _extract_cms_message_digest(self, p7s_path):
        """Извлечь запечатанный хеш документа (messageDigest) из подписи CMS."""
        try:
            out = subprocess.run(
                ["openssl", "asn1parse", "-in", p7s_path, "-inform", "DER"],
                capture_output=True, text=True,
            ).stdout.splitlines()
        except FileNotFoundError:
            return None
        for i, line in enumerate(out):
            if "messageDigest" in line:
                for j in range(i + 1, min(i + 4, len(out))):
                    if "[HEX DUMP]:" in out[j]:
                        return out[j].split("[HEX DUMP]:", 1)[1].strip().lower()
        return None

    def analyze_integrity(self, document, signature):
        """
        Наглядно сравнить хеш текущего документа с хешем, запечатанным в подписи.
        Совпадение означает целостность; различие прямо показывает, что документ
        изменён после подписания (именно поэтому подпись не подтверждается).
        """
        info, findings = {}, []
        doc_hash = self._file_sha256(document)
        info["Хеш документа сейчас (SHA-256)"] = doc_hash

        if signature.lower().endswith(".p7s"):
            sealed = self._extract_cms_message_digest(signature)
            if sealed:
                info["Хеш в подписи (messageDigest)"] = sealed
                if sealed == doc_hash:
                    info["Результат сравнения"] = "СОВПАДАЮТ — документ не изменён"
                else:
                    info["Результат сравнения"] = "НЕ СОВПАДАЮТ — документ изменён после подписания"
                    findings.append(("КРИТИЧНО",
                                     "хеш документа не совпадает с хешем в подписи — содержимое изменено"))
            else:
                info["Хеш в подписи"] = "не удалось извлечь (требуется openssl)"
        else:
            info["Хеш в подписи"] = "в сырой подписи хеш не хранится в открытом виде"
            info["Примечание"] = "он восстанавливается из подписи открытым ключом при проверке"
        return {"info": info, "findings": findings}

    # ===================================================================
    # АНАЛИЗ ВРЕМЕНИ ПОДПИСАНИЯ (МЕТКА ВРЕМЕНИ)
    # ===================================================================
    @staticmethod
    def _parse_asn1_time(val):
        """Разобрать значение времени ASN.1 (UTCTIME/GENERALIZEDTIME) в дату."""
        val = val.strip().rstrip("Z")
        if len(val) == 12:                       # UTCTIME: ГГММДДЧЧММСС
            yy = int(val[:2]); year = 2000 + yy if yy < 50 else 1900 + yy
            rest = val[2:]
        else:                                    # GENERALIZEDTIME: ГГГГММДДЧЧММСС
            year = int(val[:4]); rest = val[4:]
        mo, d, h = int(rest[0:2]), int(rest[2:4]), int(rest[4:6])
        mi = int(rest[6:8]) if len(rest) >= 8 else 0
        s = int(rest[8:10]) if len(rest) >= 10 else 0
        return datetime(year, mo, d, h, mi, s, tzinfo=timezone.utc)

    def _extract_cms_signing_time(self, p7s_path):
        """Извлечь атрибут signingTime из подписи формата CMS (через openssl)."""
        try:
            out = subprocess.run(
                ["openssl", "asn1parse", "-in", p7s_path, "-inform", "DER"],
                capture_output=True, text=True,
            ).stdout.splitlines()
        except FileNotFoundError:
            return None
        for i, line in enumerate(out):
            if "signingTime" in line:
                for j in range(i + 1, min(i + 4, len(out))):
                    if "UTCTIME" in out[j] or "GENERALIZEDTIME" in out[j]:
                        try:
                            return self._parse_asn1_time(out[j].rsplit(":", 1)[-1])
                        except Exception:
                            return None
        return None

    def analyze_timestamp(self, file_path, signature_path):
        """
        Проанализировать время подписания файла.
        Для CMS — извлекается атрибут signingTime (входит в подписанные атрибуты,
        то есть защищён подписью). Для сырой подписи встроенной метки нет, поэтому
        берётся время файла подписи (локальное, не защищённое).
        """
        info, findings = {}, []
        now = datetime.now(timezone.utc)

        if signature_path.endswith(".p7s"):
            t = self._extract_cms_signing_time(signature_path)
            if t is not None:
                info["Время подписания"] = t.strftime("%d.%m.%Y %H:%M:%S UTC")
                info["Источник метки"] = "атрибут signingTime внутри подписи CMS"
                info["Защищено подписью"] = "да (входит в подписанные атрибуты)"
                info["Тип метки"] = "самозаявленная (не доверенная служба времени RFC 3161)"
                info["Прошло с момента подписания"] = f"{(now - t).days} дн."
                if t > now + timedelta(minutes=5):
                    findings.append(("ПРЕДУПРЕЖДЕНИЕ", "метка времени в будущем — возможна подмена времени"))
            else:
                info["Время подписания"] = "не удалось извлечь (требуется openssl)"
        else:
            if os.path.exists(signature_path):
                mt = datetime.fromtimestamp(os.path.getmtime(signature_path), timezone.utc)
                info["Время подписания"] = mt.strftime("%d.%m.%Y %H:%M:%S UTC") + " (приблизительно)"
                info["Источник метки"] = "время изменения файла .sig (локальное)"
                info["Защищено подписью"] = "нет — сырая подпись не содержит метки времени"
                findings.append(("ИНФО", "сырой формат не хранит время; защищённая метка — в CMS либо через TSA (RFC 3161)"))
            else:
                info["Время подписания"] = "файл подписи не найден"
        return {"info": info, "findings": findings}

    # ===================================================================
    # АНАЛИЗ ЦЕПОЧКИ ДОВЕРИЯ
    # ===================================================================
    def analyze_chain(self, certs):
        """
        Проанализировать цепочку сертификатов [конечный, ..., корневой].
        Для каждого звена проверяется подпись ключом издателя, признак УЦ
        у издателя и длина пути; в конце оценивается доверие к корню.
        """
        info, findings = {}, []
        info["Длина цепочки"] = f"{len(certs)} сертификата"
        all_ok = True

        for i, cert in enumerate(certs):
            subj = cert.subject.rfc4514_string()
            is_root = cert.issuer == cert.subject
            issuer = cert if is_root else (certs[i + 1] if i + 1 < len(certs) else None)
            role = "корневой" if is_root else ("конечный" if i == 0 else "промежуточный")

            if issuer is None:
                findings.append(("КРИТИЧНО", f"для «{subj}» не найден издатель в цепочке"))
                all_ok = False
                info[f"Звено {i+1} ({role})"] = subj + " — издатель не найден"
                continue

            link_ok, _ = self.verifier._verify_cert_signature(cert, issuer.public_key())
            if not link_ok:
                all_ok = False
                findings.append(("КРИТИЧНО", f"подпись звена «{subj}» не подтверждена издателем"))
            # издатель должен быть удостоверяющим центром
            if not is_root:
                try:
                    bc = issuer.extensions.get_extension_for_class(x509.BasicConstraints).value
                    if not bc.ca:
                        findings.append(("ПРЕДУПРЕЖДЕНИЕ",
                                         f"издатель «{issuer.subject.rfc4514_string()}» не помечен как УЦ"))
                except x509.ExtensionNotFound:
                    findings.append(("ПРЕДУПРЕЖДЕНИЕ", "у издателя нет ограничения BasicConstraints"))
            info[f"Звено {i+1} ({role})"] = subj + (" — подпись подтверждена" if link_ok else " — подпись НЕ подтверждена")

        root = certs[-1]
        trusted = any(root == ca for ca in self.verifier.trusted_certs) if self.verifier.trusted_certs else False
        info["Корень доверенный"] = "да" if trusted else "нет (не в хранилище доверенных)"
        if not trusted:
            findings.append(("ПРЕДУПРЕЖДЕНИЕ", "корневой сертификат не входит в доверенное хранилище"))
        return {"info": info, "findings": findings, "valid": all_ok and trusted}

    # ===================================================================
    # АНАЛИЗ КОНКРЕТНОГО ПОДПИСАННОГО ФАЙЛА (для присланных документов)
    # ===================================================================
    @staticmethod
    def _algo_from_cert(cert):
        """Определить семейство алгоритма подписи по типу ключа сертификата."""
        pub = cert.public_key()
        if isinstance(pub, rsa.RSAPublicKey):
            return "RSA"
        if isinstance(pub, ec.EllipticCurvePublicKey):
            return "ECDSA"
        if isinstance(pub, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
            return "Ed25519/Ed448"
        return "неизвестно"

    @staticmethod
    def _order_chain(certs):
        """Упорядочить сертификаты от конечного к корневому по связке issuer/subject."""
        if len(certs) <= 1:
            return list(certs)
        by_subj = {c.subject.rfc4514_string(): c for c in certs}
        issuers = {c.issuer.rfc4514_string() for c in certs}
        leaf = next((c for c in certs if c.subject.rfc4514_string() not in issuers), certs[0])
        ordered, cur, seen = [leaf], leaf, {leaf.subject.rfc4514_string()}
        while cur.issuer.rfc4514_string() != cur.subject.rfc4514_string():
            iss = by_subj.get(cur.issuer.rfc4514_string())
            if iss is None or iss.subject.rfc4514_string() in seen:
                break
            ordered.append(iss)
            seen.add(iss.subject.rfc4514_string())
            cur = iss
        return ordered

    def _single_cert_trust(self, cert):
        """Оценка доверия, когда сертификат один (промежуточных в подписи нет)."""
        self_signed = cert.issuer == cert.subject
        trusted = any(cert == ca for ca in self.verifier.trusted_certs) if self.verifier.trusted_certs else False
        info = {
            "Структура": "один сертификат (промежуточных в подписи нет)",
            "Самоподписанный": "да" if self_signed else "нет",
            "В доверенном хранилище": "да" if trusted else "нет",
        }
        findings = []
        if not trusted:
            findings.append(("ПРЕДУПРЕЖДЕНИЕ",
                             "сертификат не в доверенном хранилище — подлинность отправителя не подтверждена"))
        return {"info": info, "findings": findings,
                "valid": trusted if self.verifier.trusted_certs else None}

    def analyze_signed_file(self, document, signature, cert_path=None, save=True):
        """
        Полнейший анализ одного присланного файла: параметры подписи, паспорт
        сертификата подписавшего, цепочка/доверие, время подписания, проверка
        целостности (сравнение хешей) и итоговый вердикт валидности.
        Для CMS (.p7s) сертификаты берутся из самой подписи; для сырой (.sig)
        нужен файл сертификата. Возвращает blocks и итоговые вердикты.
        """
        blocks = []
        sig_valid = None
        cert_valid = None

        def emit(title, res):
            self._print_block(title, res["info"], res.get("findings"), res.get("valid"))
            blocks.append({"title": title, "info": res["info"],
                           "findings": res.get("findings", []), "valid": res.get("valid")})

        if signature.lower().endswith(".p7s"):
            certs = pkcs7.load_der_pkcs7_certificates(open(signature, "rb").read())
            ordered = self._order_chain(certs) if certs else []
            signer = ordered[0] if ordered else None

            if signer is not None:
                emit("Анализ подписи (формат CMS)", {"info": {
                    "Формат подписи": "CMS / PKCS#7 (.p7s), открепленная",
                    "Алгоритм подписи": self._algo_from_cert(signer),
                    "Хеш-функция": "SHA-256",
                    "Встроенных сертификатов": str(len(certs)),
                    "Подписанные атрибуты": "messageDigest (хеш документа), signingTime (время)",
                }})
                ca_res = self.analyze_certificate(signer)
                cert_valid = ca_res["valid"]
                emit("Анализ сертификата подписавшего (из CMS)", ca_res)

            if len(ordered) > 1:
                emit("Анализ цепочки доверия (из CMS)", self.analyze_chain(ordered))
            elif signer is not None:
                emit("Анализ доверия к сертификату", self._single_cert_trust(signer))

            emit("Анализ времени подписания (CMS)", self.analyze_timestamp(document, signature))
            emit("Проверка целостности (сравнение хешей)", self.analyze_integrity(document, signature))
            ca = cert_path or ("signer_cert.pem" if os.path.exists("signer_cert.pem") else None)
            res = self.verifier.check_cms(document, signature, ca_path=ca)
            sig_valid = res.get("signature_valid")
            self.verifier.print_report("Проверка подписи (CMS)", res)
        else:
            cert_path = cert_path or "signer_cert.pem"
            if not os.path.exists(cert_path):
                print(f"Не найден сертификат {cert_path}. Для сырой подписи укажите его третьим аргументом.")
                return {"blocks": [], "signature_valid": None, "certificate_valid": None}
            sa = self.analyze_signature(document, signature, cert_path)
            sig_valid = sa["valid"]
            emit("Анализ подписи документа", sa)
            with open(cert_path, "rb") as f:
                cert = x509.load_pem_x509_certificate(f.read())
            ca_res = self.analyze_certificate(cert)
            cert_valid = ca_res["valid"]
            emit("Анализ сертификата подписавшего", ca_res)
            emit("Анализ доверия к сертификату", self._single_cert_trust(cert))
            emit("Проверка целостности (сравнение хешей)", self.analyze_integrity(document, signature))
            emit("Анализ времени подписания", self.analyze_timestamp(document, signature))

        if save:
            self.save_report(blocks)
        return {"blocks": blocks, "signature_valid": sig_valid, "certificate_valid": cert_valid}

    def analyze_folder(self, folder="."):
        """
        Пакетный анализ: найти в папке все подписи (.p7s/.sig), сопоставить
        каждую с её документом, проанализировать и вывести сводку. Общий
        аналитический отчёт по всем файлам сохраняется в HTML/JSON.
        """
        sig_exts = (".p7s", ".sig")
        sigs = [f for f in sorted(os.listdir(folder))
                if f.lower().endswith(sig_exts) and not f.startswith("_") and f != "requirements.txt"]
        if not sigs:
            print("В папке не найдено файлов подписей (.p7s/.sig).")
            return

        print("=" * 70)
        print(f"ПАКЕТНЫЙ АНАЛИЗ ПАПКИ: найдено подписей — {len(sigs)}")
        print("=" * 70)

        all_blocks, summary = [], []
        for sig in sigs:
            base = sig
            for e in sig_exts:
                if base.lower().endswith(e):
                    base = base[:-len(e)]
                    break
            if not os.path.isfile(os.path.join(folder, base)):
                print(f"\n[ПРОПУСК] {sig}: документ «{base}» не найден рядом")
                summary.append((sig, "пропуск", "нет документа"))
                continue

            print(f"\n########## {sig}  (документ: {base}) ##########")
            r = self.analyze_signed_file(os.path.join(folder, base),
                                         os.path.join(folder, sig), save=False)
            for b in r["blocks"]:
                all_blocks.append({**b, "title": f"[{sig}] " + b["title"]})
            sv = "ПОДЛИННА" if r["signature_valid"] else ("НЕ ПОДТВ." if r["signature_valid"] is not None else "—")
            cv = "доверен" if r["certificate_valid"] else ("замечания" if r["certificate_valid"] is not None else "—")
            summary.append((sig, sv, cv))

        # Итоговая сводка по папке.
        print("\n" + "=" * 70)
        print("СВОДКА ПО ПАПКЕ")
        print("=" * 70)
        print(f"  {'Файл подписи':32}{'Подпись':14}{'Сертификат':12}")
        print("  " + "-" * 56)
        for name, sv, cv in summary:
            print(f"  {name:32}{sv:14}{cv:12}")

        if all_blocks:
            self.save_report(all_blocks)

    # ===================================================================
    # СРАВНИТЕЛЬНЫЙ АНАЛИЗ АЛГОРИТМОВ
    # ===================================================================
    def compare_algorithms(self, iterations=50):
        """Сравнить алгоритмы по стойкости, размеру подписи и скорости (замер)."""
        message = b"benchmark message for digital signature analysis" * 4
        rows = []

        def bench(name, sec_bits, keygen, signer, verifier, det):
            key = keygen()
            t0 = time.perf_counter()
            for _ in range(iterations):
                sig = signer(key)
            t_sign = (time.perf_counter() - t0) / iterations * 1000
            t0 = time.perf_counter()
            for _ in range(iterations):
                verifier(key, sig)
            t_verify = (time.perf_counter() - t0) / iterations * 1000
            rows.append({
                "name": name, "security_bits": sec_bits, "sig_size": len(sig),
                "sign_ms": round(t_sign, 3), "verify_ms": round(t_verify, 3),
                "deterministic": det,
            })

        bench("RSA-2048", 112,
              lambda: rsa.generate_private_key(public_exponent=65537, key_size=2048),
              lambda k: k.sign(message, padding.PKCS1v15(), hashes.SHA256()),
              lambda k, s: k.public_key().verify(s, message, padding.PKCS1v15(), hashes.SHA256()),
              "да")
        bench("RSA-3072", 128,
              lambda: rsa.generate_private_key(public_exponent=65537, key_size=3072),
              lambda k: k.sign(message, padding.PKCS1v15(), hashes.SHA256()),
              lambda k, s: k.public_key().verify(s, message, padding.PKCS1v15(), hashes.SHA256()),
              "да")
        bench("ECDSA P-256", 128,
              lambda: ec.generate_private_key(ec.SECP256R1()),
              lambda k: k.sign(message, ec.ECDSA(hashes.SHA256())),
              lambda k, s: k.public_key().verify(s, message, ec.ECDSA(hashes.SHA256())),
              "нет")
        bench("Ed25519", 128,
              lambda: ed25519.Ed25519PrivateKey.generate(),
              lambda k: k.sign(message),
              lambda k, s: k.public_key().verify(s, message),
              "да")
        return rows

    # ===================================================================
    # ВЫВОД ОТЧЁТА
    # ===================================================================
    @staticmethod
    def _print_block(title, info, findings=None, valid=None):
        print("\n" + "=" * 70)
        print(title)
        print("=" * 70)
        for k, v in info.items():
            print(f"  {k:32}: {v}")
        if valid is not None:
            print(f"  {'Итоговая проверка':32}: {'ПРОЙДЕНА' if valid else 'НЕ ПРОЙДЕНА'}")
        if findings is not None:
            if findings:
                print("  Выявленные риски:")
                for sev, msg in findings:
                    print(f"    [{sev}] {msg}")
            else:
                print("  Риски: не выявлено")

    @staticmethod
    def print_comparison(rows):
        print("\n" + "=" * 70)
        print("СРАВНИТЕЛЬНЫЙ АНАЛИЗ АЛГОРИТМОВ ПОДПИСИ")
        print("=" * 70)
        hdr = f"  {'Алгоритм':14}{'Стойкость':12}{'Подпись':10}{'Подпись,мс':12}{'Проверка,мс':12}{'Детерм.':8}"
        print(hdr)
        print("  " + "-" * (len(hdr) - 2))
        for r in rows:
            print(f"  {r['name']:14}{str(r['security_bits'])+' бит':12}"
                  f"{str(r['sig_size'])+' Б':10}{r['sign_ms']:<12}{r['verify_ms']:<12}{r['deterministic']:8}")

    # ===================================================================
    # ЭКСПОРТ АНАЛИТИЧЕСКОГО ОТЧЁТА (HTML / JSON)
    # ===================================================================
    @staticmethod
    def save_report(blocks, comparison=None,
                    html_path="analysis_report.html", json_path="analysis_report.json"):
        """Сохранить результаты анализа в файлы: машиночитаемый JSON и наглядный HTML."""
        import json as _json

        def esc(v):
            return (str(v).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"))

        with open(json_path, "w", encoding="utf-8") as f:
            _json.dump({"blocks": blocks, "comparison": comparison or []},
                       f, ensure_ascii=False, indent=2)

        sev = {"КРИТИЧНО": "#c0392b", "ПРЕДУПРЕЖДЕНИЕ": "#d68910", "ИНФО": "#2471a3"}
        h = ['<!doctype html><html lang="ru"><head><meta charset="utf-8">',
             '<title>Аналитический отчёт по ЭЦП</title><style>',
             'body{font-family:Segoe UI,Arial,sans-serif;max-width:900px;margin:24px auto;color:#222;padding:0 12px}',
             'h1{font-size:22px}h2{font-size:17px;border-bottom:1px solid #ddd;padding-bottom:4px;margin-top:26px}',
             'table{border-collapse:collapse;width:100%;margin:8px 0}td,th{border:1px solid #ccc;padding:6px 10px;font-size:14px;text-align:left}',
             'th{background:#eef}.k{color:#555;width:42%}.badge{padding:2px 8px;border-radius:4px;color:#fff;font-size:13px}',
             '.ok{background:#27ae60}.bad{background:#c0392b}.f{margin:3px 0;font-size:14px}</style></head><body>',
             '<h1>Аналитический отчёт: электронные цифровые подписи и сертификаты</h1>']
        for b in blocks:
            h.append(f"<h2>{esc(b['title'])}</h2><table>")
            for k, v in b["info"].items():
                h.append(f"<tr><td class='k'>{esc(k)}</td><td>{esc(v)}</td></tr>")
            h.append("</table>")
            if b.get("valid") is not None:
                cls, txt = ("ok", "ПРОЙДЕНА") if b["valid"] else ("bad", "НЕ ПРОЙДЕНА")
                h.append(f"<p>Итог: <span class='badge {cls}'>{txt}</span></p>")
            for s, msg in b.get("findings", []):
                h.append(f"<div class='f' style='color:{sev.get(s,'#555')}'>[{esc(s)}] {esc(msg)}</div>")
        if comparison:
            h.append("<h2>Сравнительный анализ алгоритмов</h2><table>"
                     "<tr><th>Алгоритм</th><th>Стойкость, бит</th><th>Подпись, байт</th>"
                     "<th>Подпись, мс</th><th>Проверка, мс</th><th>Детерм.</th></tr>")
            for r in comparison:
                h.append(f"<tr><td>{esc(r['name'])}</td><td>{r['security_bits']}</td>"
                         f"<td>{r['sig_size']}</td><td>{r['sign_ms']}</td>"
                         f"<td>{r['verify_ms']}</td><td>{esc(r['deterministic'])}</td></tr>")
            h.append("</table>")
        h.append("</body></html>")
        with open(html_path, "w", encoding="utf-8") as f:
            f.write("\n".join(h))
        print(f"\nАналитический отчёт сохранён: {html_path}")


if __name__ == "__main__":
    from cryptography.x509.oid import NameOID

    # Пакетный анализ всей папки: python analyze.py --all
    if len(sys.argv) == 2 and sys.argv[1] in ("--all", "-a", "all"):
        SignatureAnalyzer(trusted_cert_dir="trusted_certs").analyze_folder(".")
        sys.exit()

    # Режим анализа конкретного файла:
    #   python analyze.py <документ> <подпись.p7s|.sig> [сертификат.pem]
    if len(sys.argv) >= 3:
        az = SignatureAnalyzer(trusted_cert_dir="trusted_certs")
        document, signature = sys.argv[1], sys.argv[2]
        cert_arg = sys.argv[3] if len(sys.argv) > 3 else None
        print(f"АНАЛИЗ ФАЙЛА: {document} (подпись {signature})")
        az.analyze_signed_file(document, signature, cert_arg)
        sys.exit()

    print("МОДУЛЬ АНАЛИЗА ЭЛЕКТРОННЫХ ЦИФРОВЫХ ПОДПИСЕЙ И СЕРТИФИКАТОВ")
    az = SignatureAnalyzer(trusted_cert_dir="trusted_certs")
    report = []

    def emit(title, res):
        az._print_block(title, res["info"], res.get("findings"), res.get("valid"))
        report.append({"title": title, "info": res["info"],
                       "findings": res.get("findings", []), "valid": res.get("valid")})

    # 1) Анализ сертификатов разных типов.
    for cert_file, label in [("signer_cert.pem", "RSA"),
                             ("signer_cert_ec.pem", "ECDSA"),
                             ("signer_cert_ed.pem", "Ed25519")]:
        if os.path.exists(cert_file):
            with open(cert_file, "rb") as f:
                cert = x509.load_pem_x509_certificate(f.read())
            emit(f"Анализ сертификата ({label}): {cert_file}", az.analyze_certificate(cert))

    # 2) Анализ заведомо проблемного сертификата (RSA-1024, истёкший срок).
    try:
        weak_key = rsa.generate_private_key(public_exponent=65537, key_size=1024)
        wname = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Weak-Demo")])
        past = datetime.now(timezone.utc) - timedelta(days=400)
        weak_cert = (x509.CertificateBuilder().subject_name(wname).issuer_name(wname)
            .public_key(weak_key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(past).not_valid_after(past + timedelta(days=365))
            .sign(weak_key, hashes.SHA256()))
        emit("Анализ проблемного сертификата (RSA-1024, истёкший срок)",
             az.analyze_certificate(weak_cert))
    except Exception as e:
        print("  (не удалось создать демо-сертификат:", e, ")")

    # 3) Анализ цепочки доверия: корневой УЦ -> промежуточный -> конечный.
    chain, root = build_demo_hierarchy()
    az.verifier.trusted_certs.append(root)   # доверяем корню (для демонстрации)
    emit("Анализ цепочки доверия (Root CA -> Intermediate -> End Entity)",
         az.analyze_chain(chain))

    # 4) Анализ подписи документа и времени подписания.
    if os.path.exists("document.txt") and os.path.exists("private_key.pem"):
        from sign_document import sign_file, sign_file_cms
        sign_file("document.txt", "private_key.pem", "_analyze_demo.sig")
        sign_file_cms("document.txt", "private_key.pem", "signer_cert.pem", "_analyze_demo.p7s")
        emit("Анализ подписи документа: document.txt",
             az.analyze_signature("document.txt", "_analyze_demo.sig", "signer_cert.pem"))
        emit("Анализ времени подписания (формат CMS)",
             az.analyze_timestamp("document.txt", "_analyze_demo.p7s"))
        emit("Анализ времени подписания (сырая подпись)",
             az.analyze_timestamp("document.txt", "_analyze_demo.sig"))
        for _f in ("_analyze_demo.sig", "_analyze_demo.p7s"):
            if os.path.exists(_f):
                os.remove(_f)

    # 5) Сравнительный анализ алгоритмов (с замером скорости).
    rows = az.compare_algorithms()
    az.print_comparison(rows)

    # 6) Экспорт аналитического отчёта в файлы HTML и JSON.
    az.save_report(report, comparison=rows)
