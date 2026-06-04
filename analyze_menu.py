"""
analyze_menu.py
Удобное меню для анализа и подписания файлов (запускается через .bat).

Скрипт сам находит документы и файлы подписей в текущей папке и предлагает
выбрать нужный из списка — не нужно вручную набирать длинные команды.
Действия: проанализировать подписанный файл, подписать файл, полная
демонстрация анализа.
"""

import os
import sys

SKIP = {"requirements.txt"}
DOC_EXTS = (".docx", ".pdf", ".txt")
SIG_EXTS = (".p7s", ".sig")


def list_files(exts):
    """Список обычных файлов в текущей папке с нужными расширениями."""
    out = []
    for name in sorted(os.listdir(".")):
        if not os.path.isfile(name):
            continue
        if name in SKIP or name.startswith("_"):
            continue
        if name.lower().endswith(exts):
            out.append(name)
    return out


def choose(prompt, items):
    """Показать нумерованный список и вернуть выбранный элемент (или None)."""
    if not items:
        print("  (подходящих файлов не найдено)")
        return None
    print("\n" + prompt)
    for i, it in enumerate(items, 1):
        print(f"  {i}. {it}")
    print("  0. Отмена")
    while True:
        ans = input("Введите номер: ").strip()
        if ans == "0":
            return None
        if ans.isdigit() and 1 <= int(ans) <= len(items):
            return items[int(ans) - 1]
        print("  Неверный номер, попробуйте ещё раз.")


def action_analyze():
    """Проанализировать подписанный файл, выбрав подпись из списка."""
    from analyze import SignatureAnalyzer
    sigs = list_files(SIG_EXTS)
    sig = choose("Какой файл подписи проанализировать?", sigs)
    if not sig:
        return

    # документ, к которому относится подпись
    base = sig
    for ext in SIG_EXTS:
        if base.lower().endswith(ext):
            base = base[: -len(ext)]
            break
    if os.path.isfile(base):
        doc = base
        print(f"  Документ определён автоматически: {doc}")
    else:
        doc = choose("Выберите документ, к которому относится подпись:", list_files(DOC_EXTS))
        if not doc:
            return

    cert = None
    if sig.lower().endswith(".sig"):
        if os.path.isfile("signer_cert.pem"):
            cert = "signer_cert.pem"
        else:
            pems = [f for f in list_files((".pem",)) if "private" not in f.lower()]
            cert = choose("Выберите сертификат подписавшего:", pems)
            if not cert:
                return

    print("\n" + "=" * 70)
    SignatureAnalyzer(trusted_cert_dir="trusted_certs").analyze_signed_file(doc, sig, cert)


def action_analyze_all():
    """Проанализировать все подписанные файлы в папке."""
    from analyze import SignatureAnalyzer
    SignatureAnalyzer(trusted_cert_dir="trusted_certs").analyze_folder(".")


def action_sign():
    """Подписать выбранный документ."""
    from sign_document import sign_file, sign_file_cms
    if not os.path.isfile("private_key.pem"):
        print("  Нет private_key.pem — сначала запустите generate_cert.py.")
        return
    doc = choose("Какой документ подписать?", list_files(DOC_EXTS))
    if not doc:
        return
    fmt = choose("В каком формате?", ["Сырая .sig", "CMS .p7s", "Оба формата"])
    if not fmt:
        return
    if fmt in ("Сырая .sig", "Оба формата"):
        sign_file(doc, "private_key.pem", doc + ".sig")
    if fmt in ("CMS .p7s", "Оба формата"):
        if os.path.isfile("signer_cert.pem"):
            sign_file_cms(doc, "private_key.pem", "signer_cert.pem", doc + ".p7s")
        else:
            print("  Нет signer_cert.pem — CMS-подпись пропущена.")


def action_demo():
    """Запустить полную демонстрацию анализа."""
    import subprocess
    subprocess.run([sys.executable, "analyze.py"])


def main():
    while True:
        print("\n" + "=" * 70)
        print("  МОДУЛЬ АНАЛИЗА ЭЦП — МЕНЮ")
        print("=" * 70)
        print("  1. Проанализировать подписанный файл")
        print("  2. Проанализировать ВСЕ подписанные файлы в папке")
        print("  3. Подписать файл")
        print("  4. Полная демонстрация анализа")
        print("  0. Выход")
        choice = input("\nВыберите действие: ").strip()
        if choice == "1":
            action_analyze()
        elif choice == "2":
            action_analyze_all()
        elif choice == "3":
            action_sign()
        elif choice == "4":
            action_demo()
        elif choice == "0":
            break
        else:
            print("  Неизвестный пункт меню.")


if __name__ == "__main__":
    main()
