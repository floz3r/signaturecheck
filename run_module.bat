@echo off
chcp 65001 >nul
cd /d %~dp0
echo [1/3] Generaciya klyucha i sertifikata...
python generate_cert.py
echo.
echo [2/3] Podpisanie dokumentov...
python sign_document.py
echo.
echo [3/3] Analiz podpisey...
python KURSOVAYA.py
echo.
pause
