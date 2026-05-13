@echo off
chcp 65001 >nul
cd /d "%~dp0"

pip show pystray >nul 2>&1
if %errorlevel% neq 0 (
    echo [NetShift] First launch: installing dependencies...
    pip install pystray pillow keyboard --quiet --disable-pip-version-check
    echo [NetShift] Done. Starting...
)

start "" pythonw "%~dp0proxy_toggle.py"
