@echo off
cd /d "%~dp0"
start "LayerGuard Backend" cmd /k call "%~dp0start_backend.bat"
timeout /t 3 /nobreak >nul
start "LayerGuard Frontend" cmd /k call "%~dp0start_frontend.bat"
