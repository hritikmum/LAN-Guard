@echo off
cd /d "%~dp0"
if not exist backend\.venv\Scripts\python.exe (
  py -m venv backend\.venv
)
backend\.venv\Scripts\python.exe -m pip install -r backend\requirements.txt
backend\.venv\Scripts\python.exe -m uvicorn backend.main:app --reload --host 127.0.0.1 --port 8001
