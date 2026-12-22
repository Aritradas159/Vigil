@echo off
setlocal

echo === Vigil One-Command Setup ^& Launch ===

if not exist ".env" (
  if exist ".env.example" (
    copy /Y ".env.example" ".env" >nul
    echo [INFO] Created .env from .env.example ^(edit GROQ_API_KEY to enable Live GroqCloud mode^).
  )
)

python -m pip install -q -r requirements.txt
if errorlevel 1 exit /b 1

python -m unittest discover -s tests -v
if errorlevel 1 exit /b 1

echo [INFO] Starting Vigil SRE Mission Control at http://127.0.0.1:8000
python -m uvicorn vigil.api:app --host 127.0.0.1 --port 8000
