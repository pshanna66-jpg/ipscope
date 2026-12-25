@echo off
rem IPScope start file (Windows). Double-click: prepares what is needed, starts the app and opens the browser.
chcp 65001 >nul
cd /d "%~dp0"

set "PY="
where py >nul 2>nul && set "PY=py -3"
if not defined PY (where python >nul 2>nul && set "PY=python")
if not defined PY (
  echo Python 3.9 이상을 찾지 못했습니다. https://www.python.org/downloads/ 에서 설치한 뒤 다시 실행하세요.
  pause
  exit /b 1
)

if not exist ".venv\Scripts\python.exe" (
  echo 처음 실행: 필요한 패키지를 설치합니다 ^(1-2분 걸릴 수 있습니다^)...
  %PY% -m venv .venv
  if errorlevel 1 (
    echo 가상 환경을 만들지 못했습니다.
    pause
    exit /b 1
  )
  ".venv\Scripts\python.exe" -m pip install --quiet -r requirements.txt
  if errorlevel 1 (
    rmdir /s /q .venv
    echo 패키지를 설치하지 못했습니다. 인터넷 연결을 확인하세요.
    pause
    exit /b 1
  )
)

set IPSCOPE_OPEN=1
".venv\Scripts\python.exe" app.py
echo IPScope가 종료되었습니다.
pause
