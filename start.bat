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

rem Bulk port scan engine (optional): built once when Go is installed. Without it only that feature is shown as unavailable.
where go >nul 2>nul
if not errorlevel 1 if not exist "bin\ipscope-scan.exe" (
  echo 대량 포트 스캔 엔진을 빌드합니다...
  if not exist bin mkdir bin
  pushd goscan
  set GOTOOLCHAIN=local
  go build -trimpath -ldflags "-s -w" -o ..\bin\ipscope-scan.exe .
  if errorlevel 1 echo 엔진을 빌드하지 못했습니다. 대량 포트 스캔 없이 계속합니다.
  popd
)

set IPSCOPE_OPEN=1
".venv\Scripts\python.exe" app.py
echo IPScope가 종료되었습니다.
pause
