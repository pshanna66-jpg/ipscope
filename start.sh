#!/bin/bash
# IPScope 시작 파일 (macOS · Linux). 터미널에서 ./start.sh 로 실행하면 필요한 것을 준비하고 앱을 켠 뒤 브라우저를 엽니다.
cd "$(dirname "$0")" || exit 1

PY=""
for candidate in python3.13 python3.12 python3.11 python3.10 python3; do
  if command -v "$candidate" >/dev/null 2>&1 && "$candidate" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)' 2>/dev/null; then
    PY="$candidate"
    break
  fi
done
if [ -z "$PY" ]; then
  echo "Python 3.9 이상을 찾지 못했습니다. https://www.python.org/downloads/ 에서 설치한 뒤 다시 실행하세요."
  read -r -p "Enter 키를 누르면 닫힙니다."
  exit 1
fi

if [ ! -x .venv/bin/python ]; then
  echo "처음 실행: 필요한 패키지를 설치합니다 (1–2분 걸릴 수 있습니다)…"
  "$PY" -m venv .venv || { read -r -p "가상 환경을 만들지 못했습니다. Enter 키를 누르면 닫힙니다."; exit 1; }
  .venv/bin/python -m pip install --quiet --upgrade pip
  if ! .venv/bin/python -m pip install --quiet -r requirements.txt; then
    rm -rf .venv
    read -r -p "패키지를 설치하지 못했습니다. 인터넷 연결을 확인하세요. Enter 키를 누르면 닫힙니다."
    exit 1
  fi
fi

IPSCOPE_OPEN=1 .venv/bin/python app.py
read -r -p "IPScope가 종료되었습니다. Enter 키를 누르면 닫힙니다."
