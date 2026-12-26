@echo off
rem 根目录双击即可。按入口文件签名(app.py + remote.py + enroll.py 同目录)自动定位,
rem 不依赖固定目录名或路径,适应不同主机与后续重构搬家。
cd /d "%~dp0"
set "DIR="
for /r %%F in (remote.py) do (
  if exist "%%~dpFapp.py" if exist "%%~dpFenroll.py" if not defined DIR set "DIR=%%~dpF"
)
if not defined DIR (
  echo 找不到面板目录(需含 app.py / remote.py / enroll.py),请确认本项目完整。
  exit /b 1
)
cd /d "%DIR%"
python -X utf8 enroll.py %*
