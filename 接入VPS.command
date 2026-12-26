#!/bin/zsh
# 根目录双击即可。按入口文件签名(app.py + remote.py 同目录)自动定位面板目录,
# 不依赖固定目录名或路径,适应不同主机与后续重构搬家。
cd -- "$(dirname -- "$0")" || exit 1
DIR=""
while IFS= read -r cand; do
  d="$(dirname -- "$cand")"
  if [ -f "$d/app.py" ] && [ -f "$d/enroll.py" ]; then DIR="$d"; break; fi
done < <(find . -type f -name remote.py -not -path '*/.local/*' 2>/dev/null)
if [ -z "$DIR" ]; then
  echo "找不到面板目录(需含 app.py / remote.py / enroll.py),请确认本项目完整。"; exit 1
fi
cd -- "$DIR" || exit 1
exec python3 enroll.py "$@"
