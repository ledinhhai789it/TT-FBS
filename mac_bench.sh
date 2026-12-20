#!/usr/bin/env bash
# TT-FBS: chạy lại phép đo thời gian (Mục 7.1, Hình 1) trên máy Mac.
# Cách dùng:  cd vào thư mục chứa file này rồi chạy:  bash mac_bench.sh
# Kết quả nằm trong thư mục results_mac/ ngay cạnh file này.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; cd "$HERE"
OUT="$HERE/results_mac"; mkdir -p "$OUT"
export OQS_INSTALL_PATH="$HOME/_oqs"
VENV="$HOME/ttfbs-venv"

echo "== 1/5 Kiểm tra Homebrew và công cụ build"
xcode-select -p >/dev/null 2>&1 || { echo "Cần Xcode Command Line Tools: chạy 'xcode-select --install' rồi chạy lại script."; exit 1; }
command -v brew >/dev/null 2>&1 || { echo "Cần Homebrew: xem https://brew.sh rồi chạy lại script."; exit 1; }
brew install cmake ninja python@3.12

echo "== 2/5 Build liboqs 0.15.0 vào $OQS_INSTALL_PATH (bỏ qua nếu đã có)"
if [ ! -f "$OQS_INSTALL_PATH/lib/liboqs.dylib" ]; then
  B="$(mktemp -d)"
  git clone --depth 1 --branch 0.15.0 https://github.com/open-quantum-safe/liboqs.git "$B/liboqs"
  cmake -S "$B/liboqs" -B "$B/build" -GNinja -DBUILD_SHARED_LIBS=ON -DOQS_BUILD_ONLY_LIB=ON \
        -DOQS_USE_OPENSSL=OFF -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX="$OQS_INSTALL_PATH"
  cmake --build "$B/build" && cmake --install "$B/build"
fi

echo "== 3/5 Tạo môi trường Python $VENV"
PY="$(brew --prefix)/bin/python3.12"
[ -x "$VENV/bin/python" ] || "$PY" -m venv "$VENV"
"$VENV/bin/pip" install -q --upgrade pip
"$VENV/bin/pip" install -q numpy gmpy2 scipy matplotlib liboqs-python==0.16.0

echo "== 4/5 Ghi thông tin máy"
{
  echo "chip: $(sysctl -n machdep.cpu.brand_string)"
  echo "model: $(sysctl -n hw.model)"
  echo "cores: $(sysctl -n hw.ncpu)  (perf: $(sysctl -n hw.perflevel0.physicalcpu 2>/dev/null || echo ?))"
  echo "memory_GB: $(( $(sysctl -n hw.memsize) / 1073741824 ))"
  echo "macOS: $(sw_vers -productVersion)"
  echo "python: $("$VENV/bin/python" -V 2>&1)"
  echo "numpy: $("$VENV/bin/python" -c 'import numpy; print(numpy.__version__)')"
  echo "gmpy2: $("$VENV/bin/python" -c 'import gmpy2; print(gmpy2.version())')"
  echo "liboqs: 0.15.0 (OQS_USE_OPENSSL=OFF)"
  echo "date: $(date '+%Y-%m-%d %H:%M %Z')"
} | tee "$OUT/machine.txt"

echo "== 5/5 Chạy benchmark (vài phút; hãy cắm sạc và đóng các ứng dụng nặng)"
mkdir -p results
export OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 VECLIB_MAXIMUM_THREADS=1 MKL_NUM_THREADS=1
"$VENV/bin/python" bench.py 2>&1 | tee "$OUT/bench_log.txt"
cp results/bench.json "$OUT/bench_mac.json"
echo
echo "XONG. Gửi lại thư mục: $OUT  (machine.txt, bench_mac.json, bench_log.txt)"
