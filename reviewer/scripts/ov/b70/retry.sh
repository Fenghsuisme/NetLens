#!/usr/bin/env bash
# B70 VM：xe 驅動偶發 compute job timeout（新 context 的前幾十個 job 內，兩張卡都會發生），
# OpenVINO 端表現為 [GPU] clFinish CL_OUT_OF_RESOURCES 並 abort。卡 reset 後重跑即正常。
# 用法：bash scripts/ov/b70/retry.sh <最多次數> <指令…>；每次嘗試記錄到 docs/ov_results/b70/retry_log.jsonl
n=$1; shift
LOG="$(cd "$(dirname "$0")/../../.." && pwd)/docs/ov_results/b70/retry_log.jsonl"
mkdir -p "$(dirname "$LOG")"
for i in $(seq 1 $n); do
  "$@"; rc=$?
  printf '{"timestamp":"%s","attempt":%d,"rc":%d,"cmd":"%s"}\n' "$(date -Is)" $i $rc "$(echo "$*" | cut -c1-200 | sed 's/"/\\"/g')" >> "$LOG"
  [ $rc -eq 0 ] && exit 0
  echo "[retry] attempt $i failed rc=$rc" >&2; sleep 3
done
exit $rc
