#!/usr/bin/env bash
# Warden Stealer sample download from MalwareBazaar (abuse.ch), for Kali Linux.
#
# What it does
#   For each SHA-256 in the hash list: get_info (metadata JSON), then get_file (zip).
#   Each sample goes into its own folder: <out>/<sha256>/<sha256>.zip + info.json
#   Zips stay encrypted (password: infected). Nothing is extracted or run.
#   A provenance log (CSV) records UTC time, hash, result and the zip's own SHA-256.
#   Safe to re-run: samples already downloaded are skipped.
#
# Usage
#   export MB_KEY='PASTE_YOUR_PERSONAL_ABUSE_CH_AUTH_KEY'   # from https://auth.abuse.ch
#   bash mb_download.sh priority_hashes.txt                    # the 23 named samples first
#   bash mb_download.sh all_hashes.txt                         # all 1,071 public hashes
#   Optional: OUT=~/warden_samples SLEEP=1 bash mb_download.sh all_hashes.txt
#
# Run it inside an isolated analysis VM. Do not paste the key anywhere else.
set -u
command -v jq >/dev/null || { echo "install jq first: sudo apt install -y jq"; exit 1; }
LIST="${1:?give a hash list file, e.g. priority_hashes.txt}"
: "${MB_KEY:?set MB_KEY to your MalwareBazaar Auth-Key first}"
OUT="${OUT:-$HOME/warden_samples}"
SLEEP="${SLEEP:-1}"
API="https://mb-api.abuse.ch/api/v1/"
LOG="$OUT/download_log.csv"
mkdir -p "$OUT"
[ -f "$LOG" ] || echo "utc_time,sha256,result,zip_bytes,zip_sha256,mb_first_seen,mb_signature,mb_tags" > "$LOG"

grep -Eio '^[0-9a-f]{64}' "$LIST" | tr 'A-F' 'a-f' | awk '!s[$0]++' | while read -r H; do
  D="$OUT/$H"
  if [ -s "$D/$H.zip" ]; then echo "skip  $H (already have it)"; continue; fi
  mkdir -p "$D"
  NOW=$(date -u +%Y-%m-%dT%H:%M:%SZ)

  # 1) metadata
  curl -s -m 60 -X POST "$API" -H "Auth-Key: $MB_KEY" \
       --data-urlencode "query=get_info" --data-urlencode "hash=$H" -o "$D/info.json"
  STATUS=$(jq -r '.query_status // "error"' "$D/info.json" 2>/dev/null)
  if [ "$STATUS" != "ok" ]; then
    echo "miss  $H ($STATUS)"
    echo "$NOW,$H,info_$STATUS,,,,," >> "$LOG"
    rmdir "$D" 2>/dev/null || true
    sleep "$SLEEP"; continue
  fi
  FIRST=$(jq -r '.data[0].first_seen // ""' "$D/info.json")
  SIG=$(jq -r '.data[0].signature // ""' "$D/info.json")
  TAGS=$(jq -r '(.data[0].tags // []) | join(";")' "$D/info.json")

  # 2) sample (password-protected zip)
  curl -s -m 300 -X POST "$API" -H "Auth-Key: $MB_KEY" \
       --data-urlencode "query=get_file" --data-urlencode "sha256_hash=$H" -o "$D/$H.zip"
  if [ "$(head -c 2 "$D/$H.zip")" = "PK" ]; then
    chmod 400 "$D/$H.zip"
    SZ=$(stat -c %s "$D/$H.zip"); ZS=$(sha256sum "$D/$H.zip" | cut -d' ' -f1)
    echo "ok    $H ($SZ bytes, $SIG)"
    echo "$NOW,$H,ok,$SZ,$ZS,$FIRST,$SIG,$TAGS" >> "$LOG"
  else
    R=$(jq -r '.query_status // "not_zip"' "$D/$H.zip" 2>/dev/null || echo not_zip)
    mv "$D/$H.zip" "$D/get_file_error.json"
    echo "fail  $H ($R)"
    echo "$NOW,$H,file_$R,,,$FIRST,$SIG,$TAGS" >> "$LOG"
  fi
  sleep "$SLEEP"
done

echo
echo "Done. Samples in $OUT, log in $LOG"
echo "Counts: $(cut -d, -f3 "$LOG" | tail -n +2 | sort | uniq -c | tr '\n' ' ')"
echo "Zips are password 'infected'. Do not extract outside the VM."
