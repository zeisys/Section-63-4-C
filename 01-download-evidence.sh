#!/usr/bin/env bash
set -uo pipefail

# ==============================================================================
# 1_download_evidence.sh
# Downloads all target YouTube videos, JSON metadata, descriptions, thumbnails,
# and VTT/SRT subtitles into ./digital_evidence/ and locks it with SHA-256.
# ==============================================================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
EVIDENCE_DIR="$SCRIPT_DIR/digital_evidence"

# 1. Dependency Check
for cmd in yt-dlp ffmpeg; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "[ERROR] '$cmd' is not installed or not in PATH."
    echo "  macOS (Homebrew): brew install yt-dlp ffmpeg"
    echo "  Ubuntu/Debian:    sudo apt update && sudo apt install -y ffmpeg python3-pip && python3 -m pip install -U yt-dlp"
    exit 1
  fi
done

if command -v sha256sum >/dev/null 2>&1; then
  HASH_WRITE=(sha256sum)
  HASH_CHECK=(sha256sum -c -)
elif command -v shasum >/dev/null 2>&1; then
  HASH_WRITE=(shasum -a 256)
  HASH_CHECK=(shasum -a 256 -c -)
else
  echo "[ERROR] Neither sha256sum nor shasum found."
  exit 1
fi

# 2. Prepare ./digital_evidence directory (unlock temporarily if re-running)
if [ -d "$EVIDENCE_DIR" ]; then
  chmod -R u+w "$EVIDENCE_DIR" 2>/dev/null || true
fi
mkdir -p "$EVIDENCE_DIR"
cd "$EVIDENCE_DIR" || exit 1

echo "[INFO] Saving digital evidence to: $EVIDENCE_DIR"

# 3. Write Target URLs
cat << 'EOF' > urls.txt
https://www.youtube.com/watch?v=B7fFjzV6cso
https://www.youtube.com/watch?v=78ljxe487Pc
https://www.youtube.com/watch?v=iUszC7WwvMc
https://www.youtube.com/watch?v=kkdjDGOC2QE
https://www.youtube.com/watch?v=sAR6KJrYgTk
https://www.youtube.com/watch?v=UCyP7mJHMGQ
https://www.youtube.com/watch?v=ACLJqqbSFfw
https://www.youtube.com/watch?v=5qPx_wB4OGk
EOF

# 4. Download Videos, Metadata JSON, Descriptions, Thumbnails & Subtitles
echo "[INFO] Starting yt-dlp batch capture..."
yt-dlp \
  --ignore-errors \
  --no-overwrites \
  --batch-file urls.txt \
  --format "bv*[ext=mp4]+ba[ext=m4a]/b[ext=mp4]/bv*+ba/b" \
  --merge-output-format mp4 \
  --write-info-json \
  --write-description \
  --write-thumbnail \
  --write-subs \
  --write-auto-subs \
  --sub-langs "ml.*,en.*" \
  --sub-format "vtt" \
  --convert-subs srt \
  --keep-video \
  --sleep-subtitles 5 \
  --output "%(upload_date)s_%(id)s_%(channel)s/%(id)s_%(title).80B.%(ext)s" \
  2>&1 | tee -a download_session.log

# 5. Generate SHA-256 Cryptographic Manifest inside ./digital_evidence
HOST_NAME="$(scutil --get ComputerName 2>/dev/null || hostname)"
OS_INFO="$(uname -a)"
YTDLP_VER="$(yt-dlp --version)"
FFMPEG_VER="$(ffmpeg -version | head -n 1)"
CAPTURE_UTC="$(date -u '+%Y-%m-%d %H:%M:%S UTC')"

echo "[INFO] Computing SHA-256 hashes for all files in digital_evidence..."
rm -f SHA256_MANIFEST.txt

{
  echo "=============================================================================="
  echo "ELECTRONIC EVIDENCE ARCHIVE & SHA-256 MANIFEST"
  echo "Generated (UTC) : $CAPTURE_UTC"
  echo "Host Device     : $HOST_NAME"
  echo "OS / Kernel     : $OS_INFO"
  echo "Current User    : $(whoami)"
  echo "yt-dlp Version  : $YTDLP_VER"
  echo "ffmpeg Version  : $FFMPEG_VER"
  echo "Archive Folder  : digital_evidence"
  echo "Archive Path    : $EVIDENCE_DIR"
  echo "=============================================================================="
  echo ""
  find . -type f \
    ! -name "SHA256_MANIFEST.txt" \
    ! -name ".DS_Store" \
    ! -name "Thumbs.db" \
    -print0 \
    | sort -z \
    | xargs -0 "${HASH_WRITE[@]}"
} > SHA256_MANIFEST.txt

# 6. Immediate Self-Check
echo "[INFO] Verifying SHA-256 manifest integrity..."
if ! grep -E '^[0-9a-f]{64} ' SHA256_MANIFEST.txt | "${HASH_CHECK[@]}"; then
  echo "[ERROR] Hash self-check failed!"
  exit 1
fi

# 7. Lock ./digital_evidence Read-Only
chmod -R a-w "$EVIDENCE_DIR"

echo ""
echo "[DONE] Digital evidence captured and locked read-only at:"
echo "       $EVIDENCE_DIR"
echo "       Manifest: $EVIDENCE_DIR/SHA256_MANIFEST.txt"
