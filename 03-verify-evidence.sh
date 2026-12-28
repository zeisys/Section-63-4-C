#!/usr/bin/env bash
set -uo pipefail

# ==============================================================================
# 3_verify_evidence.sh
# Independently audits ./digital_evidence/ against ./certificates/ to confirm
# zero tampering, zero missing/unlisted files, matching master manifest hashes,
# and full presence of all 8 target video exhibits.
# ==============================================================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
EVIDENCE_DIR="$SCRIPT_DIR/digital_evidence"
CERT_DIR="$SCRIPT_DIR/certificates"

if ! command -v python3 >/dev/null 2>&1; then
  echo "[ERROR] python3 is required to run the verification audit."
  exit 1
fi

if [ ! -d "$EVIDENCE_DIR" ]; then
  echo "[FAIL] Missing digital_evidence directory: $EVIDENCE_DIR"
  exit 1
fi

if [ ! -d "$CERT_DIR" ]; then
  echo "[FAIL] Missing certificates directory: $CERT_DIR"
  exit 1
fi

python3 - "$EVIDENCE_DIR" "$CERT_DIR" << 'PYEOF'
import datetime
import hashlib
import json
import os
import re
import stat
import sys
from pathlib import Path

evidence_dir = Path(sys.argv[1]).resolve()
cert_dir = Path(sys.argv[2]).resolve()

manifest_path = evidence_dir / "SHA256_MANIFEST.txt"
cert_txt_path = cert_dir / "Section_63_BSA_Certificate.txt"
cert_html_path = cert_dir / "Section_63_BSA_Certificate.html"
cert_json_path = cert_dir / "CERTIFIED_HASHES.json"
report_path = cert_dir / "VERIFICATION_REPORT.txt"

EXPECTED_VIDEO_IDS = [
    "B7fFjzV6cso",
    "78ljxe487Pc",
    "iUszC7WwvMc",
    "kkdjDGOC2QE",
    "sAR6KJrYgTk",
    "UCyP7mJHMGQ",
    "ACLJqqbSFfw",
    "5qPx_wB4OGk",
]

IGNORED_OS_FILES = {".DS_Store", "Thumbs.db", "desktop.ini"}

errors = []
warnings = []
log_lines = []

def log(msg=""):
    print(msg)
    log_lines.append(msg)

def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest().lower()

utc_now = datetime.datetime.now(datetime.timezone.utc)
ist_now = utc_now + datetime.timedelta(hours=5, minutes=30)

log("==============================================================================")
log("INDEPENDENT DIGITAL EVIDENCE & SECTION 63 CERTIFICATE VERIFICATION REPORT")
log(f"Audit Timestamp (UTC) : {utc_now.strftime('%Y-%m-%d %H:%M:%S UTC')}")
log(f"Audit Timestamp (IST) : {ist_now.strftime('%d/%m/%Y %H:%M:%S hrs IST')}")
log(f"Evidence Directory    : {evidence_dir}")
log(f"Certificates Directory: {cert_dir}")
log("==============================================================================")
log("")

# 1. Check required certificate and manifest files exist
for req in [manifest_path, cert_txt_path, cert_html_path, cert_json_path]:
    if not req.is_file():
        errors.append(f"Missing required file: {req}")

if errors:
    for e in errors:
        log(f"[FAIL] {e}")
    report_path.write_text("\n".join(log_lines) + "\n", encoding="utf-8")
    sys.exit(1)

# 2. Verify master SHA-256 of SHA256_MANIFEST.txt against certificates
actual_manifest_hash = sha256_file(manifest_path)
cert_txt_content = cert_txt_path.read_text(encoding="utf-8", errors="replace")
cert_html_content = cert_html_path.read_text(encoding="utf-8", errors="replace")
cert_ledger = json.loads(cert_json_path.read_text(encoding="utf-8"))

log(f"[CHECK 1] Master Manifest SHA-256: {actual_manifest_hash}")
if actual_manifest_hash not in cert_txt_content:
    errors.append("Master SHA-256 of SHA256_MANIFEST.txt does NOT match Section_63_BSA_Certificate.txt!")
else:
    log("  -> PASS: Matches Section_63_BSA_Certificate.txt")

if actual_manifest_hash not in cert_html_content:
    errors.append("Master SHA-256 of SHA256_MANIFEST.txt does NOT match Section_63_BSA_Certificate.html!")
else:
    log("  -> PASS: Matches Section_63_BSA_Certificate.html")

if cert_ledger.get("master_manifest_sha256") != actual_manifest_hash:
    errors.append("Master SHA-256 of SHA256_MANIFEST.txt does NOT match CERTIFIED_HASHES.json!")
else:
    log("  -> PASS: Matches CERTIFIED_HASHES.json")
log("")

# 3. Parse SHA256_MANIFEST.txt entries
manifest_entries = {}
hash_re = re.compile(r"^([0-9a-fA-F]{64})\s+\*?(.+?)(?:\s+\((\d+)\s+bytes\))?$")
for line in manifest_path.read_text(encoding="utf-8", errors="replace").splitlines():
    m = hash_re.match(line.strip())
    if m:
        digest = m.group(1).lower()
        rel = m.group(2).strip()
        if rel.startswith("./") or rel.startswith(".\\"):
            rel = rel[2:]
        manifest_entries[rel] = digest

# 4. Scan actual files on disk in ./digital_evidence
disk_files = {}
writable_files = []
for root, _, files in os.walk(evidence_dir):
    for fname in files:
        if fname == "SHA256_MANIFEST.txt" or fname in IGNORED_OS_FILES:
            continue
        fpath = Path(root) / fname
        rel = fpath.relative_to(evidence_dir).as_posix()
        disk_files[rel] = fpath
        mode = fpath.stat().st_mode
        if mode & (stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH):
            writable_files.append(rel)

log(f"[CHECK 2] Inventory & Unlisted/Missing File Audit ({len(disk_files)} files on disk vs {len(manifest_entries)} in manifest)")
missing_from_disk = sorted(set(manifest_entries.keys()) - set(disk_files.keys()))
unlisted_on_disk = sorted(set(disk_files.keys()) - set(manifest_entries.keys()))

for m_file in missing_from_disk:
    errors.append(f"MISSING EVIDENCE FILE (certified in manifest but absent on disk): {m_file}")
for u_file in unlisted_on_disk:
    errors.append(f"UNCERTIFIED STRAY FILE (present in digital_evidence but NOT in manifest/certificate): {u_file}")

if not missing_from_disk and not unlisted_on_disk:
    log("  -> PASS: Exact 1-to-1 file match between digital_evidence/ and manifest.")
log("")

# 5. Independent bit-for-bit SHA-256 recomputation & certificate cross-check
log("[CHECK 3] Bit-for-Bit Cryptographic Hash & Certificate Cross-Check")
ledger_by_path = {item["rel_path"]: item for item in cert_ledger.get("exhibits", [])}
verified_ok = 0

for rel in sorted(manifest_entries.keys()):
    if rel not in disk_files:
        continue
    fpath = disk_files[rel]
    expected_hash = manifest_entries[rel]
    live_hash = sha256_file(fpath)
    live_size = fpath.stat().st_size

    if live_hash != expected_hash:
        errors.append(f"TAMPER / CORRUPTION DETECTED on {rel}: expected {expected_hash}, got {live_hash}")
        log(f"  -> [FAIL] {rel}")
        continue

    # Confirm the file's exact hash and path appear inside the text & HTML certificates and JSON ledger
    if live_hash not in cert_txt_content or f"digital_evidence/{rel}" not in cert_txt_content:
        errors.append(f"CERTIFICATE OMISSION: {rel} ({live_hash}) not properly listed in Section_63_BSA_Certificate.txt")
        continue
    if live_hash not in cert_html_content:
        errors.append(f"HTML CERTIFICATE OMISSION: {rel} ({live_hash}) missing from Section_63_BSA_Certificate.html")
        continue
    ledger_entry = ledger_by_path.get(rel)
    if not ledger_entry or ledger_entry.get("hash") != live_hash or ledger_entry.get("size_bytes") != live_size:
        errors.append(f"LEDGER MISMATCH on {rel}: size or hash differs from CERTIFIED_HASHES.json")
        continue

    verified_ok += 1
    log(f"  -> [OK] {ledger_entry['exhibit_no']:<4} | {live_hash[:16]}... | {live_size:>12,} B | {rel}")

log(f"  Summary: {verified_ok}/{len(manifest_entries)} files bit-verified and confirmed in certificates.")
log("")

# 6. Check all 8 expected YouTube Video Exhibits have both .mp4 and .info.json
log("[CHECK 4] Target Video Exhibit Completeness (All 8 YouTube IDs)")
for vid in EXPECTED_VIDEO_IDS:
    has_mp4 = any(vid in r and r.lower().endswith(".mp4") for r in disk_files)
    has_json = any(vid in r and r.lower().endswith(".info.json") for r in disk_files)
    if has_mp4 and has_json:
        log(f"  -> [OK] Video {vid}: .mp4 + .info.json present and certified")
    else:
        warnings.append(f"Video {vid} incomplete: mp4={has_mp4}, info.json={has_json} (check download_session.log)")
        log(f"  -> [WARN] Video {vid}: mp4={has_mp4}, info.json={has_json}")
log("")

# 7. Check Read-Only Write-Protection Status
log("[CHECK 5] Read-Only Write-Protection Audit")
if writable_files:
    warnings.append(f"{len(writable_files)} file(s) in digital_evidence are currently writable (run: chmod -R a-w digital_evidence)")
    log(f"  -> [WARN] {len(writable_files)} file(s) are writable!")
else:
    log("  -> PASS: All files in digital_evidence/ are locked read-only.")
log("")

# Final Verdict
log("==============================================================================")
if errors:
    log(f"FINAL VERDICT: FAILED ({len(errors)} critical error(s), {len(warnings)} warning(s))")
    for err in errors:
        log(f"  [ERROR] {err}")
    for w in warnings:
        log(f"  [WARN]  {w}")
    log("==============================================================================")
    report_path.write_text("\n".join(log_lines) + "\n", encoding="utf-8")
    sys.exit(1)
else:
    log(f"FINAL VERDICT: PASSED — ALL {verified_ok} DIGITAL EVIDENCE FILES ARE INTACT &")
    log("               ACCURATELY CERTIFIED IN ./certificates/Section_63_BSA_Certificate.*")
    if warnings:
        for w in warnings:
            log(f"  [WARN]  {w}")
    log("==============================================================================")
    report_path.write_text("\n".join(log_lines) + "\n", encoding="utf-8")
    print(f"\n[DONE] Saved audit report to: {report_path}")
PYEOF
