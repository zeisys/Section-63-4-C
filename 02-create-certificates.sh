#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# 2_create_certificates.sh
# Reads ./digital_evidence/SHA256_MANIFEST.txt and generates Section 63(4)(c)
# BSA 2023 certificates (.txt, .html, and machine-verifiable .json) inside
# ./certificates/ without modifying ./digital_evidence/.
# ==============================================================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
EVIDENCE_DIR="$SCRIPT_DIR/digital_evidence"
CERT_DIR="$SCRIPT_DIR/certificates"

if ! command -v python3 >/dev/null 2>&1; then
  echo "[ERROR] python3 is required to generate the certificates."
  exit 1
fi

if [ ! -f "$EVIDENCE_DIR/SHA256_MANIFEST.txt" ]; then
  echo "[ERROR] Missing $EVIDENCE_DIR/SHA256_MANIFEST.txt"
  echo "        Run ./1_download_evidence.sh first."
  exit 1
fi

mkdir -p "$CERT_DIR"

python3 - "$EVIDENCE_DIR" "$CERT_DIR" << 'PYEOF'
import datetime
import hashlib
import html
import json
import os
import platform
import re
import subprocess
import sys
import uuid
from pathlib import Path

evidence_dir = Path(sys.argv[1]).resolve()
cert_dir = Path(sys.argv[2]).resolve()
manifest_path = evidence_dir / "SHA256_MANIFEST.txt"

VIDEO_EXHIBIT_ORDER = [
    ("1", "B7fFjzV6cso", "GP & Gopika Anil Official Testimonial (sreemoolavasam)"),
    ("2", "78ljxe487Pc", "Dr. Abhijith Karma First-Party Clip (Dr Abhijith Karma)"),
    ("3", "iUszC7WwvMc", "Rooted Ep 2 Interview - Ranjini Haridas & Abhijith Karma"),
    ("4", "kkdjDGOC2QE", "Where Heritage Finds a New Expression (sreemoolavasam)"),
    ("5", "sAR6KJrYgTk", "A Forgotten Legacy Restored Promo (sreemoolavasam)"),
    ("6", "UCyP7mJHMGQ", "Heritage, Wisdom & Wellness Guru Cut (sreemoolavasam)"),
    ("7", "ACLJqqbSFfw", "Originals Interview - '8 Months Old' Admission"),
    ("8", "5qPx_wB4OGk", "Sujith Bhakthan Podcast - March 2026 Baseline Admission"),
]

# Optional: Edit placeholders below or fill them in Word/LibreOffice after generation
CONFIG = {
    "court_name": "[HON'BLE MUNSIFF'S / SUB COURT, HARIPAD / HIGH COURT OF KERALA AT ERNAKULAM]",
    "case_number": "[O.S. / W.P.(C) No. ________ of 202_]",
    "plaintiff_name": "[Name of Plaintiff / Petitioner / Alummoottil Stakeholder]",
    "defendant_name": "Sreemoolavasam Wellness & Leisure Retreats Pvt. Ltd. & Ors.",
    "exhibit_usb_label": "Exhibit-A (digital_evidence)",
    "party_name": "[FULL LEGAL NAME OF PERSON WHO RAN THE SCRIPT]",
    "party_relation": "[Father's / Mother's / Spouse's Full Name]",
    "party_age": "[AGE]",
    "party_address": "[Full Residential or Office Address with PIN Code]",
    "computer_color": "[e.g., Space Grey / Silver / Black]",
    "usb_make_model": "[e.g., SanDisk Ultra Flair USB 3.0, 64 GB]",
    "usb_color": "[e.g., Silver / Black]",
    "usb_serial": "[USB Hardware Serial No. / Volume UID]",
    "expert_name": "[FULL LEGAL NAME OF TECHNICAL / CYBER-FORENSIC EXPERT]",
    "expert_relation": "[Father's / Mother's / Spouse's Full Name]",
    "expert_designation": "[Designation, Qualification & Organization]",
    "expert_address": "[Full Office Address of Expert]",
    "expert_tool": "sha256sum / shasum -a 256 (FIPS 180-4) via 3_verify_evidence.sh",
    "signing_place": "[Haripad / Alappuzha / Kochi, Kerala]",
}

def run_cmd(cmd_list):
    try:
        return subprocess.check_output(cmd_list, stderr=subprocess.DEVNULL, text=True, timeout=5).strip()
    except Exception:
        return ""

def detect_hardware():
    sys_name = platform.system()
    make_model, serial_no = "", ""
    if sys_name == "Darwin":
        hw_info = run_cmd(["system_profiler", "SPHardwareDataType"])
        m_name = re.search(r"Model Name:\s*(.+)", hw_info)
        m_id = re.search(r"Model Identifier:\s*(.+)", hw_info)
        m_ser = re.search(r"Serial Number.*:\s*(.+)", hw_info)
        parts = [p.group(1).strip() for p in (m_name, m_id) if p]
        make_model = f"Apple {' ('.join(parts) + ')' if len(parts) == 2 else ''.join(parts)}".strip()
        if m_ser:
            serial_no = m_ser.group(1).strip()
    elif sys_name == "Linux":
        v = Path("/sys/class/dmi/id/sys_vendor")
        p = Path("/sys/class/dmi/id/product_name")
        s = Path("/sys/class/dmi/id/product_serial")
        v_s = v.read_text().strip() if v.is_file() and os.access(v, os.R_OK) else ""
        p_s = p.read_text().strip() if p.is_file() and os.access(p, os.R_OK) else ""
        make_model = f"{v_s} {p_s}".strip()
        if s.is_file() and os.access(s, os.R_OK):
            serial_no = s.read_text().strip()

    if not make_model or make_model == "Apple":
        make_model = "[FILL IN COMPUTER MAKE & MODEL]"
    if not serial_no:
        serial_no = "[FILL IN COMPUTER HARDWARE SERIAL NUMBER]"

    node = uuid.getnode()
    if (node >> 40) % 2 == 0:
        mac_addr = ":".join(f"{(node >> ele) & 0xff:02X}" for ele in range(40, -1, -8))
    else:
        mac_addr = "[FILL IN MAC ADDRESS: XX:XX:XX:XX:XX:XX]"

    return {"make_model": make_model, "serial_no": serial_no, "mac_address": mac_addr}

def sha256_of_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest().lower()

def utc_to_ist(utc_str: str) -> str:
    clean = utc_str.replace("UTC", "").strip()
    try:
        dt_utc = datetime.datetime.strptime(clean, "%Y-%m-%d %H:%M:%S")
        dt_ist = dt_utc + datetime.timedelta(hours=5, minutes=30)
        return dt_ist.strftime("%d/%m/%Y at %H:%M:%S hrs IST (UTC+05:30)")
    except ValueError:
        return f"[Convert to IST (+05:30): {utc_str}]"

raw_manifest = manifest_path.read_text(encoding="utf-8", errors="replace")
manifest_sha256 = sha256_of_file(manifest_path)

headers = {
    "Generated (UTC)": "",
    "Host Device": "",
    "OS / Kernel": "",
    "Current User": "",
    "yt-dlp Version": "",
    "ffmpeg Version": "",
    "Archive Path": str(evidence_dir),
}

entries = []
hash_re = re.compile(r"^([0-9a-fA-F]{64})\s+\*?(.+?)(?:\s+\((\d+)\s+bytes\))?$")

for line in raw_manifest.splitlines():
    s = line.strip()
    if ":" in s and not re.match(r"^[0-9a-fA-F]{64}\s", s):
        k, _, v = s.partition(":")
        k_c, v_c = k.strip(), v.strip()
        if k_c in headers and v_c:
            headers[k_c] = v_c
        continue
    m = hash_re.match(s)
    if m:
        digest = m.group(1).lower()
        rel = m.group(2).strip()
        if rel.startswith("./") or rel.startswith(".\\"):
            rel = rel[2:]
        f_path = evidence_dir / rel
        if not f_path.is_file():
            print(f"[ERROR] File listed in manifest is missing from digital_evidence: {rel}", file=sys.stderr)
            sys.exit(1)
        actual_hash = sha256_of_file(f_path)
        if actual_hash != digest:
            print(f"[ERROR] Hash mismatch while generating certificate for: {rel}", file=sys.stderr)
            sys.exit(1)
        entries.append({
            "hash": digest,
            "rel_path": rel,
            "size_bytes": f_path.stat().st_size,
        })

if not entries:
    print("[ERROR] No valid SHA-256 file entries found in SHA256_MANIFEST.txt", file=sys.stderr)
    sys.exit(1)

def classify_rank(p: str):
    pl = p.lower()
    for idx, ext in enumerate([".mp4", ".info.json", ".description", ".srt", ".vtt"]):
        if pl.endswith(ext):
            return (idx, pl)
    return (9, pl)

assigned = []
used = set()
for ex_num, vid_id, label in VIDEO_EXHIBIT_ORDER:
    v_files = sorted([e for e in entries if vid_id in e["rel_path"]], key=lambda x: classify_rank(x["rel_path"]))
    for idx, item in enumerate(v_files):
        letter = chr(ord("A") + idx) if idx < 26 else f"Z{idx}"
        assigned.append({"exhibit_no": f"{ex_num}{letter}", "video_id": vid_id, "group_label": label, **item})
        used.add(item["rel_path"])

rem_idx = 0
for item in entries:
    if item["rel_path"] not in used:
        letter = chr(ord("A") + rem_idx) if rem_idx < 26 else f"Z{rem_idx}"
        assigned.append({"exhibit_no": f"9{letter}", "video_id": "Archive-Log", "group_label": "Capture Log / URL List", **item})
        rem_idx += 1

hw = detect_hardware()
ist_now = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=5, minutes=30)
sign_date = ist_now.strftime("%d/%m/%Y")
sign_time = ist_now.strftime("%H:%M hrs IST")
capture_utc = headers["Generated (UTC)"]
capture_ist = utc_to_ist(capture_utc)
vid_ids_present = [vid for _, vid, _ in VIDEO_EXHIBIT_ORDER if any(e["video_id"] == vid for e in assigned)]

rows_txt = []
for e in assigned:
    rows_txt.append(
        f"{e['exhibit_no']:<6} | {e['video_id']:<12} | {e['size_bytes']:>13,} B | {e['hash']}\n"
        f"       | File: digital_evidence/{e['rel_path']}"
    )
table_txt = "\n" + ("-" * 100) + "\n" + ("\n" + ("-" * 100) + "\n").join(rows_txt) + "\n" + ("-" * 100)

cert_txt = f"""BEFORE THE {CONFIG['court_name']}
{CONFIG['case_number']}

IN THE MATTER OF:
{CONFIG['plaintiff_name']}
                                                                ... Plaintiff / Petitioner
VERSUS
{CONFIG['defendant_name']}
                                                                ... Defendants / Respondents


                                       THE SCHEDULE
                                 [See section 63(4)(c)]

                                      CERTIFICATE
            [Under Section 63(4)(c) of the Bharatiya Sakshya Adhiniyam, 2023]

====================================================================================================
                                         PART A
                              (To be filled by the Party)
====================================================================================================

I, {CONFIG['party_name']}, Son/daughter/spouse of {CONFIG['party_relation']},
aged {CONFIG['party_age']} years, residing/employed at {CONFIG['party_address']},
do hereby solemnly affirm and sincerely state and submit as follows:—

1. I have produced electronic record/output of the digital record taken from the following
   device/digital record source (tick mark):—

   [X] Computer / Storage Media    [ ] DVR              [ ] Mobile
   [X] Flash Drive                 [ ] CD/DVD           [X] Server
   [X] Cloud                       [X] Other: Publicly accessible YouTube web servers
                                       (https://www.youtube.com) captured into the read-only
                                       digital_evidence directory and tendered on {CONFIG['exhibit_usb_label']}.

   Device & Capture Particulars:
   -------------------------------------------------------------------------------------------------
   (a) Capture Computer:
       * Make & Model               : {hw['make_model']}
       * Color                      : {CONFIG['computer_color']}
       * Serial Number              : {hw['serial_no']}
       * IMEI/UIN/UID/MAC/Cloud ID  : MAC Address: {hw['mac_address']}

   (b) Tendered Storage Media ({CONFIG['exhibit_usb_label']}):
       * Make & Model / Capacity    : {CONFIG['usb_make_model']}
       * Color                      : {CONFIG['usb_color']}
       * Serial Number / UID        : {CONFIG['usb_serial']}

   (c) Capture Session Metadata (mapped from digital_evidence/SHA256_MANIFEST.txt):
       * Capture Timestamp (UTC)    : {capture_utc}
       * Corresponding Time (IST)   : {capture_ist}
       * Host Device & User Account : {headers['Host Device']} / User: {headers['Current User']}
       * Operating System / Kernel  : {headers['OS / Kernel']}
       * Software Tooling Versions  : yt-dlp v{headers['yt-dlp Version']} | {headers['ffmpeg Version']}
       * Evidence Directory         : {evidence_dir}
       * Captured Video IDs ({len(vid_ids_present)})     : {', '.join(vid_ids_present)}
       * Total Certified Files      : {len(assigned)} files
   -------------------------------------------------------------------------------------------------

2. The digital device or the digital record source was under the lawful control for regularly
   creating, storing or processing information for the purposes of carrying out regular
   activities and during this period, the computer or the communication device was working
   properly and the relevant information was regularly fed into the computer in the ordinary
   course of the said activities. If the computer/digital device at any point of time was not
   working properly or out of operation, then it has not affected the electronic/digital
   record or its accuracy.

3. The digital device or the source of the digital record is:—
   [X] Owned    [X] Maintained    [X] Managed    [X] Operated    by me
   (specifically in respect of the Capture Computer and {CONFIG['exhibit_usb_label']}).

4. I state that the HASH value/s of the electronic/digital record/s is/are itemized per file in
   Annexure-I (reproducing digital_evidence/SHA256_MANIFEST.txt, whose master SHA-256 digest is:
   {manifest_sha256}),
   obtained through the following algorithm:—

   [ ] SHA1
   [X] SHA256 (64-character hexadecimal cryptographic digest — itemized per file in Annexure-I)
   [ ] MD5
   [ ] Other: ______________________ (Legally acceptable standard)

   (Hash report / SHA256_MANIFEST.txt is enclosed with this certificate as Annexure-I)


Date (DD/MM/YYYY) : {sign_date}
Time (IST)        : {sign_time}
Place             : {CONFIG['signing_place']}

                                                        ________________________________________
                                                        {CONFIG['party_name']}
                                                        (Name and signature of Party - Part A)


====================================================================================================
                                         PART B
                             (To be filled by the Expert)
====================================================================================================

I, {CONFIG['expert_name']}, Son/daughter/spouse of {CONFIG['expert_relation']},
designation/qualification: {CONFIG['expert_designation']},
residing/employed at {CONFIG['expert_address']},
do hereby solemnly affirm and sincerely state and submit as follows:—

1. The produced electronic record/output of the digital record are obtained from the following
   device/digital record source (tick mark):—

   [X] Computer / Storage Media    [ ] DVR              [ ] Mobile
   [X] Flash Drive                 [ ] CD/DVD           [X] Server
   [X] Cloud                       [X] Other: Read-only digital_evidence directory containing
                                       {len(assigned)} captured files across Video IDs:
                                       {', '.join(vid_ids_present)}.

   Device & Verification Particulars:
   -------------------------------------------------------------------------------------------------
   * Source Capture Computer    : {hw['make_model']} | Serial No.: {hw['serial_no']}
                                  MAC: {hw['mac_address']} | Host: {headers['Host Device']}
   * Examined Exhibit Media     : {CONFIG['exhibit_usb_label']} ({CONFIG['usb_make_model']},
                                  Color: {CONFIG['usb_color']}, Serial/UID: {CONFIG['usb_serial']})
   * Verification Method & Tool : {CONFIG['expert_tool']}, confirming bit-for-bit match across
                                  all {len(assigned)} digests in Annexure-I and master manifest
                                  SHA256_MANIFEST.txt ({manifest_sha256}).
   * Expert Credentials Annexed : Enclosed as Annexure-II.
   -------------------------------------------------------------------------------------------------

2. I state that the HASH value/s of the electronic/digital record/s is/are independently
   verified by me to match the 64-character hexadecimal digests itemized in Annexure-I
   (and master manifest SHA-256 digest {manifest_sha256}),
   obtained through the following algorithm:—

   [ ] SHA1
   [X] SHA256 (Independently verified 64-character hexadecimal digests matching Annexure-I)
   [ ] MD5
   [ ] Other: ______________________ (Legally acceptable standard)


Date (DD/MM/YYYY) : {sign_date}
Time (IST)        : {sign_time}
Place             : {CONFIG['signing_place']}

                                                        ________________________________________
                                                        {CONFIG['expert_name']}
                                                        {CONFIG['expert_designation']}
                                                        (Name, designation and signature - Part B)


====================================================================================================
                                       ANNEXURE - I
              CRYPTOGRAPHIC HASH REPORT [ENCLOSED UNDER SECTION 63(4)(c) BSA, 2023]
====================================================================================================
Evidence Directory   : {evidence_dir}
Master Manifest File : digital_evidence/SHA256_MANIFEST.txt
Master Manifest Hash : {manifest_sha256} (SHA-256)
Capture Time (UTC)   : {capture_utc}
Capture Time (IST)   : {capture_ist}

Ex.No  | Video ID     |     File Size | SHA-256 Cryptographic Digest (64-char hex)
{table_txt}


====================================================================================================
                   VERBATIM COPY OF digital_evidence/SHA256_MANIFEST.txt
====================================================================================================
{raw_manifest.strip()}
"""

rows_html = "".join(
    f"<tr><td><strong>{html.escape(e['exhibit_no'])}</strong></td>"
    f"<td><code>{html.escape(e['video_id'])}</code></td>"
    f"<td style='word-break:break-all;'>digital_evidence/{html.escape(e['rel_path'])}</td>"
    f"<td style='text-align:right;'>{e['size_bytes']:,}</td>"
    f"<td><code>{html.escape(e['hash'])}</code></td></tr>"
    for e in assigned
)

cert_html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Section 63(4)(c) BSA 2023 Certificate</title>
<style>
  @page {{ size: A4; margin: 20mm 18mm; }}
  body {{ font-family: "Times New Roman", Georgia, serif; font-size: 11pt; line-height: 1.45; color: #111; max-width: 960px; margin: 24px auto; padding: 0 16px; }}
  pre.legal-doc {{ font-family: "Courier New", Consolas, monospace; font-size: 9pt; white-space: pre-wrap; word-wrap: break-word; background: #fafafa; border: 1px solid #ddd; padding: 16px; }}
  table {{ width: 100%; border-collapse: collapse; margin-top: 16px; font-size: 9pt; }}
  th, td {{ border: 1px solid #333; padding: 6px 8px; vertical-align: top; text-align: left; }}
  th {{ background: #eee; }}
  code {{ font-family: "Courier New", Consolas, monospace; font-size: 8.5pt; }}
  h2 {{ margin-top: 28px; border-bottom: 1.5px solid #222; padding-bottom: 4px; font-size: 13pt; }}
  @media print {{ pre.legal-doc {{ border: none; background: #fff; padding: 0; }} }}
</style>
</head>
<body>
<h2>Section 63(4)(c) BSA, 2023 Certificate &amp; Annexure-I</h2>
<pre class="legal-doc">{html.escape(cert_txt)}</pre>
<h2>Formatted Annexure-I Exhibit Schedule</h2>
<p><strong>Master Manifest SHA-256:</strong> <code>{html.escape(manifest_sha256)}</code></p>
<table>
  <thead><tr><th>Ex. No.</th><th>Video ID</th><th>Evidence File Path</th><th>Size (Bytes)</th><th>SHA-256 Digest</th></tr></thead>
  <tbody>{rows_html}</tbody>
</table>
</body>
</html>
"""

txt_out = cert_dir / "Section_63_BSA_Certificate.txt"
html_out = cert_dir / "Section_63_BSA_Certificate.html"
json_out = cert_dir / "CERTIFIED_HASHES.json"

txt_out.write_text(cert_txt, encoding="utf-8")
html_out.write_text(cert_html, encoding="utf-8")
json_out.write_text(
    json.dumps({
        "generated_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "capture_utc": capture_utc,
        "master_manifest_sha256": manifest_sha256,
        "total_certified_files": len(assigned),
        "video_ids_certified": vid_ids_present,
        "exhibits": assigned,
    }, indent=2),
    encoding="utf-8",
)

print(f"[DONE] Master Manifest SHA-256 : {manifest_sha256}")
print(f"[DONE] Text Certificate        : {txt_out}")
print(f"[DONE] Word/Print Certificate  : {html_out}")
print(f"[DONE] Machine Audit Ledger    : {json_out}")
PYEOF
