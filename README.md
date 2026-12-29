# Section-63-4-C: Automated Digital Evidence Archiver & BSA Certificate Generator

An end-to-end command-line workflow for capturing online video records, locking them with **SHA-256** cryptographic digests, generating statutory **Section 63(4)(c) Bharatiya Sakshya Adhiniyam (BSA), 2023** electronic evidence certificates (Part A, Part B, and Annexure-I), and running an independent bit-level verification audit.

> **Note:** Generated templates are designed to assist with technical chain-of-custody documentation under Indian electronic evidence rules and should be reviewed by qualified legal counsel for local court filing requirements before submission.

---

## Repository Structure

Running the three scripts in order produces two isolated directories alongside the scripts:

```text
Section-63-4-C/
├── 01-download-evidence.sh      # Step 1: Captures media, metadata, subtitles & locks read-only
├── 02-create-certificates.sh    # Step 2: Generates Section 63(4)(c) BSA certificates (.txt/.html/.json)
├── 03-verify-evidence.sh        # Step 3: Independently audits disk hashes against generated certificates
├── README.md
├── digital_evidence/            # Created by Script 01 (locked read-only after capture)
│   ├── <YYYYMMDD>_<VIDEO_ID>_<CHANNEL>/
│   │   ├── *.mp4 / *.m4a        # Merged playable MP4 + raw CDN video/audio streams
│   │   ├── *.info.json          # Full server API metadata (upload date, channel ID, view count)
│   │   ├── *.description        # Verbatim video description text at capture time
│   │   ├── *.srt / *.vtt        # Timestamped subtitle/caption tracks
│   │   └── *.webp / *.jpg       # Video thumbnail
│   ├── urls.txt                 # Exact target URLs captured in the batch
│   ├── download_session.log     # Full terminal capture log
│   └── SHA256_MANIFEST.txt      # Master cryptographic manifest + host/tooling header
└── certificates/                # Created by Script 02 & audited by Script 03
    ├── Section_63_BSA_Certificate.txt   # Plain-text statutory certificate + Annexure-I
    ├── Section_63_BSA_Certificate.html  # Word / LibreOffice / Print-ready A4 legal certificate
    ├── CERTIFIED_HASHES.json            # Machine-readable exhibit & hash ledger
    └── VERIFICATION_REPORT.txt          # Independent pass/fail audit log from Script 03
```

---

## Prerequisites

The workflow runs on **macOS** and **Linux** and requires:
* `bash` (standard on macOS and Linux)
* `python3` (Python 3.8+ standard library only — no `pip` packages required)
* `yt-dlp`
* `ffmpeg`
* `shasum` (macOS default) or `sha256sum` (Linux default)

### Install Dependencies

**macOS (via Homebrew):**
```bash
brew install yt-dlp ffmpeg python3
```

**Ubuntu / Debian Linux:**
```bash
sudo apt update && sudo apt install -y ffmpeg python3 python3-pip coreutils
python3 -m pip install -U yt-dlp
```

Verify your tools are available in `PATH`:
```bash
yt-dlp --version
ffmpeg -version | head -n 1
python3 --version
```

---

## Step-by-Step Execution Guide

For chain-of-custody consistency under Section 63(4)(c) BSA, the **same individual** signing **Part A** of the certificate should execute Steps 1 and 2 on a device under their lawful control.

### Clone the Repository

```bash
git clone https://github.com/zeisys/Section-63-4-C.git
cd Section-63-4-C
chmod +x 01-download-evidence.sh 02-create-certificates.sh 03-verify-evidence.sh
```

---

### Step 1: Capture & Lock Digital Evidence (`01-download-evidence.sh`)

Downloads all target URLs defined in the script into `./digital_evidence/`, computes SHA-256 hashes for every captured file, verifies the manifest immediately, and removes write permissions (`chmod -R a-w`) so files cannot be accidentally altered by media players or file managers.

*(Optional)* To customize the target URLs before capture, edit the `urls.txt` heredoc block inside `01-download-evidence.sh`.

**Execute:**
```bash
bash 01-download-evidence.sh
```

**What this step does:**
1. Validates that `yt-dlp`, `ffmpeg`, and a SHA-256 utility (`sha256sum` or `shasum`) are installed.
2. Creates `./digital_evidence/` and writes `urls.txt`.
3. Downloads high-resolution `.mp4` video/audio, raw streams (`--keep-video`), `.info.json` server metadata, `.description` text, thumbnails, and available Malayalam/English `.vtt` and `.srt` timestamped subtitles.
4. Logs the entire download session to `digital_evidence/download_session.log`.
5. Records UTC capture time, hostname, OS/kernel version, active user, and `yt-dlp`/`ffmpeg` versions at the top of `digital_evidence/SHA256_MANIFEST.txt`, followed by the 64-character SHA-256 digest of every captured file.
6. Runs an immediate hash self-check and locks `./digital_evidence/` **read-only**.

> **Troubleshooting YouTube Subtitle Rate-Limits (`HTTP Error 429`):** If YouTube temporarily throttles anonymous subtitle downloads, add `--cookies-from-browser chrome` (or `safari` / `firefox`) to the `yt-dlp` command in `01-download-evidence.sh` and re-run. Because `--no-overwrites` is enabled, already-downloaded MP4 files are skipped rather than re-downloaded.

---

### Step 2: Generate Section 63(4)(c) BSA Certificates (`02-create-certificates.sh`)

Reads `./digital_evidence/SHA256_MANIFEST.txt` **without modifying or unlocking** `./digital_evidence/`, auto-detects host hardware metadata where permitted by the OS, converts UTC capture timestamps to **IST (UTC+05:30)**, assigns structured Exhibit Numbers (`1A`, `1B`, … `9B`), and writes the statutory certificates into `./certificates/`.

*(Optional)* Before running, open `02-create-certificates.sh` and pre-fill the `CONFIG` dictionary (Court name, Case number, Part A Deponent details, USB drive serial/model, and Part B Expert details)—or leave the bracketed `[PLACEHOLDERS]` and complete them in Microsoft Word / LibreOffice Writer afterward.

**Execute:**
```bash
bash 02-create-certificates.sh
```

**Outputs written to `./certificates/`:**
* `Section_63_BSA_Certificate.html` — Formatted A4 legal document containing **Part A** (Party Certificate), **Part B** (Expert Certificate), and **Annexure-I** (Exhibit Hash Schedule + verbatim manifest). Open directly in **Microsoft Word**, **LibreOffice Writer**, or a browser (*Print → Save as PDF*).
* `Section_63_BSA_Certificate.txt` — Plain-text archival copy of the complete certificate and Annexure-I.
* `CERTIFIED_HASHES.json` — Structured JSON audit ledger mapping each Exhibit ID to its relative path, byte size, and SHA-256 digest.

---

### Step 3: Independently Verify Evidence & Certificates (`03-verify-evidence.sh`)

Performs a standalone, five-stage forensic cross-check comparing the live files on disk inside `./digital_evidence/` against the generated certificates in `./certificates/`. This script can also be executed by the **Part B Technical Expert** on the tendered exhibit USB drive to independently validate integrity prior to signing Part B.

**Execute:**
```bash
bash 03-verify-evidence.sh
```

**Five checks performed automatically:**
1. **Master Manifest Hash Match:** Recomputes the SHA-256 digest of `digital_evidence/SHA256_MANIFEST.txt` and confirms the exact 64-character hash is embedded in `Section_63_BSA_Certificate.txt`, `Section_63_BSA_Certificate.html`, and `CERTIFIED_HASHES.json`.
2. **1-to-1 Inventory Audit:** Confirms zero certified files are missing from `./digital_evidence/` and zero uncertified/stray files were added after certification (ignoring OS metadata files such as `.DS_Store`).
3. **Bit-for-Bit File Hash & Size Cross-Check:** Recomputes the SHA-256 digest and byte count of every file in `./digital_evidence/` from raw bytes on disk and confirms each file's digest and path appear in the generated certificates.
4. **Target Video Completeness:** Confirms both `.mp4` media and `.info.json` metadata exist for every target YouTube Video ID.
5. **Write-Protection Audit:** Confirms every file inside `./digital_evidence/` remains locked read-only.

Upon completion, a timestamped audit log is saved to `./certificates/VERIFICATION_REPORT.txt` with a `FINAL VERDICT: PASSED` (exit code `0`) or `FAILED` (exit code `1`).

---

## Copying Evidence to a Court Exhibit USB Drive

Avoid dragging `digital_evidence/` in macOS Finder or Windows Explorer, which can create hidden `.DS_Store` or `Thumbs.db` files on the destination drive. Instead, copy via `rsync` from Terminal and run the verification script directly against the USB copy:

```bash
# Copy locked evidence directory cleanly to mounted USB volume
rsync -av --exclude=".DS_Store" ./digital_evidence /Volumes/<YOUR_USB_VOLUME_NAME>/

# Optional: Copy scripts & certificates to verify directly on the USB drive
rsync -av --exclude=".DS_Store" ./certificates ./03-verify-evidence.sh /Volumes/<YOUR_USB_VOLUME_NAME>/
bash /Volumes/<YOUR_USB_VOLUME_NAME>/03-verify-evidence.sh
```

---

## Git & Large File Notice (`.gitignore`)

GitHub blocks individual files larger than **100 MB** in standard Git pushes. Do **not** commit raw `.mp4` / `.m4a` evidence files directly to Git unless using external object storage. Add a `.gitignore` at the repository root to track only the scripts and documentation:

```gitignore
# Exclude captured media & case-specific certificates from public Git history
digital_evidence/
certificates/
*.mp4
*.m4a
*.webm
*.mkv
.DS_Store
```
