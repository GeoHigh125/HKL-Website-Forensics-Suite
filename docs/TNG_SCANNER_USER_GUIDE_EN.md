# HKL TNG Forensics Scanner — user guide

Version 0.1.0-dev.4e.1 | standalone standard edition | private testing only

## 1. Purpose and scope

The scanner helps administrators review technical risk indicators in an
authorized, stable local copy of The Next Generation of Genealogy Sitebuilding
(TNG). It inventories paths and checks metadata, static PHP patterns and
bounded file signatures. Large non-PHP files are sampled. Source files are
not executed, changed, removed or quarantined by the scanner. Reports are
written to separate scanner storage.

A finding is an item for manual review, not proof of malware. A completed
scan is not a clean-site certificate. This is not a complete database,
archive, shell, server-log, process or server configuration analysis.
Other TNG versions and extensions may require further validation.

## 2. Requirements and installation for an authorized internal test

- Windows 11 and PHP CLI 8.1 or later with tokenizer, JSON, PCRE and hash.
  HKL tested PHP 8.4.27 in its local environment.
- A local browser. The scanner binds to 127.0.0.1, port 8081 by default.
- An authorized, stable local TNG backup on a local disk.
- Node.js 20 or later for optional binary review only. Composer is not
  required to run an already-built standalone candidate.
- A verified private test candidate built by the project maintainer.

The maintainer builds and verifies the candidate using the development
validation instructions. This is not a public release or a package that
may be forwarded to others. It contains no copy of TNG or prior scan
reports. A bilingual QUICKSTART.txt is included in each candidate.

Keep the candidate outside your TNG source and outside a web document root.
Each build creates a new, empty temporary candidate folder. For longer
internal testing an unused candidate may be moved intact to a suitable
local folder, keeping its candidate directory name; verify it at the new
location before scanning. Keep a used candidate and its local reports
until they are no longer needed.

## 3. Starting and language

Open start-tng.cmd. The launcher finds PHP CLI and opens your browser
after checking its own local server. An optional preflight from PowerShell
in the candidate directory:

```powershell
.\start-tng.cmd -CheckOnly
.\start-tng.cmd
```

If PHP is available through a Herd wrapper but the launcher cannot find it:

```powershell
$env:HKL_PHP_BINARY = (php -r 'echo PHP_BINARY;').Trim()
.\start-tng.cmd -CheckOnly
```

If the port is occupied:

```powershell
.\start-tng.cmd -Port 8082
```

If the launcher is restricted, use the manual local PHP startup from the
verified candidate directory:

```powershell
php -S 127.0.0.1:8081 -t public bin/standalone-router.php
```

Do not disable system security policies. Open http://127.0.0.1:8081/ or the
selected port. Select English and Apply. Controls and import diagnostics
are bilingual; some original finding descriptions and server messages
remain in Dutch.

## 4. Run a scan

1. Prepare a stable local backup; never scan a live website with this tool.
2. Enter the absolute path to the TNG root containing begin.php, genlib.php,
   getperson.php and pedigree.php.
3. Start scan. The standalone edition always uses the standard TNG policy,
   not HKL's internal profile.
4. Wait for path inventory and risk analysis to finish.
5. Record the scan ID, TNG version, counts and analysis coverage.

The TNG path inventory does not include full source-file hashes. Do not
change the source while scanning or performing supplementary review;
matching paths do not prove historical content identity.

## 5. Interpret the report

Review original Critical, High, Medium and Low findings, scores, indicative
confidence and underlying indicators. Check coverage separately, including
incomplete or failed records and sampled probes. A PHP candidate marked
complete has completed the bounded static analysis, not a proof of safety.
Legitimate code and coincidental binary byte patterns can produce warnings.
Use trusted reference files of the same version and extensions, location
and independent evidence to decide what needs further investigation.

Do not remove files based only on score. There is intentionally no general
exemption for JPEG, PNG or PDF files.

## 6. Optional supplementary binary review

This review examines selected JPEG, PNG and PDF findings within fixed
reading and parser budgets. PNG filtered rows can be checked; JPEG structure
analysis is not full image decoding and PDF checks are limited. Trailing
data and unconfirmed evidence remain review items. Original severity and
score never change.

After a completed scan record its ID and stop the server. Open PowerShell
in that same candidate directory. Substitute your scan ID and source path:

```powershell
$scanId = 'YOUR-SCAN-ID'
$scan = Join-Path (Get-Location).Path "storage\scans\$scanId"
$source = 'D:\Back-up\TNG'
$review = node bin/tng-binary-review.js export "$scan" "$source"
if ($LASTEXITCODE -eq 0) { $review }
```

The export writes a unique UTF-8 JSON file in the local temporary directory
and prints its full path. Do not pipe report contents through PowerShell
Set-Content. You can open the temporary directory using:

```powershell
explorer.exe $env:TEMP
```

Restart the same candidate and open the exact completed scan via its ID.
Select the exported file in Supplementary binary review. The browser sends
only the scan ID to its local server; the JSON remains in the tab.
Matching the stored finding identities is not authentication of every
review conclusion or of the historical source bytes.

- Priority review: examine first, including items originally marked low.
- Context review: examine with supporting bounded evidence; the original
  severity still stands.
- Regular review: remaining original findings.

Use the filter and page controls. Import/export is limited to 8 MiB and
10,000 findings; exceeding a limit is an explicit failure, not success.

## 7. Pause, resume and stop

During risk analysis pause and wait for the committed batch. Retain the
scan ID and original candidate directory. An incomplete path inventory
requires a new scan. Press Enter or Ctrl+C in the launcher to stop the
server. Closing the browser tab does not erase the stored scan. Reopen
or resume the same ID in the original candidate directory. Re-select the
supplementary JSON after reopening; it is not persisted in the browser.

## 8. Troubleshooting

| Message | Action |
| --- | --- |
| PHP not found | Set HKL_PHP_BINARY to the actual php.exe. |
| Port occupied | Choose another local port. |
| Scan ID not found | Start the original candidate, not a new empty build. |
| wrong-scan | Match the inventory scan ID and exported report; regenerate for that exact scan. |
| reference-unavailable | Check the local server and availability of the completed scan. |
| row-hash / utf8 / json | Regenerate directly with export; do not edit the report. |
| reference-mismatch | Check that the stored report and inventory belong to the same scan. |
| detail-required | Choose an exported detail report rather than a review summary. |
| file-limit / row-limit | Import/export budget exceeded; do not rely on truncated data. |
| other codes | Consult the maintainer; keep the precise diagnostic code. |

## 9. Privacy and distribution

Reports remain under storage/scans/<scan-ID>/ and temporary review JSON
in the local temporary folder. Paths may contain personal data. Keep
reports private and delete the temporary JSON when it is no longer needed.
Do not place the candidate or its storage on a public web server or Git
repository. This version remains restricted to private internal testing.
Public distribution is blocked until rights, license and permission have
been confirmed.
