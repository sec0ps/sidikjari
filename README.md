# Sidikjari: Advanced Metadata Extraction and Analysis Tool

**Overview**
Sidikjari is a Python-based metadata extraction and analysis tool designed for cybersecurity professionals, penetration testers, digital forensic analysts, and security researchers. It systematically crawls websites to discover documents, extracts comprehensive metadata from various file types, and generates detailed interactive reports that highlight potential security risks, information leakage, and organizational relationships.

Sidikjari helps identify sensitive information unintentionally exposed in document metadata that could be leveraged during security assessments, investigations, or by malicious actors.

**Key Features**

* **Advanced Website Crawling**: Recursively crawls websites to discover documents with configurable depth and threading
* **Form Discovery and Analysis**: Identifies and captures sensitive web forms, including login, registration, and contact forms
* **Intelligent Document Handling**: Automatically downloads and analyzes discovered documents
* **Comprehensive Metadata Extraction**: Extracts detailed metadata from multiple document types:
  * PDF files (author information, creation/modification dates, software used)
  * Microsoft Office documents (DOCX, XLSX, PPTX)
  * Image files with EXIF data (JPG, JPEG, PNG, GIF)
  * CSV files and structured data
* **SSL Certificate Analysis**: Evaluates security of target's SSL implementation
* **Website Screenshot Capture**: Captures the landing page and full-page shots of pages with sensitive forms using headless Chrome directly (no WebDriver)
* **Domain Intelligence Collection**: Gathers WHOIS data, DNS records, and domain status information
* **IP Address Analysis**: Collects detailed information about discovered IP addresses, including geolocation, ASN data, and reverse DNS
* **GPS Data Extraction and Mapping**: Creates interactive maps for documents containing geolocation data
* **Entity Relationship Analysis**: Builds interactive visualization graphs showing connections between users, domains, emails, and IP addresses
* **Multi-Threaded Performance**: Concurrent operations for significantly faster analysis
* **Interactive HTML Reporting**: Generates a self-contained report with collapsible sections, interactive visualizations, and detailed findings. All target-derived values are HTML-escaped and no third-party scripts are loaded
* **Local File Analysis Mode**: Can analyze directories of local files instead of crawling websites
* **Customizable Crawling Parameters**: Configurable user-agent types and request throttling
* **Extensive Logging**: Maintains detailed logs of all actions for audit purposes

**Advanced Data Extraction Capabilities**

* Extracts user/author information across documents to identify organizational structure
* Discovers email addresses and internal domains from document content
* Identifies internal file paths that may reveal system architecture
* Detects software versions for potential vulnerability assessment
* Extracts device information from document metadata
* Maps relationships between entities to reveal organizational connections
* Collects temporal data to establish document timelines

**Requirements**
* Python 3.9+ with the `venv` module
* ExifTool (must be installed and available in PATH)
* Google Chrome or Chromium (optional; for screenshots. Set `SIDIKJARI_CHROME` if it is not on PATH)
* Python libraries from `requirements.txt` (installed automatically into a local venv on first run)

**Practical Applications**
* Security assessments and penetration testing
* Digital forensic investigations
* OSINT (Open Source Intelligence) gathering
* Security vulnerability assessments
* Document metadata security auditing
* Organizational relationship mapping

## Installation

1. Clone the repository:
```
git clone https://github.com/sec0ps/sidikjari.git
cd sidikjari
```

2. Run it:
```
python3 sidikjari.py --url example.com --client "Acme Corp"
```

Dependencies are handled on startup; nothing needs to be installed by hand.

- **System packages.** ExifTool, the Python venv module (when Sidikjari has to create its own venv) and, for `--url` scans, Chrome/Chromium are checked first. Anything already present is skipped silently. Anything missing is installed with the platform package manager (`apt-get`, `dnf`, `yum`, `pacman`, `zypper`, `apk`, `brew` or `winget`), using `sudo` when not running as root. On Ubuntu-family amd64 systems Chrome is installed from Google's `.deb`, because Ubuntu's snap Chromium cannot write screenshots outside the user's home directory; elsewhere the distro's `chromium` package is used. A failed Chrome install only disables screenshots. A missing ExifTool or venv module stops the run with the package to install.
- **Python packages.** Sidikjari then creates `./.venv` next to the script, installs `requirements.txt` into it, and re-launches itself inside the venv. Later runs reuse the venv and only reinstall when a package is missing or `requirements.txt` changes.

`--help` and `--version` never install anything. If you launch Sidikjari from an already-activated venv, that venv is used instead.

| Variable | Effect |
| --- | --- |
| `SIDIKJARI_NO_SYSDEPS=1` | Report missing system packages but do not install them |
| `SIDIKJARI_VENV=/path` | Use this venv location instead of `./.venv` |
| `SIDIKJARI_NO_VENV=1` | Do not create or switch venvs; only verify Python packages are present |
| `SIDIKJARI_CHROME=/path` | Use this Chrome/Chromium binary |
| `SIDIKJARI_OUTPUT=/path` | Default base results directory (instead of `output/` next to the script) |
| `SIDIKJARI_TOKEN=...` | Fixed web-interface token (instead of a random one per launch) |

Manual equivalent on Debian/Kali: `sudo apt install libimage-exiftool-perl python3-venv chromium`

## Usage

Every scan needs a client identifier (`--client`/`-c`). Results are stored per client and per run:

```
output/
  Acme_Corp/
    20261207-142210_www.acme.com/
      Sidikjari_report.html   self-contained report (screenshots, Leaflet and d3 embedded)
      run.json                client, target, options, status, counts, timestamps
      results.json            structured findings with their source documents (run explorer)
      metadata.json           full per-document metadata (run explorer)
      Sidikjari.log           this run's log
      documents/              downloaded files, <sha1(url)[:10]>_<filename>
      screenshots/            landing page capture
      form_screenshots/       full-page captures of pages with sensitive forms
```

### Analyze a Website

```
python3 sidikjari.py -c "Acme Corp" --url acme.com --depth 2 --threads 10
```

### Analyze Local Files

```
python3 sidikjari.py -c "Acme Corp" --local /path/to/documents --threads 10
```

### Web Interface

```
python3 sidikjari.py --web
```

Listens on all interfaces (port 8778) and prints one URL per local address, each carrying a random access token:

```
  Sidikjari web interface 1.1.0
  results: /opt/sidikjari/output
  open:    http://10.0.0.15:8778/?token=Vx3...
```

Opening that URL plants an HttpOnly cookie and strips the token from the address bar; any request without a valid token (query, cookie, or `X-Sidikjari-Token` header) gets a 401. From the console you can start URL or local-folder scans per client, follow each run's log live, cancel a run (partial results are kept), browse every client's runs, open reports, download a run as a zip, and delete a run or an entire client. CLI runs show up in the console too, since both read the same results directory.

Selecting a run opens the run explorer:

- **Overview** – counts grouped into Collection, People, Infrastructure and Software & Exposure; every non-zero tile opens the matching data. Below them, the top users, email addresses, domains, paths, software and external references with how many documents each came from.
- **Findings** – every category (discovered entities, key findings such as comment authors, account IDs, printers, sensitivity labels, mail servers and PDB paths, plus per-format details). Filter values, expand a value to see the documents it came from, copy the list or export it as CSV. Domains show the IPs they resolved to; GPS points link to OpenStreetMap.
- **Documents** – sortable, filterable table of every analyzed file, including files extracted from archives, emails and Office documents. A row opens a drawer with the source URL or container, properties, device, every value found in it, format-specific findings, all metadata fields (with a filter), and a download button.
- **Pages & Forms** – the landing-page screenshot, sensitive forms with their screenshots and attributes, and the crawled page and document URL lists.
- **Log** – the run's log, live while it runs.

**Expand** hides the scan form and run list so the explorer gets the full window. The explorer reads `results.json` and `metadata.json`, which every run (including cancelled ones) writes to its folder from v1.4 on; runs made by earlier versions still open their HTML report. Downloaded documents are served as attachments, never rendered in the browser.

Deleting removes the run folder (report, downloaded and extracted documents, screenshots, log, `run.json`) or the whole client folder with every run in it; an emptied client folder is removed as well. A run delete asks for confirmation, a client delete requires typing the client's folder name, and both are refused while a scan in scope is still running (cancel it first). Deletion is confined to the results directory and never follows symlinks.

If you `git pull` while the web interface is running, the console shows a banner until the process is restarted, since the server keeps running the code it was started with.

Reports open under a sandboxing Content-Security-Policy: they run in an opaque origin with no network access except OpenStreetMap tiles, so content from target documents cannot reach the console's API.

Plain HTTP sends the token in clear text. On untrusted networks use `--tls-cert`/`--tls-key`, an SSH tunnel, or restrict the listener with `--interface tun0` (or `--host <address>`).

### Supported File Types

244 extensions in nine categories (`--list-types` prints them all). Every file goes through one batched ExifTool pass; a format-specific extractor then adds what ExifTool does not read. Text from every format is scanned for email addresses, URLs, hostnames, Windows/UNC/home-directory paths, usernames in those paths, and IP addresses.

| Category (`--types` key) | Formats | Extracted beyond ExifTool |
| --- | --- | --- |
| Office & Documents (`documents`) | docx/docm/dotx/dotm, xlsx/xlsm/xltx/xltm/xlsb, pptx/pptm/potx/ppsx, vsdx, doc/dot/xls/xlt/ppt/pps/pot/vsd/pub/mpp, rtf, odt/ods/odp/odg, pages/key/numbers, epub, pdf | Body text, comments and notes; comment and tracked-change authors; `people.xml` account IDs (SIDs, UPNs); custom properties and Microsoft sensitivity labels with tenant IDs; external relationships (attached templates, linked files, SharePoint URLs); original save path (`absPath`); printer names; VBA/StarBasic macros; embedded objects and images (analyzed as documents); RTF info group, templates and `\objdata`; PDF attachments, form-field names, link targets, incremental revisions, JavaScript/launch actions |
| Images & Design (`images`) | jpg, png, gif, tif, webp, bmp, heic/heif, avif, psd, camera RAW (cr2/cr3/nef/arw/dng/orf/rw2/raf/...), svg, ai, eps, ps, indd, idml, dwg, dxf | EXIF/XMP/IPTC incl. GPS, device and serial numbers, PNG text chunks; SVG `sodipodi:docname`/`inkscape:export-filename` paths, generator, embedded rasters; EPS `%%For`/`%%Creator`; InDesign linked files |
| Audio & Video (`media`) | mp4, mov, m4v, 3gp, avi, mkv, webm, wmv, mp3, m4a, wav, flac, ogg, ... | Container tags, encoder/writing app, author, device, QuickTime GPS |
| GPS & Maps (`gps`) | kml, kmz, gpx | Coordinates (mapped), creator software, author, placemark text |
| Archives & Packages (`archives`) | zip, jar/war/ear, apk/aab, ipa, msix/appx, nupkg, whl, vsix, xpi, crx, tar/tgz/gz/bz2/xz, 7z, rar, cab, iso, dmg, rpm, deb | Listing with timestamps, archive comments, tar owners; members extracted and analyzed; `MANIFEST.MF` (`Built-By`, `Created-By`), nuspec/package.json/PKG-INFO authors, `Info.plist` build machine, Appx publisher, signer certificates, Debian maintainer, RPM build host |
| Executables & Installers (`executables`) | exe, dll, sys, ocx, cpl, scr, msi, msp, mst | Version resource (company, product, original filename), Authenticode signer, PDB debug paths, build directories, MSI summary (author, last saved by) |
| Email (`email`) | eml, emlx, mbox, msg | From/To/Cc names and addresses, `Received` chain (internal mail servers and IPs), X-Mailer, Microsoft 365 tenant ID, Exchange headers, attachments (analyzed as documents) |
| Text, Data & Config (`text`) | txt, log, csv, xml, json, source maps, ini/cfg/conf, yaml, toml, properties, sql, reg, ps1, bat, sh, rss/atom, plist, ... | Structured parsing for JSON, XML, plist and source maps (`sources` paths); registry-export unescaping |
| Certificates (`certificates`) | crt, cer, pem, der, p7b | Subject, issuer, validity, SAN hostnames and emails |

Containers are expanded up to three levels deep (a photo inside a .docx inside a .zip is analyzed), with per-member size limits from `--max-file-size`, a 500-member cap and a compression-ratio check against zip bombs.

When a crawled link without a document extension answers with a file (e.g. `/download.aspx?id=7` serving a PDF), it is kept under its `Content-Disposition` name without a second request. Downloads that turn out to be HTML (soft 404s, login pages) are discarded.

In the web console, the **File types** panel under the scan form (open by default) lists the same categories. Each has a tri-state checkbox, All/None buttons and per-extension toggles; categories start collapsed, opening one closes the others, and an expanded category folds back when you click elsewhere. The selection is remembered in the browser.

### Screenshots

Chrome is driven over its DevTools pipe (`--remote-debugging-pipe`; no WebDriver, no listening debug port). Each page gets `--screenshot-timeout` seconds (default 20) to fire its load event; pages that never finish loading (long-polling, beacons, cookie-detection redirects) are captured as rendered when the deadline passes instead of failing. Form pages are captured full-height, up to 12,000 px. Windows falls back to Chrome's `--screenshot` switch.

### Command Line Options

Scans:

- `--client`, `-c`: Client identifier (required for scans)
- `--url`, `-u`: Target URL to scan
- `--local`, `-l`: Local directory of files to analyze (instead of URL)
- `--output`, `-o`: Base results directory (default: `output/` next to the script, or `$SIDIKJARI_OUTPUT`)
- `--depth`, `-d`: Crawl depth (0=homepage and the documents it links, 1=pages linked from the homepage, etc.)
- `--threads`, `-t`: Worker threads for crawling, downloading and extraction (default: 10)
- `--time-delay`: Minimum delay in seconds between web requests, enforced across all threads (default: 0.0)
- `--user-agent`: User agent type to use ("default", "chrome", "firefox", "safari", "edge", "mobile", or "random")
- `--timeout`: Per-request timeout in seconds (default: 15)
- `--screenshot-timeout`: Seconds to wait for a page to load before capturing it anyway (default: 20)
- `--max-file-size`: Skip documents larger than this many MB (default: 100)
- `--verify-tls`: Verify TLS certificates on web requests (off by default so self-signed assessment targets still crawl)
- `--no-map-tiles`: Omit OpenStreetMap tiles from the GPS map so the report makes no network requests when opened
- `--types`: Only these file types: comma-separated categories and/or extensions, e.g. `documents,images` or `pdf,docx,jpg` (default: all)
- `--exclude-types`: Leave out categories/extensions, e.g. `media,archives` or `exe,dll`
- `--list-types`: Print every category and its extensions, then exit
- `--verbose`, `-v`: Debug logging
- `--version`: Print the version

Web interface:

- `--web`: Start the web interface instead of a scan
- `--host`: Bind address (default: `0.0.0.0`)
- `--interface`, `-i`: Listen only on this interface's IPv4 address, e.g. `eth0`, `tun0`, `tailscale0` (cannot be combined with `--host`)
- `--port`: Listen port (default: 8778)
- `--token`: Fixed access token, 16+ characters (default: random per launch, or `$SIDIKJARI_TOKEN`)
- `--tls-cert`, `--tls-key`: Serve over HTTPS
- `--max-jobs`: Concurrent scans allowed (default: 2)

Documents are downloaded as soon as the crawler finds them, on a separate thread pool that shares the `--time-delay` rate limit, so downloads overlap the crawl and a cancelled run keeps whatever was already fetched.

To brand the report, drop `report_background.jpg` or `report_background.png` into `assets/`; it is embedded into the report rather than linked.

## Report Features

The HTML report generated by Sidikjari includes:

- **Domain Information**: Registration details, WHOIS data
- **Discovered Information**: Consolidated users, email addresses, software, file paths (including UNC shares), domains with resolved IPs, and IP addresses
- **SSL Certificate Analysis**: Chain validation result, protocol, cipher, key size, signature algorithm, expiration, SANs. Self-signed and invalid certificates are still reported
- **Document Metadata**: Comprehensive details extracted from each document
- **Interactive Maps**: Visual representation of GPS coordinates found in documents
- **Relationship Graphs**: Interactive visualization of connections between discovered entities
- **Website Screenshots**: Landing page and full-page captures of pages with sensitive forms, embedded in the report

## Examples

### Basic Website Scan
```
python3 sidikjari.py -c "Target Co" --url targetcompany.com
```

### Deep Website Scan with Delay
```
python3 sidikjari.py -c "Target Co" --url targetcompany.com --depth 3 --time-delay 0.5 --user-agent random
```

### Local Document Analysis
```
python3 sidikjari.py -c "Target Co" --local /path/to/client/documents --threads 20
```

### Web Interface over HTTPS with a Fixed Token
```
python3 sidikjari.py --web --tls-cert cert.pem --tls-key key.pem --token "$(openssl rand -base64 24)"
```

## Contact
For professional services, integrations, or support contact: operations@redcellsecurity.org

## License

**Author**: Keith Pachulski  
**Company**: Red Cell Security, LLC  
**Email**: keith@redcellsecurity.org  
**Website**: www.redcellsecurity.org  

© 2026 Keith Pachulski. All rights reserved.

**This software is provided "as-is" under the MIT License. It should only be used for legitimate security assessments with proper authorization. The authors are not responsible for misuse or any damages resulting from the use of this software.

## Support My Work

If you find my work useful and want to support continued development, you can donate here:

[![Donate](https://img.shields.io/badge/Donate-PayPal-blue.svg)](https://paypal.me/sec0ps)

> **DISCLAIMER**:  
> This software is provided "as-is," without warranty of any kind, express or implied, including but not limited to the warranties of merchantability, fitness for a particular purpose, and non-infringement. In no event shall the authors or copyright holders
> be liable for any claim, damages, or other liability, whether in an action of contract, tort, or otherwise, arising from, out of, or in connection with the software or the use or other dealings in the software.


## Acknowledgements

This project is a modern Python implementation inspired by the original FOCA tool developed by ElevenPaths.

