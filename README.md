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

Opening that URL plants an HttpOnly cookie and strips the token from the address bar; any request without a valid token (query, cookie, or `X-Sidikjari-Token` header) gets a 401. From the console you can start URL or local-folder scans per client, follow each run's log live, cancel a run (partial results are kept), browse every client's runs, open reports, and download a run as a zip. CLI runs show up in the console too, since both read the same results directory.

Reports open under a sandboxing Content-Security-Policy: they run in an opaque origin with no network access except OpenStreetMap tiles, so content from target documents cannot reach the console's API.

Plain HTTP sends the token in clear text. On untrusted networks use `--tls-cert`/`--tls-key`, an SSH tunnel, or restrict the listener with `--interface tun0` (or `--host <address>`).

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

