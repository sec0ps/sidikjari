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

2. Install system dependencies:
```
sudo apt install python3-venv libimage-exiftool-perl chromium   # or google-chrome-stable
```

3. Run it. On first execution Sidikjari creates `./.venv` next to the script, installs `requirements.txt` into it, and re-launches itself inside the venv. Later runs reuse the venv and only reinstall when a package is missing or `requirements.txt` changes.
```
python3 sidikjari.py --help
```

If you launch it from an already-activated venv, that venv is used instead. Set `SIDIKJARI_VENV=/path/to/venv` to relocate the managed venv, or `SIDIKJARI_NO_VENV=1` to disable venv handling and only verify that dependencies are present.

## Usage

### Analyze a Website

```
python3 sidikjari.py --url example.com --output results --depth 2 --threads 10
```

### Analyze Local Files

```
python3 sidikjari.py --local /path/to/documents --output results --threads 10
```

### Command Line Options

- `--url`, `-u`: Target URL to scan
- `--local`, `-l`: Local directory of files to analyze (instead of URL)
- `--output`, `-o`: Output directory (default: "output")
- `--depth`, `-d`: Crawl depth (0=homepage and the documents it links, 1=pages linked from the homepage, etc.)
- `--threads`, `-t`: Number of concurrent threads for crawling, downloading and extraction (default: 10)
- `--time-delay`: Minimum delay in seconds between web requests, enforced across all threads (default: 0.0)
- `--user-agent`: User agent type to use ("default", "chrome", "firefox", "safari", "edge", "mobile", or "random")
- `--timeout`: Per-request timeout in seconds (default: 15)
- `--max-file-size`: Skip documents larger than this many MB (default: 100)
- `--verify-tls`: Verify TLS certificates on web requests (off by default so self-signed assessment targets still crawl)
- `--no-map-tiles`: Omit OpenStreetMap tiles from the GPS map so the report makes no network requests when opened
- `--verbose`, `-v`: Debug logging
- `--version`: Print the version

Environment variables: `SIDIKJARI_CHROME` (browser binary), `SIDIKJARI_VENV` (venv location), `SIDIKJARI_NO_VENV=1` (disable venv management).

### Output

- `Sidikjari_report.html` - the report (Leaflet and d3 are embedded from `assets/vendor`, so it works offline; only the GPS map tiles are fetched from OpenStreetMap, and only when GPS data exists)
- `documents/` - downloaded files, named `<sha1(url)[:10]>_<filename>` so identically named files from different paths never collide
- `screenshots/`, `form_screenshots/` - headless Chrome captures
- `Sidikjari.log` - run log

To brand the report, drop `report_background.jpg` or `report_background.png` into `assets/`; it is embedded into the report rather than linked.

## Report Features

The HTML report generated by Sidikjari includes:

- **Domain Information**: Registration details, WHOIS data
- **Discovered Information**: Consolidated users, email addresses, software, file paths (including UNC shares), domains with resolved IPs, and IP addresses
- **SSL Certificate Analysis**: Chain validation result, protocol, cipher, key size, signature algorithm, expiration, SANs. Self-signed and invalid certificates are still reported
- **Document Metadata**: Comprehensive details extracted from each document
- **Interactive Maps**: Visual representation of GPS coordinates found in documents
- **Relationship Graphs**: Interactive visualization of connections between discovered entities
- **Website Screenshots**: Visual capture of the target website

## Examples

### Basic Website Scan
```
python sidikjari.py --url targetcompany.com
```

### Deep Website Scan with Delay
```
python sidikjari.py --url targetcompany.com --depth 3 --time-delay 0.5 --user-agent random
```

### Local Document Analysis
```
python sidikjari.py --local /path/to/client/documents --threads 20
```

## Contact
For professional services, integrations, or support contact: operations@redcellsecurity.org

## License

**Author**: Keith Pachulski  
**Company**: Red Cell Security, LLC  
**Email**: keith@redcellsecurity.org  
**Website**: www.redcellsecurity.org  

© 2025 Keith Pachulski. All rights reserved.

**This software is provided "as-is" under the MIT License. It should only be used for legitimate security assessments with proper authorization. The authors are not responsible for misuse or any damages resulting from the use of this software.

## Support My Work

If you find my work useful and want to support continued development, you can donate here:

[![Donate](https://img.shields.io/badge/Donate-PayPal-blue.svg)](https://paypal.me/sec0ps)

> **DISCLAIMER**:  
> This software is provided "as-is," without warranty of any kind, express or implied, including but not limited to the warranties of merchantability, fitness for a particular purpose, and non-infringement. In no event shall the authors or copyright holders
> be liable for any claim, damages, or other liability, whether in an action of contract, tort, or otherwise, arising from, out of, or in connection with the software or the use or other dealings in the software.


## Acknowledgements

This project is a modern Python implementation inspired by the original FOCA tool developed by ElevenPaths.

