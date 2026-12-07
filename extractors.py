# =============================================================================
# Location    extractors.py
# Author      Keith Pachulski
# Company     Red Cell Security LLC
# Email       keith@redcellsecurity.org
# Website     www.redcellsecurity.org
#
# Copyright (c) 2026 Keith Pachulski. All rights reserved.
#
# License     MIT License
#
# Purpose     File-type registry and format-specific metadata extractors for
#             Sidikjari. Mixed into the Sidikjari class: every file first goes
#             through one batched ExifTool pass (in sidikjari.py), then the
#             extractor registered for its extension pulls what ExifTool does
#             not: document text, comment/revision authors, custom properties,
#             external references, printer names, embedded files, email
#             headers, archive contents, signing certificates, debug paths.
#
#             Container formats (archives, email, OOXML/ODF embeddings, PDF
#             attachments, KMZ) hand their members back to the pipeline, which
#             analyzes them as documents in their own right, with depth, count,
#             size and compression-ratio limits.
# =============================================================================
"""Format-specific extractors for Sidikjari (mixin)."""

import base64
import email
import email.policy
import email.utils
import gzip
import hashlib
import io
import json
import os
import plistlib
import re
import struct
import tarfile
import threading
import xml.etree.ElementTree as ET
import zipfile
from collections import defaultdict
from urllib.parse import unquote

# ---------------------------------------------------------------------------
# File-type registry: extension -> (handler method, family label for the report)
# ---------------------------------------------------------------------------

_OOXML_WORD = ('docx', 'docm', 'dotx', 'dotm')
_OOXML_EXCEL = ('xlsx', 'xlsm', 'xltx', 'xltm', 'xlam', 'xlsb')
_OOXML_PPT = ('pptx', 'pptm', 'potx', 'potm', 'ppsx', 'ppsm', 'ppam')
_OOXML_VISIO = ('vsdx', 'vsdm', 'vssx', 'vstx')
_OLE = ('doc', 'dot', 'xls', 'xlt', 'xla', 'ppt', 'pps', 'pot', 'vsd', 'vss', 'vst', 'pub', 'mpp',
        'msi', 'msp', 'mst', 'ole', 'wps', 'xlw')
_ODF = ('odt', 'ods', 'odp', 'odg', 'odf', 'ott', 'ots', 'otp', 'otg')
_IWORK = ('pages', 'key', 'numbers')
_IMAGES = ('jpg', 'jpeg', 'jpe', 'jfif', 'png', 'gif', 'tif', 'tiff', 'webp', 'bmp', 'heic', 'heif',
           'avif', 'jp2', 'jxl', 'psd', 'psb', 'cr2', 'cr3', 'crw', 'nef', 'nrw', 'arw', 'srf', 'sr2',
           'dng', 'orf', 'rw2', 'raf', 'pef', 'srw', 'x3f', '3fr', 'erf', 'kdc', 'mrw', 'raw')
_DESIGN = ('ai', 'eps', 'ps', 'indd', 'idml', 'xcf', 'dwg', 'dxf', 'sketch', 'fig')
_MEDIA = ('mp4', 'm4v', 'mov', 'qt', '3gp', '3g2', 'avi', 'mkv', 'webm', 'wmv', 'asf', 'flv', 'mpg',
          'mpeg', 'm2ts', 'mts', 'mp3', 'm4a', 'aac', 'wav', 'flac', 'ogg', 'oga', 'opus', 'wma',
          'aif', 'aiff', 'amr', 'm4b', 'swf')
_ZIP_ARCHIVES = ('zip', 'jar', 'war', 'ear', 'apk', 'aab', 'xpi', 'crx', 'nupkg', 'whl', 'egg', 'vsix',
                 'msix', 'appx', 'appxbundle', 'msixbundle', 'ipa', 'xap', 'aar')
_TAR_ARCHIVES = ('tar', 'tgz', 'gz', 'tbz', 'tbz2', 'bz2', 'txz', 'xz')
_OTHER_ARCHIVES = ('7z', 'rar', 'cab', 'iso', 'dmg', 'rpm', 'arj', 'lzh')
_EXECUTABLES = ('exe', 'dll', 'sys', 'ocx', 'cpl', 'scr', 'efi', 'drv', 'mui')
_EMAIL = ('eml', 'emlx', 'mbox', 'msg')
_TEXT = ('txt', 'log', 'xml', 'json', 'map', 'cfg', 'conf', 'config', 'ini', 'inf', 'yml', 'yaml',
         'toml', 'properties', 'sql', 'bak', 'old', 'md', 'rst', 'tsv', 'reg', 'ps1', 'psm1', 'psd1',
         'bat', 'cmd', 'sh', 'vbs', 'rss', 'atom', 'ldif', 'csv', 'plist', 'wsdl', 'xsd', 'rdp',
         'ica', 'url', 'webloc', 'vcf', 'ics', 'nfo', 'diz', 'sln', 'csproj', 'vbproj', 'pom',
         'gradle', 'htaccess', 'conf_bak', 'geojson', 'har')
_CERTS = ('crt', 'cer', 'pem', 'der', 'p7b', 'p7c')


def _build_registry():
    reg = {}
    for exts, handler, family in (
        (_OOXML_WORD, 'extract_ooxml_metadata', 'Word Documents'),
        (_OOXML_EXCEL, 'extract_ooxml_metadata', 'Excel Workbooks'),
        (_OOXML_PPT, 'extract_ooxml_metadata', 'PowerPoint Presentations'),
        (_OOXML_VISIO, 'extract_ooxml_metadata', 'Visio Drawings'),
        (_OLE, 'extract_ole_metadata', 'Legacy Office / OLE Files'),
        (('rtf',), 'extract_rtf_metadata', 'RTF Documents'),
        (_ODF, 'extract_odf_metadata', 'OpenDocument Files'),
        (_IWORK, 'extract_iwork_metadata', 'Apple iWork Files'),
        (('epub',), 'extract_epub_metadata', 'EPUB Books'),
        (('pdf',), 'extract_pdf_metadata', 'PDF Documents'),
        (_IMAGES, 'extract_image_metadata', 'Images'),
        (('svg', 'svgz'), 'extract_svg_metadata', 'SVG Images'),
        (_DESIGN, 'extract_design_metadata', 'Design / CAD Files'),
        (('kml', 'kmz', 'gpx'), 'extract_geo_metadata', 'GPS / Map Files'),
        (_MEDIA, 'extract_media_metadata', 'Audio / Video'),
        (_ZIP_ARCHIVES, 'extract_zip_metadata', 'Archives & Packages'),
        (_TAR_ARCHIVES, 'extract_tar_metadata', 'Archives & Packages'),
        (_OTHER_ARCHIVES, 'extract_generic_metadata', 'Archives & Packages'),
        (('deb',), 'extract_deb_metadata', 'Archives & Packages'),
        (_EXECUTABLES, 'extract_executable_metadata', 'Executables'),
        (_EMAIL, 'extract_email_metadata', 'Email Messages'),
        (_TEXT, 'extract_text_metadata', 'Text, Data & Config Files'),
        (_CERTS, 'extract_certificate_metadata', 'Certificates'),
    ):
        for ext in exts:
            reg.setdefault(ext, (handler, family))
    return reg


FILE_TYPES = _build_registry()

# Selection categories (CLI --types/--exclude-types and the web console). Coarser than the
# report families above; every registered extension belongs to exactly one category.
_INSTALLERS = ('msi', 'msp', 'mst')
CATEGORIES = [
    ('documents', 'Office & Documents',
     _OOXML_WORD + _OOXML_EXCEL + _OOXML_PPT + _OOXML_VISIO
     + tuple(e for e in _OLE if e not in _INSTALLERS) + ('rtf',) + _ODF + _IWORK + ('epub', 'pdf')),
    ('images', 'Images & Design', _IMAGES + ('svg', 'svgz') + _DESIGN),
    ('media', 'Audio & Video', _MEDIA),
    ('gps', 'GPS & Maps', ('kml', 'kmz', 'gpx')),
    ('archives', 'Archives & Packages', _ZIP_ARCHIVES + _TAR_ARCHIVES + _OTHER_ARCHIVES + ('deb',)),
    ('executables', 'Executables & Installers', _EXECUTABLES + _INSTALLERS),
    ('email', 'Email', _EMAIL),
    ('text', 'Text, Data & Config', _TEXT),
    ('certificates', 'Certificates', _CERTS),
]
EXT_CATEGORY = {}
for _key, _label, _exts in CATEGORIES:
    for _ext in _exts:
        EXT_CATEGORY.setdefault(_ext, _key)
assert set(EXT_CATEGORY) == set(FILE_TYPES), set(FILE_TYPES) ^ set(EXT_CATEGORY)


def file_type_categories():
    """[{key, label, extensions}] in display order, each extension listed once."""
    out = []
    for key, label, _ in CATEGORIES:
        exts = sorted(e for e, k in EXT_CATEGORY.items() if k == key)
        out.append({'key': key, 'label': label, 'extensions': exts})
    return out


def resolve_file_types(include=None, exclude=None):
    """Turn category keys and/or extensions into a set of extensions.
    include None/empty -> everything. Unknown names raise ValueError."""
    def expand(items):
        result = set()
        for item in items or ():
            for token in str(item).replace(';', ',').split(','):
                token = token.strip().lower().lstrip('.')
                if not token:
                    continue
                if token == 'all':
                    result |= set(FILE_TYPES)
                elif any(token == key for key, _, _ in CATEGORIES):
                    result |= {e for e, k in EXT_CATEGORY.items() if k == token}
                elif token in FILE_TYPES:
                    result.add(token)
                else:
                    raise ValueError(f"unknown file type or category: {token}")
        return result
    selected = expand(include) if include else set(FILE_TYPES)
    selected -= expand(exclude)
    if not selected:
        raise ValueError("file type selection is empty")
    return selected

# Images that can usefully be pulled out of documents (they keep their own EXIF/GPS)
_EMBEDDED_IMAGE_EXTS = {'jpg', 'jpeg', 'tif', 'tiff', 'heic', 'heif', 'webp', 'png'}

# Report sections built from per-document findings and their global roll-up
GLOBAL_FINDINGS = {  # per-document categories that also roll up into the report summary
    'comment_and_revision_authors': 'Comment / Revision Authors',
    'account_ids': 'Account IDs (SIDs, UPNs, provider IDs)',
    'printers': 'Printers',
    'external_references': 'External References (templates, links, linked files)',
    'saved_from_paths': 'Original Save Locations',
    'sensitivity_labels': 'Sensitivity Labels / Tenants',
    'files_with_macros': 'Files Containing Macros',
    'mail_servers': 'Mail Servers (Received headers)',
    'signing_certificates': 'Code / Package Signing Certificates',
    'debug_paths': 'Debug Symbol (PDB) Paths',
    'build_hosts': 'Build Hosts / Packagers',
}

FINDING_LABELS = dict(GLOBAL_FINDINGS, **{
    'macros': 'Macros', 'embedded_objects': 'Embedded Objects', 'extracted_members': 'Extracted & Analyzed Contents',
    'archive': 'Archive', 'archive_listing': 'Archive Listing', 'archive_owners': 'Archive Owners (tar user:group)',
    'skipped_members': 'Skipped Members', 'custom_properties': 'Custom Properties', 'email_headers': 'Email Headers',
    'received_chain': 'Received Chain', 'attachments': 'Attachments', 'version_info': 'Version Resource',
    'package': 'Package Metadata', 'form_fields': 'PDF Form Fields', 'link_targets': 'Link Targets',
    'pdf_structure': 'PDF Structure', 'gps_points': 'GPS Points', 'source_map_paths': 'Source Map Paths',
    'certificates': 'Certificates', 'properties': 'Properties', 'mailbox': 'Mailbox',
})

MAX_CONTAINER_DEPTH = 3
MAX_MEMBERS_LISTED = 500
MAX_MEMBERS_EXTRACTED = 500
MAX_TEXT_BYTES = 32 * 1024 * 1024
MAX_XML_PART_BYTES = 50 * 1024 * 1024
BOMB_RATIO = 100

_ASCII_STRINGS = re.compile(rb'[\x20-\x7e]{6,}')
_UTF16_STRINGS = re.compile(rb'(?:[\x20-\x7e]\x00){6,}')
_PDB_RE = re.compile(r'[A-Za-z]:\\[^\x00\r\n"<>|*?]{3,260}?\.pdb', re.IGNORECASE)
_MSIP_RE = re.compile(r'^MSIP_Label_([0-9a-fA-F-]{36})_(\w+)$')
_OLE_MAGIC = b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1'


def _local(tag):
    return tag.rsplit('}', 1)[-1] if isinstance(tag, str) else ''


class ExtractorsMixin:
    """Format extractors. Relies on Sidikjari for _doc, _add_user, _add_software,
    _extract_from_text, _clean_value, log, _lock, max_file_bytes, output_dir."""

    FILE_TYPES = FILE_TYPES
    GLOBAL_FINDINGS = GLOBAL_FINDINGS

    # ------------------------------------------------------------------
    # Findings and container plumbing
    # ------------------------------------------------------------------

    def _init_extractor_state(self):
        self.findings = defaultdict(set)          # global roll-up, category -> values
        self._container_children = []             # (child_path, depth) queued by extractors
        self._container_info = {}                 # child_path -> {'parent':..., 'member':..., 'depth':...}
        self._extract_lock = threading.Lock()

    def _add_finding(self, file_path, category, value):
        value = self._clean_value(value) if not isinstance(value, (dict, list)) else value
        if not value:
            return
        if file_path:
            record = self._doc(file_path)
            with self._lock:
                record['findings'].setdefault(category, set()).add(value)
        if category in GLOBAL_FINDINGS:
            with self._lock:
                self.findings[category].add(value)

    def _set_finding_value(self, file_path, category, key, value):
        """Key/value findings (custom properties, headers) stored as a dict per category."""
        value = self._clean_value(value)
        if not value:
            return
        record = self._doc(file_path)
        with self._lock:
            bucket = record['findings'].setdefault(category, {})
            if isinstance(bucket, dict):
                bucket[str(key)] = value

    def _container_depth(self, file_path):
        return self._container_info.get(file_path, {}).get('depth', 0)

    def _extracted_dir(self, parent_path):
        parent = os.path.basename(parent_path)
        digest = hashlib.sha1(parent_path.encode('utf-8', 'surrogateescape')).hexdigest()[:8]
        path = os.path.join(self.output_dir, 'documents', 'extracted', f"{digest}_{self._sanitize_filename(parent, 60)}")
        os.makedirs(path, exist_ok=True)
        return path

    def _emit_member(self, parent_path, member_name, data=None, stream=None, force_ext=None):
        """Write a container member to disk and queue it for analysis. Returns the path or None."""
        depth = self._container_depth(parent_path) + 1
        if depth > MAX_CONTAINER_DEPTH or self.cancel_event.is_set():
            return None
        base = os.path.basename(member_name.replace('\\', '/')) or 'member'
        if force_ext and not base.lower().endswith('.' + force_ext):
            base = f"{base}.{force_ext}"
        ext = os.path.splitext(base)[1].lower().lstrip('.')
        if ext not in self.interesting_extensions:
            return None
        digest = hashlib.sha1(member_name.encode('utf-8', 'surrogateescape')).hexdigest()[:8]
        out_path = os.path.join(self._extracted_dir(parent_path), f"{digest}_{self._sanitize_filename(base, 90)}")
        written = 0
        try:
            with open(out_path, 'wb') as fh:
                if data is not None:
                    if len(data) > self.max_file_bytes:
                        raise ValueError("exceeds --max-file-size")
                    fh.write(data)
                    written = len(data)
                else:
                    while True:
                        chunk = stream.read(1 << 20)
                        if not chunk:
                            break
                        written += len(chunk)
                        if written > self.max_file_bytes:
                            raise ValueError("exceeds --max-file-size")
                        fh.write(chunk)
        except (OSError, ValueError, EOFError, zipfile.BadZipFile, tarfile.TarError) as e:
            self.log.warning(f"Skipping {member_name} from {os.path.basename(parent_path)}: {e}")
            try:
                os.remove(out_path)
            except OSError:
                pass
            return None
        parent_source = self._doc(parent_path).get('source_url') or parent_path
        with self._extract_lock:
            self._container_info[out_path] = {'parent': parent_path, 'member': member_name, 'depth': depth,
                                              'source': f"{parent_source} \u2192 {member_name}"}
            self._container_children.append(out_path)
        self._add_finding(parent_path, 'extracted_members', member_name)
        return out_path

    def _take_container_children(self):
        with self._extract_lock:
            children, self._container_children = self._container_children, []
        return children

    # ------------------------------------------------------------------
    # Shared helpers
    # ------------------------------------------------------------------

    def _scan_binary_strings(self, file_path, limit=None):
        """Feed printable ASCII and UTF-16LE runs of a binary file to the text extractor."""
        limit = limit or self.max_file_bytes
        found_pdb = set()
        try:
            with open(file_path, 'rb') as fh:
                tail = b''
                read = 0
                while read < limit:
                    chunk = fh.read(4 << 20)
                    if not chunk:
                        break
                    read += len(chunk)
                    data = tail + chunk
                    tail = data[-4096:]
                    texts = [m.group(0).decode('ascii', 'ignore') for m in _ASCII_STRINGS.finditer(data)]
                    texts += [m.group(0).decode('utf-16-le', 'ignore') for m in _UTF16_STRINGS.finditer(data)]
                    blob = "\n".join(texts)
                    self._extract_from_text(blob, file_path)
                    found_pdb.update(_PDB_RE.findall(blob))
        except OSError as e:
            self.log.error(f"Error reading {file_path}: {e}")
        for pdb in found_pdb:
            self._add_finding(file_path, 'debug_paths', pdb)
        return found_pdb

    def _scan_value(self, file_path, value):
        if isinstance(value, str):
            self._extract_from_text(value, file_path)
        elif isinstance(value, (list, tuple)):
            for item in value:
                self._scan_value(file_path, item)
        elif isinstance(value, dict):
            for item in value.values():
                self._scan_value(file_path, item)

    def _read_zip_member(self, zf, name, limit=MAX_XML_PART_BYTES):
        try:
            info = zf.getinfo(name)
        except KeyError:
            return None
        if info.file_size > limit or info.flag_bits & 0x1:
            return None
        try:
            return zf.read(name)
        except (zipfile.BadZipFile, RuntimeError, OSError, NotImplementedError, EOFError):
            return None

    @staticmethod
    def _xml_text(data, tags=None, attrs=None, max_chars=8_000_000):
        """Concatenate element text (optionally limited to local tag names) and selected
        attribute values from an XML document, via iterparse."""
        out, size = [], 0
        try:
            for _, elem in ET.iterparse(io.BytesIO(data), events=('end',)):
                name = _local(elem.tag)
                if (tags is None or name in tags) and elem.text and elem.text.strip():
                    out.append(elem.text)
                    size += len(elem.text)
                if attrs:
                    for key, value in elem.attrib.items():
                        if _local(key) in attrs and value:
                            out.append(value)
                elem.clear()
                if size > max_chars:
                    break
        except ET.ParseError:
            pass
        return "\n".join(out)

    def _record_signer_certs(self, file_path, der_data, label):
        """PKCS#7 / Authenticode certificate bag -> signer subjects."""
        try:
            from cryptography.hazmat.primitives.serialization import pkcs7
            certs = pkcs7.load_der_pkcs7_certificates(der_data)
        except Exception:
            try:
                from cryptography import x509
                certs = [x509.load_der_x509_certificate(der_data)]
            except Exception:
                return
        for cert in certs:
            subject = cert.subject.rfc4514_string()
            issuer = cert.issuer.rfc4514_string()
            if subject == issuer and 'CA' in subject.upper() and len(certs) > 1:
                continue  # skip self-signed roots in a chain
            self._add_finding(file_path, 'signing_certificates', f"{label}: {subject} (issuer: {issuer})")

    # ------------------------------------------------------------------
    # Office Open XML (docx/xlsx/pptx/vsdx families, incl. macro & template variants)
    # ------------------------------------------------------------------

    def extract_ooxml_metadata(self, file_path):
        self._extract_ooxml_properties(file_path)
        try:
            zf = zipfile.ZipFile(file_path)
        except (zipfile.BadZipFile, OSError) as e:
            self.log.error(f"Not a valid Office Open XML package: {file_path}: {e}")
            if file_path.lower().endswith('.xlsb'):
                self._scan_binary_strings(file_path)
            return
        with zf:
            names = zf.namelist()
            text_parts = [n for n in names if n.endswith('.xml') and (
                re.match(r'word/(document|header\d*|footer\d*|footnotes|endnotes|comments[A-Za-z]*)\.xml$', n)
                or re.match(r'ppt/(slides/slide|notesSlides/notesSlide|comments/comment|comments/modernComment)', n)
                or re.match(r'xl/(sharedStrings|comments\d*|threadedComments/|worksheets/sheet)', n)
                or re.match(r'visio/pages/page', n))]
            for name in text_parts:
                data = self._read_zip_member(zf, name)
                if data:
                    self._extract_from_text(self._xml_text(data, tags={'t', 'f', 'instrText', 'Text', 'text'}), file_path)

            authors, account_ids = set(), set()
            for name in names:
                if not (name.endswith('.xml') or name.endswith('.rels')):
                    continue
                data = self._read_zip_member(zf, name)
                if not data:
                    continue
                text = data.decode('utf-8', 'ignore')
                authors.update(re.findall(r'\b(?:w|w15|w16cid):author="([^"]+)"', text))
                authors.update(re.findall(r'<p:cmAuthor\b[^>]*\bname="([^"]+)"', text))
                authors.update(re.findall(r'<(?:p\d*:)?author\b[^>]*\bname="([^"]+)"', text))
                if name.startswith('xl/comments'):
                    authors.update(re.findall(r'<author>([^<]+)</author>', text))
                if name.startswith('xl/persons/'):
                    authors.update(re.findall(r'displayName="([^"]+)"', text))
                    account_ids.update(re.findall(r'userId="([^"]+)"', text))
                account_ids.update(re.findall(r'\b(?:w15:)?userId="([^"]+)"', text))
                for path in re.findall(r'absPath\b[^>]*\burl="([^"]+)"', text):
                    self._add_finding(file_path, 'saved_from_paths', path)
                    self._extract_from_text(path, file_path)
                if name.endswith('.rels'):
                    self._ooxml_external_rels(file_path, data)
                if name in ('docProps/custom.xml',):
                    self._ooxml_custom_properties(file_path, data)
                if name.startswith('docMetadata/') and 'LabelInfo' in name:
                    for label_id, site_id in re.findall(r'\bid="\{?([0-9a-fA-F-]{36})\}?"[^>]*\bsiteId="\{?([0-9a-fA-F-]{36})\}?"', text):
                        self._add_finding(file_path, 'sensitivity_labels', f"label {label_id} (tenant {site_id})")
            for author in authors:
                author = unescape_xml(author)
                self._add_user(file_path, author)
                self._add_finding(file_path, 'comment_and_revision_authors', author)
            for account in account_ids:
                account = unescape_xml(account)
                self._add_finding(file_path, 'account_ids', account)
                if '@' in account:
                    self._extract_from_text(account, file_path)

            for name in names:
                lower = name.lower()
                if re.search(r'printersettings\d*\.bin$', lower):
                    data = self._read_zip_member(zf, name, 1 << 20)
                    if data:
                        printer = data[:64].decode('utf-16-le', 'ignore').split('\x00', 1)[0].strip()
                        if len(printer) >= 3 and printer.isprintable():
                            self._add_finding(file_path, 'printers', printer)
                if lower.endswith('vbaproject.bin'):
                    self._add_finding(file_path, 'macros', f"VBA project ({name})")
                    self._add_finding(None, 'files_with_macros', os.path.basename(file_path))
                    data = self._read_zip_member(zf, name)
                    if data:
                        self._emit_member(file_path, name, data=data, force_ext='ole')
                elif '/embeddings/' in lower:
                    data = self._read_zip_member(zf, name, self.max_file_bytes)
                    if data:
                        force = 'ole' if data[:8] == _OLE_MAGIC and os.path.splitext(lower)[1] not in ('.doc', '.xls', '.ppt') else None
                        self._emit_member(file_path, name, data=data, force_ext=force)
                elif '/media/' in lower and os.path.splitext(lower)[1].lstrip('.') in _EMBEDDED_IMAGE_EXTS:
                    data = self._read_zip_member(zf, name, self.max_file_bytes)
                    if data:
                        self._emit_member(file_path, name, data=data)

    def _ooxml_external_rels(self, file_path, data):
        try:
            root = ET.fromstring(data)
        except ET.ParseError:
            return
        for rel in root:
            if rel.attrib.get('TargetMode') != 'External':
                continue
            target = rel.attrib.get('Target', '')
            rel_type = rel.attrib.get('Type', '').rsplit('/', 1)[-1]
            if not target:
                continue
            decoded = unquote(target)
            if decoded.lower().startswith('file:///'):
                decoded = decoded[8:].replace('/', '\\')
            elif decoded.lower().startswith('file://'):
                decoded = '\\\\' + decoded[7:].replace('/', '\\')
            self._add_finding(file_path, 'external_references', f"{rel_type}: {decoded}")
            self._extract_from_text(decoded, file_path)

    def _ooxml_custom_properties(self, file_path, data):
        try:
            root = ET.fromstring(data)
        except ET.ParseError:
            return
        labels = defaultdict(dict)
        for prop in root:
            name = prop.attrib.get('name')
            value = "".join(prop.itertext()).strip()
            if not name or not value:
                continue
            self._set_finding_value(file_path, 'custom_properties', name, value)
            self._extract_from_text(value, file_path)
            match = _MSIP_RE.match(name)
            if match:
                labels[match.group(1)][match.group(2)] = value
        for label_id, fields in labels.items():
            text = fields.get('Name') or label_id
            if fields.get('SiteId'):
                text += f" (tenant {fields['SiteId']})"
            self._add_finding(file_path, 'sensitivity_labels', text)

    # ------------------------------------------------------------------
    # Legacy Office / OLE compound files (doc, xls, ppt, msi, pub, vsd, ...)
    # ------------------------------------------------------------------

    def extract_ole_metadata(self, file_path):
        """Summary properties come from ExifTool (FlashPix group); this adds macro and
        embedded-object detection and a strings pass over the binary for paths, links,
        printers and body text."""
        try:
            import olefile
            if olefile.isOleFile(file_path):
                with olefile.OleFileIO(file_path) as ole:
                    entries = ['/'.join(e) for e in ole.listdir(streams=True, storages=True)]
                    lowered = [e.lower() for e in entries]
                    if any(e.startswith(('macros', '_vba_project_cur', 'vba/')) or '/vba/' in e for e in lowered):
                        self._add_finding(file_path, 'macros', 'VBA project present')
                        self._add_finding(None, 'files_with_macros', os.path.basename(file_path))
                    embedded = sorted({e.split('/')[0] + '/' + e.split('/')[1] for e in entries
                                       if e.lower().startswith(('objectpool/', 'mbd')) and '/' in e})
                    if embedded:
                        self._add_finding(file_path, 'embedded_objects', f"{len(embedded)} embedded OLE object(s)")
                    for entry in entries:
                        tail = entry.rsplit('/', 1)[-1]
                        if tail in ('\x01Ole10Native', 'Package', 'CONTENTS'):
                            try:
                                blob = ole.openstream(entry).read(self.max_file_bytes + 1)
                            except OSError:
                                continue
                            if tail == '\x01Ole10Native' and len(blob) > 6:
                                name, payload = _parse_ole10native(blob)
                                if payload:
                                    self._emit_member(file_path, name or 'ole10native.bin', data=payload)
                                    if name:
                                        self._extract_from_text(name, file_path)
                            elif blob[:2] == b'PK':
                                self._emit_member(file_path, entry.replace('/', '_') + '.zip', data=blob)
        except ImportError:
            self.log.debug("olefile not installed; OLE structure checks skipped")
        except Exception as e:
            self.log.debug(f"OLE parse failed for {file_path}: {e}")
        self._scan_binary_strings(file_path)

    # ------------------------------------------------------------------
    # RTF
    # ------------------------------------------------------------------

    def extract_rtf_metadata(self, file_path):
        try:
            with open(file_path, 'rb') as fh:
                raw = fh.read(MAX_TEXT_BYTES).decode('latin-1')
        except OSError as e:
            self.log.error(f"Error reading RTF {file_path}: {e}")
            return
        record = self._doc(file_path)

        def field(name, star=False):
            pattern = r'\{\\' + (r'\*\\' if star else '') + name + r'\s+((?:[^{}\\]|\\.|\\\'[0-9a-fA-F]{2})*)\}'
            match = re.search(pattern, raw)
            return _rtf_decode(match.group(1)).strip().rstrip(';') if match else None

        for name in ('author', 'operator', 'manager'):
            value = field(name)
            if value:
                self._add_user(file_path, value)
        company = field('company') or field('company', star=True)
        if company and not record['company']:
            record['company'] = company
        for name, key in (('title', 'title'), ('subject', 'subject')):
            value = field(name)
            if value and not record[key]:
                record[key] = value
        generator = field('generator', star=True)
        if generator:
            self._add_software(file_path, generator)
        for label in ('creatim', 'revtim', 'printim'):
            match = re.search(r'\\' + label + r'\\yr(\d+)\\mo(\d+)\\dy(\d+)(?:\\hr(\d+))?(?:\\min(\d+))?', raw)
            if match:
                y, mo, d, h, mi = (int(g or 0) for g in match.groups())
                stamp = f"{y:04d}-{mo:02d}-{d:02d} {h:02d}:{mi:02d}"
                record['all_metadata'][f'rtf.{label}'] = stamp
                if label == 'creatim' and not record['creation_date']:
                    record['creation_date'] = stamp
                if label == 'revtim' and not record['modification_date']:
                    record['modification_date'] = stamp
        for template in re.findall(r'\{\\\*\\template\s+([^}]+)\}', raw):
            template = _rtf_decode(template)
            self._add_finding(file_path, 'external_references', f"template: {template}")
            self._extract_from_text(template, file_path)
        for target in re.findall(r'(?:HYPERLINK|INCLUDEPICTURE|INCLUDETEXT|LINK\s+\S+)\s+\\?"?([^"\\}]+)', raw):
            target = _rtf_decode(target).strip()
            if target:
                self._add_finding(file_path, 'external_references', f"field: {target}")
        if '\\objdata' in raw:
            self._add_finding(file_path, 'embedded_objects', 'RTF \\objdata embedded object(s)')
            for i, hexdata in enumerate(re.findall(r'\\objdata\s*([0-9a-fA-F\s]{64,})', raw)[:20]):
                try:
                    blob = bytes.fromhex(re.sub(r'\s+', '', hexdata))
                except ValueError:
                    continue
                ole_start = blob.find(_OLE_MAGIC)
                if ole_start >= 0:
                    self._emit_member(file_path, f"objdata_{i}.ole", data=blob[ole_start:])
        self._extract_from_text(_rtf_plaintext(raw), file_path)

    # ------------------------------------------------------------------
    # OpenDocument / iWork / EPUB
    # ------------------------------------------------------------------

    def extract_odf_metadata(self, file_path):
        record = self._doc(file_path)
        try:
            zf = zipfile.ZipFile(file_path)
        except (zipfile.BadZipFile, OSError) as e:
            self.log.error(f"Not a valid OpenDocument file: {file_path}: {e}")
            return
        with zf:
            meta = self._read_zip_member(zf, 'meta.xml')
            if meta:
                try:
                    root = ET.fromstring(meta)
                    for elem in root.iter():
                        name, text = _local(elem.tag), (elem.text or '').strip()
                        if not text:
                            continue
                        if name in ('initial-creator', 'creator', 'printed-by'):
                            self._add_user(file_path, text)
                        elif name == 'generator':
                            self._add_software(file_path, text)
                        elif name == 'title' and not record['title']:
                            record['title'] = text
                        elif name == 'subject' and not record['subject']:
                            record['subject'] = text
                        elif name == 'creation-date' and not record['creation_date']:
                            record['creation_date'] = text
                        elif name == 'date' and not record['modification_date']:
                            record['modification_date'] = text
                        elif name == 'user-defined':
                            key = next((v for k, v in elem.attrib.items() if _local(k) == 'name'), 'property')
                            self._set_finding_value(file_path, 'custom_properties', key, text)
                            self._extract_from_text(text, file_path)
                        elif name == 'template':
                            pass
                        record['all_metadata'].setdefault(f'odf.{name}', text)
                    for elem in root.iter():
                        for key, value in elem.attrib.items():
                            if _local(key) == 'href' and value:
                                self._add_finding(file_path, 'external_references', f"{_local(elem.tag)}: {unquote(value)}")
                except ET.ParseError:
                    pass
            for part in ('content.xml', 'styles.xml'):
                data = self._read_zip_member(zf, part)
                if data:
                    self._extract_from_text(self._xml_text(data, attrs={'href'}), file_path)
                    for href in re.findall(rb'xlink:href="([^"]+)"', data):
                        href = unquote(href.decode('utf-8', 'ignore'))
                        if not href.startswith(('#', 'Pictures/', './Object', 'Object')):
                            self._add_finding(file_path, 'external_references', f"link: {href}")
            for name in zf.namelist():
                lower = name.lower()
                if lower.startswith('pictures/') and os.path.splitext(lower)[1].lstrip('.') in _EMBEDDED_IMAGE_EXTS:
                    data = self._read_zip_member(zf, name, self.max_file_bytes)
                    if data:
                        self._emit_member(file_path, name, data=data)
                if lower.startswith('basic/') and lower.endswith('.xml') and 'script-lb' not in lower and 'dialog' not in lower:
                    self._add_finding(file_path, 'macros', f"StarBasic module ({name})")
                    self._add_finding(None, 'files_with_macros', os.path.basename(file_path))

    def extract_iwork_metadata(self, file_path):
        try:
            zf = zipfile.ZipFile(file_path)
        except (zipfile.BadZipFile, OSError):
            self._scan_binary_strings(file_path, limit=8 << 20)
            return
        with zf:
            for name in zf.namelist():
                if name.startswith('Metadata/') and name.endswith('.plist'):
                    data = self._read_zip_member(zf, name, 4 << 20)
                    if not data:
                        continue
                    try:
                        plist = plistlib.loads(data)
                    except Exception:
                        continue
                    if 'BuildVersionHistory' in name and isinstance(plist, list):
                        for entry in plist:
                            self._add_software(file_path, f"iWork build {entry}")
                    elif isinstance(plist, dict):
                        for key, value in plist.items():
                            if isinstance(value, (str, int, float)):
                                self._set_finding_value(file_path, 'properties', key, value)
                        self._scan_value(file_path, plist)
                elif name.lower().endswith(('.jpg', '.jpeg', '.png', '.heic', '.tif', '.tiff')) and not name.startswith('preview'):
                    data = self._read_zip_member(zf, name, self.max_file_bytes)
                    if data:
                        self._emit_member(file_path, name, data=data)

    def extract_epub_metadata(self, file_path):
        record = self._doc(file_path)
        try:
            zf = zipfile.ZipFile(file_path)
        except (zipfile.BadZipFile, OSError) as e:
            self.log.error(f"Not a valid EPUB: {file_path}: {e}")
            return
        with zf:
            container = self._read_zip_member(zf, 'META-INF/container.xml') or b''
            match = re.search(rb'full-path="([^"]+)"', container)
            opf = self._read_zip_member(zf, match.group(1).decode()) if match else None
            if not opf:
                return
            try:
                root = ET.fromstring(opf)
            except ET.ParseError:
                return
            for elem in root.iter():
                name, text = _local(elem.tag), (elem.text or '').strip()
                if name in ('creator', 'contributor') and text:
                    self._add_user(file_path, text)
                elif name == 'publisher' and text and not record['company']:
                    record['company'] = text
                elif name == 'title' and text and not record['title']:
                    record['title'] = text
                elif name == 'date' and text and not record['creation_date']:
                    record['creation_date'] = text
                elif name == 'meta' and elem.attrib.get('name') == 'generator':
                    self._add_software(file_path, elem.attrib.get('content'))
                if text:
                    record['all_metadata'].setdefault(f'epub.{name}', text)

    # ------------------------------------------------------------------
    # Images, SVG, design files, GPS files, media
    # ------------------------------------------------------------------

    def extract_image_metadata(self, file_path):
        """Pillow EXIF for formats it can open; ExifTool has already read everything
        (including HEIC, RAW and PSD) and supplied GPS and device fields."""
        try:
            from PIL import Image, UnidentifiedImageError
            from PIL.ExifTags import TAGS
        except ImportError:
            return
        try:
            with Image.open(file_path) as img:
                exif_data = img.getexif()
                for tag_id, value in exif_data.items():
                    tag = TAGS.get(tag_id, tag_id)
                    if tag in ('Make', 'Model', 'Software'):
                        self._add_software(file_path, f"{tag}: {self._clean_value(value)}")
                    elif tag == 'Artist':
                        self._add_user(file_path, value)
                    elif tag in ('Copyright', 'ImageDescription', 'XPAuthor', 'XPComment', 'XPSubject', 'XPKeywords'):
                        if isinstance(value, bytes):
                            value = value.decode('utf-16-le' if str(tag).startswith('XP') else 'utf-8', errors='ignore')
                        if isinstance(value, str):
                            self._extract_from_text(value, file_path)
                            if tag == 'XPAuthor':
                                self._add_user(file_path, value.strip('\x00'))
                for key, value in (img.info or {}).items():
                    # PNG tEXt/iTXt chunks, XMP packets, comments
                    if isinstance(value, bytes):
                        value = value.decode('utf-8', 'ignore')
                    if isinstance(value, str) and key not in ('icc_profile', 'exif'):
                        self._extract_from_text(value, file_path)
        except (UnidentifiedImageError, OSError, ValueError, SyntaxError):
            pass  # format Pillow cannot decode; ExifTool output already covers it
        except Exception as e:
            self.log.debug(f"Pillow could not read {file_path}: {e}")

    def extract_svg_metadata(self, file_path):
        try:
            if file_path.lower().endswith('.svgz'):
                with gzip.open(file_path, 'rb') as fh:
                    data = fh.read(MAX_TEXT_BYTES)
            else:
                with open(file_path, 'rb') as fh:
                    data = fh.read(MAX_TEXT_BYTES)
        except (OSError, EOFError) as e:
            self.log.error(f"Error reading SVG {file_path}: {e}")
            return
        text = data.decode('utf-8', 'ignore')
        for attr in ('sodipodi:docname', 'inkscape:export-filename', 'sodipodi:absref', 'inkscape:export-xdpi'):
            for value in re.findall(attr + r'="([^"]+)"', text):
                if attr != 'inkscape:export-xdpi':
                    self._add_finding(file_path, 'saved_from_paths', f"{attr}: {value}")
                    self._extract_from_text(value, file_path)
        for generator in re.findall(r'<!--\s*(Generator:[^>]{3,200}?)-->', text) + \
                re.findall(r'<!--\s*(Created with[^>]{3,200}?)-->', text):
            self._add_software(file_path, generator.strip())
        match = re.search(r'inkscape:version="([^"]+)"', text)
        if match:
            self._add_software(file_path, f"Inkscape {match.group(1)}")
        for creator in re.findall(r'<dc:creator>.*?<dc:title>([^<]+)</dc:title>', text, re.S):
            self._add_user(file_path, creator)
        for href in re.findall(r'(?:xlink:)?href="([^"#][^"]*)"', text):
            if not href.startswith('data:'):
                self._add_finding(file_path, 'external_references', f"href: {unquote(href)}")
        # embedded raster images keep their own EXIF
        for i, (mime, payload) in enumerate(re.findall(r'href="data:image/(jpeg|jpg|png|tiff|webp);base64,([A-Za-z0-9+/=\s]+)"', text)[:50]):
            try:
                blob = base64.b64decode(re.sub(r'\s+', '', payload))
            except ValueError:
                continue
            self._emit_member(file_path, f"embedded_{i}.{'jpg' if mime == 'jpeg' else mime}", data=blob)
        self._extract_from_text(self._xml_text(data, attrs={'label', 'docname'}), file_path)

    def extract_design_metadata(self, file_path):
        """AI/EPS/PS/INDD/IDML/CAD: ExifTool covers the XMP and DSC headers (Creator, For,
        Title); scan the header region for paths and linked files as well."""
        ext = os.path.splitext(file_path)[1].lower()
        if ext == '.idml':
            try:
                with zipfile.ZipFile(file_path) as zf:
                    for name in zf.namelist():
                        if name.endswith('.xml'):
                            data = self._read_zip_member(zf, name)
                            if data:
                                for link in re.findall(rb'LinkResourceURI="([^"]+)"', data):
                                    link = unquote(link.decode('utf-8', 'ignore'))
                                    self._add_finding(file_path, 'external_references', f"linked: {link}")
                                    self._extract_from_text(link, file_path)
                return
            except (zipfile.BadZipFile, OSError):
                pass
        try:
            with open(file_path, 'rb') as fh:
                head = fh.read(256 * 1024)
        except OSError:
            return
        header = head.decode('latin-1')
        for key in ('%%For:', '%%Creator:', '%%Title:'):
            match = re.search(re.escape(key) + r'\s*\(?([^\r\n)]+)', header)
            if match:
                value = match.group(1).strip()
                if key == '%%For:':
                    self._add_user(file_path, value)
                elif key == '%%Creator:':
                    self._add_software(file_path, value)
        for link in re.findall(r'(?:stRef:filePath|LinkResourceURI|xmpMM:DerivedFrom)[=>"\s]+([^"<]+)', header):
            self._add_finding(file_path, 'external_references', f"linked: {unquote(link)}")
        self._scan_binary_strings(file_path, limit=16 << 20)

    def extract_geo_metadata(self, file_path):
        record = self._doc(file_path)
        ext = os.path.splitext(file_path)[1].lower()
        if ext == '.kmz':
            try:
                with zipfile.ZipFile(file_path) as zf:
                    for name in zf.namelist():
                        lower = name.lower()
                        if lower.endswith('.kml'):
                            data = self._read_zip_member(zf, name)
                            if data:
                                self._parse_geo_xml(file_path, data, 'kml')
                        elif os.path.splitext(lower)[1].lstrip('.') in _EMBEDDED_IMAGE_EXTS:
                            data = self._read_zip_member(zf, name, self.max_file_bytes)
                            if data:
                                self._emit_member(file_path, name, data=data)
            except (zipfile.BadZipFile, OSError) as e:
                self.log.error(f"Not a valid KMZ: {file_path}: {e}")
            return
        try:
            with open(file_path, 'rb') as fh:
                data = fh.read(MAX_TEXT_BYTES)
        except OSError:
            return
        self._parse_geo_xml(file_path, data, ext.lstrip('.'))
        if record['gps_data'] is None:
            self.log.debug(f"No coordinates found in {file_path}")

    def _parse_geo_xml(self, file_path, data, kind):
        record = self._doc(file_path)
        points = []
        try:
            root = ET.fromstring(data)
        except ET.ParseError:
            return
        for elem in root.iter():
            name = _local(elem.tag)
            if kind == 'kml' and name == 'coordinates' and elem.text:
                for triple in elem.text.split():
                    parts = triple.split(',')
                    if len(parts) >= 2:
                        try:
                            points.append((float(parts[1]), float(parts[0])))
                        except ValueError:
                            pass
            elif kind == 'gpx' and name in ('trkpt', 'wpt', 'rtept'):
                try:
                    points.append((float(elem.attrib['lat']), float(elem.attrib['lon'])))
                except (KeyError, ValueError):
                    pass
            elif name in ('name', 'author', 'description', 'desc', 'Snippet') and elem.text:
                self._extract_from_text(elem.text, file_path)
            elif kind == 'gpx' and name == 'gpx' and elem.attrib.get('creator'):
                self._add_software(file_path, elem.attrib['creator'])
        if kind == 'gpx':
            creator = root.attrib.get('creator')
            if creator:
                self._add_software(file_path, creator)
            for elem in root.iter():
                if _local(elem.tag) == 'author':
                    for child in elem.iter():
                        if _local(child.tag) == 'name' and child.text:
                            self._add_user(file_path, child.text)
        points = [(lat, lon) for lat, lon in points if -90 <= lat <= 90 and -180 <= lon <= 180]
        if points:
            if record['gps_data'] is None:
                record['gps_data'] = {'lat': round(points[0][0], 8), 'lon': round(points[0][1], 8)}
            self._add_finding(file_path, 'gps_points', f"{len(points)} coordinate(s); first {points[0][0]:.6f}, {points[0][1]:.6f}")

    def extract_media_metadata(self, file_path):
        """Audio/video: ExifTool supplies container tags (encoder, author, device, dates).
        Add QuickTime GPSCoordinates when ExifTool did not compose GPS for us."""
        record = self._doc(file_path)
        if record['gps_data'] is None:
            meta = record.get('exiftool_metadata') or {}
            coords = self._get_nested_field(meta, 'GPSCoordinates') or self._get_nested_field(meta, 'LocationInformation')
            if isinstance(coords, str) and ',' in coords:
                parts = [p.strip() for p in coords.split(',')]
                lat, lon = self._parse_gps(parts[0]), self._parse_gps(parts[1])
                if lat is not None and lon is not None:
                    record['gps_data'] = {'lat': round(lat, 8), 'lon': round(lon, 8)}
        for key in ('Encoder', 'EncodedBy', 'HandlerVendorID', 'CompressorName', 'WritingApp', 'MuxingApp',
                    'AndroidVersion', 'ComApplePhotosOriginatingSignature'):
            value = self._get_nested_field(record.get('exiftool_metadata') or {}, key)
            if value:
                self._add_software(file_path, f"{key}: {value}")

    def extract_generic_metadata(self, file_path):
        """Formats ExifTool reads fully on its own (7z, rar, cab, iso, rpm, ...)."""
        meta = self._doc(file_path).get('exiftool_metadata') or {}
        for key in ('BuildHost', 'Packager', 'Vendor', 'Preparer', 'Publisher', 'ApplicationID', 'DataPreparer'):
            value = self._get_nested_field(meta, key)
            if value:
                self._add_finding(file_path, 'build_hosts', f"{key}: {value}")
                self._extract_from_text(str(value), file_path)

    # ------------------------------------------------------------------
    # Archives and packages
    # ------------------------------------------------------------------

    _MANIFEST_NAMES = re.compile(
        r'(^|/)(MANIFEST\.MF|pom\.properties|pom\.xml|[^/]+\.nuspec|AppxManifest\.xml|AppxBundleManifest\.xml|'
        r'Info\.plist|METADATA|PKG-INFO|package\.json|plugin\.xml|install\.rdf|manifest\.json|'
        r'AndroidManifest\.xml|extension\.vsixmanifest)$', re.IGNORECASE)

    def extract_zip_metadata(self, file_path):
        try:
            zf = zipfile.ZipFile(file_path)
        except (zipfile.BadZipFile, OSError) as e:
            self.log.error(f"Not a valid ZIP archive: {file_path}: {e}")
            return
        with zf:
            infos = zf.infolist()
            if zf.comment:
                self._set_finding_value(file_path, 'archive', 'comment', zf.comment.decode('utf-8', 'ignore'))
                self._extract_from_text(zf.comment.decode('utf-8', 'ignore'), file_path)
            self._set_finding_value(file_path, 'archive', 'entries', len(infos))
            encrypted = sum(1 for i in infos if i.flag_bits & 0x1)
            if encrypted:
                self._set_finding_value(file_path, 'archive', 'encrypted entries', encrypted)
            for info in infos[:MAX_MEMBERS_LISTED]:
                stamp = "%04d-%02d-%02d %02d:%02d" % info.date_time[:5]
                self._add_finding(file_path, 'archive_listing', f"{info.filename} ({info.file_size} bytes, {stamp})")
                self._extract_from_text(info.filename.replace('/', '\\') if '\\' in info.filename else info.filename, file_path)
            self._extract_archive_members(file_path, (
                (i.filename, i.file_size, i.compress_size, i.flag_bits & 0x1, lambda i=i: zf.open(i))
                for i in infos if not i.is_dir()))

    def extract_tar_metadata(self, file_path):
        try:
            tf = tarfile.open(file_path, 'r:*')
        except (tarfile.TarError, OSError, EOFError):
            # plain .gz / .bz2 / .xz holding a single file
            self._extract_single_compressed(file_path)
            return
        with tf:
            members = []
            try:
                for member in tf:
                    members.append(member)
                    if len(members) > 100_000:
                        break
            except (tarfile.TarError, EOFError, OSError) as e:
                self.log.warning(f"Truncated tar {file_path}: {e}")
            self._set_finding_value(file_path, 'archive', 'entries', len(members))
            owners = set()
            for member in members[:MAX_MEMBERS_LISTED]:
                self._add_finding(file_path, 'archive_listing', f"{member.name} ({member.size} bytes)")
                if member.uname or member.gname:
                    owners.add(f"{member.uname or member.uid}:{member.gname or member.gid}")
            for owner in owners:
                self._add_finding(file_path, 'archive_owners', owner)
                self._add_user(file_path, owner.split(':', 1)[0])
            self._extract_archive_members(file_path, (
                (m.name, m.size, m.size, False, lambda m=m: tf.extractfile(m))
                for m in members if m.isfile()))

    def _extract_single_compressed(self, file_path):
        import bz2
        import lzma
        ext = os.path.splitext(file_path)[1].lower()
        opener = {'.gz': gzip.open, '.tgz': gzip.open, '.bz2': bz2.open, '.tbz': bz2.open,
                  '.tbz2': bz2.open, '.xz': lzma.open, '.txz': lzma.open}.get(ext)
        if not opener:
            return
        inner = os.path.basename(file_path)[:-len(ext)]
        inner = re.sub(r'^[0-9a-f]{10}_', '', inner)
        try:
            with opener(file_path, 'rb') as stream:
                self._emit_member(file_path, inner or 'decompressed', stream=stream)
        except (OSError, EOFError, ValueError) as e:
            self.log.warning(f"Could not decompress {file_path}: {e}")

    def _extract_archive_members(self, file_path, members):
        """members: iterable of (name, size, compressed_size, encrypted, opener)."""
        extracted = total = 0
        budget = self.max_file_bytes * 4
        for name, size, csize, encrypted, opener in members:
            if self.cancel_event.is_set():
                return
            if self._MANIFEST_NAMES.search(name) or re.search(r'META-INF/[^/]+\.(RSA|DSA|EC)$', name, re.I):
                if size <= (4 << 20):
                    try:
                        with opener() as fh:
                            self._parse_package_manifest(file_path, name, fh.read())
                    except Exception as e:
                        self.log.debug(f"Manifest {name} unreadable: {e}")
                continue
            ext = os.path.splitext(name)[1].lower().lstrip('.')
            if ext not in self.interesting_extensions or encrypted:
                continue
            if size > self.max_file_bytes:
                self._add_finding(file_path, 'skipped_members', f"{name}: larger than --max-file-size")
                continue
            if csize and size > 5 * 1024 * 1024 and size / max(csize, 1) > BOMB_RATIO:
                self._add_finding(file_path, 'skipped_members', f"{name}: compression ratio {size // max(csize, 1)}:1")
                continue
            if extracted >= MAX_MEMBERS_EXTRACTED or total + size > budget:
                self._add_finding(file_path, 'skipped_members', "extraction limit reached")
                return
            try:
                with opener() as fh:
                    if fh is None:
                        continue
                    if self._emit_member(file_path, name, stream=fh):
                        extracted += 1
                        total += size
            except Exception as e:
                self.log.warning(f"Could not extract {name} from {os.path.basename(file_path)}: {e}")

    def _parse_package_manifest(self, file_path, name, data):
        base = name.rsplit('/', 1)[-1]
        lower = base.lower()
        if re.search(r'\.(rsa|dsa|ec)$', lower):
            self._record_signer_certs(file_path, data, f"package signer ({base})")
            return
        if lower == 'androidmanifest.xml' and not data.lstrip().startswith(b'<'):
            texts = [m.group(0).decode('utf-16-le', 'ignore') for m in _UTF16_STRINGS.finditer(data)]
            texts += [m.group(0).decode('ascii', 'ignore') for m in _ASCII_STRINGS.finditer(data)]
            self._extract_from_text("\n".join(texts), file_path)
            return
        if lower == 'info.plist':
            try:
                plist = plistlib.loads(data)
                for key in ('CFBundleIdentifier', 'CFBundleName', 'CFBundleShortVersionString', 'DTXcode',
                            'DTXcodeBuild', 'BuildMachineOSBuild', 'DTSDKName', 'MinimumOSVersion'):
                    if key in plist:
                        self._set_finding_value(file_path, 'package', key, plist[key])
                if 'BuildMachineOSBuild' in plist:
                    self._add_finding(file_path, 'build_hosts', f"BuildMachineOSBuild: {plist['BuildMachineOSBuild']}")
                self._scan_value(file_path, plist)
            except Exception:
                pass
            return
        text = data.decode('utf-8', 'ignore')
        if lower == 'manifest.mf' or lower in ('metadata', 'pkg-info') or lower.endswith('.properties'):
            for line in text.splitlines():
                key, sep, value = line.partition(':') if ':' in line and lower != 'pom.properties' else line.partition('=')
                key, value = key.strip(), value.strip()
                if not sep or not key or not value:
                    continue
                self._set_finding_value(file_path, 'package', key, value)
                k = key.lower()
                if k in ('built-by', 'author', 'maintainer'):
                    self._add_user(file_path, value)
                    self._add_finding(file_path, 'build_hosts', f"{key}: {value}")
                elif k in ('created-by', 'build-jdk', 'build-jdk-spec', 'tool', 'generator', 'bnd-lastmodified'):
                    self._add_software(file_path, f"{key}: {value}")
                elif k in ('implementation-vendor', 'bundle-vendor', 'specification-vendor'):
                    record = self._doc(file_path)
                    if not record['company']:
                        record['company'] = value
                elif k in ('author-email', 'maintainer-email'):
                    self._extract_from_text(value, file_path)
        elif lower.endswith('.nuspec'):
            for tag in ('authors', 'owners'):
                for value in re.findall(rf'<{tag}>([^<]+)</{tag}>', text):
                    for person in value.split(','):
                        self._add_user(file_path, person.strip())
        elif lower in ('appxmanifest.xml', 'appxbundlemanifest.xml'):
            for publisher in re.findall(r'Publisher="([^"]+)"', text):
                self._add_finding(file_path, 'signing_certificates', f"declared publisher: {publisher}")
            for value in re.findall(r'<PublisherDisplayName>([^<]+)<', text):
                self._doc(file_path)['company'] = self._doc(file_path)['company'] or value
        elif lower == 'package.json':
            try:
                pkg = json.loads(text)
                for key in ('author', 'contributors', 'maintainers', 'repository', 'homepage', 'name', 'version'):
                    if key in pkg:
                        self._set_finding_value(file_path, 'package', key, json.dumps(pkg[key])[:500])
                self._scan_value(file_path, {k: pkg.get(k) for k in ('author', 'contributors', 'maintainers', 'repository')})
            except ValueError:
                pass
            return
        self._extract_from_text(text, file_path)

    def extract_deb_metadata(self, file_path):
        """Debian package: ar archive with control.tar.* holding Maintainer, Version, etc."""
        try:
            with open(file_path, 'rb') as fh:
                if fh.read(8) != b'!<arch>\n':
                    return
                while True:
                    header = fh.read(60)
                    if len(header) < 60:
                        break
                    name = header[:16].decode('ascii', 'ignore').strip().rstrip('/')
                    size = int(header[48:58].decode('ascii', 'ignore').strip() or 0)
                    payload = fh.read(size) if name.startswith('control.tar') else None
                    if payload and name.endswith('.zst'):
                        payload = _zstd_decompress(payload)
                    if payload is None:
                        fh.seek(size, os.SEEK_CUR)
                    if size % 2:
                        fh.seek(1, os.SEEK_CUR)
                    if payload:
                        with tarfile.open(fileobj=io.BytesIO(payload), mode='r:*') as tf:
                            for member in tf:
                                if member.isfile() and member.name.lstrip('./') == 'control':
                                    control = tf.extractfile(member).read(1 << 20).decode('utf-8', 'ignore')
                                    for line in control.splitlines():
                                        key, _, value = line.partition(':')
                                        if key and value and not line.startswith(' '):
                                            self._set_finding_value(file_path, 'package', key.strip(), value.strip())
                                            if key.strip() in ('Maintainer', 'Original-Maintainer'):
                                                self._add_user(file_path, value.strip())
                                                self._add_finding(file_path, 'build_hosts', f"{key.strip()}: {value.strip()}")
                                    self._extract_from_text(control, file_path)
        except (OSError, ValueError, tarfile.TarError) as e:
            self.log.warning(f"Could not parse Debian package {file_path}: {e}")

    # ------------------------------------------------------------------
    # Executables (PE)
    # ------------------------------------------------------------------

    def extract_executable_metadata(self, file_path):
        """ExifTool supplies the version resource (CompanyName, ProductName, OriginalFileName,
        InternalName, FileVersion) and link timestamp. Add the Authenticode signer and a
        strings pass for PDB paths, build directories and embedded URLs."""
        record = self._doc(file_path)
        meta = record.get('exiftool_metadata') or {}
        product = self._get_nested_field(meta, 'ProductName')
        version = self._get_nested_field(meta, 'ProductVersion') or self._get_nested_field(meta, 'FileVersion')
        if product:
            self._add_software(file_path, f"{product} {version or ''}".strip())
        company = self._get_nested_field(meta, 'CompanyName')
        if company and not record['company']:
            record['company'] = self._clean_value(company)
        for key in ('OriginalFileName', 'InternalName', 'FileDescription', 'LegalCopyright', 'Comments', 'PrivateBuild', 'SpecialBuild'):
            value = self._get_nested_field(meta, key)
            if value:
                self._set_finding_value(file_path, 'version_info', key, value)
        try:
            with open(file_path, 'rb') as fh:
                if fh.read(2) == b'MZ':
                    fh.seek(0x3C)
                    pe_offset = struct.unpack('<I', fh.read(4))[0]
                    fh.seek(pe_offset)
                    if fh.read(4) == b'PE\x00\x00':
                        fh.seek(pe_offset + 24)
                        magic = struct.unpack('<H', fh.read(2))[0]
                        dir_offset = pe_offset + 24 + (96 if magic == 0x10b else 112)
                        fh.seek(dir_offset + 4 * 8)        # IMAGE_DIRECTORY_ENTRY_SECURITY
                        cert_offset, cert_size = struct.unpack('<II', fh.read(8))
                        if cert_offset and 8 < cert_size < (16 << 20):
                            fh.seek(cert_offset)
                            blob = fh.read(cert_size)
                            length, _, cert_type = struct.unpack('<IHH', blob[:8])
                            if cert_type == 0x0002:  # WIN_CERT_TYPE_PKCS_SIGNED_DATA
                                self._record_signer_certs(file_path, blob[8:length], "Authenticode")
                        else:
                            self._add_finding(file_path, 'signature', "no Authenticode signature")
        except (OSError, struct.error) as e:
            self.log.debug(f"PE parse failed for {file_path}: {e}")
        self._scan_binary_strings(file_path)

    # ------------------------------------------------------------------
    # Email (eml, emlx, mbox, msg)
    # ------------------------------------------------------------------

    def extract_email_metadata(self, file_path):
        ext = os.path.splitext(file_path)[1].lower()
        if ext == '.msg':
            self._extract_msg(file_path)
            return
        try:
            with open(file_path, 'rb') as fh:
                raw = fh.read(self.max_file_bytes)
        except OSError as e:
            self.log.error(f"Error reading {file_path}: {e}")
            return
        if ext == '.emlx':
            first, _, rest = raw.partition(b'\n')
            if first.strip().isdigit():
                raw = rest[:int(first.strip())]
        if ext == '.mbox':
            messages = re.split(rb'\n(?=From \S+ )', raw)
            self._set_finding_value(file_path, 'mailbox', 'messages', len(messages))
            for i, blob in enumerate(messages[:1000]):
                blob = blob.split(b'\n', 1)[1] if blob.startswith(b'From ') else blob
                self._process_email_message(file_path, email.message_from_bytes(blob, policy=email.policy.default), i)
            return
        self._process_email_message(file_path, email.message_from_bytes(raw, policy=email.policy.default))

    def _process_email_message(self, file_path, msg, index=None):
        record = self._doc(file_path)
        prefix = f"#{index} " if index is not None else ""
        try:
            self._analyze_email_headers(file_path, list(msg.items()), prefix)
        except Exception as e:
            self.log.debug(f"Header parse issue in {file_path}: {e}")
        subject = msg.get('Subject')
        if subject and not record['title'] and index is None:
            record['title'] = str(subject)
        date = msg.get('Date')
        if date and not record['creation_date'] and index is None:
            record['creation_date'] = str(date)
        try:
            for part in msg.walk():
                if part.is_multipart():
                    continue
                filename = part.get_filename()
                ctype = part.get_content_type()
                if filename or part.get_content_disposition() == 'attachment':
                    payload = part.get_payload(decode=True)
                    if payload:
                        self._add_finding(file_path, 'attachments', f"{prefix}{filename or ctype} ({len(payload)} bytes)")
                        self._emit_member(file_path, filename or f"attachment.{ctype.split('/')[-1]}", data=payload)
                elif ctype in ('text/plain', 'text/html'):
                    try:
                        body = part.get_content()
                    except Exception:
                        payload = part.get_payload(decode=True) or b''
                        body = payload.decode('utf-8', 'ignore')
                    if ctype == 'text/html':
                        body = re.sub(r'<[^>]+>', ' ', body)
                    self._extract_from_text(body, file_path)
        except Exception as e:
            self.log.debug(f"Body parse issue in {file_path}: {e}")

    def _analyze_email_headers(self, file_path, headers, prefix=""):
        for key, value in headers:
            value = str(value)
            lk = key.lower()
            if lk in ('from', 'to', 'cc', 'bcc', 'reply-to', 'sender', 'return-path', 'delivered-to',
                      'x-original-to', 'resent-from', 'resent-to', 'disposition-notification-to'):
                for name, addr in email.utils.getaddresses([value]):
                    if name:
                        self._add_user(file_path, name)
                    if addr:
                        self._extract_from_text(addr, file_path)
                self._set_finding_value(file_path, 'email_headers', f"{prefix}{key}", value)
            elif lk == 'received':
                for host in re.findall(r'\b(?:from|by)\s+([A-Za-z0-9][A-Za-z0-9.-]+\.[A-Za-z]{2,})', value):
                    self._add_finding(file_path, 'mail_servers', host.lower())
                self._extract_from_text(value, file_path)
                self._add_finding(file_path, 'received_chain', f"{prefix}{' '.join(value.split())[:300]}")
            elif lk in ('x-mailer', 'user-agent', 'x-ms-exchange-organization-authsource', 'x-ms-has-attach',
                        'x-originating-ip', 'x-ms-exchange-crosstenant-id', 'x-ms-exchange-crosstenant-originalarrivaltime',
                        'x-ms-exchange-transport-crosstenantheadersstamped', 'x-ms-tnef-correlator', 'message-id',
                        'thread-topic', 'x-sender', 'x-authenticated-sender', 'x-google-smtp-source', 'organization',
                        'x-envelope-from', 'authentication-results', 'x-ms-exchange-crosstenant-fromentityheader',
                        'x-ms-exchange-crosstenant-userprincipalname', 'x-ms-office365-filtering-correlation-id'):
                self._set_finding_value(file_path, 'email_headers', f"{prefix}{key}", value)
                if lk in ('x-mailer', 'user-agent'):
                    self._add_software(file_path, value)
                elif lk in ('x-ms-exchange-crosstenant-id',):
                    self._add_finding(file_path, 'sensitivity_labels', f"Microsoft 365 tenant {value}")
                elif lk == 'organization':
                    self._doc(file_path)['company'] = self._doc(file_path)['company'] or value
                self._extract_from_text(value, file_path)

    def _extract_msg(self, file_path):
        """Outlook .msg (OLE): sender, recipients, subject, transport headers, attachments."""
        try:
            import olefile
        except ImportError:
            self.log.warning("olefile not installed; .msg parsing limited to strings")
            self._scan_binary_strings(file_path)
            return
        record = self._doc(file_path)

        def prop(ole, base, tag):
            for kind in ('001F', '001E', '0102'):
                path = f"{base}__substg1.0_{tag}{kind}"
                if ole.exists(path):
                    data = ole.openstream(path).read(self.max_file_bytes)
                    if kind == '001F':
                        return data.decode('utf-16-le', 'ignore').rstrip('\x00')
                    if kind == '001E':
                        return data.decode('latin-1', 'ignore').rstrip('\x00')
                    return data
            return None

        try:
            with olefile.OleFileIO(file_path) as ole:
                subject = prop(ole, '', '0037')
                if subject and not record['title']:
                    record['title'] = subject
                for tag, label in (('0C1A', 'Sender name'), ('0C1F', 'Sender address'), ('5D01', 'Sender SMTP'),
                                   ('0042', 'Sent representing name'), ('0065', 'Sent representing address'),
                                   ('0E04', 'Display To'), ('0E03', 'Display Cc'), ('0E02', 'Display Bcc'),
                                   ('1035', 'Internet Message-ID'), ('3FFA', 'Last modifier name'),
                                   ('3FF8', 'Creator name')):
                    value = prop(ole, '', tag)
                    if isinstance(value, str) and value:
                        self._set_finding_value(file_path, 'email_headers', label, value)
                        if 'name' in label.lower():
                            for person in value.split(';'):
                                self._add_user(file_path, person.strip())
                        self._extract_from_text(value, file_path)
                headers = prop(ole, '', '007D')
                if isinstance(headers, str) and headers:
                    parsed = email.message_from_string(headers, policy=email.policy.compat32)
                    self._analyze_email_headers(file_path, list(parsed.items()))
                body = prop(ole, '', '1000')
                if isinstance(body, str):
                    self._extract_from_text(body, file_path)
                recipients, attachments = set(), set()
                for entry in ole.listdir(streams=True, storages=True):
                    if entry and entry[0].startswith('__recip_version1.0_'):
                        recipients.add(entry[0])
                    if entry and entry[0].startswith('__attach_version1.0_'):
                        attachments.add(entry[0])
                for recip in sorted(recipients):
                    name = prop(ole, recip + '/', '3001')
                    addr = prop(ole, recip + '/', '39FE') or prop(ole, recip + '/', '3003')
                    if isinstance(name, str) and name:
                        self._add_user(file_path, name)
                    if isinstance(addr, str) and addr:
                        self._extract_from_text(addr, file_path)
                        if addr.startswith('/O='):
                            self._add_finding(file_path, 'account_ids', addr)
                for att in sorted(attachments):
                    name = prop(ole, att + '/', '3707') or prop(ole, att + '/', '3704') or 'attachment.bin'
                    data = prop(ole, att + '/', '3701')
                    if isinstance(data, bytes) and data:
                        self._add_finding(file_path, 'attachments', f"{name} ({len(data)} bytes)")
                        self._emit_member(file_path, str(name), data=data)
        except Exception as e:
            self.log.error(f"Error parsing Outlook message {file_path}: {e}")
            self._scan_binary_strings(file_path)

    # ------------------------------------------------------------------
    # Text, data and config files
    # ------------------------------------------------------------------

    def extract_text_metadata(self, file_path):
        ext = os.path.splitext(file_path)[1].lower().lstrip('.')
        try:
            with open(file_path, 'rb') as fh:
                raw = fh.read(MAX_TEXT_BYTES)
        except OSError as e:
            self.log.error(f"Error reading {file_path}: {e}")
            return
        if ext == 'plist' or raw.startswith(b'bplist'):
            try:
                self._scan_value(file_path, plistlib.loads(raw))
                return
            except Exception:
                pass
        text = _decode_text(raw)
        if ext in ('json', 'map', 'geojson', 'har') or text.lstrip()[:1] in ('{', '['):
            try:
                data = json.loads(text)
                if ext == 'map' and isinstance(data, dict):
                    for source in data.get('sources') or []:
                        self._add_finding(file_path, 'source_map_paths', source)
                    data = {k: v for k, v in data.items() if k not in ('mappings', 'names')}
                self._scan_value(file_path, data)
                return
            except ValueError:
                pass
        if ext in ('xml', 'rss', 'atom', 'wsdl', 'xsd', 'csproj', 'vbproj', 'pom') or text.lstrip().startswith('<?xml'):
            self._extract_from_text(self._xml_text(raw, attrs={'href', 'src', 'url', 'path', 'value', 'Include', 'HintPath'}), file_path)
            for match in re.findall(r'<(?:author|managingEditor|webMaster|dc:creator)>([^<]+)<', text):
                self._extract_from_text(match, file_path)
                if '@' not in match:
                    self._add_user(file_path, match)
            match = re.search(r'<generator[^>]*>([^<]+)<', text)
            if match:
                self._add_software(file_path, match.group(1))
            return
        if ext == 'csv':
            text = text.replace('","', '"\n"')
        if ext in ('reg', 'inf', 'ini', 'cfg', 'conf', 'properties', 'toml', 'yml', 'yaml', 'sql', 'json'):
            text = text.replace('\\\\', '\\')   # escaped backslashes in registry exports / configs
        self._extract_from_text(text, file_path)

    # ------------------------------------------------------------------
    # Certificates
    # ------------------------------------------------------------------

    def extract_certificate_metadata(self, file_path):
        try:
            from cryptography import x509
            from cryptography.hazmat.primitives.serialization import pkcs7
            with open(file_path, 'rb') as fh:
                data = fh.read(4 << 20)
            certs = []
            if b'-----BEGIN CERTIFICATE-----' in data:
                certs = x509.load_pem_x509_certificates(data)
            elif b'-----BEGIN PKCS7-----' in data:
                certs = pkcs7.load_pem_pkcs7_certificates(data)
            else:
                try:
                    certs = [x509.load_der_x509_certificate(data)]
                except ValueError:
                    certs = pkcs7.load_der_pkcs7_certificates(data)
        except Exception as e:
            self.log.warning(f"Could not parse certificate {file_path}: {e}")
            return
        for cert in certs:
            subject = cert.subject.rfc4514_string()
            self._add_finding(file_path, 'certificates', f"{subject} (issuer {cert.issuer.rfc4514_string()}, "
                                                         f"valid {cert.not_valid_before_utc:%Y-%m-%d} to {cert.not_valid_after_utc:%Y-%m-%d})")
            self._extract_from_text(subject, file_path)
            try:
                san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
                for name in san.get_values_for_type(x509.DNSName) + san.get_values_for_type(x509.RFC822Name):
                    self._extract_from_text(name if '@' in name else f"https://{name.lstrip('*.')}", file_path)
            except x509.ExtensionNotFound:
                pass


# ---------------------------------------------------------------------------
# Module helpers
# ---------------------------------------------------------------------------

def _zstd_decompress(data):
    """zstd (current dpkg default): Python 3.14 stdlib, the zstandard package, or the zstd CLI."""
    try:
        from compression import zstd  # Python 3.14+
        return zstd.decompress(data)
    except ImportError:
        pass
    try:
        import zstandard
        return zstandard.ZstdDecompressor().decompress(data, max_output_size=64 << 20)
    except ImportError:
        pass
    import shutil
    import subprocess
    if shutil.which('zstd'):
        result = subprocess.run(['zstd', '-dc'], input=data, capture_output=True, timeout=60)
        if result.returncode == 0:
            return result.stdout
    return None


def unescape_xml(value):
    return (value.replace('&lt;', '<').replace('&gt;', '>').replace('&quot;', '"')
                 .replace('&apos;', "'").replace('&amp;', '&'))


def _decode_text(raw):
    if raw.startswith(b'\xff\xfe') or raw.startswith(b'\xfe\xff'):
        return raw.decode('utf-16', 'ignore')
    if raw.startswith(b'\xef\xbb\xbf'):
        return raw[3:].decode('utf-8', 'ignore')
    if raw[:200].count(b'\x00') > 50:
        return raw.decode('utf-16-le', 'ignore')
    try:
        return raw.decode('utf-8')
    except UnicodeDecodeError:
        return raw.decode('latin-1')


def _rtf_decode(text):
    text = re.sub(r"\\'([0-9a-fA-F]{2})", lambda m: bytes([int(m.group(1), 16)]).decode('cp1252', 'replace'), text)
    text = re.sub(r'\\u(-?\d+)\??', lambda m: chr(int(m.group(1)) % 65536), text)
    text = re.sub(r'\\([{}\\])', r'\1', text)
    return text


def _rtf_plaintext(raw):
    text = re.sub(r'\\pict\b.*?\}', ' ', raw, flags=re.S)       # drop hex picture data
    text = re.sub(r'\\objdata\b[0-9a-fA-F\s]*', ' ', text)
    text = _rtf_decode(text)
    text = re.sub(r'\\par[d]?\b', '\n', text)
    text = re.sub(r'\\[a-zA-Z]+-?\d* ?', ' ', text)
    text = text.replace('{', ' ').replace('}', ' ')
    return text


def _parse_ole10native(blob):
    """\\x01Ole10Native stream: size, flags, label, source path, ..., data."""
    try:
        pos = 6
        label_end = blob.index(b'\x00', pos)
        label = blob[pos:label_end].decode('latin-1')
        pos = label_end + 1
        path_end = blob.index(b'\x00', pos)
        source_path = blob[pos:path_end].decode('latin-1')
        pos = path_end + 1 + 4
        temp_len = struct.unpack('<I', blob[pos:pos + 4])[0]
        pos += 4 + temp_len
        data_len = struct.unpack('<I', blob[pos:pos + 4])[0]
        pos += 4
        payload = blob[pos:pos + data_len]
        name = label or os.path.basename(source_path.replace('\\', '/'))
        return (f"{name}" if name else None), payload
    except (ValueError, struct.error):
        return None, None
