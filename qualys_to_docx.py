#!/usr/bin/env python3
"""
Qualys WAS PDF Report to DOCX Converter

Converts Qualys WAS (Web Application Scanning) PDF reports into structured
DOCX vulnerability reports matching a standardized template format.

Usage:
    python qualys_to_docx.py <input_pdf> [output_docx]

If output_docx is not specified, the output file will be named based on the input file.
"""

import sys
import re
import os
from typing import List, Dict, Optional
import pdfplumber
from docx import Document
from docx.shared import Pt, Inches, RGBColor
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml.ns import qn
from docx.oxml import OxmlElement


# ---------------------------------------------------------------------------
# PDF Parsing
# ---------------------------------------------------------------------------

PAGE_HEADER = "WAS Web Application Report"
CONFIDENTIAL_MARKER = "CONFIDENTIAL AND PROPRIETARY INFORMATION."


def extract_all_text(pdf_path: str) -> str:
    """Extract all text from a Qualys WAS PDF, stripping page headers/footers."""
    pages_text = []
    with pdfplumber.open(pdf_path) as pdf:
        for page in pdf.pages:
            text = page.extract_text() or ""
            # Strip page header
            lines = text.split('\n')
            cleaned = []
            for line in lines:
                stripped = line.strip()
                if stripped == PAGE_HEADER:
                    continue
                if stripped.startswith(CONFIDENTIAL_MARKER):
                    continue
                if stripped.startswith("Qualys makes no warranty"):
                    continue
                cleaned.append(line)
            pages_text.append('\n'.join(cleaned))
    return '\n'.join(pages_text)


def parse_report_header(full_text: str) -> dict:
    """Extract top-level report metadata."""
    header = {}

    m = re.search(r'(SR-\d+\s*-\s*.+?)\s*\(Main Application\)', full_text)
    if m:
        header['application'] = m.group(1).strip()

    m = re.search(r'Web Application Report\s+(\d{1,2}\s+\w+\s+\d{4})', full_text)
    if m:
        header['scan_date'] = m.group(1).strip()

    return header


def split_vulnerability_blocks(full_text: str) -> List[str]:
    """Split full text into individual vulnerability blocks.

    Handles both URL-based entries (vulnerabilities) and non-URL entries
    (Information Gathered, Scan Diagnostics).
    """
    lines = full_text.split('\n')

    # Find all QID header lines that are actual entry headers
    # Pattern: starts with 5-7 digit QID, contains "SR-" and "(Main Applicat"
    entry_starts = []
    for i, line in enumerate(lines):
        stripped = line.strip()
        if (re.match(r'^\d{5,7}\s+', stripped)
                and 'SR-' in stripped
                and '(Main Applicat' in stripped):
            # Verify it's an entry (not a category header or duplicate QID line)
            # Check that Finding # or URL: appears within next 6 lines
            for j in range(1, min(7, len(lines) - i)):
                next_line = lines[i + j].strip()
                if next_line.startswith('URL:') or next_line.startswith('Finding'):
                    entry_starts.append(i)
                    break

    # Build blocks from entry start positions
    entries = []
    for ei, start_idx in enumerate(entry_starts):
        if ei + 1 < len(entry_starts):
            end_idx = entry_starts[ei + 1]
            # Trim trailing category headers
            for look_back in range(1, 4):
                ci = end_idx - look_back
                if ci <= start_idx:
                    break
                cl = lines[ci].strip()
                if re.match(r'^[A-Z][\w\s(),-]+\(\d+\)$', cl):
                    end_idx = ci
                    break
                if cl:
                    break
        else:
            end_idx = len(lines)

        block_text = '\n'.join(lines[start_idx:end_idx])
        entries.append(block_text)

    return entries


def parse_title_from_header(header_line: str) -> tuple:
    """Extract QID and title from a header line like '150084 Unencoded characters SR-85128 ...'"""
    # Try to match QID and title before SR-
    m = re.match(r'(\d{5,7})\s+(.+?)(?:\s+SR-\d+)', header_line)
    if m:
        return m.group(1), m.group(2).strip()

    # Try just QID and everything after
    m = re.match(r'(\d{5,7})\s+(.+)', header_line)
    if m:
        title = m.group(2).strip()
        # Clean up trailing app info
        title = re.sub(r'\s*SR-\d+.*$', '', title)
        return m.group(1), title

    return None, None


def parse_vulnerability_block(block: str) -> dict:
    """Parse a single vulnerability text block into structured data."""
    vuln = {}

    # Extract header line (first line with QID)
    lines = block.split('\n')
    header_line = ''
    for line in lines:
        if re.match(r'^\d{5,7}\s+', line.strip()):
            header_line = line.strip()
            # Check if title continues on next line before "New/Active/Re-Opened"
            idx = lines.index(line)
            for j in range(idx + 1, min(idx + 3, len(lines))):
                next_line = lines[j].strip()
                if next_line in ('New', 'Active', 'Re-Opened'):
                    break
                if next_line.startswith('URL:'):
                    break
                # Could be continuation of title
                if '(Main Application)' not in header_line:
                    header_line += ' ' + next_line
                else:
                    break
            break

    if header_line:
        qid, title = parse_title_from_header(header_line)
        if qid:
            vuln['qid'] = qid
        if title:
            # Clean up: remove count suffixes like "(2)" and extra text
            title = re.sub(r'\(\d+\)$', '', title).strip()
            # Remove status words that might have been appended
            title = re.sub(r'\s+(New|Active|Re-Opened)$', '', title).strip()
            vuln['title'] = title

    # Handle wrapped titles: check lines after the QID header for continuation
    if vuln.get('title') and header_line:
        idx_in_lines = None
        for li, line in enumerate(lines):
            if line.strip() == header_line:
                idx_in_lines = li
                break
        if idx_in_lines is not None:
            for j in range(1, 4):
                if idx_in_lines + j >= len(lines):
                    break
                next_line = lines[idx_in_lines + j].strip()
                # Stop at data lines
                if next_line.startswith('URL:') or next_line.startswith('Finding'):
                    break
                # Skip empty lines
                if not next_line:
                    continue
                # Pure status line - skip it
                if re.match(r'^(New|Active|Re-Opened)$', next_line):
                    continue
                # "<continuation> <status>" pattern
                wrap_m = re.match(r'^(.+?)\s+(New|Active|Re-Opened)$', next_line)
                if wrap_m:
                    continuation = wrap_m.group(1).strip()
                    if continuation:
                        vuln['title'] = vuln['title'] + ' ' + continuation
                    break
                # Plain continuation line (no status - common in Info Gathered entries)
                # Must be a short text that looks like a title fragment
                if (len(next_line) < 80
                        and not next_line.startswith('Unique')
                        and not next_line.startswith('Group')
                        and not next_line.startswith('CWE')
                        and not next_line.startswith('Severity')):
                    vuln['title'] = vuln['title'] + ' ' + next_line
                    break

    # URL
    m = re.search(r'URL:\s*(https?://\S+)', block)
    if m:
        vuln['url'] = m.group(1).strip()

    # Finding #
    m = re.search(r'Finding\s*#\s*(\d+)', block)
    if m:
        vuln['finding_number'] = m.group(1)

    # Severity
    m = re.search(r'Severity\s+((?:Confirmed|Potential)\s+Vulnerability\s*-\s*Level\s*\d|Information\s+Gathered\s*-\s*Level\s*\d)', block)
    if m:
        vuln['severity'] = m.group(1).strip()

    # Unique #
    m = re.search(r'Unique\s*#\s*([a-f0-9-]+)', block)
    if m:
        vuln['unique_id'] = m.group(1)

    # Group
    m = re.search(r'Group\s+([\w\s-]+?)(?:\s+First Time Detected)', block)
    if m:
        vuln['group'] = m.group(1).strip()

    # CWE
    m = re.search(r'CWE\s+(CWE-\d+)', block)
    if m:
        vuln['cwe'] = m.group(1)

    # OWASP
    m = re.search(r'OWASP\s+(A\d+\s+[\w\s]+?)(?:\s+Last Time (?:Tested|Detected))', block)
    if m:
        vuln['owasp'] = m.group(1).strip()

    # WASC
    m = re.search(r'WASC\s+(WASC-\d+\s+[\w\s]+?)(?:\s+Times Detected)', block)
    if m:
        vuln['wasc'] = m.group(1).strip()
    else:
        m = re.search(r'WASC\s+(-)\s+Times', block)
        if m:
            vuln['wasc'] = '-'

    # First Time Detected / Detection Date
    m = re.search(r'First Time Detected\s+([\d\s\w:+]+?)(?:\n|$)', block)
    if m:
        vuln['first_detected'] = m.group(1).strip()

    m = re.search(r'Detection Date\s+([\d\s\w:+]+?)(?:\n|$)', block)
    if m:
        vuln['detection_date'] = m.group(1).strip()

    # CVSS V3 Base
    m = re.search(r'CVSS V3 Base\s+([\d.]+)', block)
    if m:
        vuln['cvss_base'] = m.group(1)

    # CVSS V3 Temporal
    m = re.search(r'CVSS V3 Temporal([\d.]+)', block)
    if m:
        vuln['cvss_temporal'] = m.group(1)

    # CVSS V3 Attack Vector
    m = re.search(r'CVSS V3 Attack Vector\s*(\w+)', block)
    if m:
        vuln['cvss_attack_vector'] = m.group(1)

    # Threat
    threat_m = re.search(r'\bThreat\b\n(.*?)(?=\n\s*Impact\b)', block, re.DOTALL)
    if threat_m:
        vuln['threat'] = threat_m.group(1).strip()

    # Impact
    impact_m = re.search(r'\bImpact\b\n(.*?)(?=\n\s*Solution\b)', block, re.DOTALL)
    if impact_m:
        vuln['impact'] = impact_m.group(1).strip()

    # Solution
    solution_m = re.search(r'\bSolution\b\n(.*?)(?=\n\s*(?:Detection Information|Results)\b)', block, re.DOTALL)
    if solution_m:
        vuln['solution'] = solution_m.group(1).strip()

    # Detection Information - Parameter
    param_m = re.search(r'Parameter\s+(.*?)(?=\nAuthentication\b)', block, re.DOTALL)
    if param_m:
        vuln['parameter'] = param_m.group(1).strip()

    # Authentication
    auth_m = re.search(r'Authentication\s+(.*?)(?=\nAccess Path\b|\nPayloads\b|\n\s*$)', block, re.DOTALL)
    if auth_m:
        vuln['authentication'] = auth_m.group(1).strip()

    # Access Path
    access_section = re.search(r'Access Path\s+(.*?)(?=\nPayloads\b)', block, re.DOTALL)
    if access_section:
        access_text = access_section.group(1).strip()
        vuln['access_path_desc'] = access_text.split('\n')[0]
        urls = re.findall(r'(https?://\S+)', access_text)
        if urls:
            vuln['access_path_urls'] = urls

    # Payloads - Request
    req_m = re.search(r'#1 Request\n(.*?)(?=#1 Response|$)', block, re.DOTALL)
    if req_m:
        req_text = req_m.group(1).strip()
        # Remove "Click this link..." boilerplate
        req_text = re.sub(r'Click this link to try.*?visible proof\.?', '', req_text, flags=re.DOTALL).strip()
        vuln['request'] = req_text

    # Payloads - Response
    resp_m = re.search(r'#1 Response\n(.*?)(?=\n\d{5,7}\s+|\nInformation Disclosure|\nInformation Gathered|\nScan Diagnostics|\nCross-Site Scripting|\nPath Disclosure|$)', block, re.DOTALL)
    if resp_m:
        resp_text = resp_m.group(1).strip()
        resp_text = re.sub(r'\n?\*\s+The reflected string.*$', '', resp_text, flags=re.DOTALL).strip()
        vuln['response'] = resp_text

    # Results section (for Information Gathered items)
    results_m = re.search(r'\bResults\b\n(.*?)(?=\n\d{5,7}\s+|\nInformation|\nScan Diagnostics|$)', block, re.DOTALL)
    if results_m and 'request' not in vuln:
        vuln['results'] = results_m.group(1).strip()

    return vuln


def parse_qualys_pdf(pdf_path: str) -> dict:
    """Parse a complete Qualys WAS PDF report into structured data."""
    full_text = extract_all_text(pdf_path)

    header = parse_report_header(full_text)
    blocks = split_vulnerability_blocks(full_text)

    vulnerabilities = []
    for block in blocks:
        vuln = parse_vulnerability_block(block)
        if vuln.get('title') or vuln.get('url'):
            vulnerabilities.append(vuln)

    # Deduplicate by unique_id or (qid, url) combo
    seen = set()
    unique_vulns = []
    for v in vulnerabilities:
        key = v.get('unique_id') or (v.get('qid', ''), v.get('url', ''))
        if key not in seen:
            seen.add(key)
            unique_vulns.append(v)

    # Exclude "Information Gathered" entries - only keep Confirmed and Potential
    unique_vulns = [v for v in unique_vulns
                    if 'Information Gathered' not in v.get('severity', '')]

    # Sort: Confirmed first, then Potential.
    # Within each group, sort by severity level descending (Level 5 first).
    def sort_key(v):
        sev = v.get('severity', '')
        if 'Confirmed' in sev:
            cat = 0
        elif 'Potential' in sev:
            cat = 1
        else:
            cat = 2

        level_m = re.search(r'Level\s*(\d)', sev)
        level = int(level_m.group(1)) if level_m else 0
        return (cat, -level, v.get('title', ''))

    unique_vulns.sort(key=sort_key)

    return {
        'header': header,
        'vulnerabilities': unique_vulns,
    }


# ---------------------------------------------------------------------------
# DOCX Generation
# ---------------------------------------------------------------------------

# OWASP Top 10 2021 URL mapping
OWASP_URLS = {
    'A1':  'https://owasp.org/Top10/A01_2021-Broken_Access_Control/',
    'A2':  'https://owasp.org/Top10/A02_2021-Cryptographic_Failures/',
    'A3':  'https://owasp.org/Top10/A03_2021-Injection/',
    'A4':  'https://owasp.org/Top10/A04_2021-Insecure_Design/',
    'A5':  'https://owasp.org/Top10/A05_2021-Security_Misconfiguration/',
    'A6':  'https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/',
    'A7':  'https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/',
    'A8':  'https://owasp.org/Top10/A08_2021-Software_and_Data_Integrity_Failures/',
    'A9':  'https://owasp.org/Top10/A09_2021-Security_Logging_and_Monitoring_Failures/',
    'A10': 'https://owasp.org/Top10/A10_2021-Server-Side_Request_Forgery_(SSRF)/',
}

# WASC Threat Classification URL mapping
WASC_URLS = {
    'WASC-1':  'http://projects.webappsec.org/w/page/13246926/Fingerprinting',
    'WASC-2':  'http://projects.webappsec.org/w/page/13246930/Insufficient+Authorization',
    'WASC-4':  'http://projects.webappsec.org/w/page/13246945/Insufficient+Transport+Layer+Protection',
    'WASC-8':  'http://projects.webappsec.org/w/page/13246920/Cross+Site+Scripting',
    'WASC-13': 'http://projects.webappsec.org/w/page/13246936/Information+Leakage',
    'WASC-14': 'http://projects.webappsec.org/w/page/13246959/Server+Misconfiguration',
    'WASC-15': 'http://projects.webappsec.org/w/page/13246918/Application+Misconfiguration',
    'WASC-16': 'http://projects.webappsec.org/w/page/13246922/Directory+Indexing',
    'WASC-17': 'http://projects.webappsec.org/w/page/13246928/Improper+Filesystem+Permissions',
    'WASC-22': 'http://projects.webappsec.org/w/page/13246934/Improper+Output+Handling',
}


def get_owasp_url(owasp_value):
    """Get OWASP reference URL from a value like 'A3 Injection'."""
    if not owasp_value:
        return None
    m = re.match(r'(A\d+)', owasp_value)
    if m:
        return OWASP_URLS.get(m.group(1))
    return None


def get_wasc_url(wasc_value):
    """Get WASC reference URL from a value like 'WASC-22 IMPROPER OUTPUT HANDLING'."""
    if not wasc_value:
        return None
    m = re.match(r'(WASC-\d+)', wasc_value)
    if m:
        return WASC_URLS.get(m.group(1))
    return None


def get_cwe_url(cwe_value):
    """Get CWE reference URL from a value like 'CWE-79'."""
    if not cwe_value:
        return None
    m = re.match(r'CWE-(\d+)', cwe_value)
    if m:
        return 'https://cwe.mitre.org/data/definitions/{}.html'.format(m.group(1))
    return None


def add_hyperlink_to_cell(cell, text, url):
    """Add a hyperlink run to a table cell's paragraph."""
    p = cell.paragraphs[0]
    # Clear existing text
    for run in p.runs:
        run.text = ''

    part = cell.part if hasattr(cell, 'part') else cell._tc.getparent().getparent().part
    r_id = part.relate_to(url, 'http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink', is_external=True)

    hyperlink = OxmlElement('w:hyperlink')
    hyperlink.set(qn('r:id'), r_id)

    run_elem = OxmlElement('w:r')
    rPr = OxmlElement('w:rPr')

    rStyle = OxmlElement('w:rStyle')
    rStyle.set(qn('w:val'), 'Hyperlink')
    rPr.append(rStyle)

    sz = OxmlElement('w:sz')
    sz.set(qn('w:val'), '18')  # 9pt = 18 half-points
    rPr.append(sz)

    color_elem = OxmlElement('w:color')
    color_elem.set(qn('w:val'), '2563EB')
    rPr.append(color_elem)

    u = OxmlElement('w:u')
    u.set(qn('w:val'), 'single')
    rPr.append(u)

    run_elem.append(rPr)
    t = OxmlElement('w:t')
    t.text = text
    t.set(qn('xml:space'), 'preserve')
    run_elem.append(t)

    hyperlink.append(run_elem)
    p._p.append(hyperlink)


def set_cell_shading(cell, color):
    """Set background shading on a table cell."""
    shading = OxmlElement('w:shd')
    shading.set(qn('w:fill'), color)
    shading.set(qn('w:val'), 'clear')
    cell._tc.get_or_add_tcPr().append(shading)


BODY_FONT = 'Lato'


def set_run_font(run, font_name=None, size=None, bold=None, color=None):
    """Apply font properties to a run via direct XML for reliability."""
    rPr = run._r.get_or_add_rPr()

    fname = font_name or BODY_FONT
    rFonts = OxmlElement('w:rFonts')
    rFonts.set(qn('w:ascii'), fname)
    rFonts.set(qn('w:hAnsi'), fname)
    rFonts.set(qn('w:cs'), fname)
    rFonts.set(qn('w:eastAsia'), fname)
    rPr.append(rFonts)

    if size is not None:
        half_pt = str(int(size * 2))
        sz = OxmlElement('w:sz')
        sz.set(qn('w:val'), half_pt)
        rPr.append(sz)
        szCs = OxmlElement('w:szCs')
        szCs.set(qn('w:val'), half_pt)
        rPr.append(szCs)

    if bold:
        b = OxmlElement('w:b')
        rPr.append(b)

    if color is not None:
        c = OxmlElement('w:color')
        c.set(qn('w:val'), color)
        rPr.append(c)


def set_cell_text(cell, text, bold=False, size=9, color=None):
    """Set text in a table cell with formatting."""
    cell.text = ""
    p = cell.paragraphs[0]
    run = p.add_run(text)
    color_hex = '%02X%02X%02X' % (color.red, color.green, color.blue) if color else None
    set_run_font(run, size=size, bold=bold, color=color_hex)


def add_styled_paragraph(doc, text: str, style_name: str = None,
                         bold: bool = False, size: int = 10,
                         color: RGBColor = None, space_after: int = None):
    """Add a paragraph with optional styling."""
    if style_name and style_name in [s.name for s in doc.styles]:
        p = doc.add_paragraph(style=style_name)
    else:
        p = doc.add_paragraph()

    run = p.add_run(text)
    run.font.size = Pt(size)
    if bold:
        run.bold = True
    if color:
        run.font.color.rgb = color
    if space_after is not None:
        p.paragraph_format.space_after = Pt(space_after)
    return p


def create_details_table(doc, vuln: dict):
    """Create the vulnerability metadata table (placed between URL and Details).

    Row order: Group, CWE, OWASP, WASC, CVSS V3 Base, CVSS V3 Temporal,
    Severity, Detection Date, CVSS V3 Attack Vector
    """
    # Build rows: (label, display_text, hyperlink_url_or_None)
    rows_data = []

    if vuln.get('group'):
        rows_data.append(('Group', vuln['group'], None))
    if vuln.get('cwe'):
        rows_data.append(('CWE', vuln['cwe'], get_cwe_url(vuln['cwe'])))
    if vuln.get('owasp'):
        rows_data.append(('OWASP', vuln['owasp'], get_owasp_url(vuln['owasp'])))
    if vuln.get('wasc') and vuln['wasc'] != '-':
        rows_data.append(('WASC', vuln['wasc'], get_wasc_url(vuln['wasc'])))
    if vuln.get('cvss_base'):
        rows_data.append(('CVSS V3 Base', vuln['cvss_base'], None))
    if vuln.get('cvss_temporal'):
        rows_data.append(('CVSS V3 Temporal', vuln['cvss_temporal'], None))
    if vuln.get('severity'):
        rows_data.append(('Severity', vuln['severity'], None))
    date_val = vuln.get('first_detected') or vuln.get('detection_date', '')
    if date_val:
        rows_data.append(('Detection Date', date_val, None))
    if vuln.get('cvss_attack_vector'):
        rows_data.append(('CVSS V3 Attack Vector', vuln['cvss_attack_vector'], None))

    if not rows_data:
        return

    table = doc.add_table(rows=len(rows_data), cols=2)
    try:
        table.style = 'Table Grid'
    except KeyError:
        pass

    for i, (label, value, link_url) in enumerate(rows_data):
        set_cell_text(table.cell(i, 0), label, bold=True, size=9)
        if link_url:
            set_cell_text(table.cell(i, 1), '', size=9)
            add_hyperlink_to_cell(table.cell(i, 1), value, link_url)
        else:
            set_cell_text(table.cell(i, 1), value, size=9)
        set_cell_shading(table.cell(i, 0), 'F2F2F2')


def create_detection_table(doc, vuln: dict):
    """Create the detection information table."""
    rows_data = []

    param_text = vuln.get('parameter', 'No param has been required for detecting the information.')
    rows_data.append(('Parameter', param_text))

    auth_text = vuln.get('authentication', 'In order to detect this vulnerability, no authentication has been required.')
    rows_data.append(('Authentication', auth_text))

    access_desc = vuln.get('access_path_desc', '')
    access_urls = vuln.get('access_path_urls', [])
    if access_desc or access_urls:
        access_text = access_desc
        if access_urls:
            if access_text:
                access_text += '\n'
            access_text += '\n'.join(access_urls)
        rows_data.append(('Access Path', access_text))

    table = doc.add_table(rows=len(rows_data), cols=2)
    try:
        table.style = 'Table Grid'
    except KeyError:
        pass

    for i, (label, value) in enumerate(rows_data):
        set_cell_text(table.cell(i, 0), label, bold=True, size=9)
        set_cell_text(table.cell(i, 1), value, size=9)
        set_cell_shading(table.cell(i, 0), 'F2F2F2')


def add_section_title(doc, text):
    """Add a section title (Details, Detection Information, Payloads)."""
    try:
        p = doc.add_paragraph(style='section-title')
    except KeyError:
        p = doc.add_paragraph()
    run = p.add_run(text)
    set_run_font(run, size=10, bold=True, color='1F497D')


def add_code_block(doc, text):
    """Add a code/payload paragraph with monospace font and light gray background.

    Styling: Consolas 9pt, bg=#F8F8F8, color=#333333, with left/right indent
    and a subtle border for visual separation.
    """
    p = doc.add_paragraph()

    # Paragraph-level: background shading + indentation + border
    pPr = p._p.get_or_add_pPr()

    shd = OxmlElement('w:shd')
    shd.set(qn('w:val'), 'clear')
    shd.set(qn('w:color'), 'auto')
    shd.set(qn('w:fill'), 'F8F8F8')
    pPr.append(shd)

    # Left indent (120 twips = ~0.08in)
    ind = OxmlElement('w:ind')
    ind.set(qn('w:left'), '120')
    ind.set(qn('w:right'), '120')
    pPr.append(ind)

    # Subtle left border (accent bar)
    pBdr = OxmlElement('w:pBdr')
    left_bdr = OxmlElement('w:left')
    left_bdr.set(qn('w:val'), 'single')
    left_bdr.set(qn('w:sz'), '6')
    left_bdr.set(qn('w:space'), '4')
    left_bdr.set(qn('w:color'), 'CCCCCC')
    pBdr.append(left_bdr)
    pPr.append(pBdr)

    # Spacing
    spacing = OxmlElement('w:spacing')
    spacing.set(qn('w:before'), '40')
    spacing.set(qn('w:after'), '40')
    pPr.append(spacing)

    # Run-level: Consolas font via explicit rFonts XML
    run = p.add_run(text)
    rPr = run._r.get_or_add_rPr()

    rFonts = OxmlElement('w:rFonts')
    rFonts.set(qn('w:ascii'), 'Consolas')
    rFonts.set(qn('w:hAnsi'), 'Consolas')
    rFonts.set(qn('w:cs'), 'Consolas')
    rFonts.set(qn('w:eastAsia'), 'Consolas')
    rPr.append(rFonts)

    sz = OxmlElement('w:sz')
    sz.set(qn('w:val'), '18')  # 9pt = 18 half-points
    rPr.append(sz)
    szCs = OxmlElement('w:szCs')
    szCs.set(qn('w:val'), '18')
    rPr.append(szCs)

    color_el = OxmlElement('w:color')
    color_el.set(qn('w:val'), '333333')
    rPr.append(color_el)

    return p


def set_document_default_font(doc, font_name, size_pt=10):
    """Set the default font for the entire document via styles XML."""
    # Set on the Normal style
    style = doc.styles['Normal']
    style.font.name = font_name
    style.font.size = Pt(size_pt)

    # Also set via rPr defaults on the document
    rPrDefault = doc.styles.element.find(qn('w:docDefaults'))
    if rPrDefault is None:
        docDefaults = OxmlElement('w:docDefaults')
        doc.styles.element.insert(0, docDefaults)
        rPrDefault = docDefaults

    rPrDef = rPrDefault.find(qn('w:rPrDefault'))
    if rPrDef is None:
        rPrDef = OxmlElement('w:rPrDefault')
        rPrDefault.append(rPrDef)

    rPr = rPrDef.find(qn('w:rPr'))
    if rPr is None:
        rPr = OxmlElement('w:rPr')
        rPrDef.append(rPr)

    # Remove existing rFonts if any
    existing = rPr.find(qn('w:rFonts'))
    if existing is not None:
        rPr.remove(existing)

    rFonts = OxmlElement('w:rFonts')
    rFonts.set(qn('w:ascii'), font_name)
    rFonts.set(qn('w:hAnsi'), font_name)
    rFonts.set(qn('w:cs'), font_name)
    rFonts.set(qn('w:eastAsia'), font_name)
    rPr.append(rFonts)


def generate_docx(report_data: dict, template_path: str, output_path: str):
    """Generate the output DOCX from parsed report data."""
    if template_path and os.path.exists(template_path):
        doc = Document(template_path)
        body = doc.element.body
        sectPr = body.find(qn('w:sectPr'))
        for element in list(body):
            if element.tag != qn('w:sectPr'):
                body.remove(element)
    else:
        doc = Document()

    # Set Lato as the default document font
    set_document_default_font(doc, BODY_FONT, 10)

    header = report_data['header']
    vulns = report_data['vulnerabilities']

    app_name = header.get('application', 'Unknown Application')
    scan_date = header.get('scan_date', 'Unknown Date')

    # Derive short name for title
    parts = app_name.split(' - ')
    short_name = parts[1].strip() if len(parts) > 1 else app_name
    short_name = short_name.split(' - ')[0].strip()

    # Count by severity type
    confirmed = sum(1 for v in vulns if 'Confirmed' in v.get('severity', ''))
    potential = sum(1 for v in vulns if 'Potential' in v.get('severity', ''))
    total = len(vulns)

    # Check which styles are available in the document
    available_styles = {s.name for s in doc.styles}
    has_normal_web = 'Normal (Web)' in available_styles
    has_content = 'content' in available_styles

    def add_normal_web(text):
        if has_normal_web:
            p = doc.add_paragraph(style='Normal (Web)')
        else:
            p = doc.add_paragraph()
        run = p.add_run(text)
        set_run_font(run, size=11, color='333333')
        return p

    def add_content(text):
        if has_content:
            p = doc.add_paragraph(style='content')
        else:
            p = doc.add_paragraph()
        run = p.add_run(text)
        set_run_font(run, size=9.5, color='444444')
        return p

    # --- Title ---
    try:
        p = doc.add_paragraph(style='Heading 1')
        run = p.add_run(f"{short_name} - Vulnerability Report")
        set_run_font(run, size=18, bold=True, color='1A1F36')
    except KeyError:
        p = doc.add_heading(f"{short_name} - Vulnerability Report", level=1)

    # --- Summary ---
    p = add_normal_web(f"Application: {app_name}")
    p = add_normal_web(f"Scan Date: {scan_date}")

    total_line = f"Total Vulnerabilities: {total}"
    count_parts = []
    if confirmed:
        count_parts.append(f"Confirmed: {confirmed}")
    if potential:
        count_parts.append(f"Potential: {potential}")
    if count_parts:
        total_line += f" ({', '.join(count_parts)})"
    add_normal_web(total_line)

    # Empty paragraph separator before first entry
    doc.add_paragraph()

    # --- Vulnerability entries ---
    for idx, vuln in enumerate(vulns, 1):
        title = vuln.get('title', 'Unknown Vulnerability')
        url = vuln.get('url', '')

        # Heading 2
        try:
            h = doc.add_paragraph(style='Heading 2')
            run = h.add_run(f"{idx}. {title}")
            set_run_font(run, size=13, bold=True, color='1A1F36')
        except KeyError:
            doc.add_heading(f"{idx}. {title}", level=2)

        # URL (vuln-url style)
        if url:
            try:
                p = doc.add_paragraph(style='vuln-url')
                run = p.add_run(f"URL: {url}")
                set_run_font(run, size=9, color='1F497D')
            except KeyError:
                p = doc.add_paragraph()
                run = p.add_run(f"URL: {url}")
                set_run_font(run, size=9, color='1F497D')

        # Metadata table (OWASP, WASC, CVSS, Severity, etc.)
        create_details_table(doc, vuln)

        # --- Details (section-title) ---
        add_section_title(doc, "Details")

        if vuln.get('threat'):
            add_normal_web("Threat")
            add_content(vuln['threat'])

        if vuln.get('impact'):
            add_normal_web("Impact")
            add_content(vuln['impact'])

        if vuln.get('solution'):
            add_normal_web("Solution")
            add_content(vuln['solution'])

        # --- Detection Information (section-title) ---
        add_section_title(doc, "Detection Information")
        create_detection_table(doc, vuln)

        # --- Payloads (section-title) ---
        add_section_title(doc, "Payloads")

        if vuln.get('request'):
            add_normal_web("#1 Request")
            add_code_block(doc, vuln['request'])

        if vuln.get('response'):
            add_normal_web("#1 Response")
            add_code_block(doc, vuln['response'])

        if vuln.get('results'):
            add_normal_web("Results")
            add_code_block(doc, vuln['results'])

        # Empty paragraph separator between entries
        doc.add_paragraph()

    doc.save(output_path)
    return output_path


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    if len(sys.argv) < 2:
        print("Usage: python qualys_to_docx.py <input_pdf> [output_docx]")
        print("\nConverts a Qualys WAS PDF report into a structured DOCX vulnerability report.")
        sys.exit(1)

    input_pdf = sys.argv[1]

    if not os.path.exists(input_pdf):
        print(f"Error: Input file not found: {input_pdf}")
        sys.exit(1)

    if len(sys.argv) >= 3:
        output_docx = sys.argv[2]
    else:
        base = os.path.splitext(os.path.basename(input_pdf))[0]
        output_docx = f"{base}_Report.docx"

    # Use the Saferpay template if available
    script_dir = os.path.dirname(os.path.abspath(__file__))
    template_candidates = [
        os.path.join(script_dir, "Saferpay_Vulnerability_Report - Copy.docx"),
        os.path.join(os.getcwd(), "Saferpay_Vulnerability_Report - Copy.docx"),
    ]
    template_path = None
    for t in template_candidates:
        if os.path.exists(t):
            template_path = t
            break

    print(f"Input:    {input_pdf}")
    print(f"Template: {template_path or '(none - using default styles)'}")
    print(f"Output:   {output_docx}")
    print()

    print("Parsing PDF...")
    report_data = parse_qualys_pdf(input_pdf)

    n_vulns = len(report_data['vulnerabilities'])
    print(f"Found {n_vulns} vulnerability entries")

    if n_vulns == 0:
        print("WARNING: No vulnerabilities found. Check if the PDF format is supported.")
        sys.exit(1)

    # Print summary
    for i, v in enumerate(report_data['vulnerabilities'][:5], 1):
        print(f"  {i}. [{v.get('severity', 'N/A')}] {v.get('title', '?')} - {v.get('url', '?')}")
    if n_vulns > 5:
        print(f"  ... and {n_vulns - 5} more")

    print("\nGenerating DOCX...")
    generate_docx(report_data, template_path, output_docx)

    print(f"\nDone! Output saved to: {output_docx}")


if __name__ == "__main__":
    main()
