#!/usr/bin/env python3
"""Generate a synthetic Qualys WAS report PDF for tests and manual checks.

Everything in the output is made up: the application, hosts, findings and IDs.
Real scan reports describe real targets and must never be committed, so the
sample is generated instead of stored (``*.pdf`` is git-ignored on purpose).

Usage:
    python tests/make_sample_pdf.py [output.pdf]
"""
import sys

from reportlab.lib.pagesizes import letter
from reportlab.pdfgen import canvas

APP = "SR-00001 - Example Shop - Web"
HOST = "https://shop.example.test"
SCAN_DATE = "12 Mar 2025"
STAMP = "12 Mar 2025 09:00 GMT+0000"

# Repeated on every page, so the converter should strip them as page chrome.
PAGE_HEADER = "SYNTHETIC SAMPLE - NOT A REAL SCAN"
PAGE_FOOTERS = [
    "CONFIDENTIAL AND PROPRIETARY INFORMATION. Synthetic test data.",
    "Qualys makes no warranty for this synthetic sample.",
]

COVER = [
    "Web Application Report",
    SCAN_DATE,
    "Target and Filters",
    f"Web Applications (1) {APP} (Main Application)",
    "Status New, Active, Re-Opened",
    "Summary",
    "Security Risk Vulnerabilities Sensitive Contents Information Gathered",
    "HIGH 4 0 1",
    "Findings by OWASP Top 10 2021",
]


def finding(qid, title, status, path, number, severity, unique, group, cwe,
            owasp, wasc, cvss, threat, impact, solution, param, request,
            response):
    """Return the text lines of one vulnerability entry."""
    return [
        f"{qid} {title} {APP} {status}",
        f"URL: {HOST}{path}",
        f"Finding # {number} Severity {severity}",
        f"Unique # {unique}",
        f"Group {group} First Time Detected 10 Mar 2025 09:00 GMT+0000",
        f"CWE {cwe} Last Time Detected {STAMP}",
        f"OWASP {owasp} Last Time Tested {STAMP}",
        f"WASC {wasc} Times Detected 2",
        f"CVSS V3 Base {cvss} CVSS V3 Temporal{cvss} CVSS V3 Attack Vector Network",
        "Details",
        "Threat",
        *threat,
        "Impact",
        *impact,
        "Solution",
        *solution,
        "Detection Information",
        f"Parameter {param}",
        "Authentication In order to detect this vulnerability, no authentication has been required.",
        "Access Path Here is the path followed by the scanner to reach the exploitable URL:",
        f"{HOST}/",
        f"{HOST}{path.split('?')[0]}",
        "Payloads",
        "#1 Request",
        *request,
        "Click this link to try to reproduce the vulnerability using above payload.",
        "Note that clicking this link may not lead to visible proof.",
        "#1 Response",
        *response,
        "* The reflected string on the response webpage indicates that the vulnerability test was successful",
    ]


# Deliberately not in output order, so sorting is exercised:
# expected order is Confirmed 5, Confirmed 3, Potential 4, Potential 2.
ENTRIES = [
    ["Potential Vulnerabilities (2)"],
    finding(
        "150022", "Verbose Error Message", "Active", "/account?id=x", 1003,
        "Potential Vulnerability - Level 2",
        "00000000-aaaa-4bbb-8ccc-000000000003", "Information Disclosure",
        "CWE-209", "A5 Security Misconfiguration", "WASC-13 Information Leakage",
        "5.3",
        ["The application returned a detailed error message for a malformed value.",
         "Error details can reveal the framework and the database in use."],
        ["An attacker can use the details to plan further attacks."],
        ["Return a generic error page and log the details on the server."],
        "It has been detected by exploiting the parameter id of the URL.",
        [f"GET {HOST}/account?id=%27", f"Referer: {HOST}/", "Cookie: [removed in case its sensitive]"],
        ["HTTP/1.1 500 Internal Server Error", "Traceback (most recent call last):",
         "ExampleDatabaseError: unterminated quoted string"],
    ),
    finding(
        "150051", "Open Redirect Vulnerability", "New", "/login?next=home", 1004,
        "Potential Vulnerability - Level 4",
        "00000000-aaaa-4bbb-8ccc-000000000004", "Path Disclosure",
        "CWE-601", "A1 Broken Access Control", "-",
        "6.1",
        ["The next parameter is used as a redirect target without validation."],
        ["Users can be sent to a hostile site that looks like the application."],
        ["Only allow redirects to a fixed list of local paths."],
        "It has been detected by exploiting the parameter next of the URL.",
        [f"GET {HOST}/login?next=https://evil.example.test/", f"Referer: {HOST}/"],
        ["HTTP/1.1 302 Found", "Location: https://evil.example.test/"],
    ),
    ["Confirmed Vulnerabilities (2)"],
    finding(
        "150076", "DOM-Based Cross-Site Scripting (XSS)", "Re-Opened", "/help#topic", 1002,
        "Confirmed Vulnerability - Level 3",
        "00000000-aaaa-4bbb-8ccc-000000000002", "Cross-Site Scripting",
        "CWE-79", "A3 Injection", "WASC-8 Cross-Site Scripting",
        "4.7",
        ["Script on the page writes the URL fragment into the document unescaped."],
        ["Script supplied by an attacker runs in the browser of the victim."],
        ["Escape the fragment before writing it, or use textContent."],
        "It has been detected by exploiting the URL fragment.",
        [f"GET {HOST}/help#<img src=x onerror=alert(1)>", f"Referer: {HOST}/"],
        ["<div id=\"topic\"><img src=x onerror=alert(1)></div>"],
    ),
    finding(
        "150001", "Reflected Cross-Site Scripting (XSS) Vulnerabilities", "New",
        "/search?q=1", 1001,
        "Confirmed Vulnerability - Level 5",
        "00000000-aaaa-4bbb-8ccc-000000000001", "Cross-Site Scripting",
        "CWE-79", "A3 Injection", "WASC-8 Cross-Site Scripting",
        "6.1",
        ["The q parameter is written into the response page without encoding.",
         "The scanner injected a script element and found it in the response."],
        ["Script supplied by an attacker runs in the browser of the victim.",
         "Session cookies and page content can be read or changed."],
        ["Encode user input for the HTML context before writing it to the page."],
        "It has been detected by exploiting the parameter q of the form located in URL.",
        [f"GET {HOST}/search?q=%22%3E%3Cscript%3Ealert(1)%3C/script%3E",
         f"Referer: {HOST}/", "Cookie: [removed in case its sensitive]"],
        ["<html><body>", "<p>Results for \"><script>alert(1)</script></p>", "</body></html>"],
    ),
    ["Information Gathered (1)"],
    # No URL line and an "Information Gathered" severity: the converter drops it.
    [
        f"150009 Links Crawled {APP}",
        "Finding # 2001 Severity Information Gathered - Level 1",
        "Unique # 00000000-aaaa-4bbb-8ccc-000000000009",
        f"Group Scan Diagnostics Detection Date {STAMP}",
        "CWE -",
        "OWASP -",
        "WASC -",
        "Details",
        "Threat",
        "The list of links crawled by the scanner.",
        "Impact",
        "N/A",
        "Solution",
        "N/A",
        "Results",
        "Number of links: 2",
        f"{HOST}/",
        f"{HOST}/search",
    ],
]


# A scan with no Confirmed or Potential findings: only the Information Gathered
# section (the last two entries above). The parser drops it, so no findings remain.
NO_FINDINGS_ENTRIES = ENTRIES[-2:]


def write_sample_pdf(output_path, findings=True):
    """Write the synthetic report to output_path and return the path.

    With ``findings=False`` the report contains only Information Gathered
    entries, which the converter drops, so it yields zero vulnerabilities.
    """
    entries = ENTRIES if findings else NO_FINDINGS_ENTRIES
    width, height = letter
    left, top, bottom, leading = 40, height - 60, 70, 11
    pdf = canvas.Canvas(str(output_path), pagesize=letter, invariant=1)
    pdf.setTitle("Synthetic Qualys WAS sample")

    def start_page():
        pdf.setFont("Helvetica", 8)
        pdf.drawString(left, height - 30, PAGE_HEADER)
        for i, footer in enumerate(PAGE_FOOTERS):
            pdf.drawString(left, 40 - i * leading, footer)
        return top

    y = start_page()
    for line in COVER:
        pdf.drawString(left, y, line)
        y -= leading
    pdf.showPage()

    y = start_page()
    for entry in entries:
        for line in entry:
            if y < bottom:
                pdf.showPage()
                y = start_page()
            pdf.drawString(left, y, line)
            y -= leading
    pdf.showPage()
    pdf.save()
    return output_path


if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else "sample_qualys_was.pdf"
    print(write_sample_pdf(target))
