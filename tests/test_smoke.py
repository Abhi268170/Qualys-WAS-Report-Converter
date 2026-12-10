"""Smoke tests: the synthetic sample goes through the parser, the DOCX
generator and the web upload flow. See tests/make_sample_pdf.py for the data."""
import io
import re

import pytest
from docx import Document

import app as webapp
from qualys_to_docx import generate_docx, parse_qualys_pdf, parse_vulnerability_block
from tests.make_sample_pdf import finding


def test_parse_sample_report(sample_pdf):
    data = parse_qualys_pdf(str(sample_pdf))

    assert data["header"] == {
        "application": "SR-00001 - Example Shop - Web",
        "scan_date": "12 Mar 2025",
        "owasp_edition": "2021",
    }

    # Confirmed before Potential, higher level first; Information Gathered dropped.
    vulns = data["vulnerabilities"]
    assert [(v["qid"], v["severity"]) for v in vulns] == [
        ("150001", "Confirmed Vulnerability - Level 5"),
        ("150076", "Confirmed Vulnerability - Level 3"),
        ("150051", "Potential Vulnerability - Level 4"),
        ("150022", "Potential Vulnerability - Level 2"),
    ]

    first = vulns[0]
    assert first["title"] == "Reflected Cross-Site Scripting (XSS) Vulnerabilities"
    assert first["url"] == "https://shop.example.test/search?q=1"
    assert first["cwe"] == "CWE-79"
    assert first["owasp"] == "A3 Injection"
    assert first["wasc"] == "WASC-8 Cross-Site Scripting"
    assert first["cvss_base"] == "6.1"
    assert first["threat"].startswith("The q parameter is written")
    assert first["request"].startswith("GET https://shop.example.test/search")
    assert "Click this link" not in first["request"]
    assert first["response"].endswith("</body></html>")

    # The sample has both "Temporal6.1" and "Temporal 6.1" (Open Redirect).
    for v in vulns:
        assert v["cvss_temporal"] == v["cvss_base"]
        assert v["cvss_attack_vector"] == "Network"

    # Page chrome must not leak into any parsed field.
    assert "SYNTHETIC SAMPLE" not in repr(vulns)


def _sample_block(temporal_gap):
    lines = finding(
        "150051", "Open Redirect Vulnerability", "New", "/login?next=home", 1004,
        "Potential Vulnerability - Level 4",
        "00000000-aaaa-4bbb-8ccc-000000000004", "Path Disclosure",
        "CWE-601", "A1 Broken Access Control", "-", "6.1",
        ["Threat text."], ["Impact text."], ["Solution text."],
        "Parameter text.", ["GET /"], ["HTTP/1.1 302 Found"],
        temporal_gap=temporal_gap, temporal="5.5",
    )
    return "\n".join(lines)


@pytest.mark.parametrize("temporal_gap", ["", " ", "  "])
def test_parse_cvss_temporal_with_and_without_space(temporal_gap):
    block = _sample_block(temporal_gap)
    assert f"CVSS V3 Base 6.1 CVSS V3 Temporal{temporal_gap}5.5 CVSS" in block

    vuln = parse_vulnerability_block(block)

    assert vuln["cvss_base"] == "6.1"
    assert vuln["cvss_temporal"] == "5.5"
    assert vuln["cvss_attack_vector"] == "Network"


def test_generate_docx_from_sample(sample_pdf, tmp_path):
    data = parse_qualys_pdf(str(sample_pdf))
    out = tmp_path / "report.docx"

    generate_docx(data, None, str(out))

    text = "\n".join(p.text for p in Document(str(out)).paragraphs)
    assert "Example Shop - Vulnerability Report" in text
    assert "Scan Date: 12 Mar 2025" in text
    assert "Total Vulnerabilities: 4 (Confirmed: 2, Potential: 2)" in text
    assert "1. Reflected Cross-Site Scripting (XSS) Vulnerabilities" in text
    assert "4. Verbose Error Message" in text


def test_upload_convert_and_download(sample_pdf, tmp_path, monkeypatch):
    monkeypatch.setattr(webapp, "UPLOAD_FOLDER", str(tmp_path))
    monkeypatch.setattr(webapp, "OUTPUT_FOLDER", str(tmp_path))
    client = webapp.app.test_client()

    assert client.get("/").status_code == 200

    response = client.post(
        "/convert",
        data={"pdf_file": (io.BytesIO(sample_pdf.read_bytes()), "sample.pdf")},
        content_type="multipart/form-data",
    )
    page = response.get_data(as_text=True)
    assert response.status_code == 200
    assert "SR-00001 - Example Shop - Web" in page
    assert "Open Redirect Vulnerability" in page

    link = re.search(r'href="(/download/[^"]+)"', page).group(1)
    download = client.get(link)
    assert download.status_code == 200
    assert download.data[:2] == b"PK"  # a DOCX file is a zip archive
