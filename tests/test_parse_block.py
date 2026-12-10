"""Edge cases for parse_vulnerability_block, driven by synthetic text blocks."""
from qualys_to_docx import parse_vulnerability_block

APP = "SR-00001 - Example Shop - Web"
UNIQUE = "00000000-aaaa-4bbb-8ccc-000000000001"


def block(head_lines, wasc="WASC-8 Cross-Site Scripting", body=None):
    lines = [
        *head_lines,
        "URL: https://shop.example.test/page",
        "Finding # 1001 Severity Confirmed Vulnerability - Level 3",
        f"Unique # {UNIQUE}",
        "Group Cross-Site Scripting First Time Detected 10 Mar 2025 09:00 GMT+0000",
        "CWE CWE-79 Last Time Detected 12 Mar 2025 10:00 GMT+0000",
        "OWASP A3 Injection Last Time Tested 12 Mar 2025 10:00 GMT+0000",
        f"WASC {wasc} Times Detected 2",
        "Details",
    ]
    if body is None:
        body = ["Threat", "A threat.", "Impact", "An impact.", "Solution", "A fix."]
    return "\n".join(lines + body)


def test_wrapped_title_second_line_ends_with_status():
    for status in ("New", "Active", "Re-Opened"):
        vuln = parse_vulnerability_block(block([
            f"150001 Very Long Vulnerability Title That {APP}",
            f"Wraps Onto Another Line {status}",
        ]))
        assert vuln["qid"] == "150001"
        assert vuln["title"] == "Very Long Vulnerability Title That Wraps Onto Another Line"


def test_status_word_on_its_own_line():
    vuln = parse_vulnerability_block(block([
        f"150002 Simple Title {APP}",
        "Active",
    ]))
    assert vuln["title"] == "Simple Title"


def test_wasc_dash_instead_of_code():
    vuln = parse_vulnerability_block(block(
        [f"150003 Some Title {APP} New"], wasc="-"))
    assert vuln["wasc"] == "-"
    assert vuln["cwe"] == "CWE-79"
    assert vuln["owasp"] == "A3 Injection"


def test_no_threat_impact_or_solution():
    vuln = parse_vulnerability_block(block(
        [f"150004 Some Title {APP} New"], body=[]))
    assert vuln["title"] == "Some Title"
    assert vuln["severity"] == "Confirmed Vulnerability - Level 3"
    for key in ("threat", "impact", "solution"):
        assert key not in vuln


def test_information_gathered_with_results_and_no_payloads():
    text = "\n".join([
        f"150009 Links Crawled {APP}",
        "Finding # 2001 Severity Information Gathered - Level 1",
        "Unique # 00000000-aaaa-4bbb-8ccc-000000000009",
        "Group Scan Diagnostics Detection Date 12 Mar 2025 10:00 GMT+0000",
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
        "https://shop.example.test/",
        "https://shop.example.test/search",
    ])
    vuln = parse_vulnerability_block(text)
    assert vuln["severity"] == "Information Gathered - Level 1"
    assert vuln["results"] == (
        "Number of links: 2\nhttps://shop.example.test/\nhttps://shop.example.test/search")
    assert "request" not in vuln and "response" not in vuln
    assert vuln["solution"] == "N/A"
