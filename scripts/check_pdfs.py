#!/usr/bin/env python3
"""Smoke-test the parser + DOCX generator against every PDF in reference_docs/.

Run from repo root:
    python scripts/check_pdfs.py

Exits non-zero if any PDF yields zero vulnerabilities or a generation error.
"""
import os
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from qualys_to_docx import parse_qualys_pdf, generate_docx  # noqa: E402

REQUIRED_FIELDS = ('qid', 'title', 'severity')

def main() -> int:
    refs = os.path.join(ROOT, 'reference_docs')
    if not os.path.isdir(refs):
        print(f'reference_docs/ not found at {refs}', file=sys.stderr)
        return 1

    pdfs = sorted(f for f in os.listdir(refs) if f.lower().endswith('.pdf'))
    if not pdfs:
        print('no PDFs found in reference_docs/', file=sys.stderr)
        return 1

    failures = []
    with tempfile.TemporaryDirectory() as tmp:
        for f in pdfs:
            path = os.path.join(refs, f)
            try:
                data = parse_qualys_pdf(path)
            except Exception as e:
                failures.append(f'{f}: parse error: {e}')
                continue

            vulns = data['vulnerabilities']
            n = len(vulns)
            if n == 0:
                failures.append(f'{f}: 0 vulnerabilities parsed')
                print(f'  FAIL  {f}  (0 vulns)')
                continue

            missing = [field for field in REQUIRED_FIELDS if not vulns[0].get(field)]
            if missing:
                failures.append(f'{f}: first vuln missing fields {missing}')

            out_path = os.path.join(tmp, f.replace('.pdf', '.docx'))
            try:
                generate_docx(data, None, out_path)
            except Exception as e:
                failures.append(f'{f}: docx generation error: {e}')
                print(f'  FAIL  {f}  (docx: {e})')
                continue

            size = os.path.getsize(out_path)
            edition = data['header'].get('owasp_edition', '?')
            app = data['header'].get('application', '?')
            print(f'  OK    {f}  vulns={n:3d}  edition={edition}  docx={size}b  app={app[:50]!r}')

    if failures:
        print(f'\n{len(failures)} failure(s):', file=sys.stderr)
        for msg in failures:
            print(f'  - {msg}', file=sys.stderr)
        return 1

    print(f'\nAll {len(pdfs)} PDFs parsed successfully.')
    return 0


if __name__ == '__main__':
    sys.exit(main())
