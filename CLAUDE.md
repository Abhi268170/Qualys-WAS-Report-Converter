# Qualys WAS Report Converter

Converts Qualys WAS (Web Application Scanning) PDF reports into styled DOCX
reports. A small Flask web UI sits on top of one parser and generator module.

## Commands

Use Python 3.11, the version in the `Dockerfile`.

| Task | Command |
|------|---------|
| Install | `pip install -r requirements-dev.txt` |
| Run the tests | `pytest` |
| Run the web app | `python app.py`, then open http://localhost:5000 (set `PORT` to change the port) |
| Make a sample report | `python tests/make_sample_pdf.py /tmp/sample.pdf` |
| Convert from the command line | `python qualys_to_docx.py input.pdf output.docx` |

## Layout

- `qualys_to_docx.py`: PDF text extraction, report parsing and DOCX generation.
  `parse_qualys_pdf(path)` returns `{"header": ..., "vulnerabilities": [...]}`
  and `generate_docx(data, template_path, output_path)` writes the report.
- `app.py`: Flask routes `/`, `/convert` and `/download/<job_id>/<filename>`.
- `templates/`, `static/`: the upload page and the result page.
- `tests/make_sample_pdf.py`: builds the synthetic report used by every test.
- `tests/test_smoke.py`: parser, generator and upload flow on that sample.
- `uploads/`, `outputs/`: runtime files only. Tests must not write there; point
  `UPLOAD_FOLDER` and `OUTPUT_FOLDER` at `tmp_path` as `tests/test_smoke.py` does.

## Rules

- Never commit a real scan report or a generated report. `*.pdf` and `*.docx`
  are git-ignored on purpose. Test data comes only from
  `tests/make_sample_pdf.py`; when a test needs a new case, add it there.
- The parser reads text lines produced by pdfplumber, and its regular
  expressions follow the Qualys page layout. Every parser change needs a test
  that runs on generated sample text. Do not loosen a pattern without one.
- Do not add a dependency unless the task asks for it.
- The app makes no network calls. Reference links (CWE, OWASP, WASC) are built
  from tables in `qualys_to_docx.py`.
- Run `pytest` before finishing. All tests must pass.

## Checking the web UI in a browser

1. Make a sample report and start the app (see Commands).
2. Open `/`, set the file input `#pdfFile` to the sample and click `#convertBtn`.
3. The result page shows the application name, four findings and a download
   link. An invalid upload returns to `/` with a flash message.

## Running the tests

From the repository root, run:

```
pytest
```

`pytest.ini` points pytest at `tests/`, so no other arguments are needed.
