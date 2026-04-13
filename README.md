# Qualys WAS Report Converter

Converts Qualys WAS (Web Application Scanning) PDF vulnerability reports into structured, professionally styled DOCX documents.

## Features

- Parses Qualys WAS PDF reports and extracts all vulnerability data
- Generates clean DOCX reports with consistent formatting (Lato font, styled tables, monospace code blocks)
- Sorts findings: Confirmed vulnerabilities first (by descending severity), then Potential
- Excludes low-value "Information Gathered" entries
- Hyperlinks on CWE, OWASP, and WASC references
- Drag-and-drop web UI with conversion summary and findings preview
- Optional custom DOCX template upload for style inheritance
- Dockerized for easy deployment

## Quick Start

### Docker Compose (recommended)

```bash
docker compose up -d
```

Open [http://localhost:5000](http://localhost:5000) and upload a Qualys WAS PDF.

### Docker

```bash
docker build -t qualys-converter .
docker run -p 5000:5000 qualys-converter
```

### Local

```bash
pip install -r requirements.txt
python app.py
```

### CLI (no UI)

```bash
python qualys_to_docx.py input.pdf output.docx
```

## Output Structure

Each vulnerability entry in the generated DOCX includes:

1. **Title** (numbered heading)
2. **URL** (affected endpoint)
3. **Metadata table** (Group, CWE, OWASP, WASC, CVSS scores, Severity, Detection Date)
4. **Details** (Threat, Impact, Solution)
5. **Detection Information** (Parameter, Authentication, Access Path)
6. **Payloads** (HTTP Request/Response in styled code blocks)

## Project Structure

```
.
├── app.py                  # Flask web application
├── qualys_to_docx.py       # Core PDF parser & DOCX generator
├── templates/
│   ├── index.html          # Upload page (drag-and-drop)
│   └── result.html         # Results page (stats + download)
├── static/
│   └── style.css           # Web UI styles
├── Dockerfile
├── docker-compose.yml
├── requirements.txt
└── .dockerignore
```

## Requirements

- Python 3.8+
- pdfplumber
- python-docx
- Flask
- gunicorn (production)
