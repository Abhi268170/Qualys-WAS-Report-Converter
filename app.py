#!/usr/bin/env python3
"""
Flask web application for Qualys WAS PDF to DOCX converter.
"""

import os
import uuid
import time
from flask import (
    Flask, render_template, request, redirect, url_for,
    send_file, flash, jsonify
)
from werkzeug.exceptions import RequestEntityTooLarge
from werkzeug.utils import secure_filename

from qualys_to_docx import parse_qualys_pdf, generate_docx

app = Flask(__name__)
app.secret_key = os.environ.get('SECRET_KEY', 'qualys-converter-dev-key')

UPLOAD_FOLDER = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'uploads')
OUTPUT_FOLDER = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'outputs')
TEMPLATE_FOLDER_PATH = os.path.dirname(os.path.abspath(__file__))
ALLOWED_EXTENSIONS = {'pdf'}
MAX_CONTENT_LENGTH = 50 * 1024 * 1024  # 50 MB

app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER
app.config['MAX_CONTENT_LENGTH'] = MAX_CONTENT_LENGTH

os.makedirs(UPLOAD_FOLDER, exist_ok=True)
os.makedirs(OUTPUT_FOLDER, exist_ok=True)


def allowed_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS


def find_template():
    """Find the DOCX template file."""
    candidates = [
        os.path.join(TEMPLATE_FOLDER_PATH, 'Saferpay_Vulnerability_Report - Copy.docx'),
        os.path.join(TEMPLATE_FOLDER_PATH, 'template.docx'),
    ]
    for path in candidates:
        if os.path.exists(path):
            return path
    return None


def cleanup_old_files(folder, max_age_seconds=3600):
    """Remove files older than max_age_seconds."""
    now = time.time()
    for filename in os.listdir(folder):
        filepath = os.path.join(folder, filename)
        if os.path.isfile(filepath) and now - os.path.getmtime(filepath) > max_age_seconds:
            os.remove(filepath)


def format_size(num_bytes):
    """Format a byte count for display, e.g. 52428800 -> '50 MB'."""
    for unit in ('bytes', 'KB', 'MB', 'GB'):
        if num_bytes < 1024 or unit == 'GB':
            break
        num_bytes /= 1024
    return f'{num_bytes:g} {unit}'


@app.errorhandler(RequestEntityTooLarge)
def handle_too_large(e):
    """Send an oversized upload back to the form instead of a bare 413 page."""
    limit = app.config.get('MAX_CONTENT_LENGTH')
    if limit:
        flash(f'The upload is too large. The maximum size is {format_size(limit)}.', 'error')
    else:
        flash('The upload is too large.', 'error')
    return redirect(url_for('index'))


@app.route('/')
def index():
    template_found = find_template() is not None
    return render_template('index.html', template_found=template_found)


@app.route('/convert', methods=['POST'])
def convert():
    cleanup_old_files(UPLOAD_FOLDER)
    cleanup_old_files(OUTPUT_FOLDER)

    if 'pdf_file' not in request.files:
        flash('No file selected.', 'error')
        return redirect(url_for('index'))

    file = request.files['pdf_file']
    if file.filename == '':
        flash('No file selected.', 'error')
        return redirect(url_for('index'))

    if not allowed_file(file.filename):
        flash('Only PDF files are accepted.', 'error')
        return redirect(url_for('index'))

    # Save uploaded file
    job_id = str(uuid.uuid4())[:8]
    original_name = secure_filename(file.filename)
    pdf_path = os.path.join(UPLOAD_FOLDER, f'{job_id}_{original_name}')
    file.save(pdf_path)

    # Check for custom template upload
    template_path = find_template()
    if 'template_file' in request.files:
        tmpl_file = request.files['template_file']
        if tmpl_file.filename and tmpl_file.filename.endswith('.docx'):
            tmpl_path = os.path.join(UPLOAD_FOLDER, f'{job_id}_template.docx')
            tmpl_file.save(tmpl_path)
            template_path = tmpl_path

    # Parse and convert
    try:
        report_data = parse_qualys_pdf(pdf_path)
    except Exception as e:
        flash(f'Failed to parse PDF: {str(e)}', 'error')
        return redirect(url_for('index'))

    n_vulns = len(report_data['vulnerabilities'])
    if n_vulns == 0:
        flash('No vulnerability entries found in the PDF. Ensure it is a Qualys WAS report.', 'error')
        return redirect(url_for('index'))

    # Generate output filename
    base_name = os.path.splitext(original_name)[0]
    output_name = f'{base_name}_Report.docx'
    output_path = os.path.join(OUTPUT_FOLDER, f'{job_id}_{output_name}')

    try:
        generate_docx(report_data, template_path, output_path)
    except Exception as e:
        flash(f'Failed to generate DOCX: {str(e)}', 'error')
        return redirect(url_for('index'))

    # Build summary
    vulns = report_data['vulnerabilities']
    header = report_data['header']
    confirmed = sum(1 for v in vulns if 'Confirmed' in v.get('severity', ''))
    potential = sum(1 for v in vulns if 'Potential' in v.get('severity', ''))
    info_gathered = sum(1 for v in vulns if 'Information Gathered' in v.get('severity', ''))

    return render_template('result.html',
                           job_id=job_id,
                           output_name=output_name,
                           app_name=header.get('application', 'Unknown'),
                           scan_date=header.get('scan_date', 'Unknown'),
                           total=n_vulns,
                           confirmed=confirmed,
                           potential=potential,
                           info_gathered=info_gathered,
                           vulns=vulns)


@app.route('/download/<job_id>/<filename>')
def download(job_id, filename):
    safe_filename = secure_filename(filename)
    filepath = os.path.join(OUTPUT_FOLDER, f'{job_id}_{safe_filename}')
    if not os.path.exists(filepath):
        flash('File not found or expired.', 'error')
        return redirect(url_for('index'))
    return send_file(filepath, as_attachment=True, download_name=safe_filename)


if __name__ == '__main__':
    port = int(os.environ.get('PORT', 5000))
    debug = os.environ.get('FLASK_DEBUG', 'false').lower() == 'true'
    app.run(host='0.0.0.0', port=port, debug=debug)
