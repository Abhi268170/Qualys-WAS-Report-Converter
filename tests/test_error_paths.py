"""Error paths of the web routes, run with the Flask test client.

Every error redirects to the upload page with a flash message, which the page
renders. Upload and output folders point at tmp_path, so nothing is written to
the real uploads/ or outputs/ folders.
"""
import io
import os

import pytest

import app as webapp


@pytest.fixture
def client(tmp_path, monkeypatch):
    upload_dir = tmp_path / "uploads"
    output_dir = tmp_path / "outputs"
    upload_dir.mkdir()
    output_dir.mkdir()
    monkeypatch.setattr(webapp, "UPLOAD_FOLDER", str(upload_dir))
    monkeypatch.setattr(webapp, "OUTPUT_FOLDER", str(output_dir))
    return webapp.app.test_client()


def assert_redirected_to_upload_page(response, message):
    """The request was redirected to '/', and the upload page shows the flash."""
    assert len(response.history) == 1
    assert response.history[0].status_code == 302
    assert response.request.path == "/"
    assert response.status_code == 200
    assert message in response.get_data(as_text=True)


def test_convert_without_file_redirects_with_flash(client):
    response = client.post(
        "/convert", data={}, content_type="multipart/form-data", follow_redirects=True
    )

    assert_redirected_to_upload_page(response, "No file selected.")


def test_convert_with_empty_filename_redirects_with_flash(client):
    response = client.post(
        "/convert",
        data={"pdf_file": (io.BytesIO(b""), "")},
        content_type="multipart/form-data",
        follow_redirects=True,
    )

    assert_redirected_to_upload_page(response, "No file selected.")


def test_convert_with_non_pdf_redirects_with_flash(client):
    response = client.post(
        "/convert",
        data={"pdf_file": (io.BytesIO(b"not a pdf"), "notes.txt")},
        content_type="multipart/form-data",
        follow_redirects=True,
    )

    assert_redirected_to_upload_page(response, "Only PDF files are accepted.")
    # Rejected before saving: the upload folder stays empty.
    assert os.listdir(webapp.UPLOAD_FOLDER) == []


def test_convert_with_report_without_findings_redirects_with_flash(client, no_findings_pdf):
    response = client.post(
        "/convert",
        data={"pdf_file": (io.BytesIO(no_findings_pdf.read_bytes()), "empty.pdf")},
        content_type="multipart/form-data",
        follow_redirects=True,
    )

    assert_redirected_to_upload_page(
        response, "No vulnerability entries found in the PDF."
    )
    # The PDF was saved for parsing, but no DOCX was generated.
    assert os.listdir(webapp.OUTPUT_FOLDER) == []


def test_download_missing_file_redirects_with_flash(client):
    response = client.get(
        "/download/deadbeef/missing_Report.docx", follow_redirects=True
    )

    assert_redirected_to_upload_page(response, "File not found or expired.")
