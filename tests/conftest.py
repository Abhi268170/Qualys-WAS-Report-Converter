import pytest

from tests.make_sample_pdf import write_sample_pdf


@pytest.fixture(scope="session")
def sample_pdf(tmp_path_factory):
    """Path to a freshly generated synthetic Qualys WAS report."""
    return write_sample_pdf(tmp_path_factory.mktemp("sample") / "sample_qualys_was.pdf")
