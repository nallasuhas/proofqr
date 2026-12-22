"""Keeps tests away from any real saved data. Runs before the programs are imported."""
import os
import tempfile

os.environ["PROOFQR_DATA"] = tempfile.mkdtemp()
os.environ.pop("PROOFQR_PASSWORD", None)
