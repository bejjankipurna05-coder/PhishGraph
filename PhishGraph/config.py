
"""Central settings for PhishGraph."""
import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent

DATA_DIR = BASE_DIR / "data"
SAMPLE_DIR = DATA_DIR / "sample"
RAW_DIR = DATA_DIR / "raw"
PROCESSED_DIR = DATA_DIR / "processed"
MODEL_DIR = BASE_DIR / "models"
DB_PATH = BASE_DIR / "phishgraph.db"

# Deployment settings
HOST = "0.0.0.0"
PORT = int(os.environ.get("PORT", 5000))
