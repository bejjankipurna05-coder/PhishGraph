"""Central settings for PhishGraph. Change values here, not inside other files."""
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
SAMPLE_DIR = DATA_DIR / "sample"
RAW_DIR = DATA_DIR / "raw"
PROCESSED_DIR = DATA_DIR / "processed"
MODEL_DIR = BASE_DIR / "models"
DB_PATH = BASE_DIR / "phishgraph.db"

HOST = "127.0.0.1"   # local only: nothing is exposed to your network
PORT = 5000

# Risk label thresholds (0..1 score)
SUSPICIOUS_THRESHOLD = 0.40
MALICIOUS_THRESHOLD = 0.70

RANDOM_SEED = 42
