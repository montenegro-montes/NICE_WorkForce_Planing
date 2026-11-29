from pathlib import Path
import sys

WEB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(WEB))
