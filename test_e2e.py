#!/usr/bin/env python3
"""Run the local authorization regressions; uses an echo backend and no external account."""
import subprocess
import sys
from pathlib import Path
root = Path(__file__).resolve().parent
raise SystemExit(subprocess.call([sys.executable, '-m', 'unittest', 'discover', '-s', str(root / 'tests'), '-p', 'test_authorization.py', '-v'], cwd=root))
