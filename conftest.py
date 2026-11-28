"""
Ensures `import app...` works from tests regardless of how pytest's
rootdir/import-mode discovery resolves on a given machine (this bit
Windows specifically: with no tests/__init__.py, pytest's default
"prepend" import mode only puts tests/ on sys.path, not the project
root next to it).
"""
import os
import sys

sys.path.insert(0, os.path.dirname(__file__))
