#!/bin/bash
echo "=== Building Advance XSS Finder (Linux/Mac) ==="
pip install -r requirements.txt
pip install pyinstaller
pyinstaller --onefile --windowed --icon=logo.ico advance_xss_finder_pro.py
echo "Build complete! Check the dist folder."