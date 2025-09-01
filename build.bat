@echo off
echo === Building Advance XSS Finder (Windows) ===
pip install -r requirements.txt
pip install pyinstaller
pyinstaller --onefile --windowed --icon=logo.ico advance_xss_finder_pro.py
echo.
echo Build complete! Check the "dist" folder.
pause