@echo off
cd /d "%~dp0"
echo.
echo ========================================
echo ADDING, COMMITTING, AND PUSHING NOW!
echo ========================================
echo.

echo [1] Adding all files...
git add -A
echo.

echo [2] Committing...
git commit -m "Complete Mini Wireshark project"
echo.

echo [3] Setting branch to main...
git branch -M main
echo.

echo [4] PUSHING TO GITHUB NOW...
echo.
git push -u origin main

echo.
echo ========================================
echo DONE!
echo ========================================
pause

