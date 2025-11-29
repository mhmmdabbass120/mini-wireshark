@echo off
chcp 65001 >nul
cd /d "%~dp0"

echo ========================================
echo FORCE PUSHING ALL FILES TO GITHUB
echo ========================================
echo.

echo [1] Checking current status...
git status
echo.

echo [2] Adding ALL files...
git add -A
git status
echo.

echo [3] Creating/updating commit...
git commit -m "Complete Mini Wireshark project - Network packet analyzer with threat detection, logging, and analysis features" -a
echo.

echo [4] Showing what will be pushed...
git log --oneline -3
echo.

echo [5] Counting files to push...
git ls-files | find /c /v ""
echo files tracked in git
echo.

echo [6] FORCE PUSHING to GitHub (this will overwrite remote)...
echo Repository: https://github.com/mhmmdabbass120/mini-wireshark
echo.
git push -u origin main --force

if %ERRORLEVEL% EQU 0 (
    echo.
    echo ========================================
    echo SUCCESS! All files pushed!
    echo ========================================
    echo.
    echo Check your repository:
    echo https://github.com/mhmmdabbass120/mini-wireshark
    echo.
) else (
    echo.
    echo ========================================
    echo Push failed!
    echo ========================================
    echo.
    echo Make sure:
    echo 1. Repository exists at: https://github.com/mhmmdabbass120/mini-wireshark
    echo 2. You're authenticated (Personal Access Token)
    echo.
)

pause

