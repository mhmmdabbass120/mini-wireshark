@echo off
chcp 65001 >nul
cd /d "%~dp0"

echo ========================================
echo Pushing to GitHub...
echo ========================================
echo.

echo [1/4] Checking git status...
git status
echo.

echo [2/4] Adding all files...
git add -A
echo ✓ Files added
echo.

echo [3/4] Committing changes...
git commit -m "Complete Mini Wireshark project - Network packet analyzer with threat detection"
if %ERRORLEVEL% EQU 0 (
    echo ✓ Changes committed
) else (
    echo ℹ Nothing new to commit
)
echo.

echo [4/4] Setting branch to main...
git branch -M main
echo ✓ Branch set to main
echo.

echo [5/5] Pushing to GitHub...
echo Repository: https://github.com/mhmmdabbass120/mini-wireshark.git
echo.
git push -u origin main

if %ERRORLEVEL% EQU 0 (
    echo.
    echo ========================================
    echo ✓✓✓ SUCCESS! Pushed to GitHub! ✓✓✓
    echo ========================================
    echo.
    echo Your code is now at:
    echo https://github.com/mhmmdabbass120/mini-wireshark
    echo.
) else (
    echo.
    echo ========================================
    echo ⚠ Push failed - Common reasons:
    echo ========================================
    echo.
    echo 1. Repository doesn't exist yet
    echo    → Create it at: https://github.com/new
    echo    → Name: mini-wireshark
    echo    → Don't initialize with README
    echo.
    echo 2. Need authentication
    echo    → Use Personal Access Token as password
    echo    → Get token: https://github.com/settings/tokens
    echo.
    echo 3. Run this script again after fixing
    echo.
)

pause

