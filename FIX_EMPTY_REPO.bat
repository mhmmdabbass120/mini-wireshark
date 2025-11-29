@echo off
chcp 65001 >nul
cd /d "%~dp0"

echo.
echo ========================================
echo FIXING EMPTY REPOSITORY - FORCE PUSH
echo ========================================
echo.

echo Step 1: Adding ALL files including new ones...
git add -A
echo.

echo Step 2: Showing files that will be committed...
git status --short
echo.

echo Step 3: Committing everything (creating commit if needed)...
git commit -m "Complete Mini Wireshark: Network packet analyzer with protocol parsing, threat detection, logging, and analysis" -a
if %ERRORLEVEL% EQU 0 (
    echo Commit successful!
) else (
    echo Creating initial commit...
    git commit -m "Initial commit: Complete Mini Wireshark project" --allow-empty
)
echo.

echo Step 4: Showing commits...
git log --oneline -3
echo.

echo Step 5: Listing all tracked files...
git ls-files
echo.

echo Step 6: FORCE PUSHING everything to GitHub...
echo This will overwrite the empty repository on GitHub.
echo.
git push -u origin main --force --verbose

echo.
echo ========================================
if %ERRORLEVEL% EQU 0 (
    echo SUCCESS! Repository should now have all files!
    echo Check: https://github.com/mhmmdabbass120/mini-wireshark
) else (
    echo Push failed. Make sure:
    echo 1. Repository exists on GitHub
    echo 2. You're authenticated
)
echo ========================================
echo.

pause

