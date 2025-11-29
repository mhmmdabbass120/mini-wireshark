@echo off
cd /d "%~dp0"

echo Adding all files...
git add -A

echo Committing...
git commit -m "Complete Mini Wireshark project" -a

echo Force pushing to GitHub...
git push origin main --force

echo Done! Check: https://github.com/mhmmdabbass120/mini-wireshark

pause

