#!/usr/bin/env python3
"""Check repository status and force push everything."""
import subprocess
import os
import sys

os.chdir(os.path.dirname(os.path.abspath(__file__)))

print("="*60)
print("CHECKING AND FORCING PUSH TO GITHUB")
print("="*60)
print()

# Check status
print("[1] Checking git status...")
result = subprocess.run(["git", "status"], capture_output=True, text=True)
print(result.stdout)
print(result.stderr)
print()

# Add all files
print("[2] Adding all files...")
subprocess.run(["git", "add", "-A"])
result = subprocess.run(["git", "status", "--short"], capture_output=True, text=True)
if result.stdout.strip():
    print("Files to be added:")
    print(result.stdout)
else:
    print("All files already tracked")
print()

# Check commits
print("[3] Checking commits...")
result = subprocess.run(["git", "log", "--oneline", "-5"], capture_output=True, text=True)
if result.stdout.strip():
    print("Recent commits:")
    print(result.stdout)
else:
    print("No commits found! Creating initial commit...")
    subprocess.run(["git", "commit", "-m", "Initial commit: Complete Mini Wireshark project", "--allow-empty"])
print()

# Count files
print("[4] Counting tracked files...")
result = subprocess.run(["git", "ls-files"], capture_output=True, text=True)
file_count = len([f for f in result.stdout.split('\n') if f.strip()])
print(f"Total files tracked: {file_count}")
if file_count > 0:
    print("First few files:")
    for line in result.stdout.split('\n')[:10]:
        if line.strip():
            print(f"  {line}")
print()

# Force commit everything
print("[5] Ensuring everything is committed...")
subprocess.run(["git", "add", "-A"])
subprocess.run(["git", "commit", "-m", "Complete Mini Wireshark project - All features", "-a", "--allow-empty"])
print()

# Force push
print("[6] FORCE PUSHING to GitHub...")
print("Repository: https://github.com/mhmmdabbass120/mini-wireshark")
print()

result = subprocess.run(
    ["git", "push", "-u", "origin", "main", "--force"],
    text=True
)

if result.returncode == 0:
    print()
    print("="*60)
    print("SUCCESS! All files pushed to GitHub!")
    print("="*60)
    print()
    print("Repository URL:")
    print("https://github.com/mhmmdabbass120/mini-wireshark")
else:
    print()
    print("="*60)
    print("PUSH FAILED")
    print("="*60)
    print()
    if result.stderr:
        print("Error:")
        print(result.stderr)
    print()
    print("Make sure:")
    print("1. Repository exists on GitHub")
    print("2. You're authenticated")
    print("3. You have write access")

