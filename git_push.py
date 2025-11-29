#!/usr/bin/env python3
"""
Simple script to add, commit, and push to GitHub
"""
import subprocess
import sys
import os

def run_command(cmd, description):
    """Run a command and show output."""
    print(f"\n{'='*50}")
    print(f"{description}")
    print(f"{'='*50}")
    print(f"Running: {cmd}")
    print()
    
    try:
        result = subprocess.run(
            cmd,
            shell=True,
            capture_output=True,
            text=True,
            encoding='utf-8',
            errors='replace'
        )
        
        if result.stdout:
            print(result.stdout)
        if result.stderr:
            print(result.stderr, file=sys.stderr)
        
        return result.returncode == 0
    except Exception as e:
        print(f"Error: {e}")
        return False

def main():
    """Main function to push to GitHub."""
    print("🚀 Mini Wireshark - GitHub Push")
    print("="*50)
    
    # Change to script directory
    os.chdir(os.path.dirname(os.path.abspath(__file__)))
    print(f"Working directory: {os.getcwd()}")
    
    # Step 1: Add all files
    if not run_command("git add -A", "[1/4] Adding all files..."):
        print("⚠️  Warning: git add had issues")
    
    # Step 2: Commit
    if not run_command(
        'git commit -m "Complete Mini Wireshark project - Network packet analyzer with threat detection"',
        "[2/4] Committing changes..."
    ):
        print("ℹ️  Info: Nothing new to commit or commit failed")
    
    # Step 3: Set branch to main
    if not run_command("git branch -M main", "[3/4] Setting branch to main..."):
        print("⚠️  Warning: Could not set branch")
    
    # Step 4: Push
    print(f"\n{'='*50}")
    print("[4/4] Pushing to GitHub...")
    print(f"{'='*50}")
    print("Repository: https://github.com/mhmmdabbass120/mini-wireshark.git")
    print("\n⚠️  If prompted:")
    print("   Username: mhmmdabbass120")
    print("   Password: Use Personal Access Token (not GitHub password)")
    print("   Get token: https://github.com/settings/tokens")
    print()
    
    result = subprocess.run(
        "git push -u origin main",
        shell=True,
        text=True,
        encoding='utf-8',
        errors='replace'
    )
    
    if result.returncode == 0:
        print("\n" + "="*50)
        print("✅✅✅ SUCCESS! Pushed to GitHub! ✅✅✅")
        print("="*50)
        print("\nYour code is now at:")
        print("https://github.com/mhmmdabbass120/mini-wireshark")
    else:
        print("\n" + "="*50)
        print("❌ Push failed")
        print("="*50)
        print("\nCommon issues:")
        print("1. Repository doesn't exist - Create at: https://github.com/new")
        print("2. Authentication needed - Use Personal Access Token")
        print("3. Network issues - Check internet connection")
        print("\nTry again after fixing the issue.")

if __name__ == "__main__":
    main()

