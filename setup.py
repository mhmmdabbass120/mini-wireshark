#!/usr/bin/env python3
"""
Setup and installation script for Mini Wireshark
Helps with dependency installation and platform-specific setup
"""

import sys
import subprocess
import platform
import os
from pathlib import Path

def check_python_version():
    """Check if Python version is compatible."""
    if sys.version_info < (3, 7):
        print("❌ Error: Python 3.7 or higher is required.")
        print(f"   Current version: {sys.version}")
        return False
    print(f"✅ Python version: {sys.version}")
    return True

def check_admin_privileges():
    """Check if running with admin privileges."""
    try:
        if platform.system() == "Windows":
            import ctypes
            is_admin = ctypes.windll.shell32.IsUserAnAdmin() != 0
        else:
            is_admin = os.geteuid() == 0
        
        if is_admin:
            print("✅ Running with administrator privileges")
        else:
            print("⚠️  Not running with administrator privileges")
            print("   Note: Admin privileges are required for packet capture")
        
        return is_admin
    except Exception:
        print("⚠️  Could not determine privilege level")
        return False

def install_requirements():
    """Install Python requirements."""
    print("📦 Installing Python dependencies...")
    
    requirements_file = Path("requirements.txt")
    if not requirements_file.exists():
        print("❌ requirements.txt not found!")
        return False
    
    try:
        subprocess.check_call([
            sys.executable, "-m", "pip", "install", "-r", "requirements.txt"
        ])
        print("✅ Python dependencies installed successfully")
        return True
    except subprocess.CalledProcessError as e:
        print(f"❌ Failed to install dependencies: {e}")
        return False

def check_platform_requirements():
    """Check platform-specific requirements."""
    system = platform.system()
    print(f"🖥️  Detected platform: {system}")
    
    if system == "Windows":
        print("📋 Windows Requirements:")
        print("   - Npcap must be installed (download from https://nmap.org/npcap/)")
        print("   - Install with 'WinPcap API-compatible mode' enabled")
        print("   - Restart computer after Npcap installation")
        print("   - Run scripts as Administrator")
        
        # Try to check if Npcap is installed
        npcap_paths = [
            Path("C:/Windows/System32/Npcap"),
            Path("C:/Windows/SysWOW64/Npcap")
        ]
        
        npcap_found = any(path.exists() for path in npcap_paths)
        
        if npcap_found:
            print("✅ Npcap appears to be installed")
            
            # Additional check for proper configuration
            try:
                from scapy.arch.windows import get_windows_if_list
                interfaces = get_windows_if_list()
                if interfaces:
                    print(f"✅ Npcap is working - found {len(interfaces)} Windows interfaces")
                else:
                    print("⚠️  Npcap installed but no interfaces accessible")
            except Exception as e:
                print(f"⚠️  Npcap installed but may not be properly configured: {e}")
                print("   Try restarting your computer or reinstalling Npcap")
        else:
            print("❌ Npcap not detected!")
            print("   REQUIRED: Download and install from https://nmap.org/npcap/")
            print("   Make sure to check 'WinPcap API-compatible mode' during installation")
    
    elif system == "Linux":
        print("📋 Linux Requirements:")
        print("   - libpcap-dev package required")
        print("   - Run with sudo for packet capture")
        
        # Check for libpcap
        try:
            result = subprocess.run(["pkg-config", "--exists", "libpcap"], 
                                  capture_output=True)
            if result.returncode == 0:
                print("✅ libpcap appears to be installed")
            else:
                print("⚠️  libpcap not detected")
                print("   Ubuntu/Debian: sudo apt-get install libpcap-dev")
                print("   CentOS/RHEL: sudo yum install libpcap-devel")
        except FileNotFoundError:
            print("⚠️  pkg-config not found, cannot verify libpcap")
    
    elif system == "Darwin":  # macOS
        print("📋 macOS Requirements:")
        print("   - Xcode command line tools")
        print("   - libpcap (usually pre-installed)")
        print("   - Run with sudo for packet capture")
        
        # Check for Xcode tools
        try:
            result = subprocess.run(["xcode-select", "-p"], 
                                  capture_output=True)
            if result.returncode == 0:
                print("✅ Xcode command line tools detected")
            else:
                print("⚠️  Install Xcode command line tools: xcode-select --install")
        except FileNotFoundError:
            print("⚠️  xcode-select not found")
    
    else:
        print(f"⚠️  Unsupported platform: {system}")
        print("   This tool is designed for Windows, Linux, and macOS")

def test_scapy():
    """Test if Scapy can be imported and basic functionality works."""
    print("🧪 Testing Scapy functionality...")
    
    try:
        from scapy.all import get_if_list
        interfaces = get_if_list()
        print(f"✅ Scapy working - found {len(interfaces)} network interfaces")
        return True
    except ImportError:
        print("❌ Scapy not available - install with: pip install scapy")
        return False
    except Exception as e:
        print(f"⚠️  Scapy import successful but functionality test failed: {e}")
        return False

def create_logs_directory():
    """Create logs directory if it doesn't exist."""
    logs_dir = Path("logs")
    logs_dir.mkdir(exist_ok=True)
    print(f"✅ Logs directory created: {logs_dir.absolute()}")

def show_usage_examples():
    """Show example usage commands."""
    print("\n🚀 Usage Examples:")
    print("=" * 40)
    
    system = platform.system()
    
    if system == "Windows":
        print("# List network interfaces")
        print("python mini_wireshark.py --list-interfaces")
        print()
        print("# Basic packet capture (run as Administrator)")
        print("python mini_wireshark.py")
        print()
        print("# Capture on specific interface with CSV output")
        print('python mini_wireshark.py -i "Wi-Fi" -f csv')
    else:
        print("# List network interfaces")
        print("python mini_wireshark.py --list-interfaces")
        print()
        print("# Basic packet capture (requires sudo)")
        print("sudo python mini_wireshark.py")
        print()
        print("# Capture on specific interface with JSON output")
        print("sudo python mini_wireshark.py -i eth0 -f json")
    
    print()
    print("# Run demo without packet capture")
    print("python run_example.py")

def main():
    """Main setup function."""
    print("🌐 Mini Wireshark - Setup and Installation")
    print("=" * 50)
    
    success = True
    
    # Check Python version
    if not check_python_version():
        success = False
    
    # Check admin privileges
    check_admin_privileges()
    
    # Check platform requirements
    check_platform_requirements()
    print()
    
    # Install Python requirements
    if not install_requirements():
        success = False
    print()
    
    # Test Scapy
    if not test_scapy():
        success = False
    print()
    
    # Create necessary directories
    create_logs_directory()
    print()
    
    # Show results
    if success:
        print("✅ Setup completed successfully!")
        print("🎉 Mini Wireshark is ready to use!")
    else:
        print("⚠️  Setup completed with some issues.")
        print("   Please address the warnings above before running.")
    
    print()
    show_usage_examples()
    
    print("\n📚 For detailed instructions, see README.md")
    print("🐛 For troubleshooting, check the README.md file")

if __name__ == "__main__":
    main()
