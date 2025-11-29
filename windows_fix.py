#!/usr/bin/env python3
"""
Windows-specific fix for Mini Wireshark
Helps diagnose and fix Npcap installation issues on Windows
"""

import os
import sys
import platform
import subprocess
import webbrowser
from pathlib import Path

try:
    import colorama
    from colorama import Fore, Style
    colorama.init(autoreset=True)
except ImportError:
    # Fallback if colorama is not available
    class Fore:
        RED = YELLOW = GREEN = BLUE = CYAN = WHITE = ""
    class Style:
        RESET_ALL = ""

def check_admin():
    """Check if running as administrator."""
    try:
        import ctypes
        return ctypes.windll.shell32.IsUserAnAdmin() != 0
    except:
        return False

def check_npcap_installation():
    """Check if Npcap is properly installed."""
    print(f"{Fore.CYAN}🔍 Checking Npcap installation...")
    
    # Check for Npcap files
    npcap_paths = [
        Path("C:/Windows/System32/Npcap"),
        Path("C:/Windows/SysWOW64/Npcap"),
        Path("C:/Windows/System32/wpcap.dll"),
        Path("C:/Windows/SysWOW64/wpcap.dll")
    ]
    
    npcap_files_found = []
    for path in npcap_paths:
        if path.exists():
            npcap_files_found.append(str(path))
    
    if npcap_files_found:
        print(f"{Fore.GREEN}✅ Npcap files found:")
        for file in npcap_files_found:
            print(f"   {file}")
        return True
    else:
        print(f"{Fore.RED}❌ No Npcap files found!")
        return False

def check_scapy_npcap():
    """Check if Scapy can use Npcap."""
    print(f"\n{Fore.CYAN}🔍 Testing Scapy with Npcap...")
    
    try:
        import scapy
        print(f"{Fore.GREEN}✅ Scapy imported successfully")
        
        try:
            from scapy.all import get_if_list
            interfaces = get_if_list()
            print(f"{Fore.GREEN}✅ Found {len(interfaces)} network interfaces")
            
            # Try to import Windows-specific modules
            try:
                from scapy.arch.windows import get_windows_if_list
                win_interfaces = get_windows_if_list()
                print(f"{Fore.GREEN}✅ Windows interface access working - {len(win_interfaces)} interfaces")
                return True
            except Exception as e:
                print(f"{Fore.RED}❌ Windows interface access failed: {e}")
                return False
                
        except Exception as e:
            print(f"{Fore.RED}❌ Failed to list interfaces: {e}")
            return False
            
    except ImportError as e:
        print(f"{Fore.RED}❌ Failed to import Scapy: {e}")
        return False

def test_packet_capture():
    """Test basic packet capture functionality."""
    print(f"\n{Fore.CYAN}🔍 Testing packet capture...")
    
    try:
        from scapy.all import sniff
        
        print(f"{Fore.YELLOW}⏳ Testing 2-second packet capture...")
        
        def packet_handler(packet):
            pass  # Just capture, don't process
        
        # Try to capture for 2 seconds
        packets = sniff(timeout=2, prn=packet_handler, store=1)
        
        if packets:
            print(f"{Fore.GREEN}✅ Packet capture successful! Captured {len(packets)} packets")
            return True
        else:
            print(f"{Fore.YELLOW}⚠️  No packets captured (this might be normal on quiet networks)")
            return True
            
    except Exception as e:
        print(f"{Fore.RED}❌ Packet capture failed: {e}")
        return False

def show_npcap_download():
    """Show Npcap download instructions and optionally open browser."""
    print(f"\n{Fore.CYAN}{'='*60}")
    print(f"{Fore.CYAN}           NPCAP INSTALLATION GUIDE")
    print(f"{Fore.CYAN}{'='*60}")
    print(f"{Fore.YELLOW}Step-by-step instructions:")
    print(f"{Fore.GREEN}1. Download Npcap from: {Fore.BLUE}https://nmap.org/npcap/")
    print(f"{Fore.GREEN}2. Right-click the installer and 'Run as Administrator'")
    print(f"{Fore.GREEN}3. IMPORTANT: Check 'Install Npcap in WinPcap API-compatible mode'")
    print(f"{Fore.GREEN}4. Complete the installation")
    print(f"{Fore.GREEN}5. Restart your computer")
    print(f"{Fore.GREEN}6. Run this script again to verify")
    print(f"{Fore.CYAN}{'='*60}")
    
    response = input(f"\n{Fore.YELLOW}Open Npcap download page in browser? (y/n): ").lower()
    if response in ['y', 'yes']:
        try:
            webbrowser.open("https://nmap.org/npcap/")
            print(f"{Fore.GREEN}✅ Opened download page in browser")
        except Exception as e:
            print(f"{Fore.RED}❌ Failed to open browser: {e}")

def show_troubleshooting():
    """Show troubleshooting steps."""
    print(f"\n{Fore.CYAN}🔧 TROUBLESHOOTING STEPS:")
    print(f"{Fore.CYAN}{'='*40}")
    
    print(f"{Fore.YELLOW}If Npcap is installed but not working:")
    print(f"{Fore.GREEN}1. Restart your computer")
    print(f"{Fore.GREEN}2. Run Windows Update")
    print(f"{Fore.GREEN}3. Temporarily disable antivirus")
    print(f"{Fore.GREEN}4. Uninstall and reinstall Npcap")
    print(f"{Fore.GREEN}5. Make sure you're running as Administrator")
    
    print(f"\n{Fore.YELLOW}Alternative options:")
    print(f"{Fore.GREEN}• Use WSL (Windows Subsystem for Linux)")
    print(f"{Fore.GREEN}• Use a Linux virtual machine")
    print(f"{Fore.GREEN}• Run the demo mode: python run_example.py")

def run_demo():
    """Offer to run the demo mode."""
    print(f"\n{Fore.CYAN}💡 DEMO MODE AVAILABLE:")
    print(f"{Fore.GREEN}You can still explore Mini Wireshark features without packet capture!")
    
    response = input(f"\n{Fore.YELLOW}Run demo mode now? (y/n): ").lower()
    if response in ['y', 'yes']:
        try:
            print(f"\n{Fore.GREEN}🚀 Starting demo mode...")
            subprocess.run([sys.executable, "run_example.py"])
        except Exception as e:
            print(f"{Fore.RED}❌ Failed to run demo: {e}")

def main():
    """Main diagnostic and fix function."""
    print(f"{Fore.CYAN}🪟 Mini Wireshark - Windows Diagnostics & Fix")
    print(f"{Fore.CYAN}{'='*50}")
    
    # Check if we're on Windows
    if platform.system() != "Windows":
        print(f"{Fore.RED}❌ This script is designed for Windows only.")
        print(f"   Current platform: {platform.system()}")
        sys.exit(1)
    
    # Check admin privileges
    is_admin = check_admin()
    if is_admin:
        print(f"{Fore.GREEN}✅ Running as Administrator")
    else:
        print(f"{Fore.YELLOW}⚠️  Not running as Administrator")
        print(f"   Some diagnostic checks may be limited")
    
    print()
    
    # Step 1: Check Npcap installation
    npcap_installed = check_npcap_installation()
    
    # Step 2: Check Scapy functionality
    scapy_working = check_scapy_npcap()
    
    # Step 3: Test packet capture (only if admin)
    capture_working = False
    if is_admin and npcap_installed and scapy_working:
        capture_working = test_packet_capture()
    
    # Results and recommendations
    print(f"\n{Fore.CYAN}📋 DIAGNOSTIC RESULTS:")
    print(f"{Fore.CYAN}{'='*30}")
    print(f"Npcap Installed: {'✅' if npcap_installed else '❌'}")
    print(f"Scapy Working: {'✅' if scapy_working else '❌'}")
    print(f"Admin Privileges: {'✅' if is_admin else '❌'}")
    if is_admin:
        print(f"Packet Capture: {'✅' if capture_working else '❌'}")
    
    # Provide recommendations
    print(f"\n{Fore.CYAN}🎯 RECOMMENDATIONS:")
    print(f"{Fore.CYAN}{'='*20}")
    
    if not npcap_installed:
        print(f"{Fore.RED}❌ Npcap is not installed - this is required for packet capture")
        show_npcap_download()
    
    elif not scapy_working:
        print(f"{Fore.YELLOW}⚠️  Npcap is installed but Scapy cannot use it properly")
        show_troubleshooting()
    
    elif not is_admin:
        print(f"{Fore.YELLOW}⚠️  Administrator privileges required for packet capture")
        print(f"   Right-click PowerShell and 'Run as Administrator'")
    
    elif is_admin and not capture_working:
        print(f"{Fore.YELLOW}⚠️  Packet capture test failed")
        show_troubleshooting()
    
    else:
        print(f"{Fore.GREEN}✅ Everything looks good! You should be able to run Mini Wireshark")
        print(f"\n{Fore.CYAN}Try running: python mini_wireshark.py")
    
    # Always offer demo mode
    run_demo()
    
    print(f"\n{Fore.CYAN}For more help, see README.md or run: python setup.py")

if __name__ == "__main__":
    main()

