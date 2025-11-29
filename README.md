# Mini Wireshark - Network Packet Analyzer

A lightweight network monitoring and analysis tool built with Python and Scapy. This educational project demonstrates network packet capture, protocol analysis, and security threat detection.

[![GitHub](https://img.shields.io/badge/GitHub-mhmmdabbass120-blue)](https://github.com/mhmmdabbass120)
[![Python](https://img.shields.io/badge/Python-3.7+-blue)](https://www.python.org/)
[![License](https://img.shields.io/badge/License-Educational-green)](LICENSE)

## 🚀 Features

### Core Functionality
- **Live Packet Capture**: Real-time network packet interception on any network interface
- **Multi-Protocol Support**: Analysis of IP, TCP, UDP, DNS, HTTP, ARP, and ICMP protocols
- **Cross-Platform**: Works on Windows (with Npcap), Linux, and macOS

### Protocol Analysis
- **IP Layer**: Source/destination IPs, TTL, fragmentation flags
- **TCP Analysis**: Flags, sequence numbers, connection tracking
- **UDP Analysis**: Port information and payload inspection
- **DNS Monitoring**: Query/response analysis, domain resolution tracking
- **HTTP Detection**: Method extraction, URL reconstruction, status codes
- **ARP Tracking**: MAC address resolution and conflict detection

### Security Features
- **ARP Spoofing Detection**: Identifies MAC address conflicts and potential attacks
- **SYN Flood Detection**: Monitors for excessive SYN packets without responses
- **Port Scanning Detection**: Identifies rapid port access patterns
- **DNS Anomaly Detection**: Flags suspicious domains and query patterns
- **Behavior Analysis**: Detects unusual timing and size patterns

### Logging & Analysis
- **Multiple Output Formats**: JSON and CSV logging support
- **Real-time Alerts**: Color-coded terminal alerts for security events
- **Session Tracking**: TCP connection state monitoring
- **Flow Analysis**: Bandwidth usage and traffic pattern analysis
- **Summary Reports**: Automated analysis summaries

## 📋 Requirements

### System Requirements
- Python 3.7 or higher
- Administrator/root privileges (required for packet capture)

### Windows Requirements
- **Npcap**: Download and install from [npcap.com](https://nmap.org/npcap/)
  - Make sure to install in "WinPcap API-compatible mode"
  - Enable "Install Npcap in WinPcap API-compatible mode" during installation

### Linux Requirements
- **libpcap-dev**: `sudo apt-get install libpcap-dev` (Ubuntu/Debian)
- **libpcap-devel**: `sudo yum install libpcap-devel` (CentOS/RHEL)

## 🛠️ Installation

### 1. Clone or Download
```bash
# If using git
git clone <repository-url>
cd mini-wireshark

# Or download and extract the project files
```

### 2. Install Python Dependencies
```bash
# Install required packages
pip install -r requirements.txt

# Or install manually
pip install scapy colorama pandas python-dateutil
```

### 3. Platform-Specific Setup

#### Windows Setup
1. Download and install [Npcap](https://nmap.org/npcap/)
2. During installation, check "Install Npcap in WinPcap API-compatible mode"
3. Restart your computer after installation
4. Run PowerShell or Command Prompt as Administrator

#### Linux Setup
```bash
# Ubuntu/Debian
sudo apt-get update
sudo apt-get install python3-pip libpcap-dev

# CentOS/RHEL/Fedora
sudo yum install python3-pip libpcap-devel
# or on newer versions:
sudo dnf install python3-pip libpcap-devel
```

#### macOS Setup
```bash
# Using Homebrew
brew install libpcap

# Ensure Xcode command line tools are installed
xcode-select --install
```

## 🚀 Usage

### Basic Usage
```bash
# Run with auto-detected network interface
python mini_wireshark.py

# Specify a network interface
python mini_wireshark.py -i eth0

# Custom output file and format
python mini_wireshark.py -o my_capture -f csv

# List available network interfaces
python mini_wireshark.py --list-interfaces
```

### Command Line Options
```
Options:
  -h, --help            Show help message and exit
  -i INTERFACE          Network interface to capture on (auto-detect if not specified)
  -o OUTPUT             Output file base name (default: network_capture)
  -f {json,csv}         Output format (default: json)
  --list-interfaces     List available network interfaces and exit
```

### Example Commands
```bash
# Monitor WiFi interface with JSON logging
python mini_wireshark.py -i wlan0 -f json

# Monitor Ethernet interface with CSV logging
python mini_wireshark.py -i eth0 -f csv -o ethernet_analysis

# Windows WiFi monitoring
python mini_wireshark.py -i "Wi-Fi" -o wifi_capture

# Monitor all traffic with detailed logging
python mini_wireshark.py -o full_analysis -f json

# Windows troubleshooting and diagnostics
python windows_fix.py

# Demo mode (works without admin privileges)
python run_example.py
```

## 📊 Output Files

The tool creates several output files in the `logs/` directory:

### Packet Logs
- **JSON Format**: `logs/network_capture_packets_YYYYMMDD_HHMMSS.json`
- **CSV Format**: `logs/network_capture_packets_YYYYMMDD_HHMMSS.csv`

### Alert Logs
- **JSON Format**: `logs/network_capture_alerts_YYYYMMDD_HHMMSS.json`
- **CSV Format**: `logs/network_capture_alerts_YYYYMMDD_HHMMSS.csv`

### Summary Reports
- **Analysis Summary**: `logs/network_capture_summary_YYYYMMDD_HHMMSS.json`

## 🔍 Understanding the Output

### Real-time Display
The tool displays different types of information in color-coded format:

- **🟢 Green**: HTTP traffic and general information
- **🔵 Blue**: DNS queries and responses
- **🟡 Yellow**: TCP connections and flags
- **🟣 Magenta**: UDP traffic
- **🟦 Cyan**: ARP traffic and general statistics
- **🔴 Red**: Security alerts and errors

### Alert Types
1. **ARP Spoofing**: Multiple MAC addresses claiming the same IP
2. **SYN Flood**: Excessive SYN packets without corresponding ACKs
3. **Port Scanning**: Rapid access to multiple ports on a target
4. **DNS Anomalies**: Suspicious domain queries or patterns
5. **Connection Anomalies**: Unusual TCP connection patterns

### Log Analysis
Use the generated CSV files with tools like:
- **Excel/LibreOffice**: For basic analysis and visualization
- **Python/Pandas**: For advanced data analysis
- **Wireshark**: Import CSV data for detailed protocol analysis

## 🛡️ Security Considerations

### Ethical Use
- Only monitor networks you own or have explicit permission to analyze
- Respect privacy laws and regulations in your jurisdiction
- Use for educational and legitimate security testing purposes only

### Permissions
- **Linux/macOS**: Requires root privileges (`sudo python mini_wireshark.py`)
- **Windows**: Must run as Administrator
- Some corporate networks may block or detect packet capture tools

### Data Sensitivity
- Captured data may contain sensitive information
- Secure your log files appropriately
- Consider encryption for stored packet data
- Implement proper access controls

## 🔧 Troubleshooting

### Common Issues

#### "Permission denied" Error
```bash
# Linux/macOS: Run with sudo
sudo python mini_wireshark.py

# Windows: Run PowerShell/CMD as Administrator
```

#### "No module named 'scapy'" Error
```bash
# Install missing dependencies
pip install -r requirements.txt
```

#### "Unable to open interface" Error
```bash
# List available interfaces
python mini_wireshark.py --list-interfaces

# Use the correct interface name
python mini_wireshark.py -i "correct_interface_name"
```

#### Windows Npcap Issues
```bash
# Run the Windows diagnostic and fix script
python windows_fix.py
```

**Manual troubleshooting:**
1. Ensure Npcap is installed with WinPcap compatibility
2. Restart your computer after installation
3. Run as Administrator
4. Check Windows Defender/Antivirus isn't blocking the tool
5. Try uninstalling and reinstalling Npcap
6. Ensure "Install Npcap in WinPcap API-compatible mode" was checked

#### No Packets Captured
1. Verify you're on the correct network interface
2. Check if the network interface is active
3. Some switched networks may not see all traffic
4. Try a different interface or enable promiscuous mode

### Performance Issues
- Large amounts of traffic may slow down the analysis
- Consider filtering specific protocols if performance is poor
- Close other network-intensive applications
- Use SSD storage for better log file performance

## 📚 Educational Resources

### Learning About Network Protocols
- [TCP/IP Protocol Suite](https://en.wikipedia.org/wiki/Internet_protocol_suite)
- [Wireshark User Guide](https://www.wireshark.org/docs/)
- [Network Security Fundamentals](https://www.sans.org/white-papers/)

### Understanding Network Security
- [Common Network Attacks](https://owasp.org/www-community/attacks/)
- [Network Forensics](https://www.sans.org/white-papers/network-forensics/)
- [Packet Analysis Techniques](https://packetlife.net/)

## 🔄 Future Enhancements

### Planned Features
- [ ] Web-based dashboard for real-time monitoring
- [ ] Machine learning-based anomaly detection
- [ ] GeoIP location mapping for IP addresses
- [ ] Integration with threat intelligence feeds
- [ ] Packet replay capabilities
- [ ] Custom filter and rule engine
- [ ] Network topology discovery
- [ ] Automated report generation

### Contributing
This is an educational project. Contributions and improvements are welcome:
1. Code optimizations and bug fixes
2. Additional protocol support
3. Enhanced threat detection algorithms
4. Better visualization and reporting
5. Platform-specific improvements

## ⚖️ Legal Disclaimer

This tool is provided for educational and legitimate security testing purposes only. Users are responsible for ensuring compliance with all applicable laws and regulations. The authors assume no liability for misuse of this software.

**Important**: 
- Only use on networks you own or have explicit permission to monitor
- Respect privacy laws and corporate policies
- Network monitoring may be regulated in your jurisdiction
- Always obtain proper authorization before deployment

## 📄 License

This project is provided as-is for educational purposes. Please respect applicable laws and use responsibly.

---

**Happy Network Monitoring! 🌐🔍**
