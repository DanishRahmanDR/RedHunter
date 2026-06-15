# 🔴 RED HUNTER - Packet Capture & Analysis Tool

A powerful packet capture and analysis tool with a red theme! Capture network traffic, save to PCAP files, and perform deep packet analysis.

## ✨ Features

- 📡 **Real-time Packet Capture** - Capture live network traffic
- 💾 **Auto-save to PCAP** - All packets saved to timestamped PCAP files
- 🔍 **Deep Packet Analysis** - Analyze captured packets with 14+ analysis options
- 🔐 **Sensitive Data Extraction** - Extract passwords, emails, usernames from traffic
- 📊 **Protocol Statistics** - View detailed protocol distribution
- 🌐 **HTTP/DNS/ARP Filtering** - Filter specific protocol types
- 💬 **Conversation Tracking** - See top IP conversations
- 📁 **Organized Storage** - All captures saved in `captures/` folder

## 📋 Analysis Options

| Option | Description |
|--------|-------------|
| 1 | Show All Packets |
| 2 | Show TCP Packets Only |
| 3 | Show UDP Packets Only |
| 4 | Show HTTP Packets Only |
| 5 | Show DNS Queries Only |
| 6 | Show ARP Packets Only |
| 7 | Show Packets with Data/Payload |
| 8 | Search by IP Address |
| 9 | Extract Passwords/Emails from Data |
| 10 | Show HTTP Requests |
| 11 | Protocol Statistics |
| 12 | Top IP Conversations |
| 13 | Export Analysis to File |
| 14 | Exit |

## 🚀 Installation

### Linux/Kali Linux (Recommended)

```bash
# Clone or download the tool
cd RedHunter

# Make installer executable
chmod +x install.sh

# Run installer
./install.sh
