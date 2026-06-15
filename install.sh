#!/bin/bash

# RED HUNTER Installer for Linux/Mac

echo -e "\033[91m\033[1m"
echo "██████╗ ███████╗██████╗     ██╗  ██╗██╗   ██╗███╗   ██╗████████╗███████╗██████╗ "
echo "██╔══██╗██╔════╝██╔══██╗    ██║  ██║██║   ██║████╗  ██║╚══██╔══╝██╔════╝██╔══██╗"
echo "██████╔╝█████╗  ██║  ██║    ███████║██║   ██║██╔██╗ ██║   ██║   █████╗  ██████╔╝"
echo "██╔══██╗██╔══╝  ██║  ██║    ██╔══██║██║   ██║██║╚██╗██║   ██║   ██╔══╝  ██╔══██╗"
echo "██║  ██║███████╗██████╔╝    ██║  ██║╚██████╔╝██║ ╚████║   ██║   ███████╗██║  ██║"
echo "╚═╝  ╚═╝╚══════╝╚═════╝     ╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═══╝   ╚═╝   ╚══════╝╚═╝  ╚═╝"
echo -e "\033[0m"
echo -e "\033[91m🔴 Installing RED HUNTER...\033[0m"
echo ""

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

# Check Python
echo -e "${BLUE}[*] Checking Python installation...${NC}"
if ! command -v python3 &> /dev/null; then
    echo -e "${RED}[!] Python3 not found. Installing...${NC}"
    if [[ "$OSTYPE" == "linux-gnu"* ]]; then
        sudo apt-get update && sudo apt-get install python3 python3-pip -y
    elif [[ "$OSTYPE" == "darwin"* ]]; then
        if ! command -v brew &> /dev/null; then
            echo -e "${RED}[!] Homebrew not found. Please install Homebrew first: https://brew.sh/${NC}"
            exit 1
        fi
        brew install python3
    fi
else
    echo -e "${GREEN}[✓] Python3 found: $(python3 --version)${NC}"
fi

# Create captures directory
echo -e "${BLUE}[*] Creating captures directory...${NC}"
mkdir -p captures
echo -e "${GREEN}[✓] Created captures directory${NC}"

# Install Python packages
echo -e "${BLUE}[*] Installing Python dependencies...${NC}"
pip3 install scapy --break-system-packages 2>/dev/null || pip3 install scapy
echo -e "${GREEN}[✓] Scapy installed${NC}"

# Make script executable
if [ -f "red_hunter.py" ]; then
    chmod +x red_hunter.py
    echo -e "${GREEN}[✓] Made red_hunter.py executable${NC}"
else
    echo -e "${RED}[!] red_hunter.py not found in current directory${NC}"
    echo -e "${YELLOW}Please make sure red_hunter.py is in the same directory as this installer${NC}"
    exit 1
fi

# Create alias (optional)
echo -e "${BLUE}[*] Setting up alias...${NC}"
if [[ "$SHELL" == *"bash"* ]]; then
    if ! grep -q "alias redhunter=" ~/.bashrc 2>/dev/null; then
        echo "alias redhunter='sudo python3 $(pwd)/red_hunter.py'" >> ~/.bashrc
        echo -e "${GREEN}[✓] Added alias 'redhunter' to ~/.bashrc${NC}"
    else
        echo -e "${YELLOW}[!] Alias already exists in ~/.bashrc${NC}"
    fi
elif [[ "$SHELL" == *"zsh"* ]]; then
    if ! grep -q "alias redhunter=" ~/.zshrc 2>/dev/null; then
        echo "alias redhunter='sudo python3 $(pwd)/red_hunter.py'" >> ~/.zshrc
        echo -e "${GREEN}[✓] Added alias 'redhunter' to ~/.zshrc${NC}"
    else
        echo -e "${YELLOW}[!] Alias already exists in ~/.zshrc${NC}"
    fi
else
    echo -e "${YELLOW}[!] Unsupported shell. Alias not added.${NC}"
fi

# Check for root privileges warning
echo -e "${BLUE}[*] Note: RED HUNTER requires root privileges for packet capture${NC}"

echo ""
echo -e "${GREEN}════════════════════════════════════════${NC}"
echo -e "${GREEN}✓ RED HUNTER installed successfully!${NC}"
echo -e "${GREEN}════════════════════════════════════════${NC}"
echo ""
echo -e "${YELLOW}📋 Usage:${NC}"
echo -e "  ${GREEN}sudo python3 red_hunter.py -i eth0${NC}"
echo -e "  ${GREEN}Or use alias: redhunter -i eth0${NC}"
echo ""
echo -e "${YELLOW}📝 Examples:${NC}"
echo -e "  ${GREEN}sudo python3 red_hunter.py -i wlan0 -f \"tcp port 80\"${NC}"
echo -e "  ${GREEN}sudo python3 red_hunter.py -c 100${NC}"
echo -e "  ${GREEN}python3 red_hunter.py -l captures/capture_20240101_120000.pcap${NC}"
echo ""
echo -e "${YELLOW}📁 Captures will be saved in:${NC} ${GREEN}$(pwd)/captures/${NC}"
echo ""
echo -e "${RED}🔴 Happy Hunting!${NC}"
echo ""
