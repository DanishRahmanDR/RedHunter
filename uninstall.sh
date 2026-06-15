#!/bin/bash

# Pirate Shark Uninstaller for Linux/Mac

echo "🏴‍☠️ Uninstalling Pirate Shark..."

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

# Remove alias from bashrc
if [ -f ~/.bashrc ]; then
    sed -i '/alias pirateshark=/d' ~/.bashrc
    echo -e "${GREEN}[✓] Removed alias from ~/.bashrc${NC}"
fi

# Remove alias from zshrc
if [ -f ~/.zshrc ]; then
    sed -i '/alias pirateshark=/d' ~/.zshrc
    echo -e "${GREEN}[✓] Removed alias from ~/.zshrc${NC}"
fi

# Ask about removing captures
echo -e "${YELLOW}Do you want to delete all captured PCAP files? (y/n)${NC}"
read -r answer
if [[ "$answer" == "y" || "$answer" == "Y" ]]; then
    rm -rf captures
    echo -e "${GREEN}[✓] Removed captures directory${NC}"
else
    echo -e "${YELLOW}[!] Kept captures directory${NC}"
fi

# Uninstall scapy
echo -e "${YELLOW}Do you want to uninstall Scapy? (y/n)${NC}"
read -r answer2
if [[ "$answer2" == "y" || "$answer2" == "Y" ]]; then
    pip3 uninstall scapy -y
    echo -e "${GREEN}[✓] Uninstalled Scapy${NC}"
fi

echo -e "${GREEN}════════════════════════════════════════${NC}"
echo -e "${GREEN}✓ Pirate Shark uninstalled!${NC}"
echo -e "${GREEN}════════════════════════════════════════${NC}"
