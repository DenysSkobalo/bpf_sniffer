# Data Link Sniffer (macOS)

A simple BPF-based Ethernet/Wi-Fi sniffer for macOS. The program reads raw Ethernet frames from a network interface and prints source/destination MAC addresses and EtherType. It can also filter packets by MAC address.

## Features
- Capture raw Ethernet/Wi-Fi frames using BPF.
- Print source and destination MAC addresses.
- Show EtherType of each frame.
- Optional MAC address filtering.

## Requirements
- macOS
- Root privileges (required to access /dev/bpf* devices)
- Clang compiler

## Usage
1. Compile:
```bash
make
```

2. Run: 
```bash
sudo ./bpf_sniffer
```

## Notes
	- On Wi-Fi interfaces in managed mode, you may not see all connected devices. Use monitor mode to capture all frames.
	- BIOCSETBUFSIZE may produce a warning on macOS, it can be ignored.
