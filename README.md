# Packetread

Inspect saved captures and live traffic in your terminal. Select a packet to explore its protocol tree and hex dump.

[![Play the Packetread demo on asciinema](docs/assets/demo-preview.svg)](https://asciinema.org/a/5raMQ7B0lnQhv185)

## Install or update

**Linux and macOS**

```sh
curl -fsSL https://raw.githubusercontent.com/s-a-tanjim/packetread/master/scripts/install.sh | sh
```

**Windows x64 (PowerShell)**

```powershell
& ([scriptblock]::Create((Invoke-RestMethod 'https://raw.githubusercontent.com/s-a-tanjim/packetread/master/scripts/install.ps1')))
```

Rerun the same command to update. For live capture, Windows needs Npcap in WinPcap API-compatible mode and macOS needs access to its BPF devices. [Setup instructions](docs/DISTRIBUTION.md#install-a-prebuilt-release) · [Release downloads](https://github.com/s-a-tanjim/packetread/releases) · [Build from source](docs/USAGE.md#build-and-run)

## Use

Run `packetread` and choose **Open** for a saved capture or **Interfaces** for live traffic. On Windows and macOS, the picker shows adapter names alongside capture IDs, such as `Wi-Fi · en0` on a Mac.

```sh
packetread open traffic.pcap      # inspect packets interactively
packetread summary traffic.pcap   # print a summary
packetread interfaces             # list capture IDs for -i
packetread capture -i eth0        # use an ID from the list
```

Press `S` for statistics, `?` for help, or `q` to quit. [Full usage reference](docs/USAGE.md)
