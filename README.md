# nomad.ip ToolBox

A single-file Windows tool for field technicians. Plug your laptop into a camera, controller or
switch port and use it to:

- **See your IP** - adapter, IP, subnet mask and gateway at a glance.
- **Set a static IP or go back to DHCP** - match a device's subnet in two clicks.
- **Ping** the gateway or a device, and open a device's web page.
- **Scan the network** - ping sweep of your /24 with MAC and vendor lookup.
- **Port Finder** - find the switch, port and VLAN you're plugged into by listening for
  LLDP/CDP. A "poor man's Fluke."

## Run it

Download `nomad.ip ToolBox v2.exe` from the latest build (Actions tab > latest run > Artifacts).
One file, nothing to install. Port Finder also needs [Npcap](https://npcap.com).

## Port Finder

1. Plug the laptop into the port you want to identify.
2. Click **Port Finder**, pick the wired adapter, then click **Listen**.
3. Most switches announce every 30 to 60 seconds, so give it up to a minute.
4. Tick **Keep listening** to move from port to port. Each new port gets logged automatically.
5. **Export CSV** saves the log.

You'll see the switch name, port, VLAN and management IP. When the switch sends them, you'll also
see PoE, model, serial, firmware and every VLAN on the port. If nothing shows up, the switch may
have LLDP and CDP turned off on that port.

---

## For IT / Security

This section lists everything the tool does to the laptop and the network.

### What it does on the network

| Feature | Traffic | When |
|---|---|---|
| Show IP | None. Reads local adapter settings | Always |
| Set static IP / DHCP | None. Changes local adapter settings through Windows `netsh` | Only when you click Apply or DHCP |
| Ping | ICMP echo to one address | Only when you click Ping |
| Scan Network | ICMP echo to .1 to .254 on the current /24, 50 at a time, then reads the local ARP table (`arp -a`) for MAC addresses | Only when you click Scan |
| Open UI | Opens `http://<device IP>` in the default browser | Only when you click it |
| Port Finder | **Receive only.** Listens for LLDP (EtherType 0x88CC) and CDP (01:00:0C:CC:CC:CC) frames on the chosen adapter. Sends nothing | Only while Listen is running |

- It opens **no listening ports** and accepts no inbound connections.
- It makes **no internet connections**. No updates, no telemetry, no licensing.
- It saves **no passwords or credentials**.
- No firewall rules are needed. LLDP and CDP stay on the local link and never cross a router.

### Permissions

- **Admin rights:** only for setting a static IP or DHCP. Windows shows a UAC prompt for `netsh`.
  Everything else runs as a standard user.
- **Npcap (Port Finder only):** Npcap is a packet-capture driver. Port Finder calls it with a filter
  that only passes LLDP and CDP frames, in promiscuous mode on that one adapter, because some
  network cards drop the LLDP multicast address otherwise. If Npcap isn't installed, Port Finder
  shows a message and the rest of the tool works normally. Check Npcap's license terms for use
  across your organization.

### What it writes to disk

- Nothing, unless you click **Export CSV** in Port Finder. That writes one CSV file to the location
  you choose.

### Build and signing

- Source: this repository. C# / .NET 10, Windows Forms.
- Every push is built by GitHub Actions (`.github/workflows/build.yml`) as a self-contained
  single-file exe. The parser tests run first.
- Code signing: planned. Once signed, allow it by publisher rather than by file hash, so new
  versions don't need a new approval each time.

---

## Building it yourself

    dotnet run --project tests/LinkDiscovery.Tests
    dotnet publish nomad_ip_toolbox_v1/nomad_ip_toolbox_v1/nomad_ip_toolbox_v2.csproj -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true

Port Finder's LLDP/CDP parsers are ported from
[camera-switch-port-mapper](https://github.com/ckroth14/camera-switch-port-mapper), and the tests
use that project's reference frames.
