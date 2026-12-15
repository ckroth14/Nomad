# MAC vendor list

`vendors.csv` maps MAC prefixes to brands. The nomad.ip ToolBox embeds it, and the Nomad View app can use the same file.

| Column | Meaning |
|---|---|
| prefix | `AA:BB:CC` = 24-bit OUI. `AA:BB:CC:D` = 28-bit block. `AA:BB:CC:DD:E` = 36-bit block. Longest match wins. |
| brand | Name the app shows |
| category | Nomad, Camera, Network or Computer |
| ieee_name | Company the IEEE registry lists |

Some brands are registered under a parent company. Pelco and older Avigilon prefixes show as Motorola Solutions in the registry, so `make_vendors.py` labels them by hand.

## Rebuild

1. Download `epan/manuf-data.c` from the Wireshark repo (built from the IEEE registry).
2. `python3 make_vendors.py manuf-data.c vendors.csv`

To add one prefix by hand, add a line to `vendors.csv`.
