import re, sys, csv
src, out = sys.argv[1], sys.argv[2]
rows = []
pat = re.compile(r'\{ \{ ([^}]*) \}, "[^"]*",\s*"([^"]*)" \}')
for line in open(src, encoding='utf-8'):
    m = pat.search(line)
    if not m: continue
    b = [x.strip()[2:] for x in m.group(1).split(',')]
    n = len(b)
    if n == 3: pre = ''.join(b)
    elif n == 4: pre = ''.join(b[:3]) + b[3][0]          # 28-bit
    elif n == 5: pre = ''.join(b[:4]) + b[4][0]          # 36-bit
    else: continue
    rows.append((pre, m.group(2)))

# (brand, category, regex on IEEE registered name)
rules = [
 ("nomad.poe","Nomad", r"^GL Technologies \(Hong Kong\)"),
 ("Axis","Camera", r"^Axis Communications AB$"),
 ("Hanwha (Wisenet)","Camera", r"^Samsung Techwin|^Hanwha Vision"),
 ("Hikvision","Camera", r"Hikvision"),
 ("Hikvision (Ezviz)","Camera", r"^Hangzhou Ezviz"),
 ("Dahua","Camera", r"^Zhejiang Dahua Technology|^Zhejiang Dahua Zhilian"),
 ("Avigilon","Camera", r"^Avigilon"),
 ("i-PRO","Camera", r"^i-PRO Co"),
 ("Bosch","Camera", r"^Bosch Security Systems"),
 ("Vivotek","Camera", r"^Vivotek"),
 ("Uniview","Camera", r"^Zhejiang Uniview"),
 ("Mobotix","Camera", r"^Mobotix"),
 ("Verkada","Camera", r"^Verkada"),
 ("Vicon","Camera", r"^Vicon Industries"),
 ("Arecont Vision","Camera", r"^Arecont Vision|^Costar Video Systems"),
 ("FLIR","Camera", r"^FLIR Systems"),
 ("Lorex","Camera", r"^Lorex Technology"),
 ("Digital Watchdog","Camera", r"^Digital Watchdog"),
 ("Speco","Camera", r"^Speco Technologies"),
 ("March Networks","Camera", r"^March Networks"),
 ("IQinVision","Camera", r"^IQinVision"),
 ("Oncam","Camera", r"^Grandeye Ltd"),
 ("Genetec","Camera", r"^Genetec Inc"),
 ("Rhombus","Camera", r"^Rhombus"),
 ("Eagle Eye","Camera", r"^Eagle Eye Networks"),
 ("Milesight","Camera", r"^Xiamen Milesight|^Milesight Taiwan"),
 ("ACTi","Camera", r"^ACTi Corporation"),
 ("GeoVision","Camera", r"^GeoVision"),
 ("IDIS","Camera", r"^IDIS "),
 ("Tiandy","Camera", r"^Tiandy"),
 ("Reolink","Camera", r"^Reolink"),
 ("Amcrest","Camera", r"^Amcrest"),
 ("Honeywell","Camera", r"^Honeywell Video Systems$|^Honeywell Security \(China\)"),
 ("Cisco Meraki","Network", r"^Cisco Meraki"),
 ("Ubiquiti","Network", r"^Ubiquiti"),
 ("TP-Link","Network", r"^Tp-Link Technologies"),
 ("Netgear","Network", r"^Netgear"),
 ("Raspberry Pi","Computer", r"^Raspberry Pi"),
]
# OUIs the registry lists under a parent company; label by the camera brand
manual = {
 "00047D": ("Pelco","Camera"),          # Pelco, now Motorola Solutions
 "001885": ("Avigilon","Camera"),       # Avigilon Corp, now Motorola Solutions
 "001F92": ("Avigilon","Camera"),
 "0080F0": ("Panasonic (i-PRO)","Camera"),  # older Panasonic network cameras
 # common devices kept from the old list (checked against the registry)
 "001B54": ("Cisco","Network"), "00259C": ("Cisco","Network"),
 "F85971": ("Intel","Computer"), "D83062": ("Apple","Computer"),
 "F01898": ("Apple","Computer"), "BC8385": ("Microsoft","Computer"),
}
reg = dict(rows)
seen, outrows = set(), []
for pre, name in rows:
    hit = None
    if pre in manual: hit = manual[pre]
    else:
        for brand, cat, rx in rules:
            if re.search(rx, name): hit = (brand, cat); break
    if hit and pre not in seen:
        seen.add(pre); outrows.append((pre, hit[0], hit[1], name))
for pre,(b,c) in manual.items():
    assert pre in seen, pre
order = {"Nomad":0,"Camera":1,"Network":2,"Computer":3}
outrows.sort(key=lambda r:(order[r[2]], r[1].lower(), r[0]))
def fmt(p):
    s = ':'.join(p[i:i+2] for i in range(0,len(p),2))
    return s
with open(out,'w',newline='',encoding='utf-8') as f:
    f.write("# Nomad MAC vendor list. Built from the IEEE OUI registry (via Wireshark manuf-data.c).\n")
    f.write("# prefix: 6 hex = 24-bit OUI, 7 = 28-bit (MA-M), 9 = 36-bit (MA-S). Longest match wins.\n")
    w = csv.writer(f, lineterminator='\n')
    w.writerow(["prefix","brand","category","ieee_name"])
    for r in outrows: w.writerow([fmt(r[0])]+list(r[1:]))
from collections import Counter
print(Counter((r[2],r[1]) for r in outrows))
print(len(outrows))
