using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;

namespace NomadIPUtility
{
    /// <summary>What the switch announced about the port the laptop is plugged into.</summary>
    public sealed class LinkDiscoveryResult
    {
        public string Proto { get; set; } = "";
        public string SwitchName { get; set; } = "";
        public string MgmtIp { get; set; } = "";
        public string PortId { get; set; } = "";
        public string PortDesc { get; set; } = "";
        public string Vlan { get; set; } = "";
        public string Platform { get; set; } = "";
        public string Poe { get; set; } = "";
        public string Model { get; set; } = "";
        public string Serial { get; set; } = "";
        public string Firmware { get; set; } = "";
        public List<(int Id, string Name)> Vlans { get; } = new List<(int, string)>();

        public void AddVlan(int id, string name)
        {
            if (id != 0 && Vlans.All(v => v.Id != id))
                Vlans.Add((id, name));
        }

        /// <summary>Fill blanks from another announcement (e.g. CDP after LLDP).</summary>
        public void Merge(LinkDiscoveryResult other)
        {
            if (SwitchName == "") SwitchName = other.SwitchName;
            if (MgmtIp == "") MgmtIp = other.MgmtIp;
            if (PortId == "") PortId = other.PortId;
            if (PortDesc == "") PortDesc = other.PortDesc;
            if (Vlan == "") Vlan = other.Vlan;
            if (Platform == "") Platform = other.Platform;
            if (Poe == "") Poe = other.Poe;
            if (Model == "") Model = other.Model;
            if (Serial == "") Serial = other.Serial;
            if (Firmware == "") Firmware = other.Firmware;
            foreach (var v in other.Vlans) AddVlan(v.Id, v.Name);
            if (other.Proto != "" && !Proto.Contains(other.Proto))
                Proto = Proto == "" ? other.Proto : Proto + "+" + other.Proto;
        }

        /// <summary>Port as a person would say it: description when it reads better than the ID.</summary>
        public string PortDisplay
        {
            get
            {
                if (PortId == "") return PortDesc;
                if (PortDesc != "" && PortId.Count(c => c == ':') == 5) return PortDesc; // ID was a MAC
                return PortId;
            }
        }

        public string VlansDisplay =>
            string.Join(", ", Vlans.Select(v => v.Name == "" ? v.Id.ToString() : $"{v.Id} ({v.Name})"));
    }

    /// <summary>
    /// LLDP (IEEE 802.1AB) and Cisco CDP frame parsers. Plain byte parsing, no capture code,
    /// ported from the camera-switch-port-mapper project's capture.py.
    /// </summary>
    public static class LinkDiscovery
    {
        public const string CaptureFilter = "ether proto 0x88cc or ether dst 01:00:0c:cc:cc:cc";

        public static LinkDiscoveryResult? ParseFrame(byte[] frame)
        {
            try
            {
                return ParseCdp(frame) ?? ParseLldp(frame);
            }
            catch (ArgumentException) { return null; }
            catch (IndexOutOfRangeException) { return null; }
        }

        private static int U16(byte[] b, int off) => (b[off] << 8) | b[off + 1];

        private static string Txt(byte[] b, int off, int len)
        {
            if (len <= 0 || off >= b.Length) return "";
            len = Math.Min(len, b.Length - off);
            return Encoding.UTF8.GetString(b, off, len).Trim('\0', ' ', '\r', '\n');
        }

        private static string Mac(byte[] b, int off) =>
            string.Join(":", Enumerable.Range(0, 6).Select(i => b[off + i].ToString("X2")));

        private static string IdText(byte[] b, int off, int len, int macSubtype)
        {
            int subtype = b[off];
            if (subtype == macSubtype && len - 1 == 6) return Mac(b, off + 1);
            return Txt(b, off + 1, len - 1);
        }

        public static LinkDiscoveryResult? ParseLldp(byte[] f)
        {
            if (f.Length < 16) return null;
            int off = 12;
            if (f[off] == 0x81 && f[off + 1] == 0x00) off += 4;            // 802.1Q tag
            if (off + 2 > f.Length || f[off] != 0x88 || f[off + 1] != 0xCC) return null;
            off += 2;

            var res = new LinkDiscoveryResult { Proto = "LLDP" };
            string chassis = "";

            while (off + 2 <= f.Length)
            {
                int head = U16(f, off);
                int type = head >> 9, len = head & 0x1FF;
                int v = off + 2;                                            // value start
                off += 2 + len;
                if (type == 0 || v + len > f.Length) break;

                switch (type)
                {
                    case 1 when len >= 2: chassis = IdText(f, v, len, 4); break;
                    case 2 when len >= 2: res.PortId = IdText(f, v, len, 3); break;
                    case 4: res.PortDesc = Txt(f, v, len); break;
                    case 5: res.SwitchName = Txt(f, v, len); break;
                    case 6 when res.Platform == "":
                        var desc = Txt(f, v, len).Split('\n')[0].Trim();
                        res.Platform = desc.Length > 80 ? desc.Substring(0, 80) : desc;
                        break;
                    case 8 when len >= 6 && res.MgmtIp == "":
                        if (f[v] == 5 && f[v + 1] == 1)                     // IPv4
                            res.MgmtIp = $"{f[v + 2]}.{f[v + 3]}.{f[v + 4]}.{f[v + 5]}";
                        break;
                    case 127 when len >= 4:
                        ParseOrgTlv(f, v, len, res);
                        break;
                }
            }

            if (res.SwitchName == "") res.SwitchName = chassis;
            return res;
        }

        private static void ParseOrgTlv(byte[] f, int v, int len, LinkDiscoveryResult res)
        {
            int o1 = f[v], o2 = f[v + 1], o3 = f[v + 2], sub = f[v + 3];
            int body = v + 4, blen = len - 4;

            if (o1 == 0x00 && o2 == 0x80 && o3 == 0xC2)                    // IEEE 802.1
            {
                if (sub == 1 && blen >= 2)
                {
                    int pvid = U16(f, body);
                    if (pvid != 0) res.Vlan = pvid.ToString();
                }
                else if (sub == 3 && blen >= 3)
                {
                    int vid = U16(f, body);
                    int nlen = f[body + 2];
                    res.AddVlan(vid, Txt(f, body + 3, Math.Min(nlen, blen - 3)));
                }
            }
            else if (o1 == 0x00 && o2 == 0x12 && o3 == 0x0F)               // IEEE 802.3
            {
                if (sub == 2 && blen >= 8 && res.Poe == "")                 // Power via MDI
                {
                    int tenths = U16(f, body + 6);
                    if (tenths == 0) tenths = U16(f, body + 4);
                    if (tenths != 0) res.Poe = $"{tenths / 10.0:0.0} W";
                }
            }
            else if (o1 == 0x00 && o2 == 0x12 && o3 == 0xBB)               // LLDP-MED
            {
                string t = Txt(f, body, blen);
                switch (sub)
                {
                    case 4 when blen >= 3 && res.Poe == "":
                        int tenths = U16(f, body + 1);
                        if (tenths != 0) res.Poe = $"{tenths / 10.0:0.0} W";
                        break;
                    case 6: if (t != "") res.Firmware = t; break;
                    case 7 when res.Firmware == "": res.Firmware = t; break;
                    case 8: if (t != "") res.Serial = t; break;
                    case 10: if (t != "") res.Model = t; break;
                }
            }
        }

        private static readonly byte[] CdpDest = { 0x01, 0x00, 0x0C, 0xCC, 0xCC, 0xCC };
        private static readonly byte[] CdpSnap = { 0xAA, 0xAA, 0x03, 0x00, 0x00, 0x0C, 0x20, 0x00 };

        public static LinkDiscoveryResult? ParseCdp(byte[] f)
        {
            if (f.Length < 26) return null;
            for (int i = 0; i < 6; i++) if (f[i] != CdpDest[i]) return null;

            int off = 14;
            if (f[12] == 0x81 && f[13] == 0x00) off += 4;
            if (off + 8 > f.Length) return null;
            for (int i = 0; i < 8; i++) if (f[off + i] != CdpSnap[i]) return null;
            off += 8 + 4;                                                   // SNAP, then version/ttl/checksum

            var res = new LinkDiscoveryResult { Proto = "CDP" };
            while (off + 4 <= f.Length)
            {
                int type = U16(f, off), len = U16(f, off + 2);
                if (len < 4) break;
                int v = off + 4, vlen = Math.Min(len - 4, f.Length - v);
                off += len;

                switch (type)
                {
                    case 0x0001: res.SwitchName = Txt(f, v, vlen); break;
                    case 0x0002 when res.MgmtIp == "": res.MgmtIp = CdpFirstIpv4(f, v, vlen); break;
                    case 0x0003: res.PortId = Txt(f, v, vlen); break;
                    case 0x0006: res.Platform = Txt(f, v, vlen); break;
                    case 0x000A when vlen >= 2: res.Vlan = U16(f, v).ToString(); break;
                    case 0x0016:
                        var ip = CdpFirstIpv4(f, v, vlen);
                        if (ip != "") res.MgmtIp = ip;
                        break;
                    case 0x001A when vlen >= 8 && res.Poe == "":
                        uint mw = (uint)((f[v + 4] << 24) | (f[v + 5] << 16) | (f[v + 6] << 8) | f[v + 7]);
                        if (mw != 0 && mw != 0xFFFFFFFF) res.Poe = $"{mw / 1000.0:0.0} W avail";
                        break;
                }
            }
            return res;
        }

        private static string CdpFirstIpv4(byte[] f, int v, int vlen)
        {
            if (vlen < 4) return "";
            int end = v + vlen;
            int count = (int)Math.Min(16u, (uint)((f[v] << 24) | (f[v + 1] << 16) | (f[v + 2] << 8) | f[v + 3]));
            int off = v + 4;
            for (int n = 0; n < count; n++)
            {
                if (off + 2 > end) break;
                int ptype = f[off], plen = f[off + 1];
                int proto = off + 2;
                off += 2 + plen;
                if (off + 2 > end) break;
                int alen = U16(f, off);
                int addr = off + 2;
                off += 2 + alen;
                if (ptype == 1 && plen == 1 && f[proto] == 0xCC && alen == 4 && addr + 4 <= end)
                    return $"{f[addr]}.{f[addr + 1]}.{f[addr + 2]}.{f[addr + 3]}";
            }
            return "";
        }
    }
}
