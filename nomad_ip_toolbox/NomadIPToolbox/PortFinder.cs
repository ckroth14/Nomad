using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace NomadIPUtility
{
    // ========================= RESULT =========================
    public sealed class SwitchPortInfo
    {
        public string Protocol { get; set; } = "";     // LLDP or CDP
        public string SwitchName { get; set; } = "";
        public string SwitchIP { get; set; } = "";
        public string ChassisId { get; set; } = "";
        public string Port { get; set; } = "";
        public string PortDescription { get; set; } = "";
        public string Vlan { get; set; } = "";
        public string VlanName { get; set; } = "";
        public string Platform { get; set; } = "";

        public string SwitchLabel =>
            !string.IsNullOrWhiteSpace(SwitchName) ? SwitchName :
            !string.IsNullOrWhiteSpace(ChassisId) ? ChassisId : "(unknown switch)";

        public string VlanLabel =>
            string.IsNullOrWhiteSpace(Vlan) ? "" :
            string.IsNullOrWhiteSpace(VlanName) ? Vlan : $"{Vlan} ({VlanName})";

        public string Summary()
        {
            var sb = new StringBuilder();
            sb.Append(SwitchLabel);
            if (!string.IsNullOrWhiteSpace(SwitchIP)) sb.Append($" ({SwitchIP})");
            sb.Append($" port {Port}");
            if (!string.IsNullOrWhiteSpace(VlanLabel)) sb.Append($", VLAN {VlanLabel}");
            if (!string.IsNullOrWhiteSpace(PortDescription) && PortDescription != Port)
                sb.Append($", desc \"{PortDescription}\"");
            return sb.ToString();
        }
    }

    // ========================= LLDP / CDP DECODER =========================
    public static class DiscoveryParser
    {
        private static readonly byte[] CdpMac = { 0x01, 0x00, 0x0C, 0xCC, 0xCC, 0xCC };

        public static SwitchPortInfo? Parse(byte[] f, int len)
        {
            if (len < 22) return null;

            int etherTypeOffset = 12;
            int etherType = (f[12] << 8) | f[13];
            if (etherType == 0x8100 && len >= 18) // 802.1Q tag
            {
                etherTypeOffset = 16;
                etherType = (f[16] << 8) | f[17];
            }

            if (etherType == 0x88CC)
                return ParseLldp(f, etherTypeOffset + 2, len);

            bool toCdp = true;
            for (int i = 0; i < 6; i++) if (f[i] != CdpMac[i]) { toCdp = false; break; }

            // 802.3 + LLC/SNAP: AA AA 03, OUI 00 00 0C, PID 0x2000
            int p = etherTypeOffset + 2;
            if (toCdp && etherType <= 1500 && len >= p + 8 &&
                f[p] == 0xAA && f[p + 1] == 0xAA && f[p + 2] == 0x03 &&
                f[p + 3] == 0x00 && f[p + 4] == 0x00 && f[p + 5] == 0x0C &&
                f[p + 6] == 0x20 && f[p + 7] == 0x00)
            {
                return ParseCdp(f, p + 8, len);
            }

            return null;
        }

        private static string Str(byte[] f, int off, int n)
        {
            if (n <= 0 || off + n > f.Length) return "";
            return Encoding.UTF8.GetString(f, off, n).Trim('\0', ' ', '\r', '\n');
        }

        private static string Mac(byte[] f, int off) =>
            string.Join(":", Enumerable.Range(0, 6).Select(i => f[off + i].ToString("x2")));

        private static SwitchPortInfo ParseLldp(byte[] f, int p, int len)
        {
            var r = new SwitchPortInfo { Protocol = "LLDP" };
            int portSubtype = 0;
            string portId = "";
            var vlanNames = new Dictionary<string, string>();

            while (p + 2 <= len)
            {
                int hdr = (f[p] << 8) | f[p + 1];
                int type = hdr >> 9;
                int l = hdr & 0x1FF;
                int v = p + 2;
                if (type == 0 || v + l > len) break;

                switch (type)
                {
                    case 1: // Chassis ID
                        if (l >= 7 && f[v] == 4) r.ChassisId = Mac(f, v + 1);
                        else if (l >= 2) r.ChassisId = Str(f, v + 1, l - 1);
                        break;
                    case 2: // Port ID
                        portSubtype = l >= 1 ? f[v] : 0;
                        portId = (portSubtype == 3 && l >= 7) ? Mac(f, v + 1) : Str(f, v + 1, l - 1);
                        break;
                    case 4: r.PortDescription = Str(f, v, l); break;
                    case 5: r.SwitchName = Str(f, v, l); break;
                    case 8: // Management address
                        if (l >= 6 && f[v + 1] == 1 && f[v] >= 5 && string.IsNullOrEmpty(r.SwitchIP))
                            r.SwitchIP = new IPAddress(new[] { f[v + 2], f[v + 3], f[v + 4], f[v + 5] }).ToString();
                        break;
                    case 127: // Org specific
                        if (l >= 4 && f[v] == 0x00 && f[v + 1] == 0x80 && f[v + 2] == 0xC2)
                        {
                            int sub = f[v + 3];
                            if (sub == 1 && l >= 6) // Port VLAN ID
                            {
                                int vid = (f[v + 4] << 8) | f[v + 5];
                                if (vid > 0) r.Vlan = vid.ToString();
                            }
                            else if (sub == 3 && l >= 7) // VLAN name
                            {
                                int vid = (f[v + 4] << 8) | f[v + 5];
                                int nl = f[v + 6];
                                vlanNames[vid.ToString()] = Str(f, v + 7, Math.Min(nl, l - 7));
                            }
                        }
                        break;
                }
                p = v + l;
            }

            if (vlanNames.TryGetValue(r.Vlan, out var vn)) r.VlanName = vn;

            // A port ID that is a MAC address or blank says little; use the description.
            r.Port = (portSubtype == 3 || string.IsNullOrWhiteSpace(portId)) && !string.IsNullOrWhiteSpace(r.PortDescription)
                ? r.PortDescription
                : portId;
            return r;
        }

        private static SwitchPortInfo ParseCdp(byte[] f, int p, int len)
        {
            var r = new SwitchPortInfo { Protocol = "CDP" };
            p += 4; // version, ttl, checksum

            while (p + 4 <= len)
            {
                int type = (f[p] << 8) | f[p + 1];
                int l = (f[p + 2] << 8) | f[p + 3];
                if (l < 4 || p + l > len) break;
                int v = p + 4, n = l - 4;

                switch (type)
                {
                    case 0x0001: r.SwitchName = Str(f, v, n); break;
                    case 0x0003: r.Port = Str(f, v, n); break;
                    case 0x0006: r.Platform = Str(f, v, n); break;
                    case 0x000A: if (n >= 2) r.Vlan = ((f[v] << 8) | f[v + 1]).ToString(); break;
                    case 0x0002:
                    case 0x0016:
                        if (string.IsNullOrEmpty(r.SwitchIP)) r.SwitchIP = CdpFirstIPv4(f, v, n);
                        break;
                }
                p += l;
            }
            return r;
        }

        private static string CdpFirstIPv4(byte[] f, int v, int n)
        {
            int end = v + n;
            if (n < 4) return "";
            int count = (f[v] << 24) | (f[v + 1] << 16) | (f[v + 2] << 8) | f[v + 3];
            int p = v + 4;
            for (int i = 0; i < count && p + 2 <= end; i++)
            {
                int protoType = f[p];
                int protoLen = f[p + 1];
                int q = p + 2 + protoLen;
                if (q + 2 > end) break;
                int addrLen = (f[q] << 8) | f[q + 1];
                int a = q + 2;
                if (a + addrLen > end) break;
                if (protoType == 1 && protoLen == 1 && f[p + 2] == 0xCC && addrLen == 4)
                    return new IPAddress(new[] { f[a], f[a + 1], f[a + 2], f[a + 3] }).ToString();
                p = a + addrLen;
            }
            return "";
        }
    }

    // ========================= NPCAP (wpcap.dll) =========================
    // Reading LLDP/CDP needs raw Ethernet frames, which Windows only gives
    // through a capture driver. Npcap (npcap.com) provides wpcap.dll.
    public static class Npcap
    {
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool SetDllDirectory(string? lpPathName);

        [DllImport("wpcap.dll", CallingConvention = CallingConvention.Cdecl, CharSet = CharSet.Ansi)]
        private static extern IntPtr pcap_open_live(string device, int snaplen, int promisc, int to_ms, StringBuilder errbuf);

        [DllImport("wpcap.dll", CallingConvention = CallingConvention.Cdecl)]
        private static extern int pcap_next_ex(IntPtr p, out IntPtr pkt_header, out IntPtr pkt_data);

        [DllImport("wpcap.dll", CallingConvention = CallingConvention.Cdecl)]
        private static extern void pcap_close(IntPtr p);

        private static bool? available;

        // Npcap puts wpcap.dll in System32\Npcap, which isn't on the DLL search path.
        public static bool IsInstalled()
        {
            if (available.HasValue) return available.Value;
            string dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "Npcap");
            if (File.Exists(Path.Combine(dir, "wpcap.dll")))
            {
                SetDllDirectory(dir);
                available = true;
            }
            else
            {
                available = File.Exists(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "wpcap.dll"));
            }
            return available.Value;
        }

        // Listens on one adapter until a switch announces itself, the time
        // runs out, or the token is cancelled. Throws on capture errors.
        public static SwitchPortInfo? Listen(string adapterId, TimeSpan timeout, CancellationToken token)
        {
            var err = new StringBuilder(512);
            IntPtr h = pcap_open_live(@"\Device\NPF_" + adapterId, 2048, 1, 300, err);
            if (h == IntPtr.Zero)
                throw new InvalidOperationException(err.Length > 0 ? err.ToString() : "Could not open adapter.");

            try
            {
                var until = DateTime.UtcNow + timeout;
                var buf = new byte[2048];

                while (DateTime.UtcNow < until)
                {
                    token.ThrowIfCancellationRequested();

                    int rc = pcap_next_ex(h, out IntPtr hdr, out IntPtr data);
                    if (rc == 0) continue;          // read timeout, loop
                    if (rc < 0) throw new InvalidOperationException("Capture stopped (adapter went down?).");

                    // pcap_pkthdr on Windows: timeval (2 x 4 bytes), caplen, len
                    int caplen = Marshal.ReadInt32(hdr, 8);
                    int n = Math.Min(caplen, buf.Length);
                    Marshal.Copy(data, buf, 0, n);

                    var info = DiscoveryParser.Parse(buf, n);
                    if (info != null && (!string.IsNullOrWhiteSpace(info.Port) || !string.IsNullOrWhiteSpace(info.SwitchLabel)))
                        return info;
                }
                return null;
            }
            finally
            {
                pcap_close(h);
            }
        }
    }

    // ========================= PKTMON (built into Windows) =========================
    // No install needed: Windows 10 (2004+) and 11 include pktmon.exe. The app
    // already runs as admin, which pktmon requires. pktmon only writes its log
    // when stopped, so we capture in short rounds, convert each round to pcapng,
    // and look for LLDP / CDP frames.
    public static class PktmonCapture
    {
        private const int RoundSeconds = 10;
        private static readonly string WorkDir = Path.Combine(Path.GetTempPath(), "nomad-portfinder");

        private static string PktmonPath =>
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "pktmon.exe");

        public static bool IsAvailable() => File.Exists(PktmonPath);

        private static (int code, string output) Run(string args, int timeoutMs = 30000)
        {
            var psi = new System.Diagnostics.ProcessStartInfo
            {
                FileName = PktmonPath,
                Arguments = args,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };
            using var p = System.Diagnostics.Process.Start(psi)!;
            var so = p.StandardOutput.ReadToEndAsync();
            var se = p.StandardError.ReadToEndAsync();
            if (!p.WaitForExit(timeoutMs))
            {
                try { p.Kill(); } catch { }
                return (-1, "pktmon timed out");
            }
            return (p.ExitCode, (so.Result + se.Result).Trim());
        }

        // Stops our capture and clears pktmon filters. Safe to call anytime.
        public static void Cleanup()
        {
            try { Run("stop", 15000); } catch { }
            try { Run("filter remove", 10000); } catch { }
        }

        public static SwitchPortInfo? Listen(TimeSpan timeout, CancellationToken token)
        {
            Directory.CreateDirectory(WorkDir);
            string etl = Path.Combine(WorkDir, "capture.etl");
            string pcap = Path.Combine(WorkDir, "capture.pcapng");

            Cleanup(); // a leftover session or filters would block or skew the capture

            // LLDP by EtherType 0x88CC (35020); CDP by its multicast MAC.
            var f1 = Run("filter add NomadLLDP -d 35020");
            var f2 = Run("filter add NomadCDP -m 01-00-0C-CC-CC-CC");
            if (f1.code != 0 || f2.code != 0)
                Run("filter remove"); // a filter wasn't accepted on this Windows build; capture everything instead

            var until = DateTime.UtcNow + timeout;
            try
            {
                while (DateTime.UtcNow < until)
                {
                    token.ThrowIfCancellationRequested();
                    TryDelete(etl);
                    TryDelete(pcap);

                    var st = Run($"start --capture --comp nics --pkt-size 0 --file-name \"{etl}\" --file-size 16");
                    if (st.code != 0)
                        throw new InvalidOperationException("pktmon could not start: " + FirstLine(st.output));

                    var roundEnd = DateTime.UtcNow + TimeSpan.FromSeconds(RoundSeconds);
                    if (roundEnd > until) roundEnd = until;
                    while (DateTime.UtcNow < roundEnd)
                    {
                        if (token.IsCancellationRequested) break;
                        Thread.Sleep(200);
                    }

                    Run("stop", 20000);
                    token.ThrowIfCancellationRequested();

                    if (!File.Exists(etl)) continue;
                    var cv = Run($"etl2pcap \"{etl}\" --out \"{pcap}\"", 30000);
                    if (!File.Exists(pcap))
                        throw new InvalidOperationException("This Windows version can't convert captures (needs Windows 10 2004 or newer). " + FirstLine(cv.output));

                    foreach (var frame in PcapngReader.Frames(File.ReadAllBytes(pcap)))
                    {
                        var info = DiscoveryParser.Parse(frame, frame.Length);
                        if (info != null) return info;
                    }
                }
                return null;
            }
            finally
            {
                Cleanup();
                TryDelete(etl);
                TryDelete(pcap);
            }
        }

        private static string FirstLine(string s) => (s ?? "").Split('\n').FirstOrDefault()?.Trim() ?? "";

        private static void TryDelete(string path)
        {
            try { if (File.Exists(path)) File.Delete(path); } catch { }
        }
    }

    // Minimal pcapng reader: returns the bytes of each captured frame.
    public static class PcapngReader
    {
        public static IEnumerable<byte[]> Frames(byte[] d)
        {
            int p = 0;
            bool le = true;
            while (p + 12 <= d.Length)
            {
                uint type = U32(d, p, le);
                if (type == 0x0A0D0D0A) // Section Header: work out byte order
                {
                    uint magic = BitConverter.ToUInt32(d, p + 8);
                    le = magic == 0x1A2B3C4D;
                    type = U32(d, p, le);
                }
                int len = (int)U32(d, p + 4, le);
                if (len < 12 || p + len > d.Length) yield break;

                if (type == 6 && len >= 32) // Enhanced Packet Block
                {
                    int cap = (int)U32(d, p + 20, le);
                    if (cap > 0 && p + 28 + cap <= d.Length)
                        yield return d.AsSpan(p + 28, cap).ToArray();
                }
                else if (type == 3 && len >= 16) // Simple Packet Block
                {
                    int orig = (int)U32(d, p + 8, le);
                    int cap = Math.Min(orig, len - 16);
                    if (cap > 0) yield return d.AsSpan(p + 12, cap).ToArray();
                }
                p += len;
            }
        }

        private static uint U32(byte[] d, int o, bool le) =>
            le ? BitConverter.ToUInt32(d, o)
               : (uint)((d[o] << 24) | (d[o + 1] << 16) | (d[o + 2] << 8) | d[o + 3]);
    }

    // ========================= WINDOW =========================
    public class PortFinderForm : Form
    {
        private const int ListenSeconds = 60;

        private readonly Func<NetworkInterface?> getAdapter;
        private readonly Action<string> log;

        private readonly Button btnListen = new Button();
        private readonly Button btnStop = new Button();
        private readonly Button btnCopy = new Button();
        private readonly Panel dot = new Panel();
        private readonly Label lblStatus = new Label();
        private readonly ProgressBar bar = new ProgressBar();
        private readonly Panel resultBox = new Panel();
        private readonly Label lblPort = new Label();
        private readonly Label lblDetails = new Label();
        private readonly Label lblHint = new Label();
        private readonly LinkLabel lnkNpcap = new LinkLabel();
        private readonly System.Windows.Forms.Timer tick = new System.Windows.Forms.Timer();

        private CancellationTokenSource? cts;
        private DateTime startedUtc;
        private string adapterName = "";
        private SwitchPortInfo? lastResult;
        private bool idle;
        private readonly System.Windows.Forms.Timer linkTick = new System.Windows.Forms.Timer();

        public PortFinderForm(Func<NetworkInterface?> getAdapter, Action<string> logCallback)
        {
            AutoScaleMode = AutoScaleMode.None;
            this.getAdapter = getAdapter;
            log = logCallback;

            Text = "nomad.ip Port Finder";
            Width = 400;
            Height = 300;
            MinimumSize = new Size(360, 260);
            FormBorderStyle = FormBorderStyle.Sizable;
            MaximizeBox = false;
            ShowIcon = false;

            btnListen.Text = "Listen";
            btnListen.SetBounds(12, 12, 80, 28);
            btnListen.Click += (_, __) => StartListening();
            Controls.Add(btnListen);

            btnStop.Text = "Stop";
            btnStop.SetBounds(btnListen.Right + 8, 12, 80, 28);
            btnStop.Click += (_, __) => cts?.Cancel();
            Controls.Add(btnStop);

            btnCopy.Text = "Copy";
            btnCopy.SetBounds(btnStop.Right + 8, 12, 80, 28);
            btnCopy.Click += (_, __) =>
            {
                if (lastResult == null) return;
                try { Clipboard.SetText(lastResult.Summary()); log("Port Finder: copied to clipboard."); } catch { }
            };
            Controls.Add(btnCopy);

            dot.SetBounds(12, 54, 10, 10);
            dot.Paint += (_, e) =>
            {
                e.Graphics.SmoothingMode = System.Drawing.Drawing2D.SmoothingMode.AntiAlias;
                using var b = new SolidBrush(dot.Tag is Color c ? c : Color.Gray);
                e.Graphics.FillEllipse(b, 0, 0, dot.Width - 1, dot.Height - 1);
            };
            Controls.Add(dot);

            lblStatus.SetBounds(28, 50, ClientSize.Width - 40, 20);
            lblStatus.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            lblStatus.AutoEllipsis = true;
            Controls.Add(lblStatus);

            bar.SetBounds(12, 74, ClientSize.Width - 24, 6);
            bar.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            bar.Maximum = ListenSeconds;
            Controls.Add(bar);

            resultBox.SetBounds(12, 88, ClientSize.Width - 24, ClientSize.Height - 100);
            resultBox.Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right;
            resultBox.BorderStyle = BorderStyle.FixedSingle;
            resultBox.BackColor = Color.White;
            Controls.Add(resultBox);

            lblPort.SetBounds(10, 6, resultBox.Width - 20, 44);
            lblPort.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            lblPort.Font = new Font("Segoe UI", 22f, FontStyle.Bold, GraphicsUnit.Pixel);
            lblPort.AutoEllipsis = true;
            resultBox.Controls.Add(lblPort);

            lblDetails.SetBounds(12, 52, resultBox.Width - 24, resultBox.Height - 60);
            lblDetails.Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right;
            resultBox.Controls.Add(lblDetails);

            lblHint.SetBounds(10, 8, resultBox.Width - 20, resultBox.Height - 40);
            lblHint.Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right;
            lblHint.ForeColor = Color.DimGray;
            resultBox.Controls.Add(lblHint);

            lnkNpcap.Text = "Download Npcap (npcap.com)";
            lnkNpcap.AutoSize = true;
            lnkNpcap.Location = new Point(10, resultBox.Height - 28);
            lnkNpcap.Anchor = AnchorStyles.Bottom | AnchorStyles.Left;
            lnkNpcap.Visible = false;
            lnkNpcap.LinkClicked += (_, __) =>
            {
                try { System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo { FileName = "https://npcap.com/#download", UseShellExecute = true }); } catch { }
            };
            resultBox.Controls.Add(lnkNpcap);

            tick.Interval = 250;
            tick.Tick += (_, __) => UpdateCountdown();

            // While idle, keep the status line in step with the cable.
            linkTick.Interval = 1000;
            linkTick.Tick += (_, __) => { if (idle) UpdateIdleStatus(); };
            linkTick.Start();

            FormClosing += (_, __) =>
            {
                linkTick.Stop();
                tick.Stop();
                if (cts != null && !cts.IsCancellationRequested)
                {
                    cts.Cancel();
                    if (!Npcap.IsInstalled()) PktmonCapture.Cleanup();
                }
            };

            ShowIdle();
        }

        // ---------- States ----------
        private void SetButtons(bool listening)
        {
            btnListen.Enabled = !listening;
            btnStop.Enabled = listening;
            btnCopy.Enabled = !listening && lastResult != null;
        }

        private void SetStatus(Color c, string text)
        {
            dot.Tag = c;
            dot.Invalidate();
            lblStatus.Text = text;
        }

        private void ShowHint(string text, bool npcapLink = false)
        {
            lblPort.Visible = false;
            lblDetails.Visible = false;
            lblHint.Visible = true;
            lblHint.Text = text;
            lnkNpcap.Visible = npcapLink;
        }

        private void ShowIdle()
        {
            SetButtons(false);
            idle = true;
            UpdateIdleStatus();
            bar.Value = 0;
            ShowHint("1. Connect this computer to the switch port with an Ethernet cable.\r\n\r\n" +
                     "2. Click Listen.");
        }

        private void UpdateIdleStatus()
        {
            bool connected = false;
            try
            {
                var ni = getAdapter();
                connected = ni != null
                    && ni.NetworkInterfaceType != NetworkInterfaceType.Wireless80211
                    && ni.OperationalStatus == OperationalStatus.Up;
            }
            catch { }
            string text = connected ? "Ready \u2013 Ethernet connected" : "Ready \u2013 waiting for Ethernet";
            if (lblStatus.Text != text) SetStatus(Color.Gray, text);
        }

        private void ShowFound(SwitchPortInfo r, double secs)
        {
            idle = false;
            lastResult = r;
            SetButtons(false);
            SetStatus(Color.FromArgb(46, 158, 68), $"Found via {r.Protocol} in {secs:0} s");
            bar.Value = bar.Maximum;

            lblHint.Visible = false;
            lnkNpcap.Visible = false;
            lblPort.Visible = true;
            lblDetails.Visible = true;
            lblPort.Text = string.IsNullOrWhiteSpace(r.Port) ? "(port not sent)" : r.Port;

            var lines = new List<string>();
            string sw = r.SwitchLabel + (string.IsNullOrWhiteSpace(r.SwitchIP) ? "" : "   " + r.SwitchIP);
            lines.Add("Switch      " + sw);
            if (!string.IsNullOrWhiteSpace(r.VlanLabel)) lines.Add("VLAN        " + r.VlanLabel);
            if (!string.IsNullOrWhiteSpace(r.PortDescription) && r.PortDescription != r.Port)
                lines.Add("Port desc   \"" + r.PortDescription + "\"");
            if (!string.IsNullOrWhiteSpace(r.Platform)) lines.Add("Model       " + r.Platform);
            lblDetails.Text = string.Join("\r\n", lines);

            log("Port Finder: " + r.Summary());
        }

        private void ShowFailed(string status, string hint, bool npcapLink = false)
        {
            idle = false;
            SetButtons(false);
            SetStatus(Color.FromArgb(198, 40, 40), status);
            bar.Value = 0;
            ShowHint(hint, npcapLink);
        }

        private void UpdateCountdown()
        {
            double secs = (DateTime.UtcNow - startedUtc).TotalSeconds;
            int left = Math.Max(0, ListenSeconds - (int)secs);
            bar.Value = Math.Min(bar.Maximum, (int)secs);
            SetStatus(Color.FromArgb(232, 164, 0), $"Listening... {left}s left");
        }

        // ---------- Listen ----------
        private async void StartListening()
        {
            bool useNpcap = Npcap.IsInstalled();
            if (!useNpcap && !PktmonCapture.IsAvailable())
            {
                ShowFailed("Packet capture not available",
                    "Needs Windows 10 (2004+) or Windows 11.\r\nOr install Npcap.", npcapLink: true);
                log("Port Finder: no pktmon or Npcap.");
                return;
            }

            var ni = getAdapter();
            if (ni == null)
            {
                ShowFailed("No adapter selected", "Pick the Ethernet adapter in the main window.");
                return;
            }

            adapterName = ni.Name;

            if (ni.NetworkInterfaceType == NetworkInterfaceType.Wireless80211)
            {
                ShowFailed("Wired Ethernet required",
                    "Wi-Fi can't see switch ports.\r\nPick the Ethernet adapter in the main window.");
                return;
            }

            if (ni.OperationalStatus != OperationalStatus.Up)
            {
                ShowFailed("Cable unplugged",
                    "Plug into the switch port.\r\nWait for the link light, then click Listen.");
                return;
            }

            idle = false;
            lastResult = null;
            cts = new CancellationTokenSource();
            var token = cts.Token;
            startedUtc = DateTime.UtcNow;
            SetButtons(true);
            ShowHint("Waiting for the switch (LLDP / CDP).\r\n" +
                     "Can take up to 60 s.");
            UpdateCountdown();
            tick.Start();
            log($"Port Finder: listening on {adapterName} ({ListenSeconds} s)");

            string id = ni.Id;
            try
            {
                var span = TimeSpan.FromSeconds(ListenSeconds);
                var result = await Task.Run(() => useNpcap
                    ? Npcap.Listen(id, span, token)
                    : PktmonCapture.Listen(span, token), token);
                tick.Stop();
                if (IsDisposed) return;

                if (result != null)
                {
                    ShowFound(result, (DateTime.UtcNow - startedUtc).TotalSeconds);
                }
                else
                {
                    ShowFailed($"Nothing heard in {ListenSeconds} s",
                        "No LLDP or CDP from the switch.\r\n" +
                        "• Cable in a switch port?\r\n" +
                        "• LLDP/CDP may be off on the switch\r\n" +
                        "• Click Listen to retry");
                    log($"Port Finder: nothing heard on {adapterName}.");
                }
            }
            catch (OperationCanceledException)
            {
                tick.Stop();
                if (IsDisposed) return;
                ShowIdle();
                idle = false;
                SetStatus(Color.Gray, "Stopped");
                log("Port Finder: stopped.");
            }
            catch (Exception ex)
            {
                tick.Stop();
                if (IsDisposed) return;
                ShowFailed("Capture failed", ex.Message);
                log("Port Finder: capture failed - " + ex.Message);
            }
        }
    }
}
