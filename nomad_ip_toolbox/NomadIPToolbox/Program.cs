using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;
using Microsoft.Win32;

namespace NomadIPUtility
{
    public sealed class AdapterItem
    {
        public string Name { get; }
        public string Id { get; }
        public bool IsConnected { get; }
        public string Status { get; }

        public AdapterItem(string name, string id, bool isConnected, string status)
        {
            Name = name;
            Id = id;
            IsConnected = isConnected;
            Status = status;
        }

        public override string ToString()
        {
            return $"{Name} ({Status})";
        }
    }

    public sealed class ClientEntry
    {
        public string IP { get; set; } = "";
        public string MAC { get; set; } = "";
        public string Vendor { get; set; } = "";
    }

    public static class OuiLookup
    {
        // Prefix (hex, no separators) -> brand. 6 hex = 24-bit OUI,
        // 7 = 28-bit block, 9 = 36-bit block. Loaded from the embedded
        // shared/oui/vendors.csv the first time it's needed.
        private static readonly Lazy<Dictionary<string, string>> Vendors =
            new Lazy<Dictionary<string, string>>(Load);

        private static Dictionary<string, string> Load()
        {
            var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            try
            {
                using var stream = typeof(OuiLookup).Assembly
                    .GetManifestResourceStream("NomadIPUtility.vendors.csv");
                if (stream == null) return map;
                using var reader = new StreamReader(stream);
                string? line;
                while ((line = reader.ReadLine()) != null)
                {
                    if (line.Length == 0 || line[0] == '#' || line.StartsWith("prefix,")) continue;
                    int c1 = line.IndexOf(',');
                    if (c1 <= 0) continue;
                    int c2 = line.IndexOf(',', c1 + 1);
                    string prefix = Normalize(line.Substring(0, c1));
                    string brand = (c2 > c1 ? line.Substring(c1 + 1, c2 - c1 - 1) : line.Substring(c1 + 1)).Trim();
                    if (prefix.Length >= 6 && brand.Length > 0)
                        map[prefix] = brand;
                }
            }
            catch
            {
                // A broken list should never stop a scan; vendors show "Unknown".
            }
            return map;
        }

        private static string Normalize(string s)
        {
            var sb = new System.Text.StringBuilder(12);
            foreach (char ch in s)
                if (Uri.IsHexDigit(ch)) sb.Append(char.ToUpperInvariant(ch));
            return sb.ToString();
        }

        public static string GetVendor(string mac)
        {
            if (string.IsNullOrWhiteSpace(mac))
                return "Unknown";

            string hex = Normalize(mac);
            if (hex.Length < 6)
                return "Unknown";

            var map = Vendors.Value;
            // Longest match first: 36-bit, then 28-bit, then 24-bit.
            foreach (int len in new[] { 9, 7, 6 })
            {
                if (hex.Length >= len && map.TryGetValue(hex.Substring(0, len), out string? vendor))
                    return vendor;
            }
            return "Unknown";
        }
    }

    public class MainForm : Form
    {
        // ---------- Layout ----------
        private const int MarginAll = 12;
        private const int Gap = 10;
        private const int RowH = 28;
        private const int LabelW = 95;
        private const int IpBoxW = 165;
        private const int MinToolsLogHeight = 210;

        // ---------- Header ----------
        private readonly Panel headerPanel = new Panel();
        private readonly PictureBox logoImage = new PictureBox();

        private readonly ContextMenuStrip ctxHeader = new ContextMenuStrip();
        private readonly ToolStripMenuItem miTopMost = new ToolStripMenuItem("Always on Top");
        private readonly ToolStripMenuItem miAbout = new ToolStripMenuItem("About nomad.ip ToolBox");
        private readonly ToolStripMenuItem miResetAll = new ToolStripMenuItem("Reset all adapters to DHCP");

        // ---------- Groups ----------
        private readonly GroupBox gbStatus = new GroupBox();
        private readonly GroupBox gbStatic = new GroupBox();
        private readonly GroupBox gbToolsLog = new GroupBox();

        // ---------- Network Status ----------
        private readonly ComboBox cbAdapters = new ComboBox();
        private readonly Button btnDhcp = new Button();
        private readonly Button btnRefresh = new Button();
        private readonly Button btnLessMore = new Button();

        private readonly TextBox tbCurrentIP = new TextBox();
        private readonly TextBox tbSubnetMask = new TextBox();
        private readonly TextBox tbGateway = new TextBox();

        // ---------- Static Setup ----------
        private readonly TextBox tbRefIP = new TextBox();
        private readonly TextBox tbFutureIP = new TextBox();
        private readonly TextBox tbPrefix3 = new TextBox();
        private readonly TextBox tbLastOctet = new TextBox();

        private readonly Button btnMatch = new Button();
        private readonly Button btnApplyStatic = new Button();

        private readonly CheckBox chkAdvanced = new CheckBox();
        private readonly Label lblAdvGW = new Label();
        private readonly TextBox tbStaticGW = new TextBox();
        private readonly Label lblAdvMask = new Label();
        private readonly TextBox tbStaticMask = new TextBox();
        private readonly Label lblAdvDNS = new Label();
        private readonly TextBox tbDNS = new TextBox();

        // ---------- Tools + Log ----------
        private readonly Button btnPingGW = new Button();
        private readonly Button btnPingRef = new Button();
        private readonly Button btnOpenCmd = new Button();
        private readonly Button btnScanNetwork = new Button();
        private readonly Button btnReferenceUI = new Button();
        private readonly Button btnPortFinder = new Button();

        private readonly TextBox tbLog = new TextBox();
        private readonly Button btnClearLog = new Button();

        // ---------- State ----------
        private bool matchActivated = false;
        private bool isReduced = false;
        private int lastFullHeight = 740;
        private ScannerForm scannerForm;
        private PortFinderForm portFinderForm;

        public MainForm()
        {
            Text = "nomad.ip ToolBox";
            // Layout is in fixed pixels. Stop WinForms from auto-scaling it
            // (that made 3.0.1-3.0.3 draw larger than the original 3.0.0).
            AutoScaleMode = AutoScaleMode.None;
            Width = 460;
            Height = 740; // was 760; header is 20px shorter
            lastFullHeight = Height;

            StartPosition = FormStartPosition.Manual;

            int offset = -20;
            var screen = Screen.PrimaryScreen.WorkingArea;

            Location = new Point(
                screen.Width - Width + offset,
                (screen.Height - Height) / 2
            );

            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false;

            BuildUI();

            Load += (_, __) =>
            {
                LoadAdapters(keepSelection: false);
                RefreshNetworkStatus(log: false);
                StartAdapterWatch();
                UpdateLessMoreButton();
                CenterHeaderLogo();
                Log("Ready.");
            };

            Resize += (_, __) =>
            {
                if (!isReduced) lastFullHeight = Height;
                CenterHeaderLogo();
                Reflow();
            };
        }

        // ========================= UI BUILD =========================
        private void BuildUI()
        {
            BuildHeader();
            BuildNetworkStatus();
            BuildStaticSetup();
            BuildToolsLog();
            Reflow();
        }

        private void BuildHeader()
        {
            headerPanel.SetBounds(0, 0, ClientSize.Width, 70); // was 90
            headerPanel.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            Controls.Add(headerPanel);

            // Logo fills the header (less padding) and Zoom keeps it centered
            // both ways at any window width.
            logoImage.SizeMode = PictureBoxSizeMode.Zoom;
            logoImage.BackColor = Color.Transparent;
            logoImage.Dock = DockStyle.Fill;
            headerPanel.Padding = new Padding(40, 4, 40, 2);

            try
            {
                logoImage.Image = TrimTransparentEdges(Properties.Resources.Nomad_ip_ToolBox);
            }
            catch
            {
                logoImage.Image = null;
            }

            headerPanel.Controls.Add(logoImage);
            CenterHeaderLogo();

            miTopMost.CheckOnClick = true;
            miTopMost.Checked = TopMost;
            miTopMost.CheckedChanged += (_, __) =>
            {
                TopMost = miTopMost.Checked;
                Log(miTopMost.Checked ? "TopMost enabled." : "TopMost disabled.");
            };

            miAbout.Click += (_, __) =>
            {
                using (var about = new AboutForm())
                {
                    about.TopMost = this.TopMost;
                    about.ShowDialog(this);
                }
            };

            miResetAll.Click += (_, __) => ResetAllToDhcp();

            ctxHeader.Items.Add(miTopMost);
            ctxHeader.Items.Add(miResetAll);
            ctxHeader.Items.Add(new ToolStripSeparator());
            ctxHeader.Items.Add(miAbout);

            headerPanel.ContextMenuStrip = ctxHeader;
            logoImage.ContextMenuStrip = ctxHeader;
            ContextMenuStrip = ctxHeader;
        }

        private void CenterHeaderLogo()
        {
            // Docked + Zoom centers the logo; nothing to do.
        }

        // The logo PNG has more empty space on its left than its right, which
        // pushed the visible logo off center. Crop to the visible pixels.
        private static Image TrimTransparentEdges(Image img)
        {
            if (img is not Bitmap bmp) return img;
            int minX = bmp.Width, minY = bmp.Height, maxX = -1, maxY = -1;
            for (int y = 0; y < bmp.Height; y++)
                for (int x = 0; x < bmp.Width; x++)
                    if (bmp.GetPixel(x, y).A > 10)
                    {
                        if (x < minX) minX = x;
                        if (x > maxX) maxX = x;
                        if (y < minY) minY = y;
                        if (y > maxY) maxY = y;
                    }
            if (maxX < 0) return img;
            return bmp.Clone(new Rectangle(minX, minY, maxX - minX + 1, maxY - minY + 1), bmp.PixelFormat);
        }

        // A small green dot + "Connected" marks the adapter with a live link,
        // so it's easy to see when the selected one isn't it.
        private static readonly Color LinkGreen = Color.FromArgb(0, 150, 60);

        private void DrawAdapterItem(object? sender, DrawItemEventArgs e)
        {
            e.DrawBackground();
            if (e.Index < 0 || e.Index >= cbAdapters.Items.Count) return;
            if (cbAdapters.Items[e.Index] is not AdapterItem item) return;

            bool highlighted = (e.State & DrawItemState.Selected) != 0 &&
                               (e.State & DrawItemState.ComboBoxEdit) == 0;
            Color textColor = highlighted ? SystemColors.HighlightText : SystemColors.ControlText;
            Color statusColor = highlighted ? SystemColors.HighlightText
                              : item.IsConnected ? LinkGreen : SystemColors.GrayText;
            var font = e.Font ?? Font;
            var flags = TextFormatFlags.VerticalCenter | TextFormatFlags.Left | TextFormatFlags.NoPrefix | TextFormatFlags.NoPadding;

            int dot = 8;
            var dotRect = new Rectangle(e.Bounds.Left + 4, e.Bounds.Top + (e.Bounds.Height - dot) / 2, dot, dot);
            e.Graphics.SmoothingMode = System.Drawing.Drawing2D.SmoothingMode.AntiAlias;
            if (item.IsConnected)
                using (var br = new SolidBrush(highlighted ? textColor : LinkGreen)) e.Graphics.FillEllipse(br, dotRect);
            else
                using (var pen = new Pen(statusColor)) e.Graphics.DrawEllipse(pen, dotRect);
            e.Graphics.SmoothingMode = System.Drawing.Drawing2D.SmoothingMode.Default;

            string status = item.IsConnected ? "Connected"
                          : item.Status.Length > 0 ? char.ToUpper(item.Status[0]) + item.Status.Substring(1) : "";
            int statusW = TextRenderer.MeasureText(e.Graphics, status, font, Size.Empty, flags).Width;
            int left = dotRect.Right + 5;
            int nameW = Math.Max(0, e.Bounds.Right - left - statusW - 8);

            TextRenderer.DrawText(e.Graphics, item.Name, font, new Rectangle(left, e.Bounds.Top, nameW, e.Bounds.Height),
                textColor, flags | TextFormatFlags.EndEllipsis);
            TextRenderer.DrawText(e.Graphics, status, font,
                new Rectangle(e.Bounds.Right - statusW - 4, e.Bounds.Top, statusW, e.Bounds.Height), statusColor, flags);

            e.DrawFocusRectangle();
        }

        private void BuildNetworkStatus()
        {
            gbStatus.Text = "NETWORK STATUS";
            gbStatus.Left = MarginAll;
            gbStatus.Width = ClientSize.Width - (MarginAll * 2);
            gbStatus.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            Controls.Add(gbStatus);

            int centerX = gbStatus.Width / 2;
            int boxLeft = centerX - (IpBoxW / 2);
            int labelLeft = boxLeft - LabelW - 8;

            int y = 24;

            AddLabel(gbStatus, "Adapter", labelLeft, y);
            cbAdapters.SetBounds(boxLeft, y, IpBoxW, 24);
            cbAdapters.DropDownStyle = ComboBoxStyle.DropDownList;
            cbAdapters.SelectedIndexChanged += (_, __) => RefreshNetworkStatus(log: !suppressAdapterRefreshLog);
            cbAdapters.DrawMode = DrawMode.OwnerDrawFixed;
            cbAdapters.DrawItem += DrawAdapterItem;
            cbAdapters.DropDownWidth = 260;
            gbStatus.Controls.Add(cbAdapters);

            btnDhcp.Text = "Set DHCP";
            btnDhcp.SetBounds(boxLeft + IpBoxW + 10, y, 90, 26);
            btnDhcp.Click += (_, __) => SetDhcp();
            gbStatus.Controls.Add(btnDhcp);

            btnRefresh.Text = "Refresh";
            btnRefresh.SetBounds(btnDhcp.Left, btnDhcp.Bottom + 6, 90, 26);
            btnRefresh.Click += (_, __) =>
            {
                LoadAdapters(keepSelection: true);
                RefreshNetworkStatus();
            };
            gbStatus.Controls.Add(btnRefresh);

            y += RowH;
            AddLabel(gbStatus, "Current IP", labelLeft, y);
            SetupReadOnly(tbCurrentIP);
            tbCurrentIP.SetBounds(boxLeft, y, IpBoxW, 24);
            gbStatus.Controls.Add(tbCurrentIP);

            y += RowH;
            AddLabel(gbStatus, "Subnet Mask", labelLeft, y);
            SetupReadOnly(tbSubnetMask);
            tbSubnetMask.SetBounds(boxLeft, y, IpBoxW, 24);
            gbStatus.Controls.Add(tbSubnetMask);

            y += RowH;
            AddLabel(gbStatus, "Gateway", labelLeft, y);
            SetupReadOnly(tbGateway);
            tbGateway.SetBounds(boxLeft, y, IpBoxW, 24);
            gbStatus.Controls.Add(tbGateway);

            btnLessMore.Text = "Less";
            btnLessMore.SetBounds(btnRefresh.Left, tbGateway.Bottom - 26, 90, 26);
            btnLessMore.Click += (_, __) => ToggleReduced(!isReduced);
            gbStatus.Controls.Add(btnLessMore);

            gbStatus.Height = tbGateway.Bottom + Gap;
        }

        private void BuildStaticSetup()
        {
            gbStatic.Text = "STATIC SETUP";
            gbStatic.Left = MarginAll;
            gbStatic.Width = ClientSize.Width - (MarginAll * 2);
            gbStatic.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            Controls.Add(gbStatic);

            int centerX = gbStatic.Width / 2;
            int boxLeft = centerX - (IpBoxW / 2);
            int labelLeft = boxLeft - LabelW - 8;

            int y = 24;

            AddLabel(gbStatic, "Reference IP", labelLeft, y);
            tbRefIP.SetBounds(boxLeft, y, IpBoxW, 24);
            gbStatic.Controls.Add(tbRefIP);

            y += RowH;
            AddLabel(gbStatic, "Match IP", labelLeft, y);

            int between = 6;
            int lastW = 50;
            int prefixW = IpBoxW - lastW - between;

            tbPrefix3.ReadOnly = true;
            tbPrefix3.TabStop = false;
            tbPrefix3.SetBounds(boxLeft, y, prefixW, 24);
            gbStatic.Controls.Add(tbPrefix3);

            tbLastOctet.MaxLength = 3;
            tbLastOctet.Text = "200";
            tbLastOctet.TextAlign = HorizontalAlignment.Center;
            tbLastOctet.SetBounds(boxLeft + prefixW + between, y, lastW, 24);
            tbLastOctet.TextChanged += (_, __) =>
            {
                if (matchActivated) UpdateFutureFromTwoBoxes();
            };
            gbStatic.Controls.Add(tbLastOctet);

            btnMatch.Text = "Match";
            btnMatch.SetBounds(boxLeft + IpBoxW + 10, y, 90, 26);
            btnMatch.Click += (_, __) => MatchFromReference();
            gbStatic.Controls.Add(btnMatch);

            y += RowH + 6;
            AddLabel(gbStatic, "Future IP", labelLeft, y);
            SetupReadOnly(tbFutureIP);
            tbFutureIP.SetBounds(boxLeft, y, IpBoxW, 24);
            gbStatic.Controls.Add(tbFutureIP);

            y += RowH;
            btnApplyStatic.Text = "Apply Static";
            btnApplyStatic.SetBounds(boxLeft, y, IpBoxW, 28);
            btnApplyStatic.Click += (_, __) => ApplyStatic();
            gbStatic.Controls.Add(btnApplyStatic);

            chkAdvanced.Text = "Advanced";
            chkAdvanced.SetBounds(boxLeft + IpBoxW + 10, y + 4, 100, 24);
            chkAdvanced.CheckedChanged += (_, __) =>
            {
                ToggleAdvanced(chkAdvanced.Checked);
                Reflow();
                Log(chkAdvanced.Checked ? "Advanced: ON" : "Advanced: OFF");
            };
            gbStatic.Controls.Add(chkAdvanced);

            y += RowH + 8;

            lblAdvGW.Text = "Gateway";
            lblAdvGW.SetBounds(labelLeft, y + 4, LabelW, 24);
            gbStatic.Controls.Add(lblAdvGW);
            tbStaticGW.SetBounds(boxLeft, y, IpBoxW, 24);
            gbStatic.Controls.Add(tbStaticGW);

            y += RowH;

            lblAdvMask.Text = "Static Mask";
            lblAdvMask.SetBounds(labelLeft, y + 4, LabelW, 24);
            gbStatic.Controls.Add(lblAdvMask);
            tbStaticMask.SetBounds(boxLeft, y, IpBoxW, 24);
            tbStaticMask.Text = "255.255.255.0";
            gbStatic.Controls.Add(tbStaticMask);

            y += RowH;

            lblAdvDNS.Text = "DNS";
            lblAdvDNS.SetBounds(labelLeft, y + 4, LabelW, 24);
            gbStatic.Controls.Add(lblAdvDNS);
            tbDNS.SetBounds(boxLeft, y, IpBoxW, 24);
            tbDNS.Text = "8.8.8.8";
            gbStatic.Controls.Add(tbDNS);

            ToggleAdvanced(false);
            gbStatic.Height = btnApplyStatic.Bottom + Gap;
        }

        private void BuildToolsLog()
        {
            gbToolsLog.Text = "TOOLS + LOG";
            gbToolsLog.Left = MarginAll;
            gbToolsLog.Width = ClientSize.Width - (MarginAll * 2);
            gbToolsLog.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right | AnchorStyles.Bottom;
            Controls.Add(gbToolsLog);

            btnPingGW.Text = "Ping Gateway";
            btnPingGW.Click += (_, __) => PingTarget(tbGateway.Text, "Gateway");
            gbToolsLog.Controls.Add(btnPingGW);

            btnPingRef.Text = "Ping Reference";
            btnPingRef.Click += (_, __) => PingTarget(tbRefIP.Text, "Reference");
            gbToolsLog.Controls.Add(btnPingRef);

            btnOpenCmd.Text = "Open CMD";
            btnOpenCmd.Click += (_, __) => OpenCommandPromptDocked();
            gbToolsLog.Controls.Add(btnOpenCmd);

            btnScanNetwork.Text = "Scan Network";
            btnScanNetwork.Click += (_, __) => OpenScanner();
            gbToolsLog.Controls.Add(btnScanNetwork);

            btnReferenceUI.Text = "Reference UI";
            btnReferenceUI.Click += (_, __) => OpenReferenceUI();
            gbToolsLog.Controls.Add(btnReferenceUI);

            btnPortFinder.Text = "Port Finder";
            btnPortFinder.Click += (_, __) => OpenPortFinder();
            gbToolsLog.Controls.Add(btnPortFinder);

            btnClearLog.Text = "Clear";
            btnClearLog.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            btnClearLog.Click += (_, __) =>
            {
                tbLog.Clear();
                Log("Log cleared.");
            };
            gbToolsLog.Controls.Add(btnClearLog);

            tbLog.Multiline = true;
            tbLog.ReadOnly = true;
            tbLog.ScrollBars = ScrollBars.Vertical;
            tbLog.BorderStyle = BorderStyle.FixedSingle;
            tbLog.Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right;
            gbToolsLog.Controls.Add(tbLog);
        }

        // ========================= LESS / MORE =========================
        private void ToggleReduced(bool reduce)
        {
            isReduced = reduce;

            gbStatic.Visible = !isReduced;
            gbToolsLog.Visible = !isReduced;

            UpdateLessMoreButton();

            if (isReduced)
            {
                lastFullHeight = Height;
                int targetClient = headerPanel.Height + Gap + gbStatus.Height + Gap + MarginAll;
                int nonClient = Height - ClientSize.Height;
                Height = targetClient + nonClient;
                Log("Reduced view.");
            }
            else
            {
                int restore = Math.Max(lastFullHeight, 520);
                Height = restore;
                Log("Expanded view.");
            }

            Reflow();
        }

        private void UpdateLessMoreButton()
        {
            btnLessMore.Text = isReduced ? "More" : "Less";
        }

        // ========================= LAYOUT =========================
        private void Reflow()
        {
            gbStatus.Top = headerPanel.Bottom + Gap;

            if (!isReduced)
            {
                gbStatic.Top = gbStatus.Bottom + Gap;

                int baseBottom = btnApplyStatic.Bottom;
                int advBottom = tbDNS.Bottom;
                gbStatic.Height = (chkAdvanced.Checked ? advBottom : baseBottom) + Gap;

                gbToolsLog.Top = gbStatic.Bottom + Gap;

                int toolsLogHeight = ClientSize.Height - gbToolsLog.Top - MarginAll;
                if (toolsLogHeight < MinToolsLogHeight)
                    toolsLogHeight = MinToolsLogHeight;

                gbToolsLog.Height = toolsLogHeight;

                ReflowToolsLog();
            }
        }

        private void ReflowToolsLog()
        {
            int btnW = 122;
            int btnH = 28;
            int gap = 8;

            int row1W = btnW + gap + btnW + gap + 110;
            int row1X = (gbToolsLog.Width - row1W) / 2;

            int y1 = 24;

            btnPingGW.SetBounds(row1X, y1, btnW, btnH);
            btnPingRef.SetBounds(btnPingGW.Right + gap, y1, btnW, btnH);
            btnOpenCmd.SetBounds(btnPingRef.Right + gap, y1, 110, btnH);

            int y2 = y1 + btnH + 8;

            // Row 2 lines up with row 1: Scan Network | Reference UI | Port Finder
            btnScanNetwork.SetBounds(row1X, y2, btnW, btnH);
            btnReferenceUI.SetBounds(btnScanNetwork.Right + gap, y2, btnW, btnH);
            btnPortFinder.SetBounds(btnReferenceUI.Right + gap, y2, 110, btnH);

            btnClearLog.SetBounds(gbToolsLog.Width - 70, y2 + btnH + 8, 55, 24);

            int logTop = btnClearLog.Bottom + 8;
            tbLog.SetBounds(12, logTop, gbToolsLog.Width - 24, gbToolsLog.Height - logTop - 12);
        }

        private void AddLabel(Control parent, string text, int x, int y)
        {
            parent.Controls.Add(new Label { Text = text, Left = x, Top = y + 4, Width = LabelW });
        }

        private void SetupReadOnly(TextBox tb)
        {
            tb.ReadOnly = true;
            tb.TabStop = false;
        }

        private void ToggleAdvanced(bool on)
        {
            lblAdvGW.Visible = on; tbStaticGW.Visible = on;
            lblAdvMask.Visible = on; tbStaticMask.Visible = on;
            lblAdvDNS.Visible = on; tbDNS.Visible = on;
        }

        // ========================= ADAPTERS =========================
        // Only real Wi-Fi and Ethernet adapters are listed, plugged in or not.
        // The list updates on its own when an adapter is added, removed,
        // connected, disconnected, or gets a new IP (see StartAdapterWatch).

        private static readonly HashSet<NetworkInterfaceType> AllowedAdapterTypes = new HashSet<NetworkInterfaceType>
        {
            NetworkInterfaceType.Ethernet,
            NetworkInterfaceType.GigabitEthernet,
            NetworkInterfaceType.FastEthernetFx,
            NetworkInterfaceType.FastEthernetT,
            NetworkInterfaceType.Wireless80211
        };

        // Fallback filter, used only when Windows can't tell us whether the
        // adapter is physical hardware.
        private static readonly string[] NonPhysicalWords =
        {
            "virtual","vmware","virtualbox","hyper-v","loopback","bluetooth","tunnel",
            "tap-","tap adapter","vpn","wireguard","tailscale","wintun","vethernet",
            "filter","qos","wfp","packet scheduler","native wifi","wi-fi direct",
            "npcap","zerotier","fortinet","cisco anyconnect","kernel debug"
        };

        private const string NetClassKey =
            @"SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}";
        private const int NCF_PHYSICAL = 0x4;

        private static Dictionary<string, bool> physicalCache =
            new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);

        // Asks Windows (network adapter registry entries) whether this adapter
        // is real hardware. Returns null if it can't tell.
        private static bool? IsPhysicalAdapter(string id)
        {
            if (string.IsNullOrEmpty(id)) return null;
            if (physicalCache.TryGetValue(id, out bool cached)) return cached;

            try
            {
                using var cls = Registry.LocalMachine.OpenSubKey(NetClassKey);
                if (cls == null) return null;

                foreach (string sub in cls.GetSubKeyNames())
                {
                    using var key = cls.OpenSubKey(sub);
                    if (key == null) continue;
                    if (!string.Equals(key.GetValue("NetCfgInstanceId") as string, id, StringComparison.OrdinalIgnoreCase))
                        continue;

                    int ch = Convert.ToInt32(key.GetValue("Characteristics") ?? 0);
                    string dev = (key.GetValue("DeviceInstanceID") as string ?? "").ToUpperInvariant();
                    bool physical = (ch & NCF_PHYSICAL) != 0 ||
                                    dev.StartsWith("PCI\\") || dev.StartsWith("USB\\") ||
                                    dev.StartsWith("SD\\") || dev.StartsWith("ACPI\\");
                    physicalCache[id] = physical;
                    return physical;
                }
            }
            catch
            {
            }
            return null;
        }

        private static bool IsListedAdapter(NetworkInterface ni)
        {
            if (!AllowedAdapterTypes.Contains(ni.NetworkInterfaceType)) return false;
            if ((ni.Name ?? "").Contains("*")) return false;

            bool? physical = IsPhysicalAdapter(ni.Id);
            if (physical.HasValue) return physical.Value;

            string desc = (ni.Description ?? "").ToLowerInvariant();
            string name = (ni.Name ?? "").ToLowerInvariant();
            return !NonPhysicalWords.Any(x => desc.Contains(x) || name.Contains(x));
        }

        private static AdapterItem ToAdapterItem(NetworkInterface ni)
        {
            bool isUp = ni.OperationalStatus == OperationalStatus.Up;
            bool wifi = ni.NetworkInterfaceType == NetworkInterfaceType.Wireless80211;

            string status;
            if (isUp)
                status = "connected";
            else if (ni.OperationalStatus == OperationalStatus.Down ||
                     ni.OperationalStatus == OperationalStatus.NotPresent ||
                     ni.OperationalStatus == OperationalStatus.LowerLayerDown)
                status = wifi ? "not connected" : "unplugged";
            else
                status = ni.OperationalStatus.ToString().ToLowerInvariant();

            return new AdapterItem(ni.Name ?? "", ni.Id ?? "", isUp, status);
        }

        private static List<NetworkInterface> GetListedAdapters()
        {
            try
            {
                return NetworkInterface.GetAllNetworkInterfaces().Where(IsListedAdapter).ToList();
            }
            catch
            {
                return new List<NetworkInterface>();
            }
        }

        // Fingerprint of the adapter list: which adapters, their state, and IPs.
        // A change means the dropdown or status boxes need updating.
        private static string AdapterSignature(List<NetworkInterface> adapters)
        {
            var parts = adapters.OrderBy(n => n.Id).Select(n =>
            {
                string ips = "", gws = "";
                try
                {
                    var p = n.GetIPProperties();
                    ips = string.Join(",", p.UnicastAddresses
                        .Where(a => a.Address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
                        .Select(a => a.Address + "/" + a.IPv4Mask));
                    gws = string.Join(",", p.GatewayAddresses.Select(g => g.Address));
                }
                catch
                {
                }
                return $"{n.Id}|{n.Name}|{n.OperationalStatus}|{ips}|{gws}";
            });
            return string.Join(";", parts);
        }

        private void LoadAdapters(bool keepSelection, bool quiet = false)
        {
            string prevId = "";
            if (keepSelection && cbAdapters.SelectedItem is AdapterItem prev)
                prevId = prev.Id;

            var adapters = GetListedAdapters();
            lastAdapterSignature = AdapterSignature(adapters);

            var sorted = adapters
                .Select(ToAdapterItem)
                .OrderByDescending(a => a.IsConnected)
                .ThenBy(a => a.Name, StringComparer.OrdinalIgnoreCase)
                .ToList();

            cbAdapters.BeginUpdate();
            suppressAdapterRefreshLog = true; // Clear() fires SelectedIndexChanged with nothing selected
            cbAdapters.Items.Clear();
            suppressAdapterRefreshLog = false;
            foreach (var a in sorted)
                cbAdapters.Items.Add(a);
            cbAdapters.EndUpdate();

            if (cbAdapters.Items.Count == 0)
            {
                if (!quiet) Log("No Wi-Fi or Ethernet adapters found.");
                tbCurrentIP.Text = "";
                tbSubnetMask.Text = "";
                tbGateway.Text = "";
                return;
            }

            int pick = 0;

            if (!string.IsNullOrWhiteSpace(prevId))
            {
                for (int i = 0; i < cbAdapters.Items.Count; i++)
                {
                    if (cbAdapters.Items[i] is AdapterItem ai && ai.Id == prevId)
                    {
                        pick = i;
                        break;
                    }
                }
            }

            suppressAdapterRefreshLog = quiet;
            cbAdapters.SelectedIndex = pick;
            suppressAdapterRefreshLog = false;

            if (!quiet) Log($"Adapters loaded: {cbAdapters.Items.Count}");
        }

        // ---------- Live updates ----------
        private string lastAdapterSignature = "";
        private bool suppressAdapterRefreshLog;
        private readonly System.Windows.Forms.Timer adapterTimer = new System.Windows.Forms.Timer();

        private void StartAdapterWatch()
        {
            // Windows events give an instant update; the 2-second check catches
            // anything they miss (e.g. an adapter plugged in with no cable).
            NetworkChange.NetworkAddressChanged += OnNetworkChanged;
            NetworkChange.NetworkAvailabilityChanged += OnNetworkAvailabilityChanged;

            adapterTimer.Interval = 2000;
            adapterTimer.Tick += (_, __) => CheckAdaptersLive();
            adapterTimer.Start();

            FormClosed += (_, __) =>
            {
                adapterTimer.Stop();
                NetworkChange.NetworkAddressChanged -= OnNetworkChanged;
                NetworkChange.NetworkAvailabilityChanged -= OnNetworkAvailabilityChanged;
            };
        }

        private void OnNetworkChanged(object? sender, EventArgs e) => QueueAdapterCheck();
        private void OnNetworkAvailabilityChanged(object? sender, NetworkAvailabilityEventArgs e) => QueueAdapterCheck();

        private void QueueAdapterCheck()
        {
            if (IsDisposed || !IsHandleCreated) return;
            try { BeginInvoke(new Action(CheckAdaptersLive)); } catch { }
        }

        private void CheckAdaptersLive()
        {
            if (IsDisposed) return;
            if (cbAdapters.DroppedDown) return; // don't rebuild while the list is open

            var adapters = GetListedAdapters();
            string sig = AdapterSignature(adapters);
            if (sig == lastAdapterSignature) return;

            var before = cbAdapters.Items.OfType<AdapterItem>().ToDictionary(a => a.Id, a => a);
            LoadAdapters(keepSelection: true, quiet: true);
            var after = cbAdapters.Items.OfType<AdapterItem>().ToDictionary(a => a.Id, a => a);

            foreach (var a in after.Values.Where(a => !before.ContainsKey(a.Id)))
                Log($"Adapter added: {a.Name} ({a.Status})");
            foreach (var a in before.Values.Where(a => !after.ContainsKey(a.Id)))
                Log($"Adapter removed: {a.Name}");
            foreach (var a in after.Values.Where(a => before.TryGetValue(a.Id, out var b) && b.Status != a.Status))
                Log($"{a.Name}: {a.Status}");

            RefreshNetworkStatus(log: false);
        }

        private NetworkInterface SelectedAdapterFresh()
        {
            if (cbAdapters.SelectedItem is not AdapterItem item) return null;

            return NetworkInterface.GetAllNetworkInterfaces()
                .FirstOrDefault(n => string.Equals(n.Id, item.Id, StringComparison.OrdinalIgnoreCase));
        }

        private string SelectedAdapterNameForNetsh()
        {
            return (cbAdapters.SelectedItem as AdapterItem)?.Name ?? "";
        }

        private void RefreshNetworkStatus(bool log = true)
        {
            var ni = SelectedAdapterFresh();

            if (ni == null)
            {
                if (log) Log("Refresh: no adapter selected.");
                return;
            }

            var props = ni.GetIPProperties();

            var ipv4 = props.UnicastAddresses.FirstOrDefault(a =>
                a.Address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork);

            tbCurrentIP.Text = ipv4?.Address.ToString() ?? "";
            tbSubnetMask.Text = ipv4?.IPv4Mask?.ToString() ?? "";
            tbGateway.Text = props.GatewayAddresses.FirstOrDefault(g =>
                g.Address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)?.Address.ToString() ?? "";

            if (log)
                Log($"Refreshed: {SelectedAdapterNameForNetsh()} IP {tbCurrentIP.Text} mask {tbSubnetMask.Text} gw {tbGateway.Text}");
        }

        // ========================= MATCH =========================
        private void MatchFromReference()
        {
            var parts = (tbRefIP.Text ?? "").Trim().Split('.');

            if (parts.Length != 4 || !parts.All(IsOctet))
            {
                Log("Match: invalid Reference IP.");
                return;
            }

            tbPrefix3.Text = $"{parts[0]}.{parts[1]}.{parts[2]}.";

            if (string.IsNullOrWhiteSpace(tbLastOctet.Text))
                tbLastOctet.Text = "200";

            if (string.IsNullOrWhiteSpace(tbStaticGW.Text))
                tbStaticGW.Text = $"{parts[0]}.{parts[1]}.{parts[2]}.1";

            matchActivated = true;
            UpdateFutureFromTwoBoxes();
            Log("Match: updated.");
        }

        private void UpdateFutureFromTwoBoxes()
        {
            string prefix = (tbPrefix3.Text ?? "").Trim();
            string last = (tbLastOctet.Text ?? "").Trim();

            if (!prefix.EndsWith(".")) prefix += ".";

            if (!IsOctet(last))
            {
                tbFutureIP.Text = "";
                return;
            }

            tbFutureIP.Text = prefix + int.Parse(last).ToString();
        }

        private bool IsOctet(string s)
        {
            if (!int.TryParse(s, out int v)) return false;
            return v >= 0 && v <= 255;
        }

        private bool IsValidIPv4(string value)
        {
            return System.Net.IPAddress.TryParse(value, out var ip) &&
                   ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork;
        }

        private string DeriveGatewayFromIP(string ip)
        {
            var parts = ip.Split('.');
            if (parts.Length != 4) return "";
            return $"{parts[0]}.{parts[1]}.{parts[2]}.1";
        }

        // ========================= STATIC IP CLEANUP =========================
        // A static IP left on another adapter (often one that is unplugged or
        // not in the list, so ipconfig doesn't show it) can grab traffic for
        // that subnet. These helpers find those adapters and put them back
        // on DHCP.

        private static readonly string[] KeepStaticWords =
        {
            "hyper-v","vethernet","vmware","virtualbox","vpn","wireguard","tailscale",
            "wintun","zerotier","fortinet","anyconnect","loopback","tunnel","npcap"
        };

        private sealed class StaticAdapter
        {
            public string Name = "";
            public string Id = "";
            public List<(IPAddress Ip, IPAddress Mask)> Addresses = new List<(IPAddress, IPAddress)>();
            public string IpText => string.Join(", ", Addresses.Select(a => a.Ip.ToString()));
        }

        // Every Ethernet / Wi-Fi adapter that has DHCP turned off, listed or not.
        private static List<StaticAdapter> GetStaticAdapters()
        {
            var list = new List<StaticAdapter>();
            NetworkInterface[] all;
            try { all = NetworkInterface.GetAllNetworkInterfaces(); }
            catch { return list; }

            foreach (var ni in all)
            {
                try
                {
                    if (!AllowedAdapterTypes.Contains(ni.NetworkInterfaceType)) continue;
                    string name = ni.Name ?? "";
                    if (name.Length == 0 || name.Contains("*")) continue;
                    string text = (name + " " + (ni.Description ?? "")).ToLowerInvariant();
                    if (KeepStaticWords.Any(text.Contains)) continue;

                    var props = ni.GetIPProperties();
                    var v4 = props.GetIPv4Properties();
                    if (v4 == null || v4.IsDhcpEnabled) continue;

                    var item = new StaticAdapter { Name = name, Id = ni.Id ?? "" };
                    foreach (var ua in props.UnicastAddresses)
                    {
                        if (ua.Address.AddressFamily != AddressFamily.InterNetwork) continue;
                        if (ua.Address.ToString().StartsWith("169.254.")) continue;
                        item.Addresses.Add((ua.Address, ua.IPv4Mask ?? IPAddress.Parse("255.255.255.0")));
                    }
                    list.Add(item);
                }
                catch
                {
                }
            }
            return list;
        }

        private static bool SameSubnet(IPAddress a, IPAddress b, IPAddress mask)
        {
            byte[] x = a.GetAddressBytes(), y = b.GetAddressBytes(), m = mask.GetAddressBytes();
            if (x.Length != 4 || y.Length != 4 || m.Length != 4) return false;
            for (int i = 0; i < 4; i++)
                if ((x[i] & m[i]) != (y[i] & m[i])) return false;
            return true;
        }

        private void SetAdapterDhcp(string name)
        {
            RunNetsh($"interface ip set address name=\"{name}\" source=dhcp");
            RunNetsh($"interface ip set dns name=\"{name}\" source=dhcp");
        }

        private void RefreshAfterNetsh(int delayMs)
        {
            ThreadPool.QueueUserWorkItem(_ =>
            {
                Thread.Sleep(delayMs);
                BeginInvoke(new Action(() =>
                {
                    LoadAdapters(keepSelection: true);
                    RefreshNetworkStatus(true);
                }));
            });
        }

        private void ResetAllToDhcp()
        {
            var statics = GetStaticAdapters();
            if (statics.Count == 0)
            {
                Log("Reset all: every adapter is already on DHCP.");
                MessageBox.Show(this, "All adapters are already on DHCP.", "Reset all adapters",
                    MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }

            string lines = string.Join("\n", statics.Select(a =>
                a.Addresses.Count > 0 ? $"  {a.Name}  ({a.IpText})" : $"  {a.Name}"));

            var answer = MessageBox.Show(this,
                $"Set these adapters back to DHCP?\n\n{lines}",
                "Reset all adapters", MessageBoxButtons.OKCancel, MessageBoxIcon.Question);
            if (answer != DialogResult.OK) return;

            UseWaitCursor = true;
            foreach (var a in statics)
            {
                Log($"DHCP requested: {a.Name}");
                SetAdapterDhcp(a.Name);
            }
            UseWaitCursor = false;

            Log($"Reset all: {statics.Count} adapter(s) set to DHCP.");
            RefreshAfterNetsh(1200);
        }

        // Before a static IP goes on, look for another adapter already on
        // that subnet. Returns false if the user cancels.
        private bool CheckSubnetConflict(string targetName, string ip, string mask)
        {
            if (!IPAddress.TryParse(ip, out var newIp) || !IPAddress.TryParse(mask, out var newMask))
                return true;

            var clashes = GetStaticAdapters()
                .Where(a => !string.Equals(a.Name, targetName, StringComparison.OrdinalIgnoreCase))
                .Where(a => a.Addresses.Any(x => SameSubnet(x.Ip, newIp, newMask) || SameSubnet(x.Ip, newIp, x.Mask)))
                .ToList();
            if (clashes.Count == 0) return true;

            foreach (var c in clashes)
                Log($"Warning: {c.Name} already has {c.IpText} on this subnet.");

            string names = string.Join("\n", clashes.Select(c => $"  {c.Name}  ({c.IpText})"));
            var answer = MessageBox.Show(this,
                $"Another adapter is already on this subnet:\n\n{names}\n\n" +
                "This can block traffic. Set it to DHCP first?\n\n" +
                "Yes = fix and apply    No = apply anyway",
                "Subnet in use", MessageBoxButtons.YesNoCancel, MessageBoxIcon.Warning);

            if (answer == DialogResult.Cancel) return false;
            if (answer == DialogResult.Yes)
            {
                foreach (var c in clashes)
                {
                    Log($"DHCP requested: {c.Name}");
                    SetAdapterDhcp(c.Name);
                }
            }
            return true;
        }

        // ========================= NETSH =========================
        private void SetDhcp()
        {
            string name = SelectedAdapterNameForNetsh();

            if (string.IsNullOrWhiteSpace(name))
            {
                Log("DHCP: no adapter selected.");
                return;
            }

            Log($"DHCP requested: {name}");
            RunNetsh($"interface ip set address name=\"{name}\" source=dhcp");
            RunNetsh($"interface ip set dns name=\"{name}\" source=dhcp");

            ThreadPool.QueueUserWorkItem(_ =>
            {
                Thread.Sleep(900);
                BeginInvoke(new Action(() =>
                {
                    LoadAdapters(keepSelection: true);
                    RefreshNetworkStatus(true);
                }));
            });
        }

        private void ApplyStatic()
        {
            string name = SelectedAdapterNameForNetsh();

            if (string.IsNullOrWhiteSpace(name))
            {
                Log("Apply: no adapter selected.");
                return;
            }

            if (!matchActivated || string.IsNullOrWhiteSpace(tbFutureIP.Text))
            {
                Log("Apply: run Match first.");
                return;
            }

            string ip = tbFutureIP.Text.Trim();

            if (!IsValidIPv4(ip))
            {
                Log("Apply: invalid Future IP.");
                return;
            }

            string mask = !string.IsNullOrWhiteSpace(tbSubnetMask.Text)
                ? tbSubnetMask.Text.Trim()
                : "255.255.255.0";

            string gw = DeriveGatewayFromIP(ip);
            string dns = "8.8.8.8";

            if (chkAdvanced.Checked)
            {
                if (!string.IsNullOrWhiteSpace(tbStaticMask.Text)) mask = tbStaticMask.Text.Trim();
                if (!string.IsNullOrWhiteSpace(tbStaticGW.Text)) gw = tbStaticGW.Text.Trim();
                if (!string.IsNullOrWhiteSpace(tbDNS.Text)) dns = tbDNS.Text.Trim();
            }

            if (!CheckSubnetConflict(name, ip, mask))
            {
                Log("Apply: cancelled.");
                return;
            }

            Log($"Static requested: {name} ip={ip} mask={mask} gw={gw} dns={dns}");

            RunNetsh($"interface ip set address name=\"{name}\" source=static addr={ip} mask={mask} gateway={gw}");
            RunNetsh($"interface ip set dns name=\"{name}\" source=static addr={dns} register=primary");

            ThreadPool.QueueUserWorkItem(_ =>
            {
                Thread.Sleep(1000);
                BeginInvoke(new Action(() =>
                {
                    LoadAdapters(keepSelection: true);
                    RefreshNetworkStatus(true);
                }));
            });
        }

        private void RunNetsh(string args)
        {
            try
            {
                // App always runs elevated (see app.manifest), so run netsh
                // directly and wait, instead of a UAC prompt per command.
                using var p = Process.Start(new ProcessStartInfo
                {
                    FileName = "netsh",
                    Arguments = args,
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true
                });
                p?.WaitForExit();
            }
            catch
            {
                Log("netsh: failed to execute.");
            }
        }

        // ========================= TOOLS =========================
        private void PingTarget(string target, string label)
        {
            target = (target ?? "").Trim();

            if (string.IsNullOrWhiteSpace(target))
            {
                Log($"Ping {label}: blank.");
                return;
            }

            try
            {
                using var ping = new Ping();
                var reply = ping.Send(target, 1200);

                if (reply != null && reply.Status == IPStatus.Success)
                    Log($"Ping {label}: OK {reply.RoundtripTime}ms -> {target}");
                else
                    Log($"Ping {label}: FAIL -> {target}");
            }
            catch
            {
                Log($"Ping {label}: ERROR -> {target}");
            }
        }

        private void OpenScanner()
        {
            string currentIp = tbCurrentIP.Text.Trim();

            if (!IsValidIPv4(currentIp))
            {
                Log("Scanner: no valid current IP.");
                return;
            }

            if (scannerForm == null || scannerForm.IsDisposed)
            {
                scannerForm = new ScannerForm(currentIp, Log);
                scannerForm.StartPosition = FormStartPosition.Manual;
                scannerForm.Location = new Point(Left - 400, Top);
                scannerForm.Show(this);
            }
            else
            {
                scannerForm.SetCurrentIP(currentIp);
                scannerForm.Activate();
            }

            Log("Scanner opened.");
        }

        // Opens under Scan Network's default spot (scanner: Left - 400, Top, 400x250),
        // so both fit to the left of the main window without overlapping.
        private void OpenPortFinder()
        {
            if (portFinderForm == null || portFinderForm.IsDisposed)
            {
                portFinderForm = new PortFinderForm(SelectedAdapterFresh, Log);
                portFinderForm.StartPosition = FormStartPosition.Manual;

                var area = Screen.FromControl(this).WorkingArea;
                int x = Left - portFinderForm.Width;
                int y = Top + 250;
                x = Math.Max(area.Left, Math.Min(x, area.Right - portFinderForm.Width));
                y = Math.Max(area.Top, Math.Min(y, area.Bottom - portFinderForm.Height));
                portFinderForm.Location = new Point(x, y);

                portFinderForm.Show(this);
            }
            else
            {
                portFinderForm.Activate();
            }

            Log("Port Finder opened.");
        }

        private void OpenReferenceUI()
        {
            string ip = tbRefIP.Text.Trim();

            if (!IsValidIPv4(ip))
            {
                Log("Reference UI: invalid or blank Reference IP.");
                return;
            }

            try
            {
                Process.Start(new ProcessStartInfo
                {
                    FileName = "http://" + ip,
                    UseShellExecute = true
                });

                Log($"Reference UI opened: {ip}");
            }
            catch
            {
                Log($"Reference UI failed: {ip}");
            }
        }

        private async void OpenCommandPromptDocked()
        {
            try
            {
                string title = "nomad.ip ToolBox - CMD";
                string cmdArgs = $"/k \"title {title} && cd /d C:\\ \"";

                // Start cmd in a classic console window (conhost). On Windows 11,
                // when Windows Terminal is the default, cmd opens as a Terminal tab
                // we can't find or move, and it often lands behind the toolbox.
                string conhost = Path.Combine(Environment.SystemDirectory, "conhost.exe");
                var psi = File.Exists(conhost)
                    ? new ProcessStartInfo { FileName = conhost, Arguments = "cmd.exe " + cmdArgs, UseShellExecute = true }
                    : new ProcessStartInfo { FileName = "cmd.exe", Arguments = cmdArgs, UseShellExecute = true };

                var p = Process.Start(psi);
                Log("Opened CMD at C:\\>.");
                if (p == null) return;

                try { AllowSetForegroundWindow(p.Id); } catch { }

                // Wait for the window without freezing the toolbox.
                for (int i = 0; i < 40; i++)
                {
                    await Task.Delay(50);
                    p.Refresh();
                    if (p.HasExited) return;

                    IntPtr hwnd = p.MainWindowHandle;
                    if (hwnd == IntPtr.Zero)
                        hwnd = FindWindow(null, "Administrator:  " + title);
                    if (hwnd == IntPtr.Zero)
                        hwnd = FindWindow(null, "Administrator: " + title);
                    if (hwnd == IntPtr.Zero)
                        hwnd = FindWindow(null, title);

                    if (hwnd != IntPtr.Zero)
                    {
                        DockCmdWindow(hwnd);
                        Log("CMD docked.");
                        break;
                    }
                }
            }
            catch
            {
                Log("Open CMD: failed.");
            }
        }

        // CMD size. Tall enough to line up with Scan Network (250) + Port Finder (300).
        private const int CmdWidth = 820;
        private const int CmdHeight = 550;

        // Puts CMD to the left of the Scan Network / Port Finder column
        // (which sits at Left - 400). If the screen has no room there,
        // falls back to the right of the main window.
        private void DockCmdWindow(IntPtr hwnd)
        {
            var area = Screen.FromControl(this).WorkingArea;
            int w = Math.Min(CmdWidth, area.Width);
            int h = Math.Min(CmdHeight, area.Height);

            int x = Left - 400 - 8 - w;
            if (x < area.Left)
                x = Right + 8;
            if (x + w > area.Right)
                x = Math.Max(area.Left, area.Right - w);

            int y = Math.Max(area.Top, Math.Min(Top, area.Bottom - h));

            // Place and size it, and bring it in front of the toolbox.
            SetWindowPos(hwnd, HWND_TOP, x, y, w, h, SWP_SHOWWINDOW);
            SetForegroundWindow(hwnd);
        }

        // ========================= LOG =========================
        private void Log(string msg)
        {
            if (InvokeRequired)
            {
                BeginInvoke(new Action(() => Log(msg)));
                return;
            }

            string line = $"[{DateTime.Now:HH:mm:ss}] {msg}";

            if (tbLog.TextLength > 14000)
            {
                tbLog.Text = tbLog.Text.Substring(tbLog.TextLength - 9000);
                tbLog.SelectionStart = tbLog.TextLength;
            }

            tbLog.AppendText(line + Environment.NewLine);
            tbLog.SelectionStart = tbLog.TextLength;
            tbLog.ScrollToCaret();
        }

        // ========================= WinAPI =========================
        private const uint SWP_NOSIZE = 0x0001;
        private const uint SWP_NOZORDER = 0x0004;
        private const uint SWP_SHOWWINDOW = 0x0040;
        private static readonly IntPtr HWND_TOP = IntPtr.Zero;

        [DllImport("user32.dll")]
        private static extern bool SetForegroundWindow(IntPtr hWnd);

        [DllImport("user32.dll")]
        private static extern bool AllowSetForegroundWindow(int dwProcessId);

        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        private static extern IntPtr FindWindow(string? lpClassName, string lpWindowName);

        [DllImport("user32.dll", SetLastError = true)]
        private static extern bool SetWindowPos(
            IntPtr hWnd, IntPtr hWndInsertAfter,
            int X, int Y, int cx, int cy, uint uFlags);

        // ========================= MAIN =========================
        [STAThread]
        public static void Main()
        {
            // Admin is required via app.manifest (requireAdministrator),
            // so Windows shows the UAC prompt before this runs.

            // Draw at real screen pixels instead of letting Windows stretch the
            // window on scaled displays (125%, 150%). Layout is fixed pixels, so
            // forms also use AutoScaleMode.None. Matches how 3.0.0 looked.
            Application.SetHighDpiMode(HighDpiMode.SystemAware);
            Application.EnableVisualStyles();
            Application.Run(new MainForm());
        }
    }

    public class ScannerForm : Form
    {
        private readonly DataGridView dgv = new DataGridView();
        private readonly Button btnScan = new Button();
        private readonly Button btnStop = new Button();
        private readonly Button btnClear = new Button();
        private readonly Label lblStatus = new Label();
        private readonly ContextMenuStrip rowMenu = new ContextMenuStrip();

        private readonly Action<string> log;
        private string currentIP;
        private bool scanInProgress = false;
        private CancellationTokenSource scanCts;

        public ScannerForm(string currentIP, Action<string> logCallback)
        {
            AutoScaleMode = AutoScaleMode.None;
            this.currentIP = currentIP;
            log = logCallback;

            Text = "nomad.ip Scanner";
            Width = 400;
            Height = 250;
            FormBorderStyle = FormBorderStyle.Sizable;
            MinimizeBox = true;
            MaximizeBox = false;

            BuildUI();
        }

        public void SetCurrentIP(string ip)
        {
            currentIP = ip;
            lblStatus.Text = "Ready - " + GetSubnetPrefix();
        }

        private void BuildUI()
        {
            btnScan.Text = "Scan";
            btnScan.SetBounds(12, 12, 80, 28);
            btnScan.Click += async (_, __) => await ScanAsync();
            Controls.Add(btnScan);

            btnStop.Text = "Stop";
            btnStop.SetBounds(btnScan.Right + 8, 12, 80, 28);
            btnStop.Enabled = false;
            btnStop.Click += (_, __) =>
            {
                try { scanCts?.Cancel(); } catch { }
            };
            Controls.Add(btnStop);

            btnClear.Text = "Clear";
            btnClear.SetBounds(btnStop.Right + 8, 12, 80, 28);
            btnClear.Click += (_, __) =>
            {
                dgv.Rows.Clear();
                lblStatus.Text = "Cleared";
            };
            Controls.Add(btnClear);

            lblStatus.Text = "Ready - " + GetSubnetPrefix();
            lblStatus.SetBounds(12, 48, ClientSize.Width - 24, 24);
            lblStatus.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            Controls.Add(lblStatus);

            dgv.SetBounds(12, 78, ClientSize.Width - 24, ClientSize.Height - 90);
            dgv.Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right;
            dgv.ReadOnly = true;
            dgv.AllowUserToAddRows = false;
            dgv.AllowUserToDeleteRows = false;
            dgv.AllowUserToResizeRows = false;
            dgv.RowHeadersVisible = false;
            dgv.MultiSelect = false;
            dgv.SelectionMode = DataGridViewSelectionMode.FullRowSelect;
            dgv.AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill;
            dgv.BackgroundColor = SystemColors.Window;
            dgv.BorderStyle = BorderStyle.FixedSingle;

            dgv.Columns.Add("IP", "IP");
            dgv.Columns.Add("MAC", "MAC");
            dgv.Columns.Add("Vendor", "Vendor");

            dgv.Columns[0].FillWeight = 35;
            dgv.Columns[1].FillWeight = 40;
            dgv.Columns[2].FillWeight = 25;

            dgv.CellDoubleClick += (_, __) => OpenSelectedIP();

            Controls.Add(dgv);

            rowMenu.Items.Add("Copy IP", null, (_, __) => CopySelectedIP());
            rowMenu.Items.Add("Ping", null, (_, __) => PingSelectedIP());
            rowMenu.Items.Add("Open UI", null, (_, __) => OpenSelectedIP());

            dgv.ContextMenuStrip = rowMenu;
        }

        private async Task ScanAsync()
        {
            if (scanInProgress)
                return;

            string prefix = GetSubnetPrefix();

            if (string.IsNullOrWhiteSpace(prefix))
            {
                lblStatus.Text = "Invalid current IP";
                log("Scanner: invalid current IP.");
                return;
            }

            scanInProgress = true;
            btnScan.Enabled = false;
            btnStop.Enabled = true;

            scanCts?.Cancel();
            scanCts = new CancellationTokenSource();

            try
            {
                dgv.Rows.Clear();
                lblStatus.Text = $"Scanning {prefix}1-254...";
                log($"Scanner started: {prefix}0/24");

                await Task.Run(() => PingSweep(prefix, scanCts.Token));

                LoadArpResults();

                lblStatus.Text = $"{dgv.Rows.Count} device(s) found";
                log($"Scanner complete. Devices found: {dgv.Rows.Count}");
            }
            catch (OperationCanceledException)
            {
                lblStatus.Text = "Scan stopped";
                log("Scanner stopped.");
            }
            catch
            {
                lblStatus.Text = "Scan failed";
                log("Scanner failed.");
            }
            finally
            {
                scanInProgress = false;
                btnScan.Enabled = true;
                btnStop.Enabled = false;
            }
        }

        private string GetSubnetPrefix()
        {
            var parts = (currentIP ?? "").Trim().Split('.');

            if (parts.Length != 4)
                return "";

            foreach (string part in parts)
            {
                if (!int.TryParse(part, out int v) || v < 0 || v > 255)
                    return "";
            }

            return $"{parts[0]}.{parts[1]}.{parts[2]}.";
        }

        private void PingSweep(string prefix, CancellationToken token)
        {
            var options = new ParallelOptions
            {
                MaxDegreeOfParallelism = 50,
                CancellationToken = token
            };

            Parallel.For(1, 255, options, i =>
            {
                token.ThrowIfCancellationRequested();

                try
                {
                    using var ping = new Ping();
                    ping.Send(prefix + i, 220);
                }
                catch
                {
                }
            });
        }

        private void LoadArpResults()
        {
            var entries = ReadArpTable();

            if (InvokeRequired)
            {
                BeginInvoke(new Action(LoadArpResults));
                return;
            }

            dgv.Rows.Clear();

            foreach (var entry in entries.OrderBy(e => IpSortKey(e.IP)))
            {
                dgv.Rows.Add(entry.IP, entry.MAC, entry.Vendor);
            }
        }

        private List<ClientEntry> ReadArpTable()
        {
            var results = new List<ClientEntry>();
            string prefix = GetSubnetPrefix();

            var psi = new ProcessStartInfo
            {
                FileName = "arp",
                Arguments = "-a",
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true
            };

            using var proc = Process.Start(psi);

            if (proc == null)
                return results;

            string output = proc.StandardOutput.ReadToEnd();
            proc.WaitForExit();

            var regex = new Regex(
                @"^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F\-]{17})\s+(\w+)\s*$",
                RegexOptions.Multiline);

            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            foreach (Match match in regex.Matches(output))
            {
                string ip = match.Groups[1].Value.Trim();
                string mac = match.Groups[2].Value.Trim().Replace("-", ":").ToUpperInvariant();

                if (!ip.StartsWith(prefix))
                    continue;

                if (mac == "FF:FF:FF:FF:FF:FF")
                    continue;

                if (!seen.Add(ip))
                    continue;

                results.Add(new ClientEntry
                {
                    IP = ip,
                    MAC = mac,
                    Vendor = OuiLookup.GetVendor(mac)
                });
            }

            return results;
        }

        private long IpSortKey(string ip)
        {
            try
            {
                var p = ip.Split('.').Select(int.Parse).ToArray();

                if (p.Length != 4)
                    return long.MaxValue;

                return ((long)p[0] << 24) +
                       ((long)p[1] << 16) +
                       ((long)p[2] << 8) +
                       p[3];
            }
            catch
            {
                return long.MaxValue;
            }
        }

        private string SelectedIP()
        {
            if (dgv.SelectedRows.Count == 0)
                return "";

            return dgv.SelectedRows[0].Cells[0].Value?.ToString() ?? "";
        }

        private void CopySelectedIP()
        {
            string ip = SelectedIP();

            if (string.IsNullOrWhiteSpace(ip))
                return;

            Clipboard.SetText(ip);
            lblStatus.Text = $"Copied {ip}";
            log($"Scanner copied IP: {ip}");
        }

        private void PingSelectedIP()
        {
            string ip = SelectedIP();

            if (string.IsNullOrWhiteSpace(ip))
                return;

            try
            {
                using var ping = new Ping();
                var reply = ping.Send(ip, 1200);

                if (reply != null && reply.Status == IPStatus.Success)
                {
                    lblStatus.Text = $"Ping OK {reply.RoundtripTime}ms - {ip}";
                    log($"Scanner ping OK {reply.RoundtripTime}ms -> {ip}");
                }
                else
                {
                    lblStatus.Text = $"Ping failed - {ip}";
                    log($"Scanner ping failed -> {ip}");
                }
            }
            catch
            {
                lblStatus.Text = $"Ping error - {ip}";
                log($"Scanner ping error -> {ip}");
            }
        }

        private void OpenSelectedIP()
        {
            string ip = SelectedIP();

            if (string.IsNullOrWhiteSpace(ip))
                return;

            try
            {
                Process.Start(new ProcessStartInfo
                {
                    FileName = "http://" + ip,
                    UseShellExecute = true
                });

                lblStatus.Text = $"Opened {ip}";
                log($"Scanner opened UI: {ip}");
            }
            catch
            {
                lblStatus.Text = $"Open failed - {ip}";
                log($"Scanner open UI failed: {ip}");
            }
        }

        protected override void OnFormClosing(FormClosingEventArgs e)
        {
            try { scanCts?.Cancel(); } catch { }
            base.OnFormClosing(e);
        }
    }

    public class AboutForm : Form
    {
        private readonly Label lblName = new Label();
        private readonly Label lblVersion = new Label();

        // ProductVersion can carry "+<git hash>"; show only the plain number.
        private static string ShortVersion => Application.ProductVersion.Split('+')[0];
        private readonly Label lblBuild = new Label();
        private readonly LinkLabel lnkWebsite = new LinkLabel();
        private readonly LinkLabel lnkEmail = new LinkLabel();
        private readonly Button btnOk = new Button();
        private readonly PictureBox logoCK = new PictureBox();

        public AboutForm()
        {
            AutoScaleMode = AutoScaleMode.None;
            Text = "About nomad.ip ToolBox";
            Width = 250;
            Height = 375;
            FormBorderStyle = FormBorderStyle.FixedDialog;
            StartPosition = FormStartPosition.CenterParent;
            MaximizeBox = false;
            MinimizeBox = false;
            ShowInTaskbar = false;

            BuildUI();
        }

        private void BuildUI()
        {
            try
            {
                logoCK.Image = Properties.Resources.CK_Concepts;
            }
            catch
            {
                logoCK.Image = null;
            }

            logoCK.SizeMode = PictureBoxSizeMode.Zoom;
            logoCK.Width = 140;
            logoCK.Height = 140;
            logoCK.Top = 10;
            logoCK.Left = (ClientSize.Width - logoCK.Width) / 2;
            Controls.Add(logoCK);

            lblName.Text = "nomad.ip ToolBox";
            lblName.Font = new Font(FontFamily.GenericSansSerif, 11, FontStyle.Bold);
            lblName.AutoSize = true;
            lblName.Top = 160;
            Controls.Add(lblName);
            lblName.Left = (ClientSize.Width - lblName.PreferredWidth) / 2;

            lblVersion.Text = "Version " + ShortVersion;
            lblVersion.AutoSize = true;
            lblVersion.Top = 185;
            Controls.Add(lblVersion);
            lblVersion.Left = (ClientSize.Width - lblVersion.PreferredWidth) / 2;

            DateTime buildDate = File.GetLastWriteTime(Application.ExecutablePath);
            lblBuild.Text = "Build " + buildDate.ToString("yyyy-MM-dd");
            lblBuild.AutoSize = true;
            lblBuild.Top = 205;
            Controls.Add(lblBuild);
            lblBuild.Left = (ClientSize.Width - lblBuild.PreferredWidth) / 2;

            lnkWebsite.Text = "www.nomadtools.us";
            lnkWebsite.AutoSize = true;
            lnkWebsite.Top = 225;
            lnkWebsite.LinkClicked += (_, __) =>
            {
                try
                {
                    Process.Start(new ProcessStartInfo
                    {
                        FileName = "https://www.nomadtools.us",
                        UseShellExecute = true
                    });
                }
                catch
                {
                }
            };
            Controls.Add(lnkWebsite);
            lnkWebsite.Left = (ClientSize.Width - lnkWebsite.PreferredWidth) / 2;

            lnkEmail.Text = "info@nomadtools.us";
            lnkEmail.AutoSize = true;
            lnkEmail.Top = 245;
            lnkEmail.LinkClicked += (_, __) =>
            {
                try
                {
                    Process.Start(new ProcessStartInfo
                    {
                        FileName = "mailto:info@nomadtools.us?subject=nomad.ip ToolBox Feedback v" + ShortVersion,
                        UseShellExecute = true
                    });
                }
                catch
                {
                }
            };
            Controls.Add(lnkEmail);
            lnkEmail.Left = (ClientSize.Width - lnkEmail.PreferredWidth) / 2;

            btnOk.Text = "OK";
            btnOk.Width = 80;
            btnOk.Height = 28;
            btnOk.Top = 285;
            btnOk.Left = (ClientSize.Width - btnOk.Width) / 2;
            btnOk.Click += (_, __) => Close();
            Controls.Add(btnOk);

            AcceptButton = btnOk;
            CancelButton = btnOk;
        }
    }
}
