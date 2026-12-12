using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace NomadIPUtility
{
    public sealed class AdapterItem
    {
        public string Name { get; }
        public string Id { get; }
        public bool IsConnected { get; }

        public AdapterItem(string name, string id, bool isConnected)
        {
            Name = name;
            Id = id;
            IsConnected = isConnected;
        }

        public override string ToString()
        {
            return IsConnected ? $"{Name} (connected)" : Name;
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
        private static readonly Dictionary<string, string> Vendors = new Dictionary<string, string>
        {
            // AXIS
            { "00:1A:79", "Axis" },
            { "AC:CC:8E", "Axis" },
            { "B8:A4:4F", "Axis" },

            // HIKVISION
            { "3C:5A:B4", "Hikvision" },
            { "44:19:B6", "Hikvision" },
            { "C0:56:27", "Hikvision" },

            // DAHUA
            { "BC:5F:F4", "Dahua" },
            { "90:02:A9", "Dahua" },
            { "4C:11:BF", "Dahua" },

            // HANWHA / WISENET
            { "00:09:18", "Hanwha" },
            { "00:16:6C", "Hanwha" },
            { "D8:EB:97", "Hanwha" },

            // UBIQUITI
            { "24:A4:3C", "Ubiquiti" },
            { "F0:9F:C2", "Ubiquiti" },
            { "78:8A:20", "Ubiquiti" },

            // CISCO
            { "00:1B:54", "Cisco" },
            { "00:25:9C", "Cisco" },
            { "F4:CE:46", "Cisco" },

            // TP-LINK
            { "50:C7:BF", "TP-Link" },
            { "AC:84:C6", "TP-Link" },
            { "18:D6:C7", "TP-Link" },

            // NETGEAR
            { "A0:40:A0", "Netgear" },
            { "C0:3F:0E", "Netgear" },

            // COMPUTERS / COMMON DEVICES
            { "3C:97:0E", "Intel" },
            { "F8:59:71", "Intel" },
            { "D8:30:62", "Apple" },
            { "F0:18:98", "Apple" },
            { "F0:25:B7", "Samsung" },
            { "64:BC:0C", "Samsung" },
            { "BC:83:85", "Microsoft" },
            { "B8:27:EB", "Raspberry Pi" },
            { "DC:A6:32", "Raspberry Pi" },

            // GL.iNet / nomad.poe
            { "94:83:C4", "nomad.poe" }
        };

        public static string GetVendor(string mac)
        {
            if (string.IsNullOrWhiteSpace(mac) || mac.Length < 8)
                return "Unknown";

            string prefix = mac.Trim().Replace("-", ":").ToUpperInvariant();

            if (prefix.Length >= 8)
                prefix = prefix.Substring(0, 8);

            return Vendors.TryGetValue(prefix, out string vendor) ? vendor : "Unknown";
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

        private readonly TextBox tbLog = new TextBox();
        private readonly Button btnClearLog = new Button();

        // ---------- Admin / install banner (v3) ----------
        private readonly Panel pnlInstall = new Panel();
        private readonly Label lblInstall = new Label();
        private readonly Button btnInstall = new Button();
        private bool InstallBannerShown => pnlInstall.Parent != null;

        // ---------- State ----------
        private bool matchActivated = false;
        private bool isReduced = false;
        private int lastFullHeight = 760;
        private ScannerForm scannerForm;

        public MainForm()
        {
            Text = "nomad.ip ToolBox";
            Width = 460;
            Height = 760;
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
            BuildInstallBanner();
            BuildNetworkStatus();
            BuildStaticSetup();
            BuildToolsLog();
            Reflow();
        }

        // Shown only when not elevated. Offers to register a scheduled task
        // that runs the app with highest privileges, so later launches skip UAC.
        private void BuildInstallBanner()
        {
            if (IsRunningAsAdmin()) return;

            pnlInstall.BackColor = Color.FromArgb(255, 200, 50);
            pnlInstall.Height = 36;
            pnlInstall.Left = 12;
            pnlInstall.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            Controls.Add(pnlInstall);

            lblInstall.Text = "Not running as admin \u2014 netsh commands will fail.";
            lblInstall.AutoSize = false;
            lblInstall.TextAlign = ContentAlignment.MiddleLeft;
            lblInstall.SetBounds(8, 0, 240, 36);
            pnlInstall.Controls.Add(lblInstall);

            btnInstall.Text = "Install silent launch";
            btnInstall.SetBounds(pnlInstall.Width - 152, 4, 144, 28);
            btnInstall.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            btnInstall.Click += (_, __) => DoInstall();
            pnlInstall.Controls.Add(btnInstall);
        }

        private void DoInstall()
        {
            btnInstall.Enabled = false;
            btnInstall.Text = "Installing...";
            Log("Registering scheduled task...");

            RegisterScheduledTask();
            Thread.Sleep(600);

            if (TaskIsRegistered())
            {
                Log("Installed. Relaunching...");
                Thread.Sleep(400);
                LaunchViaTask();
                Thread.Sleep(800);
                Application.Exit();
            }
            else
            {
                Log("Install cancelled or failed.");
                btnInstall.Enabled = true;
                btnInstall.Text = "Install silent launch";
            }
        }

        private void BuildHeader()
        {
            headerPanel.SetBounds(0, 0, ClientSize.Width, 90);
            headerPanel.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            Controls.Add(headerPanel);

            logoImage.SizeMode = PictureBoxSizeMode.Zoom;
            logoImage.BackColor = Color.Transparent;
            logoImage.Width = 400;
            logoImage.Height = 80;
            logoImage.Top = 5;

            try
            {
                logoImage.Image = Properties.Resources.Nomad_ip_ToolBox;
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

            ctxHeader.Items.Add(miTopMost);
            ctxHeader.Items.Add(new ToolStripSeparator());
            ctxHeader.Items.Add(miAbout);

            headerPanel.ContextMenuStrip = ctxHeader;
            logoImage.ContextMenuStrip = ctxHeader;
            ContextMenuStrip = ctxHeader;
        }

        private void CenterHeaderLogo()
        {
            logoImage.Left = Math.Max(0, (headerPanel.Width - logoImage.Width) / 2);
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
            cbAdapters.SelectedIndexChanged += (_, __) => RefreshNetworkStatus();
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
                int bannerSpace = InstallBannerShown ? pnlInstall.Height + Gap : 0;
                int targetClient = headerPanel.Height + Gap + bannerSpace + gbStatus.Height + Gap + MarginAll;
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
            // The banner is only added to the form when not admin. An un-added
            // panel still reports Visible = true, so check Parent instead.
            if (InstallBannerShown)
            {
                pnlInstall.Top = headerPanel.Bottom + Gap;
                pnlInstall.Width = ClientSize.Width - 24;
                gbStatus.Top = pnlInstall.Bottom + Gap;
            }
            else
            {
                gbStatus.Top = headerPanel.Bottom + Gap;
            }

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

            int row2W = 130 + gap + 130;
            int row2X = (gbToolsLog.Width - row2W) / 2;

            int y2 = y1 + btnH + 8;

            btnScanNetwork.SetBounds(row2X, y2, 130, btnH);
            btnReferenceUI.SetBounds(btnScanNetwork.Right + gap, y2, 130, btnH);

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
        private void LoadAdapters(bool keepSelection)
        {
            string prevId = "";
            if (keepSelection && cbAdapters.SelectedItem is AdapterItem prev)
                prevId = prev.Id;

            cbAdapters.Items.Clear();

            var allowedTypes = new HashSet<NetworkInterfaceType>
            {
                NetworkInterfaceType.Ethernet,
                NetworkInterfaceType.GigabitEthernet,
                NetworkInterfaceType.FastEthernetFx,
                NetworkInterfaceType.FastEthernetT,
                NetworkInterfaceType.Wireless80211
            };

            var list = new List<AdapterItem>();

            foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (!allowedTypes.Contains(ni.NetworkInterfaceType)) continue;
                if ((ni.Name ?? "").Contains("*")) continue;

                string desc = (ni.Description ?? "").ToLowerInvariant();
                string name = (ni.Name ?? "").ToLowerInvariant();

                string[] bad =
                {
                    "virtual","vmware","hyper-v","loopback","bluetooth","tunnel",
                    "tap","vpn","wireguard","tailscale","wintun","vethernet",
                    "filter","qos","wfp","packet scheduler","native wifi"
                };

                if (bad.Any(x => desc.Contains(x) || name.Contains(x))) continue;

                bool isUp = ni.OperationalStatus == OperationalStatus.Up;
                var props = ni.GetIPProperties();

                bool hasIpv4Bound = props.UnicastAddresses.Any(a =>
                    a.Address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork);

                if (!isUp && !hasIpv4Bound) continue;

                bool hasDefaultGateway = props.GatewayAddresses.Any(g =>
                    g.Address != null &&
                    g.Address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork &&
                    !g.Address.ToString().StartsWith("0."));

                bool isConnected = isUp && hasDefaultGateway;

                list.Add(new AdapterItem(ni.Name ?? "", ni.Id ?? "", isConnected));
            }

            var sorted = list
                .OrderByDescending(a => a.IsConnected)
                .ThenBy(a => a.Name, StringComparer.OrdinalIgnoreCase)
                .ToList();

            foreach (var a in sorted)
                cbAdapters.Items.Add(a);

            if (cbAdapters.Items.Count == 0)
            {
                Log("No eligible adapters found.");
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

            cbAdapters.SelectedIndex = pick;
            Log($"Adapters loaded: {cbAdapters.Items.Count}");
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
                // v3: runs netsh directly (app is expected to be elevated)
                // and waits for it, instead of a UAC prompt per command.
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

        private void OpenCommandPromptDocked()
        {
            try
            {
                string title = "nomad.ip ToolBox - CMD";
                string cmdLine = $"/k \"title {title} && cd /d C:\\ && mode con: cols=90 lines=28\"";

                var p = Process.Start(new ProcessStartInfo
                {
                    FileName = "cmd.exe",
                    Arguments = cmdLine,
                    UseShellExecute = true
                });

                Log("Opened CMD at C:\\>.");

                if (p == null) return;

                for (int i = 0; i < 40; i++)
                {
                    Thread.Sleep(50);
                    p.Refresh();

                    if (p.MainWindowHandle != IntPtr.Zero)
                    {
                        DockWindowToRight(p.MainWindowHandle);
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

        private void DockWindowToRight(IntPtr hwnd)
        {
            int x = Left + Width + 10;
            int y = Top;
            SetWindowPos(hwnd, IntPtr.Zero, x, y, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_SHOWWINDOW);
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

        [DllImport("user32.dll", SetLastError = true)]
        private static extern bool SetWindowPos(
            IntPtr hWnd, IntPtr hWndInsertAfter,
            int X, int Y, int cx, int cy, uint uFlags);

        // ========================= ELEVATION / SCHEDULED TASK (v3) =========================
        // Follows the exe name, e.g. "nomad.ip ToolBox v3".
        private static readonly string TaskName = Application.ProductName ?? "nomad.ip ToolBox";

        private static bool IsRunningAsAdmin()
        {
            using var id = WindowsIdentity.GetCurrent();
            return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
        }

        private static bool TaskIsRegistered()
        {
            try
            {
                using var p = Process.Start(new ProcessStartInfo
                {
                    FileName = "schtasks",
                    Arguments = $"/query /tn \"{TaskName}\"",
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true
                });
                p?.WaitForExit();
                return p != null && p.ExitCode == 0;
            }
            catch
            {
                return false;
            }
        }

        // Creates an on-demand task that runs this exe with highest privileges.
        // Needs one UAC prompt (runas) to create it.
        private static void RegisterScheduledTask()
        {
            string exe = Environment.ProcessPath ?? Application.ExecutablePath;
            string args = $"/create /tn \"{TaskName}\" /tr \"\\\"{exe}\\\"\" /sc ondemand /rl highest /f";
            try
            {
                using var p = Process.Start(new ProcessStartInfo
                {
                    FileName = "schtasks",
                    Arguments = args,
                    UseShellExecute = true,
                    Verb = "runas",
                    CreateNoWindow = true
                });
                p?.WaitForExit();
            }
            catch
            {
            }
        }

        private static void LaunchViaTask()
        {
            try
            {
                using var p = Process.Start(new ProcessStartInfo
                {
                    FileName = "schtasks",
                    Arguments = $"/run /tn \"{TaskName}\"",
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true
                });
                p?.WaitForExit();
            }
            catch
            {
            }
        }

        // ========================= MAIN =========================
        [STAThread]
        public static void Main()
        {
            Application.EnableVisualStyles();

            // Not elevated but the task exists: relaunch elevated via the task, then exit.
            if (!IsRunningAsAdmin() && TaskIsRegistered())
            {
                LaunchViaTask();
                return;
            }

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
        private readonly Label lblBuild = new Label();
        private readonly LinkLabel lnkWebsite = new LinkLabel();
        private readonly LinkLabel lnkEmail = new LinkLabel();
        private readonly Button btnOk = new Button();
        private readonly PictureBox logoCK = new PictureBox();

        public AboutForm()
        {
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

            lblVersion.Text = "Version " + Application.ProductVersion;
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

            lnkEmail.Text = "feedback@nomadtools.us";
            lnkEmail.AutoSize = true;
            lnkEmail.Top = 245;
            lnkEmail.LinkClicked += (_, __) =>
            {
                try
                {
                    Process.Start(new ProcessStartInfo
                    {
                        FileName = "mailto:feedback@nomadtools.us?subject=nomad.ip ToolBox Feedback v" + Application.ProductVersion,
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
