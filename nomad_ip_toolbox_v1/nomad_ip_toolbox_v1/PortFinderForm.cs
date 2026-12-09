using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Media;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace NomadIPUtility
{
    /// <summary>
    /// "Poor man's Fluke": plug into a switch port, press Listen, read what the switch announces
    /// over LLDP/CDP plus what the laptop sees on the port. Receive-only.
    /// </summary>
    public class PortFinderForm : Form
    {
        private static readonly Font BigFont = new Font("Segoe UI", 16f, FontStyle.Bold);
        private static readonly Font MedFont = new Font("Segoe UI", 10f);
        private static readonly Font SmlFont = new Font("Segoe UI", 8f);

        private readonly Action<string> log;

        private readonly ComboBox cbAdapter = new ComboBox();
        private readonly Button btnRefresh = new Button();
        private readonly NumericUpDown numSeconds = new NumericUpDown();
        private readonly CheckBox chkKeep = new CheckBox();
        private readonly Button btnListen = new Button();
        private readonly Button btnStop = new Button();
        private readonly Label lblStatus = new Label();

        private readonly Label vSwitch = new Label(), vPort = new Label(), vVlan = new Label(),
            vMgmt = new Label(), vVia = new Label();
        private readonly Label vLink = new Label(), vHostIp = new Label(), vGateway = new Label(),
            vDhcp = new Label(), vPing = new Label();
        private readonly Label vPoe = new Label(), vModel = new Label(), vSerial = new Label(),
            vFirmware = new Label(), vVlans = new Label();
        private readonly Button btnPing = new Button();

        private readonly TextBox tbLabel = new TextBox();
        private readonly Button btnAdd = new Button(), btnCopy = new Button(),
            btnExport = new Button(), btnClear = new Button();
        private readonly DataGridView dgv = new DataGridView();

        private CancellationTokenSource? cts;
        private LinkDiscoveryResult? current;
        private string currentLink = "", currentHostIp = "";

        private static readonly string[] LogColumns =
            { "Time", "Label", "Switch", "Port", "VLAN", "Mgmt IP", "Link", "Laptop IP",
              "Via", "PoE", "Model", "Serial", "Firmware", "VLANs" };

        public PortFinderForm(string? preferredAdapterId, Action<string> logCallback)
        {
            log = logCallback;
            Text = "nomad.ip Port Finder";
            Width = 520;
            Height = 820;
            MinimumSize = new Size(480, 640);
            FormBorderStyle = FormBorderStyle.Sizable;
            MaximizeBox = false;

            BuildUI();
            LoadAdapters(preferredAdapterId);
            FormClosing += (_, __) => { try { cts?.Cancel(); } catch { } };
        }

        // ========================= UI =========================
        private void BuildUI()
        {
            int x = 12, w = ClientSize.Width - 24, y = 12;
            var anchorLR = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;

            Controls.Add(new Label { Text = "Adapter", Left = x, Top = y + 4, Width = 60 });
            cbAdapter.DropDownStyle = ComboBoxStyle.DropDownList;
            cbAdapter.SetBounds(x + 62, y, w - 62 - 78, 24);
            cbAdapter.Anchor = anchorLR;
            cbAdapter.SelectedIndexChanged += (_, __) => ShowHostInfo(ping: false);
            Controls.Add(cbAdapter);

            btnRefresh.Text = "Refresh";
            btnRefresh.SetBounds(x + w - 72, y - 1, 72, 26);
            btnRefresh.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            btnRefresh.Click += (_, __) => LoadAdapters(SelectedAdapterId());
            Controls.Add(btnRefresh);

            y += 34;
            Controls.Add(new Label { Text = "Listen up to", Left = x, Top = y + 4, Width = 75 });
            numSeconds.SetBounds(x + 78, y, 55, 24);
            numSeconds.Minimum = 5; numSeconds.Maximum = 300; numSeconds.Value = 60;
            Controls.Add(numSeconds);
            Controls.Add(new Label { Text = "sec", Left = x + 136, Top = y + 4, Width = 30 });
            chkKeep.Text = "Keep listening (move port to port, it logs each one)";
            chkKeep.SetBounds(x + 170, y + 2, w - 170, 22);
            chkKeep.Anchor = anchorLR;
            Controls.Add(chkKeep);

            y += 32;
            btnListen.Text = "Listen";
            btnListen.Font = new Font("Segoe UI", 10f, FontStyle.Bold);
            btnListen.SetBounds(x, y, 110, 32);
            btnListen.Click += async (_, __) => await ListenAsync();
            Controls.Add(btnListen);

            btnStop.Text = "Stop";
            btnStop.SetBounds(x + 118, y, 80, 32);
            btnStop.Enabled = false;
            btnStop.Click += (_, __) => { try { cts?.Cancel(); } catch { } };
            Controls.Add(btnStop);

            lblStatus.SetBounds(x + 206, y + 8, w - 206, 22);
            lblStatus.Anchor = anchorLR;
            lblStatus.Text = PcapCapture.NpcapInstalled ? "Ready." : "Npcap not found - install it to hear the switch.";
            Controls.Add(lblStatus);

            // ---- What the switch says ----
            y += 42;
            var gbSwitch = Group("WHAT THE SWITCH SAYS", x, y, w, 158);
            Readout(gbSwitch, "SWITCH", vSwitch, 10, 18, BigFont);
            Readout(gbSwitch, "PORT", vPort, 10, 64, BigFont);
            Readout(gbSwitch, "VLAN", vVlan, 10, 128, MedFont, small: true);
            Readout(gbSwitch, "MGMT IP", vMgmt, 170, 128, MedFont, small: true);
            Readout(gbSwitch, "VIA", vVia, 330, 128, MedFont, small: true);

            // ---- What the laptop sees ----
            y = gbSwitch.Bottom + 8;
            var gbHost = Group("THIS PORT, AS THE LAPTOP SEES IT", x, y, w, 134);
            Row(gbHost, "Link", vLink, 20);
            Row(gbHost, "Laptop IP", vHostIp, 40);
            Row(gbHost, "Gateway", vGateway, 60);
            Row(gbHost, "DHCP", vDhcp, 80);
            btnPing.Text = "Ping gateway";
            btnPing.SetBounds(10, 102, 100, 24);
            btnPing.Click += (_, __) => ShowHostInfo(ping: true);
            gbHost.Controls.Add(btnPing);
            vPing.SetBounds(118, 106, gbHost.Width - 128, 20);
            vPing.Anchor = anchorLR;
            gbHost.Controls.Add(vPing);

            // ---- Extras ----
            y = gbHost.Bottom + 8;
            var gbExtra = Group("ALSO SENT BY THE SWITCH (WHEN IT SENDS IT)", x, y, w, 128);
            Row(gbExtra, "PoE", vPoe, 20);
            Row(gbExtra, "Model", vModel, 40);
            Row(gbExtra, "Serial", vSerial, 60);
            Row(gbExtra, "Firmware", vFirmware, 80);
            Row(gbExtra, "VLANs", vVlans, 100);

            // ---- Log ----
            y = gbExtra.Bottom + 8;
            Controls.Add(new Label { Text = "Label", Left = x, Top = y + 4, Width = 40 });
            tbLabel.SetBounds(x + 42, y, 110, 24);
            Controls.Add(tbLabel);
            AddBarButton(btnAdd, "Add to log", x + 158, y, 80, (_, __) => AddLogRow());
            AddBarButton(btnCopy, "Copy", x + 242, y, 55, (_, __) => CopyCurrent());
            AddBarButton(btnExport, "Export CSV", x + 301, y, 80, (_, __) => ExportCsv());
            AddBarButton(btnClear, "Clear", x + 385, y, 55, (_, __) => dgv.Rows.Clear());

            y += 32;
            dgv.SetBounds(x, y, w, ClientSize.Height - y - 12);
            dgv.Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right;
            dgv.ReadOnly = true;
            dgv.AllowUserToAddRows = false;
            dgv.AllowUserToResizeRows = false;
            dgv.RowHeadersVisible = false;
            dgv.SelectionMode = DataGridViewSelectionMode.FullRowSelect;
            dgv.BackgroundColor = SystemColors.Window;
            dgv.BorderStyle = BorderStyle.FixedSingle;
            dgv.AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.DisplayedCells;
            foreach (var c in LogColumns) dgv.Columns.Add(c, c);
            Controls.Add(dgv);
        }

        private GroupBox Group(string title, int x, int y, int w, int h)
        {
            var gb = new GroupBox { Text = title };
            gb.SetBounds(x, y, w, h);
            gb.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            Controls.Add(gb);
            return gb;
        }

        private static void Readout(Control parent, string caption, Label value, int x, int y, Font font, bool small = false)
        {
            parent.Controls.Add(new Label
            {
                Text = caption, Font = SmlFont, ForeColor = Color.DimGray,
                Left = x, Top = small ? y - 14 : y, AutoSize = true
            });
            value.Text = "—";
            value.Font = font;
            value.AutoSize = false;
            value.SetBounds(x, small ? y : y + 14, small ? 155 : parent.Width - x - 10, small ? 22 : 32);
            if (!small) value.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            value.AutoEllipsis = true;
            parent.Controls.Add(value);
        }

        private static void Row(Control parent, string caption, Label value, int y)
        {
            parent.Controls.Add(new Label { Text = caption, Left = 10, Top = y, Width = 70, ForeColor = Color.DimGray });
            value.Text = "—";
            value.SetBounds(84, y, parent.Width - 94, 20);
            value.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            value.AutoEllipsis = true;
            parent.Controls.Add(value);
        }

        private void AddBarButton(Button b, string text, int x, int y, int w, EventHandler onClick)
        {
            b.Text = text;
            b.SetBounds(x, y - 1, w, 26);
            b.Click += onClick;
            Controls.Add(b);
        }

        // ========================= ADAPTERS =========================
        private sealed class AdapterChoice
        {
            public string Id = "", Label = "";
            public override string ToString() => Label;
        }

        private void LoadAdapters(string? preferId)
        {
            cbAdapter.Items.Clear();
            var items = new List<(int Rank, AdapterChoice Choice)>();
            foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (ni.NetworkInterfaceType == NetworkInterfaceType.Loopback ||
                    ni.NetworkInterfaceType == NetworkInterfaceType.Tunnel) continue;

                string low = (ni.Name + " " + ni.Description).ToLowerInvariant();
                bool wired = ni.NetworkInterfaceType == NetworkInterfaceType.Ethernet ||
                             ni.NetworkInterfaceType == NetworkInterfaceType.GigabitEthernet;
                bool virt = new[] { "virtual", "vmware", "hyper-v", "vpn", "tap", "bluetooth", "wan miniport" }
                    .Any(low.Contains);
                int rank = (wired && !virt ? 0 : 2) + (ni.OperationalStatus == OperationalStatus.Up ? 0 : 1);
                string state = ni.OperationalStatus == OperationalStatus.Up ? "" : " (no link)";
                items.Add((rank, new AdapterChoice { Id = ni.Id, Label = $"{ni.Name} - {ni.Description}{state}" }));
            }

            foreach (var it in items.OrderBy(i => i.Rank).ThenBy(i => i.Choice.Label))
                cbAdapter.Items.Add(it.Choice);

            int idx = 0;
            if (!string.IsNullOrEmpty(preferId))
                for (int i = 0; i < cbAdapter.Items.Count; i++)
                    if (((AdapterChoice)cbAdapter.Items[i]!).Id == preferId) { idx = i; break; }
            if (cbAdapter.Items.Count > 0) cbAdapter.SelectedIndex = idx;
        }

        private string? SelectedAdapterId() => (cbAdapter.SelectedItem as AdapterChoice)?.Id;

        public void SelectAdapter(string? id)
        {
            if (string.IsNullOrEmpty(id)) return;
            for (int i = 0; i < cbAdapter.Items.Count; i++)
                if (((AdapterChoice)cbAdapter.Items[i]!).Id == id) { cbAdapter.SelectedIndex = i; return; }
        }

        // ========================= HOST INFO =========================
        private void ShowHostInfo(bool ping)
        {
            var ni = NetworkInterface.GetAllNetworkInterfaces().FirstOrDefault(n => n.Id == SelectedAdapterId());
            if (ni == null) return;

            string status = ni.OperationalStatus == OperationalStatus.Up ? "Up" : ni.OperationalStatus.ToString();
            currentLink = ni.OperationalStatus == OperationalStatus.Up && ni.Speed > 0 ? FormatSpeed(ni.Speed) : "";
            vLink.Text = currentLink == "" ? status : $"{status} / {currentLink}";

            string gw = "";
            try
            {
                var props = ni.GetIPProperties();
                var v4 = props.UnicastAddresses.FirstOrDefault(a => a.Address.AddressFamily == AddressFamily.InterNetwork);
                currentHostIp = v4?.Address.ToString() ?? "";
                vHostIp.Text = v4 == null ? "—" : $"{currentHostIp}  ({v4.IPv4Mask})";
                if (currentHostIp.StartsWith("169.254.")) vHostIp.Text += "  self-assigned, no DHCP answer";

                gw = props.GatewayAddresses.Select(g => g.Address)
                    .FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork)?.ToString() ?? "";
                vGateway.Text = gw == "" ? "—" : gw;

                bool dhcp = props.GetIPv4Properties()?.IsDhcpEnabled ?? false;
                string server = props.DhcpServerAddresses.FirstOrDefault()?.ToString() ?? "";
                vDhcp.Text = dhcp ? (server == "" ? "On" : $"On  (server {server})") : "Off (static)";
            }
            catch
            {
                vHostIp.Text = vGateway.Text = vDhcp.Text = "—";
            }

            if (!ping) return;
            if (gw == "") { vPing.Text = "no gateway to ping"; return; }
            vPing.Text = $"pinging {gw}...";
            Task.Run(() =>
            {
                string text;
                try
                {
                    using var p = new Ping();
                    var r = p.Send(gw, 1000);
                    text = r.Status == IPStatus.Success ? $"{gw}: OK {r.RoundtripTime} ms" : $"{gw}: no reply";
                }
                catch { text = $"{gw}: ping error"; }
                Post(() => vPing.Text = text);
            });
        }

        private static string FormatSpeed(long bps) =>
            bps >= 1_000_000_000 ? $"{bps / 1_000_000_000.0:0.#} Gbps" : $"{bps / 1_000_000} Mbps";

        // ========================= LISTEN =========================
        private async Task ListenAsync()
        {
            string? id = SelectedAdapterId();
            if (id == null) { lblStatus.Text = "Pick an adapter."; return; }

            cts = new CancellationTokenSource();
            var token = cts.Token;
            int seconds = (int)numSeconds.Value;
            btnListen.Enabled = false; btnStop.Enabled = true; cbAdapter.Enabled = false;
            ShowHostInfo(ping: false);
            log("Port Finder: listening for LLDP/CDP...");

            try
            {
                string lastKey = "";
                do
                {
                    var res = await Task.Run(() => PcapCapture.Listen(id, seconds, token,
                        remaining => Post(() => lblStatus.Text = $"Listening... {remaining}s")), token);

                    if (token.IsCancellationRequested) break;
                    ShowHostInfo(ping: false);

                    if (res == null)
                    {
                        lblStatus.Text = $"Nothing heard in {seconds}s. Switch may have LLDP/CDP off, or wrong adapter.";
                        log("Port Finder: nothing heard.");
                        if (!chkKeep.Checked) break;
                        continue;
                    }

                    ShowResult(res);
                    string key = res.SwitchName + "|" + res.PortDisplay;
                    lblStatus.Text = $"Heard {res.Proto} at {DateTime.Now:HH:mm:ss}.";
                    if (key != lastKey)
                    {
                        SystemSounds.Asterisk.Play();
                        log($"Port Finder: {res.SwitchName} port {res.PortDisplay} VLAN {res.Vlan}");
                        if (chkKeep.Checked) AddLogRow();
                        lastKey = key;
                    }
                    if (chkKeep.Checked) await Task.Delay(1000, token);
                }
                while (chkKeep.Checked && !token.IsCancellationRequested);
            }
            catch (OperationCanceledException) { }
            catch (CaptureUnavailableException ex)
            {
                lblStatus.Text = "Capture unavailable.";
                log("Port Finder: " + ex.Message.Split('\n')[0]);
                MessageBox.Show(this, ex.Message, "Port Finder", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }
            catch (Exception ex)
            {
                lblStatus.Text = "Error: " + ex.Message;
                log("Port Finder error: " + ex.Message);
            }
            finally
            {
                if (token.IsCancellationRequested) lblStatus.Text = "Stopped.";
                if (!IsDisposed) { btnListen.Enabled = true; btnStop.Enabled = false; cbAdapter.Enabled = true; }
            }
        }

        private void ShowResult(LinkDiscoveryResult r)
        {
            current = r;
            vSwitch.Text = Dash(r.SwitchName == "" ? "(no name sent)" : r.SwitchName);
            vPort.Text = Dash(r.PortDisplay);
            vVlan.Text = Dash(r.Vlan);
            vMgmt.Text = Dash(r.MgmtIp);
            vVia.Text = Dash(r.Proto);
            vPoe.Text = Dash(r.Poe);
            vModel.Text = Dash(r.Model == "" ? r.Platform : r.Model);
            vSerial.Text = Dash(r.Serial);
            vFirmware.Text = Dash(r.Firmware);
            vVlans.Text = Dash(r.VlansDisplay);
        }

        private static string Dash(string s) => string.IsNullOrWhiteSpace(s) ? "—" : s;

        // ========================= LOG / EXPORT =========================
        private void AddLogRow()
        {
            var r = current;
            if (r == null) { lblStatus.Text = "Nothing to log yet - press Listen."; return; }
            dgv.Rows.Add(DateTime.Now.ToString("HH:mm:ss"), tbLabel.Text.Trim(), r.SwitchName, r.PortDisplay,
                r.Vlan, r.MgmtIp, currentLink, currentHostIp, r.Proto, r.Poe,
                r.Model == "" ? r.Platform : r.Model, r.Serial, r.Firmware, r.VlansDisplay);
            dgv.FirstDisplayedScrollingRowIndex = dgv.Rows.Count - 1;
            tbLabel.Clear();
        }

        private void CopyCurrent()
        {
            var r = current;
            if (r == null) return;
            string text = $"{r.SwitchName} port {r.PortDisplay}" + (r.Vlan == "" ? "" : $" VLAN {r.Vlan}");
            try { Clipboard.SetText(text); lblStatus.Text = "Copied: " + text; } catch { }
        }

        private void ExportCsv()
        {
            if (dgv.Rows.Count == 0) { lblStatus.Text = "Log is empty."; return; }
            using var dlg = new SaveFileDialog
            {
                Filter = "CSV (*.csv)|*.csv",
                FileName = $"port-finder-{DateTime.Now:yyyyMMdd-HHmm}.csv"
            };
            if (dlg.ShowDialog(this) != DialogResult.OK) return;

            var sb = new StringBuilder();
            sb.AppendLine(string.Join(",", LogColumns.Select(Csv)));
            foreach (DataGridViewRow row in dgv.Rows)
                sb.AppendLine(string.Join(",", row.Cells.Cast<DataGridViewCell>().Select(c => Csv(c.Value?.ToString() ?? ""))));
            File.WriteAllText(dlg.FileName, sb.ToString(), new UTF8Encoding(true));
            lblStatus.Text = "Saved " + Path.GetFileName(dlg.FileName);
            log("Port Finder: exported " + dlg.FileName);
        }

        private static string Csv(string s)
        {
            if (s.Length > 0 && "=+-@".IndexOf(s[0]) >= 0) s = "'" + s;   // stop Excel treating it as a formula
            return s.IndexOfAny(new[] { ',', '"', '\n', '\r' }) >= 0 ? "\"" + s.Replace("\"", "\"\"") + "\"" : s;
        }

        private void Post(Action a)
        {
            if (IsDisposed) return;
            try { if (InvokeRequired) BeginInvoke(a); else a(); } catch (ObjectDisposedException) { } catch (InvalidOperationException) { }
        }
    }
}
