using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

namespace NomadIPUtility
{
    public sealed class CaptureUnavailableException : Exception
    {
        public CaptureUnavailableException(string message) : base(message) { }
    }

    /// <summary>
    /// Receive-only LLDP/CDP listener on top of Npcap (wpcap.dll), called directly so the
    /// exe needs no extra libraries. Nothing is ever transmitted.
    /// </summary>
    public static class PcapCapture
    {
        private static readonly string NpcapDir = Path.Combine(Environment.SystemDirectory, "Npcap");
        private static bool dllPathSet;

        public static bool NpcapInstalled =>
            File.Exists(Path.Combine(NpcapDir, "wpcap.dll")) ||
            File.Exists(Path.Combine(Environment.SystemDirectory, "wpcap.dll"));

        private static void EnsureLoaded()
        {
            if (!NpcapInstalled)
                throw new CaptureUnavailableException(
                    "Npcap isn't installed on this laptop. Port Finder needs it to hear LLDP/CDP.\n" +
                    "Install it from https://npcap.com, then try again.");

            if (!dllPathSet && Directory.Exists(NpcapDir))
            {
                SetDllDirectory(NpcapDir);
                dllPathSet = true;
            }
        }

        /// <summary>Npcap's device name for a Windows adapter ID (the {GUID}).</summary>
        public static string DeviceNameFor(string adapterId) => @"\Device\NPF_" + adapterId;

        /// <summary>
        /// Listen on one adapter until an announcement arrives, time runs out or stop is asked.
        /// Returns null when nothing was heard.
        /// </summary>
        public static LinkDiscoveryResult? Listen(string adapterId, int seconds,
            CancellationToken token, Action<int>? onTick = null)
        {
            EnsureLoaded();

            var errbuf = new byte[256];
            IntPtr handle;
            try
            {
                // snaplen 2048, promiscuous on (LLDP goes to a multicast MAC some NICs drop otherwise),
                // 250 ms read timeout so we can check the clock and the Stop button.
                handle = pcap_open_live(DeviceNameFor(adapterId), 2048, 1, 250, errbuf);
            }
            catch (DllNotFoundException)
            {
                throw new CaptureUnavailableException("Couldn't load Npcap (wpcap.dll). Try reinstalling Npcap.");
            }
            catch (EntryPointNotFoundException)
            {
                throw new CaptureUnavailableException("The installed wpcap.dll isn't a working Npcap. Try reinstalling Npcap.");
            }

            if (handle == IntPtr.Zero)
                throw new CaptureUnavailableException("Couldn't listen on that adapter: " + ErrText(errbuf));

            IntPtr prog = Marshal.AllocHGlobal(16);                         // struct bpf_program
            try
            {
                for (int i = 0; i < 16; i++) Marshal.WriteByte(prog, i, 0);
                if (pcap_compile(handle, prog, LinkDiscovery.CaptureFilter, 1, 0xFFFFFFFF) != 0 ||
                    pcap_setfilter(handle, prog) != 0)
                    throw new CaptureUnavailableException("Couldn't set the capture filter: " + LastError(handle));

                return ReadLoop(handle, seconds, token, onTick);
            }
            finally
            {
                try { pcap_freecode(prog); } catch { }
                Marshal.FreeHGlobal(prog);
                pcap_close(handle);
            }
        }

        private static LinkDiscoveryResult? ReadLoop(IntPtr handle, int seconds, CancellationToken token, Action<int>? onTick)
        {
            var got = new List<LinkDiscoveryResult>();
            var clock = Stopwatch.StartNew();
            double? firstAt = null;
            int lastTick = -1;

            while (clock.Elapsed.TotalSeconds < seconds && !token.IsCancellationRequested)
            {
                int rc = pcap_next_ex(handle, out IntPtr hdr, out IntPtr data);
                if (rc == 1 && hdr != IntPtr.Zero && data != IntPtr.Zero)
                {
                    // struct pcap_pkthdr on Windows: timeval (2 x 32-bit), then caplen, len.
                    int caplen = Marshal.ReadInt32(hdr, 8);
                    if (caplen > 0 && caplen <= 65535)
                    {
                        var frame = new byte[caplen];
                        Marshal.Copy(data, frame, 0, caplen);
                        var res = LinkDiscovery.ParseFrame(frame);
                        if (res != null)
                        {
                            got.Add(res);
                            firstAt ??= clock.Elapsed.TotalSeconds;
                        }
                    }
                }
                else if (rc < 0)
                {
                    throw new CaptureUnavailableException("Capture stopped: " + LastError(handle));
                }

                int remaining = Math.Max(0, seconds - (int)clock.Elapsed.TotalSeconds);
                if (remaining != lastTick) { lastTick = remaining; onTick?.Invoke(remaining); }

                // LLDP has what we need; after CDP alone, give LLDP 3 more seconds to show up.
                bool haveBoth = got.Any(g => g.Proto == "LLDP") && got.Any(g => g.Proto == "CDP");
                if (got.Count > 0 && (haveBoth || clock.Elapsed.TotalSeconds - firstAt > 3))
                    break;
            }

            if (got.Count == 0) return null;
            var result = got.FirstOrDefault(g => g.Proto == "LLDP") ?? got[0];
            foreach (var g in got)
                if (!ReferenceEquals(g, result)) result.Merge(g);
            return result;
        }

        private static string ErrText(byte[] buf)
        {
            int n = Array.IndexOf(buf, (byte)0);
            return Encoding.ASCII.GetString(buf, 0, n < 0 ? buf.Length : n).Trim();
        }

        private static string LastError(IntPtr handle)
        {
            try { return Marshal.PtrToStringAnsi(pcap_geterr(handle)) ?? "unknown error"; }
            catch { return "unknown error"; }
        }

        // ---------------- Native ----------------
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool SetDllDirectory(string lpPathName);

        [DllImport("wpcap.dll", CharSet = CharSet.Ansi, CallingConvention = CallingConvention.Cdecl)]
        private static extern IntPtr pcap_open_live(string device, int snaplen, int promisc, int toMs, byte[] errbuf);

        [DllImport("wpcap.dll", CharSet = CharSet.Ansi, CallingConvention = CallingConvention.Cdecl)]
        private static extern int pcap_compile(IntPtr p, IntPtr fp, string str, int optimize, uint netmask);

        [DllImport("wpcap.dll", CallingConvention = CallingConvention.Cdecl)]
        private static extern int pcap_setfilter(IntPtr p, IntPtr fp);

        [DllImport("wpcap.dll", CallingConvention = CallingConvention.Cdecl)]
        private static extern void pcap_freecode(IntPtr fp);

        [DllImport("wpcap.dll", CallingConvention = CallingConvention.Cdecl)]
        private static extern int pcap_next_ex(IntPtr p, out IntPtr pktHeader, out IntPtr pktData);

        [DllImport("wpcap.dll", CallingConvention = CallingConvention.Cdecl)]
        private static extern IntPtr pcap_geterr(IntPtr p);

        [DllImport("wpcap.dll", CallingConvention = CallingConvention.Cdecl)]
        private static extern void pcap_close(IntPtr p);
    }
}
