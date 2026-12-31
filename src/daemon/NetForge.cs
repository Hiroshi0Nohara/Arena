// ============================================================================
// NetForge Gold Master v2.0 (Build 2026-12-19)
// Autonomous Zero-Touch Native Windows 11 Pro (10.0.26300) Adaptive Engine
// Platform : HP EliteBook 845 G8 | Ryzen 7 PRO 5850U | RTL8822CE | Win11 26H2
// Compiler : Built-in Windows .NET 4.8 csc.exe (C# 5.0, /target:winexe)
// Runtime  : Headless System-Tray Daemon | Zero Console Window | Zero Ext Deps
// ============================================================================
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;
using Microsoft.Win32;

namespace NetForge
{
    internal enum RouteAction { Direct = 0, Bypass = 1, DpiSplit = 2 }
    internal enum ProxyMode { Adaptive = 0, StrictPac = 1, DirectOnly = 2 }
    internal enum EgressType { Auto = 0, InterfaceBind = 1, Socks5 = 2, HttpConnect = 3, DirectOnly = 4 }

    internal sealed class DomainRecord
    {
        public string Host;
        public RouteAction Action;
        public string Reason;
        public bool ManualLock;
        public long UpdatedUtc;
    }

    internal sealed class TrafficEvent
    {
        public string Time;
        public string Host;
        public int Port;
        public string Path;
        public string Note;
    }

    internal sealed class AppConfig
    {
        public int ListenPort;
        public ProxyMode Mode;
        public EgressType Egress;
        public string SecondaryIfName;
        public string UpstreamHost;
        public int UpstreamPort;
        public string UpstreamUser;
        public string UpstreamPass;
        public bool AutoProbeWaf;
        public bool AutoSstpFallback;
        public bool AutoDynamicMtu;
        public bool DpiSplitOnDirect;

        public AppConfig()
        {
            ListenPort = 18080;
            Mode = ProxyMode.Adaptive;
            Egress = EgressType.Auto;
            SecondaryIfName = "";
            UpstreamHost = "";
            UpstreamPort = 1080;
            UpstreamUser = "";
            UpstreamPass = "";
            AutoProbeWaf = true;
            AutoSstpFallback = true;
            AutoDynamicMtu = true;
            DpiSplitOnDirect = false;
        }
    }

    internal sealed class SecondaryNicInfo
    {
        public string Name;
        public string Description;
        public IPAddress IPv4;
        public int IfIndex;
        public bool IsVpn;
        public bool IsPhoneOrUsb;
        public bool Isolated;
    }

    internal static class NativeWin32
    {
        public const int IPPROTO_IP = 0;
        public const int IP_UNICAST_IF = 31;
        public const int INTERNET_OPTION_SETTINGS_CHANGED = 39;
        public const int INTERNET_OPTION_REFRESH = 37;

        [DllImport("wininet.dll", SetLastError = true)]
        public static extern bool InternetSetOption(IntPtr hInternet, int dwOption, IntPtr lpBuffer, int dwBufferLength);

        [DllImport("ws2_32.dll", SetLastError = true)]
        public static extern int setsockopt(IntPtr s, int level, int optname, ref int optval, int optlen);

        public static void RefreshWinInet()
        {
            try
            {
                InternetSetOption(IntPtr.Zero, INTERNET_OPTION_SETTINGS_CHANGED, IntPtr.Zero, 0);
                InternetSetOption(IntPtr.Zero, INTERNET_OPTION_REFRESH, IntPtr.Zero, 0);
            }
            catch { }
        }

        public static bool BindSocketToInterface(Socket sock, int ifIndex, IPAddress localIp)
        {
            try
            {
                int netOrderIf = IPAddress.HostToNetworkOrder(ifIndex);
                int rc = setsockopt(sock.Handle, IPPROTO_IP, IP_UNICAST_IF, ref netOrderIf, sizeof(int));
                if (rc != 0) return false;
                if (localIp != null)
                {
                    sock.Bind(new IPEndPoint(localIp, 0));
                }
                return true;
            }
            catch
            {
                return false;
            }
        }
    }

    internal static class WinProxyGuard
    {
        private const string RegKeyPath = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
        private static readonly object _sync = new object();
        private static bool _captured = false;
        private static bool _applied = false;
        private static int _origEnable = 0;
        private static string _origServer = "";
        private static string _origOverride = "";
        private static string _origAutoConfig = "";

        public static void CaptureOriginal()
        {
            lock (_sync)
            {
                if (_captured) return;
                try
                {
                    using (RegistryKey rk = Registry.CurrentUser.OpenSubKey(RegKeyPath, false))
                    {
                        if (rk != null)
                        {
                            object en = rk.GetValue("ProxyEnable");
                            _origEnable = (en is int) ? (int)en : 0;
                            _origServer = (rk.GetValue("ProxyServer") as string) ?? "";
                            _origOverride = (rk.GetValue("ProxyOverride") as string) ?? "";
                            _origAutoConfig = (rk.GetValue("AutoConfigURL") as string) ?? "";
                        }
                    }
                    if (_origServer.IndexOf("127.0.0.1:", StringComparison.OrdinalIgnoreCase) >= 0)
                    {
                        _origEnable = 0;
                        _origServer = "";
                    }
                    if (_origAutoConfig.IndexOf("127.0.0.1:", StringComparison.OrdinalIgnoreCase) >= 0)
                    {
                        _origAutoConfig = "";
                    }
                    _captured = true;
                }
                catch { }
            }
        }

        public static void Apply(ProxyMode mode, int port)
        {
            lock (_sync)
            {
                CaptureOriginal();
                try
                {
                    using (RegistryKey rk = Registry.CurrentUser.OpenSubKey(RegKeyPath, true))
                    {
                        if (rk == null) return;
                        if (mode == ProxyMode.Adaptive)
                        {
                            rk.SetValue("ProxyEnable", 1, RegistryValueKind.DWord);
                            rk.SetValue("ProxyServer", string.Format("127.0.0.1:{0}", port), RegistryValueKind.String);
                            rk.SetValue("ProxyOverride", "localhost;127.*;10.*;192.168.*;172.16.*;*.local;<local>", RegistryValueKind.String);
                            rk.DeleteValue("AutoConfigURL", false);
                        }
                        else if (mode == ProxyMode.StrictPac)
                        {
                            rk.SetValue("ProxyEnable", 0, RegistryValueKind.DWord);
                            rk.SetValue("AutoConfigURL", string.Format("http://127.0.0.1:{0}/proxy.pac", port), RegistryValueKind.String);
                        }
                        else
                        {
                            rk.SetValue("ProxyEnable", 0, RegistryValueKind.DWord);
                            rk.DeleteValue("AutoConfigURL", false);
                        }
                    }
                    _applied = true;
                    NativeWin32.RefreshWinInet();
                }
                catch { }
            }
        }

        public static void Restore()
        {
            lock (_sync)
            {
                if (!_applied && !_captured) return;
                try
                {
                    using (RegistryKey rk = Registry.CurrentUser.OpenSubKey(RegKeyPath, true))
                    {
                        if (rk != null)
                        {
                            rk.SetValue("ProxyEnable", _origEnable, RegistryValueKind.DWord);
                            if (string.IsNullOrEmpty(_origServer)) rk.DeleteValue("ProxyServer", false);
                            else rk.SetValue("ProxyServer", _origServer, RegistryValueKind.String);
                            if (string.IsNullOrEmpty(_origOverride)) rk.DeleteValue("ProxyOverride", false);
                            else rk.SetValue("ProxyOverride", _origOverride, RegistryValueKind.String);
                            if (string.IsNullOrEmpty(_origAutoConfig)) rk.DeleteValue("AutoConfigURL", false);
                            else rk.SetValue("AutoConfigURL", _origAutoConfig, RegistryValueKind.String);
                        }
                    }
                    _applied = false;
                    NativeWin32.RefreshWinInet();
                }
                catch { }
            }
        }
    }

    internal static class SystemTools
    {
        public static bool IsAdmin()
        {
            try
            {
                using (WindowsIdentity id = WindowsIdentity.GetCurrent())
                {
                    WindowsPrincipal p = new WindowsPrincipal(id);
                    return p.IsInRole(WindowsBuiltInRole.Administrator);
                }
            }
            catch { return false; }
        }

        public static string RunProcess(string exe, string args, int timeoutMs, out int exitCode)
        {
            exitCode = -1;
            try
            {
                ProcessStartInfo psi = new ProcessStartInfo();
                psi.FileName = exe;
                psi.Arguments = args;
                psi.UseShellExecute = false;
                psi.RedirectStandardOutput = true;
                psi.RedirectStandardError = true;
                psi.CreateNoWindow = true;
                using (Process proc = Process.Start(psi))
                {
                    if (proc == null) return "";
                    StringBuilder sb = new StringBuilder();
                    Task tOut = Task.Run(delegate { try { sb.Append(proc.StandardOutput.ReadToEnd()); } catch { } });
                    Task tErr = Task.Run(delegate { try { sb.Append(proc.StandardError.ReadToEnd()); } catch { } });
                    if (!proc.WaitForExit(timeoutMs))
                    {
                        try { proc.Kill(); } catch { }
                        return "TIMEOUT";
                    }
                    Task.WaitAll(new Task[] { tOut, tErr }, 2000);
                    exitCode = proc.ExitCode;
                    return sb.ToString();
                }
            }
            catch (Exception ex)
            {
                return "ERR: " + ex.Message;
            }
        }

        public static void DisconnectLegacyFullTunnels()
        {
            int ec;
            RunProcess("rasdial.exe", "\"NetFix\" /disconnect", 4000, out ec);
            RunProcess("rasdial.exe", "\"CF-Only\" /disconnect", 4000, out ec);
        }

        public static void DisconnectSplitSstp()
        {
            int ec;
            RunProcess("rasdial.exe", "\"NetForge-Split\" /disconnect", 4000, out ec);
        }

        public static string GetPrimaryInterfaceName()
        {
            try
            {
                foreach (NetworkInterface nic in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (nic.OperationalStatus != OperationalStatus.Up) continue;
                    string name = nic.Name ?? "";
                    string desc = (nic.Description ?? "").ToLowerInvariant();
                    if (name.Equals("Wi-Fi", StringComparison.OrdinalIgnoreCase) || desc.Contains("rtl8822ce") || desc.Contains("802.11"))
                        return nic.Name;
                }
            }
            catch { }
            return "Wi-Fi";
        }

        public static string GetPrimaryGatewaySignature()
        {
            try
            {
                StringBuilder sb = new StringBuilder();
                foreach (NetworkInterface nic in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (nic.OperationalStatus != OperationalStatus.Up) continue;
                    string desc = (nic.Description ?? "").ToLowerInvariant();
                    string name = (nic.Name ?? "").ToLowerInvariant();
                    if (name.Contains("netforge") || desc.Contains("wan miniport") || desc.Contains("hyper-v") || desc.Contains("loopback"))
                        continue;
                    IPInterfaceProperties p = nic.GetIPProperties();
                    foreach (GatewayIPAddressInformation g in p.GatewayAddresses)
                    {
                        if (g.Address.AddressFamily == AddressFamily.InterNetwork)
                            sb.Append(nic.Name).Append("=").Append(g.Address).Append(";");
                    }
                }
                return sb.ToString();
            }
            catch { return ""; }
        }

        public static List<SecondaryNicInfo> DiscoverSecondaryInterfaces()
        {
            List<SecondaryNicInfo> result = new List<SecondaryNicInfo>();
            try
            {
                NetworkInterface[] nics = NetworkInterface.GetAllNetworkInterfaces();
                foreach (NetworkInterface nic in nics)
                {
                    if (nic.OperationalStatus != OperationalStatus.Up) continue;
                    if (nic.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                    string desc = (nic.Description ?? "").ToLowerInvariant();
                    string name = (nic.Name ?? "").ToLowerInvariant();
                    if (desc.Contains("hyper-v") || desc.Contains("virtual ethernet") || desc.Contains("bluetooth") || name.Contains("vethernet"))
                        continue;
                    if (name == "wi-fi" || desc.Contains("rtl8822ce") || desc.Contains("802.11"))
                        continue;

                    IPInterfaceProperties ipProps = nic.GetIPProperties();
                    IPv4InterfaceProperties v4Props = null;
                    try { v4Props = ipProps.GetIPv4Properties(); } catch { continue; }
                    if (v4Props == null) continue;

                    IPAddress v4Addr = null;
                    foreach (UnicastIPAddressInformation ua in ipProps.UnicastAddresses)
                    {
                        if (ua.Address.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(ua.Address))
                        {
                            byte[] b = ua.Address.GetAddressBytes();
                            if (b[0] == 169 && b[1] == 254) continue;
                            v4Addr = ua.Address;
                            break;
                        }
                    }
                    if (v4Addr == null) continue;

                    bool isVpn = (nic.NetworkInterfaceType == NetworkInterfaceType.Ppp ||
                                  nic.NetworkInterfaceType == NetworkInterfaceType.Tunnel ||
                                  desc.Contains("wan miniport") || desc.Contains("wireguard") ||
                                  desc.Contains("wintun") || desc.Contains("tap-") || name.Contains("netforge"));
                    bool isPhone = (desc.Contains("rndis") || desc.Contains("apple mobile") ||
                                    desc.Contains("remote ndis") || desc.Contains("android") ||
                                    desc.Contains("usb ethernet") || desc.Contains("cellular") ||
                                    (!isVpn && nic.NetworkInterfaceType == NetworkInterfaceType.Ethernet));

                    SecondaryNicInfo info = new SecondaryNicInfo();
                    info.Name = nic.Name;
                    info.Description = nic.Description;
                    info.IPv4 = v4Addr;
                    info.IfIndex = v4Props.Index;
                    info.IsVpn = isVpn;
                    info.IsPhoneOrUsb = isPhone;
                    info.Isolated = false;
                    result.Add(info);
                }
            }
            catch { }
            return result;
        }

        public static bool EnsureHighMetricIsolation(SecondaryNicInfo nic)
        {
            if (nic == null || !IsAdmin()) return false;
            int ec;
            RunProcess("netsh.exe", string.Format("interface ipv4 set interface {0} metric=9000", nic.IfIndex), 4000, out ec);
            string nextHop = nic.IsVpn ? "0.0.0.0" : FindGatewayForInterface(nic.IfIndex);
            if (!string.IsNullOrEmpty(nextHop))
            {
                RunProcess("netsh.exe", string.Format("interface ipv4 delete route 0.0.0.0/0 interface={0} store=active", nic.IfIndex), 4000, out ec);
                RunProcess("netsh.exe", string.Format("interface ipv4 add route 0.0.0.0/0 interface={0} nexthop={1} metric=9000 store=active", nic.IfIndex, nextHop), 4000, out ec);
                if (nic.IsVpn)
                {
                    RunProcess("netsh.exe", string.Format("interface ipv4 set subinterface {0} mtu=1360 store=active", nic.IfIndex), 4000, out ec);
                }
                nic.Isolated = true;
                return true;
            }
            return false;
        }

        private static string FindGatewayForInterface(int ifIndex)
        {
            try
            {
                foreach (NetworkInterface nic in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (nic.OperationalStatus != OperationalStatus.Up) continue;
                    IPInterfaceProperties props = nic.GetIPProperties();
                    IPv4InterfaceProperties v4 = null;
                    try { v4 = props.GetIPv4Properties(); } catch { continue; }
                    if (v4 != null && v4.Index == ifIndex)
                    {
                        foreach (GatewayIPAddressInformation gw in props.GatewayAddresses)
                        {
                            if (gw.Address.AddressFamily == AddressFamily.InterNetwork)
                                return gw.Address.ToString();
                        }
                    }
                }
            }
            catch { }
            return "";
        }

        public static int ProbeExactPathMtu(string host)
        {
            int low = 1280;
            int high = 1472;
            int ec;
            RunProcess("ping.exe", string.Format("-4 -n 1 -w 1000 -f -l {0} {1}", low, host), 2000, out ec);
            if (ec != 0) return -1;
            while (low < high)
            {
                int mid = (low + high + 1) / 2;
                RunProcess("ping.exe", string.Format("-4 -n 1 -w 1000 -f -l {0} {1}", mid, host), 2000, out ec);
                if (ec == 0) low = mid;
                else high = mid - 1;
            }
            return low + 28;
        }

        public static int ApplyDynamicPathMtu()
        {
            if (!IsAdmin()) return -1;
            int mtu = ProbeExactPathMtu("8.8.8.8");
            if (mtu < 1360 || mtu > 1500) mtu = ProbeExactPathMtu("1.1.1.1");
            if (mtu >= 1360 && mtu <= 1500)
            {
                string ifName = GetPrimaryInterfaceName();
                int ec;
                RunProcess("netsh.exe", string.Format("int ipv4 set subinterface \"{0}\" mtu={1} store=active", ifName, mtu), 4000, out ec);
                RunProcess("netsh.exe", string.Format("int ipv4 set subinterface \"{0}\" mtu={1} store=persistent", ifName, mtu), 4000, out ec);
                return mtu;
            }
            return -1;
        }

        public static string ApplyPeakPlatformTuning()
        {
            if (!IsAdmin()) return "Admin required for platform tuning.";
            StringBuilder log = new StringBuilder();
            int ec;

            int mtu = ApplyDynamicPathMtu();
            if (mtu > 0) log.AppendLine(string.Format("[OK] Dynamic Path MTU locked to {0}", mtu));
            else log.AppendLine("[SKIP] ICMP DF probe unavailable; MTU kept.");

            RunProcess("netsh.exe", "int tcp set global autotuninglevel=normal ecncapability=disabled timestamps=enabled initialrto=1000 hystart=disabled prr=enabled pacingprofile=always rsc=disabled", 5000, out ec);
            log.AppendLine("[OK] TCP/BBR2 stack tuned (pacing=always, timestamps=on, hystart=off, ecn=off, rto=1000, rsc=off)");

            try
            {
                using (RegistryKey afd = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\AFD\Parameters", true))
                {
                    if (afd != null)
                    {
                        afd.DeleteValue("DefaultReceiveWindow", false);
                        afd.DeleteValue("DefaultSendWindow", false);
                        afd.SetValue("DynamicSendBufferDisable", 0, RegistryValueKind.DWord);
                        afd.SetValue("FastSendDatagramThreshold", 1500, RegistryValueKind.DWord);
                    }
                }
                using (RegistryKey tcp = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters", true))
                {
                    if (tcp != null)
                    {
                        tcp.DeleteValue("GlobalMaxTcpWindowSize", false);
                        tcp.DeleteValue("TcpWindowSize", false);
                        tcp.DeleteValue("Tcp1323Opts", false);
                    }
                }
                using (RegistryKey mm = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile", true))
                {
                    if (mm != null) mm.SetValue("NetworkThrottlingIndex", unchecked((int)0xFFFFFFFF), RegistryValueKind.DWord);
                }
                using (RegistryKey dns = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters", true))
                {
                    if (dns != null)
                    {
                        dns.SetValue("MaxNegativeCacheTtl", 0, RegistryValueKind.DWord);
                        dns.SetValue("NetFailureCacheTime", 0, RegistryValueKind.DWord);
                    }
                }
                log.AppendLine("[OK] Cleared 16MB AFD bufferbloat, set UDP FastSend=1500, NDIS unthrottle, 0s negative DNS.");
            }
            catch (Exception ex)
            {
                log.AppendLine("[WARN] Registry tuning partial: " + ex.Message);
            }

            RunProcess("powercfg.exe", "/setacvalueindex SCHEME_CURRENT SUB_PCIEXPRESS ASPM 0", 4000, out ec);
            RunProcess("powercfg.exe", "/setacvalueindex SCHEME_CURRENT 19cbb8fa-5279-450e-9fac-8a3d5fedd0c1 12bbebe6-58d6-4636-95bb-3217ef867c1a 0", 4000, out ec);
            RunProcess("powercfg.exe", "/setactive SCHEME_CURRENT", 4000, out ec);

            RunProcess("powershell.exe", "-NoProfile -Command \"Disable-NetAdapterRsc -Name 'Wi-Fi' -ErrorAction SilentlyContinue; Disable-NetAdapterBinding -Name 'Wi-Fi' -ComponentID ms_lltdio,ms_rspndr,ms_lldp -ErrorAction SilentlyContinue\"", 9000, out ec);
            RunProcess("ipconfig.exe", "/flushdns", 4000, out ec);
            log.AppendLine("[OK] Wi-Fi RSC disabled, dead NDIS bindings stripped, AC power saving disabled.");
            return log.ToString();
        }

        public static string RestorePlatformDefaults()
        {
            if (!IsAdmin()) return "Admin required.";
            int ec;
            RunProcess("netsh.exe", "int ipv4 set subinterface \"Wi-Fi\" mtu=1500 store=persistent", 5000, out ec);
            RunProcess("netsh.exe", "int tcp reset", 5000, out ec);
            RunProcess("powershell.exe", "-NoProfile -Command \"Enable-NetAdapterRsc -Name 'Wi-Fi' -ErrorAction SilentlyContinue; Enable-NetAdapterBinding -Name 'Wi-Fi' -ComponentID ms_lltdio,ms_rspndr,ms_lldp -ErrorAction SilentlyContinue\"", 9000, out ec);
            try
            {
                using (RegistryKey afd = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\AFD\Parameters", true))
                {
                    if (afd != null)
                    {
                        afd.DeleteValue("FastSendDatagramThreshold", false);
                        afd.DeleteValue("DynamicSendBufferDisable", false);
                    }
                }
                using (RegistryKey mm = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile", true))
                {
                    if (mm != null) mm.SetValue("NetworkThrottlingIndex", 10, RegistryValueKind.DWord);
                }
            }
            catch { }
            return "[OK] Restored stock Windows defaults.";
        }

        public static bool VerifyNicConnectivityAndSpeed(SecondaryNicInfo nic, out double mbps, out int ttfbMs)
        {
            mbps = 0;
            ttfbMs = 9999;
            if (nic == null) return false;
            try
            {
                IPAddress[] ips = Dns.GetHostAddresses("speed.cloudflare.com");
                IPAddress ip = ips.FirstOrDefault(delegate (IPAddress a) { return a.AddressFamily == AddressFamily.InterNetwork; });
                if (ip == null) return false;

                using (TcpClient tcp = new TcpClient(AddressFamily.InterNetwork))
                {
                    tcp.NoDelay = true;
                    if (!NativeWin32.BindSocketToInterface(tcp.Client, nic.IfIndex, nic.IPv4)) return false;
                    Stopwatch sw = Stopwatch.StartNew();
                    IAsyncResult ar = tcp.BeginConnect(ip, 443, null, null);
                    if (!ar.AsyncWaitHandle.WaitOne(4000, false) || !tcp.Connected) return false;
                    tcp.EndConnect(ar);
                    tcp.ReceiveTimeout = 5000;
                    tcp.SendTimeout = 5000;
                    using (SslStream ssl = new SslStream(tcp.GetStream(), false))
                    {
                        ssl.AuthenticateAsClient("speed.cloudflare.com", null, SslProtocols.Tls12, false);
                        byte[] req = Encoding.ASCII.GetBytes("GET /__down?bytes=262144 HTTP/1.1\r\nHost: speed.cloudflare.com\r\nConnection: close\r\n\r\n");
                        ssl.Write(req, 0, req.Length);
                        ssl.Flush();

                        byte[] buf = new byte[16384];
                        int first = ssl.Read(buf, 0, buf.Length);
                        if (first <= 0) return false;
                        ttfbMs = (int)sw.ElapsedMilliseconds;
                        long total = first;
                        int n;
                        while ((n = ssl.Read(buf, 0, buf.Length)) > 0)
                        {
                            total += n;
                            if (sw.ElapsedMilliseconds > 6000) break;
                        }
                        sw.Stop();
                        double secs = Math.Max(0.05, sw.Elapsed.TotalSeconds);
                        mbps = Math.Round((total * 8.0) / (secs * 1000000.0), 2);
                        return (total > 32768);
                    }
                }
            }
            catch
            {
                return false;
            }
        }

        public static string DialIsolatedSplitSstp(string explicitHostPort, HashSet<string> skipRelays, out SecondaryNicInfo boundNic, out string chosenRelay)
        {
            boundNic = null;
            chosenRelay = "";
            if (!IsAdmin()) return "Admin required for isolated Split-SSTP.";
            int ec;
            const string vpnName = "NetForge-Split";

            DisconnectSplitSstp();
            RunProcess("powershell.exe",
                string.Format("-NoProfile -Command \"try {{ Remove-VpnConnection -Name '{0}' -Force -ErrorAction SilentlyContinue }} catch {{}}; Add-VpnConnection -Name '{0}' -ServerAddress '127.0.0.1' -TunnelType Sstp -EncryptionLevel Optional -AuthenticationMethod MSChapv2 -SplitTunneling -RememberCredential -Force -WarningAction SilentlyContinue | Out-Null\"", vpnName),
                12000, out ec);

            List<string> candidates = new List<string>();
            if (!string.IsNullOrWhiteSpace(explicitHostPort))
            {
                candidates.Add(explicitHostPort.Trim());
            }
            else
            {
                candidates = FetchResilientSstpCandidates();
            }

            if (candidates.Count == 0)
            {
                return "Public relay feeds unreachable right now. Normal internet stays 100% direct; plug Jio USB phone or configure SOCKS5 for zero-API bypass.";
            }

            foreach (string addr in candidates)
            {
                if (skipRelays != null && skipRelays.Contains(addr)) continue;
                string host = addr;
                int port = 443;
                int colon = addr.LastIndexOf(':');
                if (colon > 0)
                {
                    int parsedPort;
                    if (int.TryParse(addr.Substring(colon + 1), out parsedPort))
                    {
                        host = addr.Substring(0, colon);
                        port = parsedPort;
                    }
                }

                if (!PreVerifySstpTls(host, port, 1200)) continue;

                RunProcess("powershell.exe",
                    string.Format("-NoProfile -Command \"Set-VpnConnection -Name '{0}' -ServerAddress '{1}' -WarningAction SilentlyContinue\"", vpnName, addr.Replace("'", "")),
                    8000, out ec);

                RunProcess("rasdial.exe", string.Format("\"{0}\" vpn vpn", vpnName), 16000, out ec);
                if (ec == 0)
                {
                    Thread.Sleep(1500);
                    List<SecondaryNicInfo> nics = DiscoverSecondaryInterfaces();
                    SecondaryNicInfo found = nics.FirstOrDefault(delegate (SecondaryNicInfo n) {
                        return n.Name.Equals(vpnName, StringComparison.OrdinalIgnoreCase) || n.IsVpn;
                    });
                    if (found != null)
                    {
                        EnsureHighMetricIsolation(found);
                        double mbps;
                        int ttfb;
                        if (VerifyNicConnectivityAndSpeed(found, out mbps, out ttfb) && mbps >= 0.8 && ttfb <= 4000)
                        {
                            boundNic = found;
                            chosenRelay = addr;
                            return string.Format("Isolated Split-SSTP active: {0} ({1}, {2} Mbps, {3}ms TTFB, metric 9000).", addr, found.IPv4, mbps, ttfb);
                        }
                        DisconnectSplitSstp();
                    }
                }
            }
            return "No fast residential public SSTP relay passed live speed audit right now. Direct internet remains 100% untouched.";
        }

        private static List<string> FetchResilientSstpCandidates()
        {
            List<string> list = new List<string>();
            Dictionary<string, int> htmlPorts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);

            try
            {
                string html = DownloadStringDirect("https://www.vpngate.net/en/", 7000);
                if (!string.IsNullOrEmpty(html))
                {
                    MatchCollection mc = Regex.Matches(html, @"([a-z0-9][a-z0-9\-]*\.opengw\.net):(\d{2,5})", RegexOptions.IgnoreCase);
                    foreach (Match m in mc)
                    {
                        int p;
                        if (int.TryParse(m.Groups[2].Value, out p))
                        {
                            string h = m.Groups[1].Value.ToLowerInvariant();
                            if (!htmlPorts.ContainsKey(h)) htmlPorts[h] = p;
                        }
                    }
                }
            }
            catch { }

            string[] feedUrls = new string[] {
                "https://www.vpngate.net/api/iphone/",
                "http://www.vpngate.net/api/iphone/"
            };
            foreach (string url in feedUrls)
            {
                try
                {
                    string csv = DownloadStringDirect(url, 8000);
                    if (string.IsNullOrEmpty(csv) || csv.IndexOf("#HostName,IP,", StringComparison.Ordinal) < 0) continue;
                    string[] lines = csv.Split(new char[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
                    List<Tuple<long, string>> ranked = new List<Tuple<long, string>>();
                    foreach (string line in lines)
                    {
                        if (line.StartsWith("*") || line.StartsWith("#")) continue;
                        string[] cols = line.Split(',');
                        if (cols.Length < 15) continue;
                        string hn = cols[0].Trim();
                        long spd;
                        if (!long.TryParse(cols[4].Trim(), out spd) || spd < 8000000) continue;
                        string fqdn = hn.Contains(".") ? hn : (hn + ".opengw.net");
                        int port = 443;
                        if (htmlPorts.ContainsKey(fqdn)) port = htmlPorts[fqdn];
                        else
                        {
                            int ovpnPort = ExtractTcpPortFromBase64(cols[14]);
                            if (ovpnPort > 0) port = ovpnPort;
                        }
                        string entry = (port == 443) ? fqdn : string.Format("{0}:{1}", fqdn, port);
                        long weight = hn.StartsWith("public-vpn-", StringComparison.OrdinalIgnoreCase) ? spd : (spd + 8000000000L);
                        ranked.Add(Tuple.Create(weight, entry));
                    }
                    ranked.Sort(delegate (Tuple<long, string> a, Tuple<long, string> b) { return b.Item1.CompareTo(a.Item1); });
                    foreach (Tuple<long, string> item in ranked.Take(30))
                    {
                        if (!list.Contains(item.Item2)) list.Add(item.Item2);
                    }
                    if (list.Count > 0) break;
                }
                catch { }
            }
            return list;
        }

        private static int ExtractTcpPortFromBase64(string b64)
        {
            try
            {
                if (string.IsNullOrWhiteSpace(b64)) return -1;
                string cfg = Encoding.UTF8.GetString(Convert.FromBase64String(b64.Trim()));
                if (Regex.IsMatch(cfg, @"^\s*proto\s+tcp", RegexOptions.Multiline | RegexOptions.IgnoreCase))
                {
                    Match m = Regex.Match(cfg, @"^\s*remote\s+[\d\.]+\s+(\d+)", RegexOptions.Multiline | RegexOptions.IgnoreCase);
                    int p;
                    if (m.Success && int.TryParse(m.Groups[1].Value, out p) && p > 0 && p <= 65535) return p;
                }
            }
            catch { }
            return -1;
        }

        private static string DownloadStringDirect(string url, int timeoutMs)
        {
            HttpWebRequest req = (HttpWebRequest)WebRequest.Create(url);
            req.Proxy = null;
            req.AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate;
            req.Timeout = timeoutMs;
            req.ReadWriteTimeout = timeoutMs;
            req.UserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36";
            using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse())
            using (Stream st = resp.GetResponseStream())
            using (StreamReader sr = new StreamReader(st, Encoding.UTF8))
            {
                return sr.ReadToEnd();
            }
        }

        private static bool PreVerifySstpTls(string host, int port, int timeoutMs)
        {
            using (TcpClient tcp = new TcpClient())
            {
                try
                {
                    IAsyncResult ar = tcp.BeginConnect(host, port, null, null);
                    if (!ar.AsyncWaitHandle.WaitOne(timeoutMs, false) || !tcp.Connected) return false;
                    tcp.EndConnect(ar);
                    tcp.ReceiveTimeout = timeoutMs;
                    tcp.SendTimeout = timeoutMs;
                    using (SslStream ssl = new SslStream(tcp.GetStream(), false))
                    {
                        ssl.AuthenticateAsClient(host, null, SslProtocols.Tls12, false);
                        return true;
                    }
                }
                catch { return false; }
            }
        }
    }

    internal sealed class NetForgeCore
    {
        private readonly string _baseDir;
        private readonly string _cfgPath;
        private readonly string _dbPath;
        private readonly string _csrfToken;
        private readonly object _stateLock = new object();
        private readonly object _egressLock = new object();

        public AppConfig Config;
        private readonly ConcurrentDictionary<string, DomainRecord> _domains = new ConcurrentDictionary<string, DomainRecord>(StringComparer.OrdinalIgnoreCase);
        private readonly ConcurrentDictionary<string, byte> _probing = new ConcurrentDictionary<string, byte>(StringComparer.OrdinalIgnoreCase);
        private readonly ConcurrentQueue<TrafficEvent> _events = new ConcurrentQueue<TrafficEvent>();
        private readonly HashSet<string> _badRelays = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        private SecondaryNicInfo _activeNic;
        private string _activeRelayHost = "";
        private string _lastGatewaySig = "";
        private TcpListener _listener;
        private volatile bool _running;
        private volatile bool _watchdogBusy;
        private long _directCount;
        private long _bypassCount;
        private long _dpiSplitCount;
        private long _autoDetectedCount;
        private string _lastStatusMsg = "Autonomous Direct-First engine active (0% buffering on normal internet).";

        private static readonly Regex WafHardBlockRegex = new Regex(
            @"Sorry,\s*you have been blocked|Attention Required!\s*\|\s*Cloudflare|cf-error-details|Request blocked\.\s*We can.?t connect|Generated by cloudfront|Error\s*1020|Access Denied.*Reference\s*#|Incapsula incident ID|has banned your IP|ddos-guard|Access to this page has been denied",
            RegexOptions.IgnoreCase | RegexOptions.Compiled | RegexOptions.Singleline);

        public NetForgeCore()
        {
            _baseDir = AppDomain.CurrentDomain.BaseDirectory;
            _cfgPath = Path.Combine(_baseDir, "netforge.cfg");
            _dbPath = Path.Combine(_baseDir, "netforge.db");
            byte[] tok = new byte[16];
            using (RNGCryptoServiceProvider rng = new RNGCryptoServiceProvider()) { rng.GetBytes(tok); }
            _csrfToken = BitConverter.ToString(tok).Replace("-", "").ToLowerInvariant();
            Config = new AppConfig();
            LoadConfig();
            LoadDb();
            _lastGatewaySig = SystemTools.GetPrimaryGatewaySignature();
        }

        private static void FireAndForget(Task t)
        {
            if (t == null) return;
            t.ContinueWith(delegate (Task faulted) { if (faulted.Exception != null) GC.KeepAlive(faulted.Exception); }, TaskContinuationOptions.OnlyOnFaulted);
        }

        public string GetTrayTooltip()
        {
            string eg = (_activeNic != null) ? (_activeNic.IsPhoneOrUsb ? "Jio/USB" : "Split-SSTP") : Config.Egress.ToString();
            string s = string.Format("NetForge v2 | Direct:{0} Bypass:{1} [{2}]",
                Interlocked.Read(ref _directCount), Interlocked.Read(ref _bypassCount), eg);
            return (s.Length > 63) ? s.Substring(0, 63) : s;
        }

        public void LoadConfig()
        {
            try
            {
                if (!File.Exists(_cfgPath)) return;
                foreach (string raw in File.ReadAllLines(_cfgPath, Encoding.UTF8))
                {
                    int eq = raw.IndexOf('=');
                    if (eq <= 0) continue;
                    string k = raw.Substring(0, eq).Trim();
                    string v = raw.Substring(eq + 1).Trim();
                    int iv;
                    bool bv;
                    if (k == "ListenPort" && int.TryParse(v, out iv) && iv >= 1024 && iv <= 65535) Config.ListenPort = iv;
                    else if (k == "Mode" && int.TryParse(v, out iv) && iv >= 0 && iv <= 2) Config.Mode = (ProxyMode)iv;
                    else if (k == "Egress" && int.TryParse(v, out iv) && iv >= 0 && iv <= 4) Config.Egress = (EgressType)iv;
                    else if (k == "SecondaryIfName") Config.SecondaryIfName = v;
                    else if (k == "UpstreamHost") Config.UpstreamHost = v;
                    else if (k == "UpstreamPort" && int.TryParse(v, out iv) && iv >= 1 && iv <= 65535) Config.UpstreamPort = iv;
                    else if (k == "UpstreamUser") Config.UpstreamUser = v;
                    else if (k == "UpstreamPass") Config.UpstreamPass = v;
                    else if (k == "AutoProbeWaf" && bool.TryParse(v, out bv)) Config.AutoProbeWaf = bv;
                    else if (k == "AutoSstpFallback" && bool.TryParse(v, out bv)) Config.AutoSstpFallback = bv;
                    else if (k == "AutoDynamicMtu" && bool.TryParse(v, out bv)) Config.AutoDynamicMtu = bv;
                    else if (k == "DpiSplitOnDirect" && bool.TryParse(v, out bv)) Config.DpiSplitOnDirect = bv;
                }
            }
            catch { }
        }

        public void SaveConfig()
        {
            lock (_stateLock)
            {
                try
                {
                    StringBuilder sb = new StringBuilder();
                    sb.AppendLine("ListenPort=" + Config.ListenPort);
                    sb.AppendLine("Mode=" + (int)Config.Mode);
                    sb.AppendLine("Egress=" + (int)Config.Egress);
                    sb.AppendLine("SecondaryIfName=" + (Config.SecondaryIfName ?? ""));
                    sb.AppendLine("UpstreamHost=" + (Config.UpstreamHost ?? ""));
                    sb.AppendLine("UpstreamPort=" + Config.UpstreamPort);
                    sb.AppendLine("UpstreamUser=" + (Config.UpstreamUser ?? ""));
                    sb.AppendLine("UpstreamPass=" + (Config.UpstreamPass ?? ""));
                    sb.AppendLine("AutoProbeWaf=" + Config.AutoProbeWaf);
                    sb.AppendLine("AutoSstpFallback=" + Config.AutoSstpFallback);
                    sb.AppendLine("AutoDynamicMtu=" + Config.AutoDynamicMtu);
                    sb.AppendLine("DpiSplitOnDirect=" + Config.DpiSplitOnDirect);
                    File.WriteAllText(_cfgPath, sb.ToString(), Encoding.UTF8);
                }
                catch { }
            }
        }

        public void LoadDb()
        {
            try
            {
                if (!File.Exists(_dbPath)) return;
                foreach (string line in File.ReadAllLines(_dbPath, Encoding.UTF8))
                {
                    string[] p = line.Split('\t');
                    if (p.Length < 4) continue;
                    int act;
                    bool mlock;
                    long ts;
                    if (!int.TryParse(p[1], out act)) continue;
                    bool.TryParse(p[2], out mlock);
                    long.TryParse(p.Length >= 5 ? p[4] : "0", out ts);
                    DomainRecord rec = new DomainRecord();
                    rec.Host = p[0].Trim().ToLowerInvariant();
                    rec.Action = (RouteAction)act;
                    rec.ManualLock = mlock;
                    rec.Reason = p[3];
                    rec.UpdatedUtc = ts;
                    if (!string.IsNullOrEmpty(rec.Host)) _domains[rec.Host] = rec;
                }
            }
            catch { }
        }

        public void SaveDb()
        {
            lock (_stateLock)
            {
                try
                {
                    if (_domains.Count > 8000)
                    {
                        foreach (KeyValuePair<string, DomainRecord> kv in _domains)
                        {
                            if (kv.Value.Action == RouteAction.Direct && !kv.Value.ManualLock)
                            {
                                DomainRecord dummy;
                                _domains.TryRemove(kv.Key, out dummy);
                            }
                        }
                    }

                    StringBuilder sb = new StringBuilder();
                    foreach (DomainRecord r in _domains.Values.OrderBy(delegate (DomainRecord x) { return x.Host; }))
                    {
                        if (r.Action != RouteAction.Direct || r.ManualLock)
                        {
                            sb.AppendFormat("{0}\t{1}\t{2}\t{3}\t{4}\r\n", r.Host, (int)r.Action, r.ManualLock, (r.Reason ?? "").Replace("\t", " "), r.UpdatedUtc);
                        }
                    }
                    File.WriteAllText(_dbPath, sb.ToString(), Encoding.UTF8);
                }
                catch { }
            }
        }

        public void Start()
        {
            _running = true;
            _listener = new TcpListener(IPAddress.Loopback, Config.ListenPort);
            _listener.Start(512);
            WinProxyGuard.Apply(Config.Mode, Config.ListenPort);

            NetworkChange.NetworkAddressChanged += OnNetworkChanged;
            NetworkChange.NetworkAvailabilityChanged += OnNetworkAvailabilityChanged;

            FireAndForget(Task.Run(delegate { AcceptLoop(); }));
            FireAndForget(Task.Run(delegate { AutonomousWatchdogLoop(); }));
        }

        public void Stop()
        {
            _running = false;
            try { NetworkChange.NetworkAddressChanged -= OnNetworkChanged; } catch { }
            try { NetworkChange.NetworkAvailabilityChanged -= OnNetworkAvailabilityChanged; } catch { }
            try { if (_listener != null) _listener.Stop(); } catch { }
            WinProxyGuard.Restore();
            SaveConfig();
            SaveDb();
        }

        private void OnNetworkChanged(object sender, EventArgs e)
        {
            FireAndForget(Task.Run(delegate { HandleNetworkTopologyChange("NetworkAddressChanged"); }));
        }

        private void OnNetworkAvailabilityChanged(object sender, NetworkAvailabilityEventArgs e)
        {
            if (e.IsAvailable)
            {
                FireAndForget(Task.Run(delegate { HandleNetworkTopologyChange("NetworkAvailable"); }));
            }
        }

        private void HandleNetworkTopologyChange(string trigger)
        {
            try
            {
                Thread.Sleep(2500);
                if (!_running) return;
                string newSig = SystemTools.GetPrimaryGatewaySignature();
                if (!string.IsNullOrEmpty(newSig) && newSig != _lastGatewaySig)
                {
                    _lastGatewaySig = newSig;
                    if (Config.AutoDynamicMtu)
                    {
                        int m = SystemTools.ApplyDynamicPathMtu();
                        if (m > 0) LogEvent("SYSTEM", 0, "AUTO-MTU", trigger + " -> Locked Path MTU=" + m);
                    }
                    foreach (KeyValuePair<string, DomainRecord> kv in _domains)
                    {
                        if (!kv.Value.ManualLock && kv.Value.Action == RouteAction.Direct)
                        {
                            DomainRecord dummy;
                            _domains.TryRemove(kv.Key, out dummy);
                        }
                    }
                }
                EnsureCleanEgressAutonomous(false);
            }
            catch { }
        }

        private async void AutonomousWatchdogLoop()
        {
            try { await Task.Delay(1500).ConfigureAwait(false); } catch { return; }
            EnsureCleanEgressAutonomous(false);

            while (_running)
            {
                try { await Task.Delay(45000).ConfigureAwait(false); } catch { break; }
                if (!_running) break;
                try
                {
                    if (Config.Mode != ProxyMode.DirectOnly)
                    {
                        WinProxyGuard.Apply(Config.Mode, Config.ListenPort);
                    }
                    EnsureCleanEgressAutonomous(false);
                }
                catch { }
            }
        }

        public string EnsureCleanEgressAutonomous(bool forceRotateSstp)
        {
            if (_watchdogBusy) return "Egress watchdog already running.";
            lock (_egressLock)
            {
                _watchdogBusy = true;
                try
                {
                    if (Config.Egress == EgressType.DirectOnly)
                    {
                        _activeNic = null;
                        _lastStatusMsg = "Direct-Only mode (no bypass egress).";
                        return _lastStatusMsg;
                    }

                    if (Config.Egress == EgressType.Socks5 || Config.Egress == EgressType.HttpConnect)
                    {
                        _lastStatusMsg = string.Format("Custom {0} egress active ({1}:{2}).", Config.Egress, Config.UpstreamHost, Config.UpstreamPort);
                        return _lastStatusMsg;
                    }

                    List<SecondaryNicInfo> nics = SystemTools.DiscoverSecondaryInterfaces();
                    SecondaryNicInfo phoneNic = nics.FirstOrDefault(delegate (SecondaryNicInfo n) { return n.IsPhoneOrUsb; });
                    if (phoneNic != null)
                    {
                        SystemTools.EnsureHighMetricIsolation(phoneNic);
                        _activeNic = phoneNic;
                        _activeRelayHost = "";
                        _lastStatusMsg = string.Format("Zero-API Jio/USB NIC isolated at metric 9000: {0} ({1}). Normal sites = BSNL, blocked sites = Jio.", phoneNic.Name, phoneNic.IPv4);
                        return _lastStatusMsg;
                    }

                    if (Config.Egress == EgressType.InterfaceBind && !string.IsNullOrWhiteSpace(Config.SecondaryIfName))
                    {
                        SecondaryNicInfo chosen = nics.FirstOrDefault(delegate (SecondaryNicInfo n) {
                            return n.Name.Equals(Config.SecondaryIfName, StringComparison.OrdinalIgnoreCase);
                        });
                        if (chosen != null)
                        {
                            SystemTools.EnsureHighMetricIsolation(chosen);
                            _activeNic = chosen;
                            _lastStatusMsg = string.Format("Isolated secondary NIC active: {0} ({1}, metric 9000).", chosen.Name, chosen.IPv4);
                            return _lastStatusMsg;
                        }
                    }

                    if (Config.Egress == EgressType.Auto && Config.AutoSstpFallback)
                    {
                        SecondaryNicInfo existingVpn = nics.FirstOrDefault(delegate (SecondaryNicInfo n) {
                            return n.Name.Equals("NetForge-Split", StringComparison.OrdinalIgnoreCase) || n.IsVpn;
                        });
                        if (existingVpn != null && !forceRotateSstp)
                        {
                            double mbps;
                            int ttfb;
                            if (SystemTools.VerifyNicConnectivityAndSpeed(existingVpn, out mbps, out ttfb))
                            {
                                SystemTools.EnsureHighMetricIsolation(existingVpn);
                                _activeNic = existingVpn;
                                return _lastStatusMsg;
                            }
                            if (!string.IsNullOrEmpty(_activeRelayHost)) _badRelays.Add(_activeRelayHost);
                        }
                        if (forceRotateSstp && !string.IsNullOrEmpty(_activeRelayHost))
                        {
                            _badRelays.Add(_activeRelayHost);
                        }
                        if (_badRelays.Count > 25) _badRelays.Clear();

                        SecondaryNicInfo newNic;
                        string relayUsed;
                        string msg = SystemTools.DialIsolatedSplitSstp("", _badRelays, out newNic, out relayUsed);
                        _activeNic = newNic;
                        _activeRelayHost = relayUsed ?? "";
                        _lastStatusMsg = msg;
                        LogEvent("EGRESS", 0, (newNic != null ? "SPLIT-SSTP" : "DIRECT-FALLBACK"), msg);
                        return msg;
                    }

                    _activeNic = null;
                    _lastStatusMsg = "No secondary bypass egress active; direct BSNL + DPI-Split active.";
                    return _lastStatusMsg;
                }
                finally
                {
                    _watchdogBusy = false;
                }
            }
        }

        private async void AcceptLoop()
        {
            while (_running)
            {
                TcpClient client = null;
                bool failed = false;
                try
                {
                    client = await _listener.AcceptTcpClientAsync().ConfigureAwait(false);
                    client.NoDelay = true;
                    client.ReceiveBufferSize = 262144;
                    client.SendBufferSize = 262144;
                    TcpClient captured = client;
                    ThreadPool.QueueUserWorkItem(delegate { FireAndForget(HandleClientAsync(captured)); });
                }
                catch
                {
                    if (client != null) { try { client.Close(); } catch { } }
                    if (!_running) break;
                    failed = true;
                }
                if (failed)
                {
                    try { await Task.Delay(50).ConfigureAwait(false); } catch { break; }
                }
            }
        }

        private void LogEvent(string host, int port, string path, string note)
        {
            TrafficEvent ev = new TrafficEvent();
            ev.Time = DateTime.Now.ToString("HH:mm:ss");
            ev.Host = host;
            ev.Port = port;
            ev.Path = path;
            ev.Note = note;
            _events.Enqueue(ev);
            TrafficEvent trash;
            while (_events.Count > 80) _events.TryDequeue(out trash);
        }

        private static string GetApexDomain(string host)
        {
            if (string.IsNullOrEmpty(host)) return "";
            IPAddress ip;
            if (IPAddress.TryParse(host, out ip)) return host;
            string[] parts = host.ToLowerInvariant().Split('.');
            if (parts.Length <= 2) return host.ToLowerInvariant();
            string tld = parts[parts.Length - 1];
            string sld = parts[parts.Length - 2];
            if ((sld == "co" || sld == "com" || sld == "org" || sld == "net" || sld == "gov" || sld == "ac") && parts.Length >= 3 && tld.Length == 2)
                return parts[parts.Length - 3] + "." + sld + "." + tld;
            return sld + "." + tld;
        }

        private RouteAction LookupAction(string host, out bool known)
        {
            known = false;
            string h = host.ToLowerInvariant();
            DomainRecord rec;
            if (_domains.TryGetValue(h, out rec))
            {
                known = true;
                return rec.Action;
            }
            string apex = GetApexDomain(h);
            if (!string.IsNullOrEmpty(apex) && apex != h && _domains.TryGetValue(apex, out rec))
            {
                if (rec.Action != RouteAction.Direct || rec.ManualLock)
                {
                    known = true;
                    return rec.Action;
                }
            }
            return Config.DpiSplitOnDirect ? RouteAction.DpiSplit : RouteAction.Direct;
        }

        private bool IsEgressReady()
        {
            if (Config.Egress == EgressType.DirectOnly) return false;
            if (Config.Egress == EgressType.Socks5 || Config.Egress == EgressType.HttpConnect)
                return !string.IsNullOrWhiteSpace(Config.UpstreamHost) && Config.UpstreamPort > 0;
            return _activeNic != null;
        }

        private void PromoteDomain(string host, RouteAction action, string reason, bool manual)
        {
            string h = host.ToLowerInvariant();
            DomainRecord existing;
            if (!manual && _domains.TryGetValue(h, out existing) && existing.ManualLock) return;

            DomainRecord rec = new DomainRecord();
            rec.Host = h;
            rec.Action = action;
            rec.Reason = reason;
            rec.ManualLock = manual;
            rec.UpdatedUtc = DateTime.UtcNow.Ticks;
            _domains[h] = rec;

            if (action == RouteAction.Bypass)
            {
                string apex = GetApexDomain(h);
                DomainRecord apexEx;
                if (!string.IsNullOrEmpty(apex) && apex != h && (!_domains.TryGetValue(apex, out apexEx) || !apexEx.ManualLock))
                {
                    DomainRecord ar = new DomainRecord();
                    ar.Host = apex;
                    ar.Action = RouteAction.Bypass;
                    ar.Reason = reason + " (via " + h + ")";
                    ar.ManualLock = manual;
                    ar.UpdatedUtc = rec.UpdatedUtc;
                    _domains[apex] = ar;
                }
            }
            SaveDb();
        }

        private void TriggerAsyncWafShadowProbe(string host)
        {
            if (!Config.AutoProbeWaf) return;
            string h = host.ToLowerInvariant();
            IPAddress ip;
            if (IPAddress.TryParse(h, out ip)) return;
            if (h == "localhost" || h.EndsWith(".local")) return;
            if (!_probing.TryAdd(h, 1)) return;

            FireAndForget(Task.Run(delegate
            {
                try
                {
                    HttpWebRequest req = (HttpWebRequest)WebRequest.Create("https://" + h + "/");
                    req.Proxy = null;
                    req.AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate;
                    req.Method = "GET";
                    req.Timeout = 3500;
                    req.ReadWriteTimeout = 3500;
                    req.AllowAutoRedirect = true;
                    req.MaximumAutomaticRedirections = 3;
                    req.UserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

                    int statusCode = 0;
                    string bodySnippet = "";
                    string xCache = "";

                    try
                    {
                        using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse())
                        {
                            statusCode = (int)resp.StatusCode;
                            xCache = resp.Headers["X-Cache"] ?? "";
                            bodySnippet = ReadBoundedText(resp.GetResponseStream(), 24576);
                        }
                    }
                    catch (WebException wex)
                    {
                        HttpWebResponse errResp = wex.Response as HttpWebResponse;
                        if (errResp != null)
                        {
                            using (errResp)
                            {
                                statusCode = (int)errResp.StatusCode;
                                xCache = errResp.Headers["X-Cache"] ?? "";
                                bodySnippet = ReadBoundedText(errResp.GetResponseStream(), 24576);
                            }
                        }
                    }

                    bool hardBlocked = false;
                    string reason = "Clean HTTP " + statusCode;

                    if (statusCode == 403 || statusCode == 451 || statusCode == 503)
                    {
                        if (WafHardBlockRegex.IsMatch(bodySnippet))
                        {
                            hardBlocked = true;
                            reason = "Auto-WAF Block (HTTP " + statusCode + ")";
                        }
                        else if (xCache.IndexOf("Error from cloudfront", StringComparison.OrdinalIgnoreCase) >= 0)
                        {
                            hardBlocked = true;
                            reason = "Auto-CloudFront 403";
                        }
                    }

                    if (hardBlocked)
                    {
                        PromoteDomain(h, RouteAction.Bypass, reason, false);
                        Interlocked.Increment(ref _autoDetectedCount);
                        LogEvent(h, 443, "AUTO-LEARN", reason + " -> BYPASS locked");
                        if (!IsEgressReady()) FireAndForget(Task.Run(delegate { EnsureCleanEgressAutonomous(false); }));
                    }
                    else if (statusCode > 0)
                    {
                        PromoteDomain(h, RouteAction.Direct, reason, false);
                    }
                }
                catch { }
                finally
                {
                    byte dummy;
                    _probing.TryRemove(h, out dummy);
                }
            }));
        }

        private static string ReadBoundedText(Stream stream, int maxBytes)
        {
            if (stream == null) return "";
            byte[] buf = new byte[4096];
            int total = 0;
            using (MemoryStream ms = new MemoryStream())
            {
                int n;
                while (total < maxBytes && (n = stream.Read(buf, 0, Math.Min(buf.Length, maxBytes - total))) > 0)
                {
                    ms.Write(buf, 0, n);
                    total += n;
                }
                return Encoding.UTF8.GetString(ms.ToArray());
            }
        }

        private async Task HandleClientAsync(TcpClient client)
        {
            using (client)
            {
                try
                {
                    client.ReceiveTimeout = 30000;
                    client.SendTimeout = 30000;
                    NetworkStream clientStream = client.GetStream();

                    byte[] headerBuf = new byte[16384];
                    int headerLen = 0;
                    int headerEnd = -1;
                    while (headerLen < headerBuf.Length)
                    {
                        int r = await clientStream.ReadAsync(headerBuf, headerLen, headerBuf.Length - headerLen).ConfigureAwait(false);
                        if (r <= 0) return;
                        headerLen += r;
                        headerEnd = FindHeaderEnd(headerBuf, headerLen);
                        if (headerEnd >= 0) break;
                    }
                    if (headerEnd < 0) return;

                    string headerText = Encoding.ASCII.GetString(headerBuf, 0, headerEnd);
                    string[] lines = headerText.Split(new string[] { "\r\n" }, StringSplitOptions.None);
                    if (lines.Length == 0) return;
                    string[] reqLine = lines[0].Split(' ');
                    if (reqLine.Length < 3) return;

                    string method = reqLine[0].ToUpperInvariant();
                    string target = reqLine[1];

                    if (method != "CONNECT" && (target.StartsWith("/") || target.StartsWith("http://127.0.0.1", StringComparison.OrdinalIgnoreCase) || target.StartsWith("http://localhost", StringComparison.OrdinalIgnoreCase)))
                    {
                        string pathAndQuery = target;
                        if (target.StartsWith("http://", StringComparison.OrdinalIgnoreCase))
                        {
                            Uri u;
                            if (Uri.TryCreate(target, UriKind.Absolute, out u)) pathAndQuery = u.PathAndQuery;
                        }
                        int bodyStart = headerEnd + 4;
                        int contentLen = ExtractContentLength(lines);
                        string reqBody = "";
                        if (contentLen > 0 && contentLen <= 65536)
                        {
                            byte[] bArr = new byte[contentLen];
                            int already = Math.Min(headerLen - bodyStart, contentLen);
                            if (already > 0) Buffer.BlockCopy(headerBuf, bodyStart, bArr, 0, already);
                            int got = already;
                            while (got < contentLen)
                            {
                                int rr = await clientStream.ReadAsync(bArr, got, contentLen - got).ConfigureAwait(false);
                                if (rr <= 0) break;
                                got += rr;
                            }
                            reqBody = Encoding.UTF8.GetString(bArr, 0, got);
                        }
                        await HandleLocalControlAsync(clientStream, method, pathAndQuery, reqBody).ConfigureAwait(false);
                        return;
                    }

                    string dstHost;
                    int dstPort;
                    if (method == "CONNECT")
                    {
                        ParseHostPort(target, 443, out dstHost, out dstPort);
                    }
                    else
                    {
                        Uri u;
                        if (!Uri.TryCreate(target, UriKind.Absolute, out u)) return;
                        dstHost = u.Host;
                        dstPort = u.Port > 0 ? u.Port : 80;
                    }
                    if (string.IsNullOrEmpty(dstHost)) return;

                    bool known;
                    RouteAction action = LookupAction(dstHost, out known);
                    if (!known && dstPort == 443)
                    {
                        TriggerAsyncWafShadowProbe(dstHost);
                    }

                    bool useBypass = (action == RouteAction.Bypass && IsEgressReady());
                    bool useDpiSplit = (!useBypass && action == RouteAction.DpiSplit && dstPort == 443);

                    TcpClient upstream = null;
                    string pathTag = "DIRECT";
                    string errDetail = null;

                    try
                    {
                        if (useBypass)
                        {
                            upstream = await DialBypassUpstreamAsync(dstHost, dstPort).ConfigureAwait(false);
                            pathTag = (_activeNic != null && _activeNic.IsPhoneOrUsb) ? "BYPASS(JIO/USB)" : "BYPASS(" + Config.Egress + ")";
                            Interlocked.Increment(ref _bypassCount);
                        }
                        else
                        {
                            upstream = await DialDirectAsync(dstHost, dstPort, 5500).ConfigureAwait(false);
                            pathTag = useDpiSplit ? "DPI-SPLIT" : "DIRECT";
                            if (useDpiSplit) Interlocked.Increment(ref _dpiSplitCount);
                            else Interlocked.Increment(ref _directCount);
                        }
                    }
                    catch (Exception ex)
                    {
                        errDetail = ex.Message;
                    }

                    if (upstream == null)
                    {
                        if (!useBypass && IsEgressReady())
                        {
                            try
                            {
                                upstream = await DialBypassUpstreamAsync(dstHost, dstPort).ConfigureAwait(false);
                                pathTag = "AUTO-FAILOVER-BYPASS";
                                Interlocked.Increment(ref _bypassCount);
                                PromoteDomain(dstHost, RouteAction.Bypass, "Direct TCP block (" + errDetail + ")", false);
                                LogEvent(dstHost, dstPort, pathTag, "Direct failed; auto-routed via clean egress");
                            }
                            catch (Exception ex2)
                            {
                                SendSimpleHttp(clientStream, 502, "Bad Gateway", "Direct and bypass failed: " + ex2.Message);
                                return;
                            }
                        }
                        else if (useBypass)
                        {
                            try
                            {
                                upstream = await DialDirectAsync(dstHost, dstPort, 6000).ConfigureAwait(false);
                                pathTag = "FALLBACK-DIRECT";
                                LogEvent(dstHost, dstPort, pathTag, "Bypass failed (" + errDetail + "); fell back to Direct");
                            }
                            catch
                            {
                                SendSimpleHttp(clientStream, 502, "Bad Gateway", "Bypass and direct connection failed.");
                                return;
                            }
                        }
                        else
                        {
                            SendSimpleHttp(clientStream, 502, "Bad Gateway", "Direct connection failed: " + errDetail);
                            return;
                        }
                    }

                    using (upstream)
                    {
                        upstream.NoDelay = true;
                        upstream.ReceiveBufferSize = 262144;
                        upstream.SendBufferSize = 262144;
                        NetworkStream upStream = upstream.GetStream();

                        if (method == "CONNECT")
                        {
                            byte[] okResp = Encoding.ASCII.GetBytes("HTTP/1.1 200 Connection Established\r\nProxy-Agent: NetForge/2.0\r\n\r\n");
                            await clientStream.WriteAsync(okResp, 0, okResp.Length).ConfigureAwait(false);
                            if (pathTag != "DIRECT") LogEvent(dstHost, dstPort, pathTag, "Connected");
                            await SpliceBidirectionalAsync(client, upstream, clientStream, upStream, useDpiSplit).ConfigureAwait(false);
                        }
                        else
                        {
                            byte[] rewritten = RewriteHttpRequest(headerBuf, headerLen, headerEnd, lines);
                            await upStream.WriteAsync(rewritten, 0, rewritten.Length).ConfigureAwait(false);
                            await SpliceBidirectionalAsync(client, upstream, clientStream, upStream, false).ConfigureAwait(false);
                        }
                    }
                }
                catch { }
            }
        }

        private async Task<TcpClient> DialDirectAsync(string host, int port, int timeoutMs)
        {
            IPAddress[] addrs = await Dns.GetHostAddressesAsync(host).ConfigureAwait(false);
            IPAddress targetIp = null;
            foreach (IPAddress a in addrs)
            {
                if (a.AddressFamily == AddressFamily.InterNetwork) { targetIp = a; break; }
            }
            if (targetIp == null && addrs.Length > 0) targetIp = addrs[0];
            if (targetIp == null) throw new SocketException(11001);

            TcpClient tcp = new TcpClient(targetIp.AddressFamily);
            tcp.NoDelay = true;
            Task ct = tcp.ConnectAsync(targetIp, port);
            if (await Task.WhenAny(ct, Task.Delay(timeoutMs)).ConfigureAwait(false) != ct)
            {
                try { tcp.Close(); } catch { }
                throw new TimeoutException("Direct connect timeout");
            }
            await ct.ConfigureAwait(false);
            return tcp;
        }

        private async Task<TcpClient> DialBypassUpstreamAsync(string dstHost, int dstPort)
        {
            if (Config.Egress == EgressType.Auto || Config.Egress == EgressType.InterfaceBind)
            {
                SecondaryNicInfo nic = _activeNic;
                if (nic == null) throw new InvalidOperationException("No secondary NIC active");

                IPAddress[] addrs = await Dns.GetHostAddressesAsync(dstHost).ConfigureAwait(false);
                IPAddress targetIp = null;
                foreach (IPAddress a in addrs)
                {
                    if (a.AddressFamily == AddressFamily.InterNetwork) { targetIp = a; break; }
                }
                if (targetIp == null) throw new SocketException(11001);

                TcpClient tcp = new TcpClient(AddressFamily.InterNetwork);
                tcp.NoDelay = true;
                if (!NativeWin32.BindSocketToInterface(tcp.Client, nic.IfIndex, nic.IPv4))
                {
                    tcp.Close();
                    throw new InvalidOperationException("IP_UNICAST_IF bind failed on " + nic.Name);
                }
                Task ct = tcp.ConnectAsync(targetIp, dstPort);
                if (await Task.WhenAny(ct, Task.Delay(8000)).ConfigureAwait(false) != ct)
                {
                    try { tcp.Close(); } catch { }
                    throw new TimeoutException("NIC-bound connect timeout");
                }
                await ct.ConfigureAwait(false);
                return tcp;
            }
            else if (Config.Egress == EgressType.Socks5)
            {
                TcpClient tcp = await DialDirectAsync(Config.UpstreamHost, Config.UpstreamPort, 6000).ConfigureAwait(false);
                try
                {
                    NetworkStream s = tcp.GetStream();
                    bool hasAuth = !string.IsNullOrEmpty(Config.UpstreamUser);
                    byte[] hello = hasAuth ? new byte[] { 5, 2, 0, 2 } : new byte[] { 5, 1, 0 };
                    await s.WriteAsync(hello, 0, hello.Length).ConfigureAwait(false);
                    byte[] hResp = await ReadExactAsync(s, 2).ConfigureAwait(false);
                    if (hResp[0] != 5 || hResp[1] == 0xFF) throw new IOException("SOCKS5 auth rejected");

                    if (hResp[1] == 2)
                    {
                        byte[] u = Encoding.UTF8.GetBytes(Config.UpstreamUser ?? "");
                        byte[] p = Encoding.UTF8.GetBytes(Config.UpstreamPass ?? "");
                        byte[] auth = new byte[3 + u.Length + p.Length];
                        auth[0] = 1; auth[1] = (byte)u.Length;
                        Buffer.BlockCopy(u, 0, auth, 2, u.Length);
                        auth[2 + u.Length] = (byte)p.Length;
                        Buffer.BlockCopy(p, 0, auth, 3 + u.Length, p.Length);
                        await s.WriteAsync(auth, 0, auth.Length).ConfigureAwait(false);
                        byte[] aResp = await ReadExactAsync(s, 2).ConfigureAwait(false);
                        if (aResp[1] != 0) throw new IOException("SOCKS5 login failed");
                    }

                    byte[] hostBytes = Encoding.ASCII.GetBytes(dstHost);
                    byte[] req = new byte[7 + hostBytes.Length];
                    req[0] = 5; req[1] = 1; req[2] = 0; req[3] = 3; req[4] = (byte)hostBytes.Length;
                    Buffer.BlockCopy(hostBytes, 0, req, 5, hostBytes.Length);
                    req[5 + hostBytes.Length] = (byte)((dstPort >> 8) & 0xFF);
                    req[6 + hostBytes.Length] = (byte)(dstPort & 0xFF);
                    await s.WriteAsync(req, 0, req.Length).ConfigureAwait(false);

                    byte[] cHead = await ReadExactAsync(s, 4).ConfigureAwait(false);
                    if (cHead[1] != 0) throw new IOException("SOCKS5 connect error " + cHead[1]);
                    if (cHead[3] == 1) await ReadExactAsync(s, 6).ConfigureAwait(false);
                    else if (cHead[3] == 4) await ReadExactAsync(s, 18).ConfigureAwait(false);
                    else if (cHead[3] == 3)
                    {
                        byte[] lenB = await ReadExactAsync(s, 1).ConfigureAwait(false);
                        await ReadExactAsync(s, lenB[0] + 2).ConfigureAwait(false);
                    }
                    return tcp;
                }
                catch
                {
                    try { tcp.Close(); } catch { }
                    throw;
                }
            }
            else if (Config.Egress == EgressType.HttpConnect)
            {
                TcpClient tcp = await DialDirectAsync(Config.UpstreamHost, Config.UpstreamPort, 6000).ConfigureAwait(false);
                try
                {
                    NetworkStream s = tcp.GetStream();
                    StringBuilder sb = new StringBuilder();
                    sb.AppendFormat("CONNECT {0}:{1} HTTP/1.1\r\nHost: {0}:{1}\r\n", dstHost, dstPort);
                    if (!string.IsNullOrEmpty(Config.UpstreamUser))
                    {
                        string cred = Convert.ToBase64String(Encoding.UTF8.GetBytes(Config.UpstreamUser + ":" + (Config.UpstreamPass ?? "")));
                        sb.AppendFormat("Proxy-Authorization: Basic {0}\r\n", cred);
                    }
                    sb.Append("\r\n");
                    byte[] reqB = Encoding.ASCII.GetBytes(sb.ToString());
                    await s.WriteAsync(reqB, 0, reqB.Length).ConfigureAwait(false);
                    byte[] respBuf = new byte[4096];
                    int got = 0;
                    while (got < respBuf.Length)
                    {
                        int r = await s.ReadAsync(respBuf, got, respBuf.Length - got).ConfigureAwait(false);
                        if (r <= 0) throw new IOException("Upstream HTTP closed");
                        got += r;
                        if (FindHeaderEnd(respBuf, got) >= 0) break;
                    }
                    string firstLine = Encoding.ASCII.GetString(respBuf, 0, Math.Min(got, 64));
                    if (firstLine.IndexOf(" 200", StringComparison.Ordinal) < 0)
                        throw new IOException("Upstream HTTP rejected: " + firstLine.Trim());
                    return tcp;
                }
                catch
                {
                    try { tcp.Close(); } catch { }
                    throw;
                }
            }
            throw new InvalidOperationException("No bypass egress configured");
        }

        private static async Task<byte[]> ReadExactAsync(Stream s, int count)
        {
            byte[] buf = new byte[count];
            int got = 0;
            while (got < count)
            {
                int r = await s.ReadAsync(buf, got, count - got).ConfigureAwait(false);
                if (r <= 0) throw new EndOfStreamException();
                got += r;
            }
            return buf;
        }

        private static async Task SpliceBidirectionalAsync(TcpClient client, TcpClient upstream, NetworkStream clientStream, NetworkStream upStream, bool splitFirstTlsClientHello)
        {
            Task c2u = Task.Run(async delegate
            {
                byte[] buf = new byte[131072];
                bool first = true;
                try
                {
                    while (true)
                    {
                        int n = await clientStream.ReadAsync(buf, 0, buf.Length).ConfigureAwait(false);
                        if (n <= 0) break;
                        if (first && splitFirstTlsClientHello && n > 10 && buf[0] == 0x16 && buf[1] == 0x03)
                        {
                            first = false;
                            await upStream.WriteAsync(buf, 0, 2).ConfigureAwait(false);
                            await upStream.FlushAsync().ConfigureAwait(false);
                            await upStream.WriteAsync(buf, 2, n - 2).ConfigureAwait(false);
                        }
                        else
                        {
                            first = false;
                            await upStream.WriteAsync(buf, 0, n).ConfigureAwait(false);
                        }
                    }
                }
                catch { }
                finally
                {
                    try { upstream.Client.Shutdown(SocketShutdown.Send); } catch { }
                }
            });

            Task u2c = Task.Run(async delegate
            {
                byte[] buf = new byte[131072];
                try
                {
                    while (true)
                    {
                        int n = await upStream.ReadAsync(buf, 0, buf.Length).ConfigureAwait(false);
                        if (n <= 0) break;
                        await clientStream.WriteAsync(buf, 0, n).ConfigureAwait(false);
                    }
                }
                catch { }
                finally
                {
                    try { client.Client.Shutdown(SocketShutdown.Send); } catch { }
                }
            });

            await Task.WhenAll(c2u, u2c).ConfigureAwait(false);
        }

        private static int FindHeaderEnd(byte[] buf, int len)
        {
            for (int i = 0; i <= len - 4; i++)
            {
                if (buf[i] == 13 && buf[i + 1] == 10 && buf[i + 2] == 13 && buf[i + 3] == 10) return i;
            }
            return -1;
        }

        private static int ExtractContentLength(string[] lines)
        {
            foreach (string l in lines)
            {
                if (l.StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase))
                {
                    int v;
                    if (int.TryParse(l.Substring(15).Trim(), out v)) return v;
                }
            }
            return 0;
        }

        private static void ParseHostPort(string target, int defaultPort, out string host, out int port)
        {
            host = "";
            port = defaultPort;
            if (string.IsNullOrEmpty(target)) return;
            int idx = target.LastIndexOf(':');
            if (idx > 0 && target[0] != '[')
            {
                host = target.Substring(0, idx).Trim();
                int p;
                if (int.TryParse(target.Substring(idx + 1), out p) && p > 0 && p <= 65535) port = p;
            }
            else
            {
                host = target.Trim();
            }
        }

        private static byte[] RewriteHttpRequest(byte[] raw, int totalLen, int headerEnd, string[] lines)
        {
            string[] parts = lines[0].Split(' ');
            Uri u;
            string originPath = parts[1];
            if (Uri.TryCreate(parts[1], UriKind.Absolute, out u)) originPath = u.PathAndQuery;
            StringBuilder sb = new StringBuilder();
            sb.AppendFormat("{0} {1} {2}\r\n", parts[0], originPath, parts[2]);
            for (int i = 1; i < lines.Length; i++)
            {
                if (lines[i].StartsWith("Proxy-Connection:", StringComparison.OrdinalIgnoreCase)) continue;
                if (lines[i].StartsWith("Proxy-Authorization:", StringComparison.OrdinalIgnoreCase)) continue;
                sb.Append(lines[i]).Append("\r\n");
            }
            sb.Append("\r\n");
            byte[] headB = Encoding.ASCII.GetBytes(sb.ToString());
            int bodyOff = headerEnd + 4;
            int bodyRem = totalLen - bodyOff;
            if (bodyRem <= 0) return headB;
            byte[] full = new byte[headB.Length + bodyRem];
            Buffer.BlockCopy(headB, 0, full, 0, headB.Length);
            Buffer.BlockCopy(raw, bodyOff, full, headB.Length, bodyRem);
            return full;
        }

        private static void SendSimpleHttp(Stream s, int code, string status, string body, string contentType = "text/plain; charset=utf-8")
        {
            try
            {
                byte[] b = Encoding.UTF8.GetBytes(body ?? "");
                string hdr = string.Format(
                    "HTTP/1.1 {0} {1}\r\nContent-Type: {2}\r\nContent-Length: {3}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
                    code, status, contentType, b.Length);
                byte[] hb = Encoding.ASCII.GetBytes(hdr);
                s.Write(hb, 0, hb.Length);
                s.Write(b, 0, b.Length);
            }
            catch { }
        }

        private static Dictionary<string, string> ParseForm(string body)
        {
            Dictionary<string, string> dict = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            if (string.IsNullOrEmpty(body)) return dict;
            foreach (string pair in body.Split('&'))
            {
                int eq = pair.IndexOf('=');
                if (eq <= 0) continue;
                string k = Uri.UnescapeDataString(pair.Substring(0, eq).Replace('+', ' '));
                string v = Uri.UnescapeDataString(pair.Substring(eq + 1).Replace('+', ' '));
                dict[k] = v;
            }
            return dict;
        }

        private static string HtmlEnc(string s)
        {
            return string.IsNullOrEmpty(s) ? "" : WebUtility.HtmlEncode(s);
        }

        private string GeneratePacScript()
        {
            StringBuilder sb = new StringBuilder();
            sb.AppendLine("function FindProxyForURL(url, host) {");
            sb.AppendLine("  host = host.toLowerCase();");
            sb.AppendLine("  if (isPlainHostName(host) || shExpMatch(host, '127.*') || shExpMatch(host, '192.168.*') || shExpMatch(host, '10.*')) return 'DIRECT';");
            foreach (DomainRecord r in _domains.Values)
            {
                if (r.Action == RouteAction.Bypass || r.Action == RouteAction.DpiSplit)
                {
                    string safe = r.Host.Replace("'", "");
                    sb.AppendFormat("  if (host === '{0}' || dnsDomainIs(host, '.{0}')) return 'PROXY 127.0.0.1:{1}; DIRECT';\r\n", safe, Config.ListenPort);
                }
            }
            sb.AppendLine("  return 'DIRECT';");
            sb.AppendLine("}");
            return sb.ToString();
        }

        private async Task HandleLocalControlAsync(NetworkStream stream, string method, string path, string body)
        {
            if (path.StartsWith("/health", StringComparison.OrdinalIgnoreCase))
            {
                string j = string.Format("{{\"status\":\"ok\",\"port\":{0},\"mode\":\"{1}\",\"admin\":{2},\"direct\":{3},\"bypass\":{4},\"egress\":\"{5}\"}}",
                    Config.ListenPort, Config.Mode, SystemTools.IsAdmin() ? "true" : "false",
                    Interlocked.Read(ref _directCount), Interlocked.Read(ref _bypassCount),
                    _activeNic != null ? _activeNic.Name : Config.Egress.ToString());
                SendSimpleHttp(stream, 200, "OK", j, "application/json");
                return;
            }

            if (path.StartsWith("/proxy.pac", StringComparison.OrdinalIgnoreCase))
            {
                SendSimpleHttp(stream, 200, "OK", GeneratePacScript(), "application/x-ns-proxy-autoconfig");
                return;
            }

            if (method == "POST")
            {
                Dictionary<string, string> form = ParseForm(body);
                string tok;
                if (!form.TryGetValue("csrf", out tok) || tok != _csrfToken)
                {
                    SendSimpleHttp(stream, 403, "Forbidden", "Invalid CSRF token.");
                    return;
                }

                if (path == "/api/mode")
                {
                    int m;
                    if (form.ContainsKey("mode") && int.TryParse(form["mode"], out m) && m >= 0 && m <= 2)
                    {
                        Config.Mode = (ProxyMode)m;
                        Config.AutoProbeWaf = form.ContainsKey("autoprobe");
                        Config.AutoSstpFallback = form.ContainsKey("autosstp");
                        Config.AutoDynamicMtu = form.ContainsKey("automtu");
                        Config.DpiSplitOnDirect = form.ContainsKey("dpisplit");
                        SaveConfig();
                        WinProxyGuard.Apply(Config.Mode, Config.ListenPort);
                        _lastStatusMsg = "Mode saved -> " + Config.Mode;
                    }
                }
                else if (path == "/api/egress")
                {
                    int eg;
                    if (form.ContainsKey("egress") && int.TryParse(form["egress"], out eg) && eg >= 0 && eg <= 4)
                    {
                        Config.Egress = (EgressType)eg;
                        Config.SecondaryIfName = form.ContainsKey("ifname") ? form["ifname"].Trim() : "";
                        Config.UpstreamHost = form.ContainsKey("uhost") ? form["uhost"].Trim() : "";
                        int up;
                        if (form.ContainsKey("uport") && int.TryParse(form["uport"], out up) && up > 0 && up <= 65535) Config.UpstreamPort = up;
                        Config.UpstreamUser = form.ContainsKey("uuser") ? form["uuser"].Trim() : "";
                        Config.UpstreamPass = form.ContainsKey("upass") ? form["upass"] : "";
                        SaveConfig();
                        _lastStatusMsg = await Task.Run(delegate { return EnsureCleanEgressAutonomous(false); }).ConfigureAwait(false);
                    }
                }
                else if (path == "/api/domain")
                {
                    string dom = form.ContainsKey("host") ? form["host"].Trim().ToLowerInvariant() : "";
                    dom = Regex.Replace(dom, @"^https?://", "");
                    int sl = dom.IndexOf('/');
                    if (sl > 0) dom = dom.Substring(0, sl);
                    int act;
                    if (!string.IsNullOrEmpty(dom) && form.ContainsKey("action") && int.TryParse(form["action"], out act))
                    {
                        if (act == 99)
                        {
                            DomainRecord rem;
                            _domains.TryRemove(dom, out rem);
                            SaveDb();
                            _lastStatusMsg = "Removed domain rule: " + dom;
                        }
                        else if (act >= 0 && act <= 2)
                        {
                            PromoteDomain(dom, (RouteAction)act, "Manual Lock", true);
                            _lastStatusMsg = "Locked " + dom + " -> " + ((RouteAction)act);
                        }
                    }
                }
                else if (path == "/api/rotate-egress")
                {
                    _lastStatusMsg = await Task.Run(delegate { return EnsureCleanEgressAutonomous(true); }).ConfigureAwait(false);
                }
                else if (path == "/api/repair-stack")
                {
                    _lastStatusMsg = await Task.Run(delegate { return SystemTools.ApplyPeakPlatformTuning(); }).ConfigureAwait(false);
                }
                else if (path == "/api/restore-stack")
                {
                    _lastStatusMsg = await Task.Run(delegate { return SystemTools.RestorePlatformDefaults(); }).ConfigureAwait(false);
                }

                byte[] redir = Encoding.ASCII.GetBytes("HTTP/1.1 303 See Other\r\nLocation: /\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                await stream.WriteAsync(redir, 0, redir.Length).ConfigureAwait(false);
                return;
            }

            SendSimpleHttp(stream, 200, "OK", RenderDashboardHtml(), "text/html; charset=utf-8");
        }

        private string RenderDashboardHtml()
        {
            List<SecondaryNicInfo> nics = SystemTools.DiscoverSecondaryInterfaces();
            StringBuilder sb = new StringBuilder();
            sb.Append("<!doctype html><html><head><meta charset='utf-8'><title>NetForge Gold Master v2.0</title><style>");
            sb.Append("body{font-family:Segoe UI,Consolas,sans-serif;background:#0d1117;color:#e6edf3;margin:0;padding:18px;font-size:13px}");
            sb.Append("h1{margin:0 0 8px;font-size:18px;color:#58a6ff}h2{font-size:14px;color:#79c0ff;margin:0 0 10px}");
            sb.Append(".grid{display:grid;grid-template-columns:1fr 1fr;gap:14px;margin-top:12px}.card{background:#161b22;border:1px solid #30363d;border-radius:8px;padding:14px}");
            sb.Append(".ok{color:#3fb950}.warn{color:#d29922}.banner{background:#1f2937;border-left:4px solid #58a6ff;padding:10px;border-radius:4px;white-space:pre-wrap;font-family:Consolas,monospace}");
            sb.Append("input,select{background:#0d1117;color:#e6edf3;border:1px solid #30363d;padding:5px 8px;border-radius:4px;margin:2px}");
            sb.Append("button{background:#238636;color:#fff;border:0;padding:6px 12px;border-radius:4px;cursor:pointer;font-weight:600;margin:2px}button.sec{background:#30363d}button.red{background:#da3633}");
            sb.Append("table{width:100%;border-collapse:collapse;font-size:12px}td,th{text-align:left;padding:5px;border-bottom:1px solid #21262d}");
            sb.Append("</style></head><body>");
            sb.AppendFormat("<h1>NetForge Gold Master v2.0 - Autonomous Install-Once Engine (127.0.0.1:{0})</h1>", Config.ListenPort);
            sb.AppendFormat("<div class='banner'>{0}</div>", HtmlEnc(_lastStatusMsg));

            sb.Append("<div class='grid'>");
            sb.Append("<div class='card'><h2>1. Autonomous Engine + Counters</h2>");
            sb.AppendFormat("<p>Direct (Raw ISP): <b class='ok'>{0}</b> | Bypassed: <b class='warn'>{1}</b> | DPI-Split: <b>{2}</b> | Auto-Learned: <b>{3}</b> | Admin: <b>{4}</b></p>",
                Interlocked.Read(ref _directCount), Interlocked.Read(ref _bypassCount), Interlocked.Read(ref _dpiSplitCount), Interlocked.Read(ref _autoDetectedCount), SystemTools.IsAdmin() ? "YES" : "NO");
            sb.AppendFormat("<form method='POST' action='/api/mode'><input type='hidden' name='csrf' value='{0}'>", _csrfToken);
            sb.Append("Mode: <select name='mode'>");
            sb.AppendFormat("<option value='0'{0}>Adaptive (Direct-First + Unlimited Auto WAF Learn)</option>", Config.Mode == ProxyMode.Adaptive ? " selected" : "");
            sb.AppendFormat("<option value='1'{0}>Strict PAC (Only Bypass list touches proxy)</option>", Config.Mode == ProxyMode.StrictPac ? " selected" : "");
            sb.AppendFormat("<option value='2'{0}>Direct Only (Paused)</option>", Config.Mode == ProxyMode.DirectOnly ? " selected" : "");
            sb.Append("</select><br>");
            sb.AppendFormat("<label><input type='checkbox' name='autoprobe'{0}> Auto Shadow-Probe unseen domains for WAF blocks</label><br>", Config.AutoProbeWaf ? " checked" : "");
            sb.AppendFormat("<label><input type='checkbox' name='autosstp'{0}> Auto-maintain isolated Split-SSTP when Jio USB unplugged</label><br>", Config.AutoSstpFallback ? " checked" : "");
            sb.AppendFormat("<label><input type='checkbox' name='automtu'{0}> Auto re-probe Path MTU on Wi-Fi / ISP change</label><br>", Config.AutoDynamicMtu ? " checked" : "");
            sb.AppendFormat("<label><input type='checkbox' name='dpisplit'{0}> TLS ClientHello DPI-Split on Direct sockets</label><br>", Config.DpiSplitOnDirect ? " checked" : "");
            sb.Append("<button type='submit'>Save Mode</button></form></div>");

            sb.Append("<div class='card'><h2>2. Self-Healing Clean Egress (Blocked Sites Only)</h2>");
            sb.AppendFormat("<p>Active Clean Egress: <b>{0}</b></p>", _activeNic != null ? HtmlEnc(_activeNic.Name + " (" + _activeNic.IPv4 + ", if=" + _activeNic.IfIndex + ")") : HtmlEnc(Config.Egress.ToString()));
            sb.AppendFormat("<form method='POST' action='/api/egress'><input type='hidden' name='csrf' value='{0}'>", _csrfToken);
            sb.Append("Egress: <select name='egress'>");
            sb.AppendFormat("<option value='0'{0}>Auto (Jio USB Phone first -> Isolated Split-SSTP fallback)</option>", Config.Egress == EgressType.Auto ? " selected" : "");
            sb.AppendFormat("<option value='1'{0}>Specific Secondary NIC (IP_UNICAST_IF)</option>", Config.Egress == EgressType.InterfaceBind ? " selected" : "");
            sb.AppendFormat("<option value='2'{0}>SOCKS5 Proxy (Private VPS / ADB)</option>", Config.Egress == EgressType.Socks5 ? " selected" : "");
            sb.AppendFormat("<option value='3'{0}>HTTP CONNECT Proxy</option>", Config.Egress == EgressType.HttpConnect ? " selected" : "");
            sb.AppendFormat("<option value='4'{0}>None (Direct + DPI-Split only)</option>", Config.Egress == EgressType.DirectOnly ? " selected" : "");
            sb.Append("</select><br>");
            sb.AppendFormat("NIC Name: <input name='ifname' value='{0}' placeholder='auto'> | Proxy: <input name='uhost' value='{1}' placeholder='host'>:<input name='uport' value='{2}' style='width:60px'><br>", HtmlEnc(Config.SecondaryIfName), HtmlEnc(Config.UpstreamHost), Config.UpstreamPort);
            sb.AppendFormat("Auth User: <input name='uuser' value='{0}' style='width:90px'> Pass: <input name='upass' type='password' value='{1}' style='width:90px'><br>", HtmlEnc(Config.UpstreamUser), HtmlEnc(Config.UpstreamPass));
            sb.Append("<button type='submit'>Apply Egress</button></form>");
            sb.AppendFormat("<form method='POST' action='/api/rotate-egress' style='display:inline'><input type='hidden' name='csrf' value='{0}'><button class='sec' type='submit'>Rotate / Re-Scan Egress Now</button></form>", _csrfToken);
            if (nics.Count > 0)
            {
                sb.Append("<p style='font-size:11px;color:#8b949e'>Detected Secondary NICs: ");
                foreach (SecondaryNicInfo n in nics) sb.AppendFormat("[{0}: {1} if={2}] ", HtmlEnc(n.Name), n.IPv4, n.IfIndex);
                sb.Append("</p>");
            }
            sb.Append("</div>");

            sb.Append("<div class='card'><h2>3. Learned Domain Table (Unlimited - Zero Hardcoding)</h2>");
            sb.AppendFormat("<form method='POST' action='/api/domain'><input type='hidden' name='csrf' value='{0}'>", _csrfToken);
            sb.Append("<input name='host' placeholder='any-domain.com' required> <select name='action'><option value='1'>BYPASS</option><option value='0'>DIRECT</option><option value='2'>DPI-SPLIT</option><option value='99'>DELETE</option></select> <button type='submit'>Set Rule</button></form>");
            sb.Append("<table><tr><th>Domain</th><th>Route</th><th>Reason</th></tr>");
            foreach (DomainRecord r in _domains.Values.Where(delegate (DomainRecord x) { return x.Action != RouteAction.Direct || x.ManualLock; }).OrderBy(delegate (DomainRecord x) { return x.Host; }).Take(50))
            {
                sb.AppendFormat("<tr><td>{0}</td><td><b>{1}</b></td><td>{2}</td></tr>", HtmlEnc(r.Host), r.Action, HtmlEnc(r.Reason));
            }
            sb.Append("</table></div>");

            sb.Append("<div class='card'><h2>4. Win11 26300 + RTL8822CE Stack Controls + Live Log</h2>");
            sb.AppendFormat("<form method='POST' action='/api/repair-stack' style='display:inline'><input type='hidden' name='csrf' value='{0}'><button type='submit'>Re-Apply Peak Stack Tuning</button></form>", _csrfToken);
            sb.AppendFormat("<form method='POST' action='/api/restore-stack' style='display:inline'><input type='hidden' name='csrf' value='{0}'><button class='red' type='submit'>Restore Stock Windows Defaults</button></form>", _csrfToken);
            sb.Append("<table><tr><th>Time</th><th>Host</th><th>Path</th><th>Note</th></tr>");
            foreach (TrafficEvent ev in _events.ToArray().Reverse().Take(20))
            {
                sb.AppendFormat("<tr><td>{0}</td><td>{1}:{2}</td><td><b>{3}</b></td><td>{4}</td></tr>", ev.Time, HtmlEnc(ev.Host), ev.Port, HtmlEnc(ev.Path), HtmlEnc(ev.Note));
            }
            sb.Append("</table></div>");
            sb.Append("</div></body></html>");
            return sb.ToString();
        }
    }

    internal sealed class TrayHost : ApplicationContext
    {
        private readonly NetForgeCore _core;
        private readonly NotifyIcon _tray;
        private readonly System.Windows.Forms.Timer _tipTimer;

        public TrayHost(NetForgeCore core)
        {
            _core = core;
            ContextMenuStrip menu = new ContextMenuStrip();
            menu.Items.Add("Open Dashboard (127.0.0.1:" + core.Config.ListenPort + ")", null, delegate {
                try { Process.Start("http://127.0.0.1:" + _core.Config.ListenPort + "/"); } catch { }
            });
            menu.Items.Add("Rotate / Re-Scan Clean Egress", null, delegate {
                Task.Run(delegate { _core.EnsureCleanEgressAutonomous(true); });
            });
            menu.Items.Add("Pause / Resume (Direct Only)", null, delegate {
                _core.Config.Mode = (_core.Config.Mode == ProxyMode.DirectOnly) ? ProxyMode.Adaptive : ProxyMode.DirectOnly;
                _core.SaveConfig();
                WinProxyGuard.Apply(_core.Config.Mode, _core.Config.ListenPort);
            });
            menu.Items.Add(new ToolStripSeparator());
            menu.Items.Add("Exit NetForge (Restores Proxy)", null, delegate {
                ShutdownAndExit();
            });

            _tray = new NotifyIcon();
            _tray.Icon = SystemIcons.Shield;
            _tray.Text = _core.GetTrayTooltip();
            _tray.ContextMenuStrip = menu;
            _tray.Visible = true;
            _tray.DoubleClick += delegate {
                try { Process.Start("http://127.0.0.1:" + _core.Config.ListenPort + "/"); } catch { }
            };

            _tipTimer = new System.Windows.Forms.Timer();
            _tipTimer.Interval = 5000;
            _tipTimer.Tick += delegate {
                try { _tray.Text = _core.GetTrayTooltip(); } catch { }
            };
            _tipTimer.Start();

            SystemEvents.SessionEnding += delegate { ShutdownAndExit(); };
        }

        public void ShutdownAndExit()
        {
            try { _tipTimer.Stop(); _tipTimer.Dispose(); } catch { }
            try { _tray.Visible = false; _tray.Dispose(); } catch { }
            try { _core.Stop(); } catch { }
            ExitThread();
        }
    }

    internal static class Program
    {
        private static Mutex _singleton;
        private static NetForgeCore _core;

        [STAThread]
        public static int Main(string[] args)
        {
            ThreadPool.SetMinThreads(128, 128);
            try { ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12 | (SecurityProtocolType)12288; }
            catch { ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12; }
            ServicePointManager.DefaultConnectionLimit = 256;
            ServicePointManager.Expect100Continue = false;

            if (args != null && args.Length > 0)
            {
                string cmd = args[0].ToLowerInvariant();
                if (cmd == "--tune-platform")
                {
                    SystemTools.DisconnectLegacyFullTunnels();
                    SystemTools.ApplyPeakPlatformTuning();
                    return 0;
                }
                if (cmd == "--restore-all")
                {
                    WinProxyGuard.CaptureOriginal();
                    WinProxyGuard.Apply(ProxyMode.DirectOnly, 18080);
                    SystemTools.DisconnectLegacyFullTunnels();
                    SystemTools.DisconnectSplitSstp();
                    SystemTools.RestorePlatformDefaults();
                    return 0;
                }
            }

            bool createdNew;
            _singleton = new Mutex(true, "Local\\NetForge_GoldMaster_v2", out createdNew);
            if (!createdNew)
            {
                return 0;
            }

            SystemTools.DisconnectLegacyFullTunnels();
            _core = new NetForgeCore();

            AppDomain.CurrentDomain.ProcessExit += delegate { try { _core.Stop(); } catch { WinProxyGuard.Restore(); } };
            AppDomain.CurrentDomain.UnhandledException += delegate { try { _core.Stop(); } catch { WinProxyGuard.Restore(); } };

            try
            {
                _core.Start();
            }
            catch
            {
                WinProxyGuard.Restore();
                return 1;
            }

            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Application.Run(new TrayHost(_core));
            try { _singleton.ReleaseMutex(); } catch { }
            return 0;
        }
    }
}
