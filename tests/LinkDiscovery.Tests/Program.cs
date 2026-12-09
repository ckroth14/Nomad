using NomadIPUtility;

// Reference frames and expected values come from the camera-switch-port-mapper Python tests,
// so the C# port is checked against the parser it was ported from.
int failures = 0;

void Check(string test, string field, string actual, string expected)
{
    if (actual == expected) return;
    failures++;
    Console.WriteLine($"FAIL {test}.{field}: got '{actual}', expected '{expected}'");
}

LinkDiscoveryResult Parse(string test, string hex)
{
    var r = LinkDiscovery.ParseFrame(Convert.FromHexString(hex));
    if (r == null) { Console.WriteLine($"FAIL {test}: parser returned null"); Environment.Exit(1); }
    return r;
}

// LLDP with PoE, VLAN names and LLDP-MED inventory
var full = Parse("lldp_full",
    "0180c200000eaabbccddeeff88cc020704aabbccddeeff0409054769312f302f34380a074c49422d342d35fe060080c2010022fe0d0080c20300220643414d455241fe0c00120f02000000000000012cfe100012bb0a57532d43333835302d343850fe0f0012bb08464f433132333441424344fe0c0012bb0631362e31322e30340000");
Check("lldp_full", "Proto", full.Proto, "LLDP");
Check("lldp_full", "SwitchName", full.SwitchName, "LIB-4-5");
Check("lldp_full", "PortId", full.PortId, "Gi1/0/48");
Check("lldp_full", "Vlan", full.Vlan, "34");
Check("lldp_full", "Poe", full.Poe, "30.0 W");
Check("lldp_full", "Model", full.Model, "WS-C3850-48P");
Check("lldp_full", "Serial", full.Serial, "FOC1234ABCD");
Check("lldp_full", "Firmware", full.Firmware, "16.12.04");
Check("lldp_full", "Vlans", full.VlansDisplay, "34 (CAMERA)");

// Basic Cisco LLDP with management address and system description
var basic = Parse("lldp_basic",
    "0180c200000e001b5400002788cc020704001b540000200408054769312f302f3706020078080943414d206c6f6262790a1553572d434f52452e6578616d706c652e6c6f63616c0c17436973636f20494f5320536f6674776172650a6d6f7265100c05010a000001020000000100fe060080c20100140000");
Check("lldp_basic", "SwitchName", basic.SwitchName, "SW-CORE.example.local");
Check("lldp_basic", "MgmtIp", basic.MgmtIp, "10.0.0.1");
Check("lldp_basic", "PortId", basic.PortId, "Gi1/0/7");
Check("lldp_basic", "PortDesc", basic.PortDesc, "CAM lobby");
Check("lldp_basic", "Vlan", basic.Vlan, "20");
Check("lldp_basic", "Platform", basic.Platform, "Cisco IOS Software");
Check("lldp_basic", "PortDisplay", basic.PortDisplay, "Gi1/0/7");

// Cisco CDP over 802.3 + SNAP
var cdp = Parse("cdp",
    "01000ccccccc001b540000270067aaaa0300000c200002b400000001001953572d434f52452e6578616d706c652e6c6f63616c00020011000000010101cc00040a000001000300184769676162697445746865726e6574312f302f3700060013636973636f2043393330302d343850000a00060014");
Check("cdp", "Proto", cdp.Proto, "CDP");
Check("cdp", "SwitchName", cdp.SwitchName, "SW-CORE.example.local");
Check("cdp", "MgmtIp", cdp.MgmtIp, "10.0.0.1");
Check("cdp", "PortId", cdp.PortId, "GigabitEthernet1/0/7");
Check("cdp", "Platform", cdp.Platform, "cisco C9300-48P");
Check("cdp", "Vlan", cdp.Vlan, "20");

// Merge: LLDP keeps its values and picks up blanks from CDP
basic.Merge(cdp);
Check("merge", "Proto", basic.Proto, "LLDP+CDP");
Check("merge", "PortId", basic.PortId, "Gi1/0/7");

// Junk and truncated frames must not throw
foreach (var junk in new[] { "", "0180c200000e", "0180c200000eaabbccddeeff88cc0207", "01000ccccccc001b54000027" })
    if (LinkDiscovery.ParseFrame(Convert.FromHexString(junk)) is { } j && j.SwitchName != "")
        Check("junk", junk, j.SwitchName, "");

var plainIp = LinkDiscovery.ParseFrame(Convert.FromHexString("ffffffffffff001b540000270800450000"));
Check("non_lldp", "result", plainIp == null ? "null" : "parsed", "null");

Console.WriteLine(failures == 0 ? "All LLDP/CDP parser checks passed." : $"{failures} check(s) failed.");
return failures == 0 ? 0 : 1;
