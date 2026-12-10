import "pe"

rule apt_malware_win_headache_b: HEADACHE StormBamboo
{
  meta:
    author = "threatintel@volexity.com"
    date = "2026-05-14"
    description = "Detects HEADACHE malware used by StormBamboo to download and execute shellcode."
    hash1 = "8d6e11a67e154dbb6cb726879856094b150b01e8eb55bf5bd8bdd3a2b01ed703"
    os = "win"
    os_arch = "all"
    scan_context = "file"
    severity = "critical"
    report2 = "TIB-20260921"
    report1 = "TIB-20260528"
    last_modified = "2026-11-27T10:15:59Z"
    license = "See license at https://github.com/volexity/threat-intel/blob/main/LICENSE.txt"
    rule_id = 13062
    version = 2

  strings:
    $a_1 = "POWERFUL_EDDY.exe" wide
    $a_2 = "POWERFUL_EDDY.pdf" wide
    $b_1 = "/?dsfds=" wide ascii
    $b_2 = "Chrome/1337.0.0.0" wide
    $b_3 = "POWERFUL.exe" wide
    $b_4 = "POWERFUL.pdf" wide

  condition:
    uint16be(0) == 0x4D5A and
    for any i in (0..pe.number_of_sections - 1):
    (pe.sections[i].name == ".fptable")
    and
    (
      all of ($a*) or
      2 of ($b*)
    )
}

rule apt_malware_win_headache: HEADACHE StormBamboo
{
    meta:
        author = "threatintel@volexity.com"
        date = "2026-03-26"
        description = "Detection for a downloader malware family used by STORMBAMBOO."
        hash1 = "c6c58005c9c4652a56de670c1239c919e58c759e26245ba86a044a5e9f5f911f"
        os = "win"
        os_arch = "all"
        scan_context = "file,memory"
        severity = "critical"
        report2 = "TIB-20260921"
        report1 = "TIB-20260528"
        last_modified = "2026-09-17T08:13:58Z"
        license = "See license at https://github.com/volexity/threat-intel/blob/main/LICENSE.txt"
        rule_id = 12916
        version = 2

    strings:
        $s0 = "[*] QueryInterface call failed for IExecAction: %08x" wide
        $s1 = "[*] set command failed %08x" wide
        $s2 = "[*] RegisteredTask failed %08x" wide
        $s3 = "[*] CoInitializeEx failed %08x" wide
        $s4 = "%4d-%02d-%02dT10:00:00" wide
        $s5 = "Check User Clip Server" wide

    condition:
        3 of ($s*)
}

// Copyright 2026 Volexity, Inc
// You may not use this file except in compliance with the Volexity End User License Agreement and for the Customer's own internal business operations.
// If you did not receive a license, contact support@volexity.com.
// Exported: 2026-11-27T10:33:40Z

import "pe"


rule apt_malware_win_nightdoor_gimmick_modules: StormBamboo
{
  meta:
    author = "threatintel@volexity.com"
    date = "2026-07-13"
    description = "Detects plugins compatible with MACMA and NIGHTDOOR."
    hash1 = "2c0cfe2f4f1e7539b4700e1205411ec084cbc574f9e4710ecd4733fbf0f8a7dc"
    hash2 = "54198678b98c2094e74159d7456dd74d12ab4244e1d9376d8f4d864f6237cd79"
    hash3 = "ee6a3331c6b8f3f955def71a6c7c97bf86ddf4ce3e75a63ea4e9cd6e20701024"
    os = "win"
    os_arch = "all"
    scan_context = "file"
    severity = "critical"
    report1 = "TIB-20260731"
    last_modified = "2026-07-31T14:55:06Z"
    license = "See license at https://github.com/volexity/threat-intel/blob/main/LICENSE.txt"
    rule_id = 13258
    version = 2

  strings:
    $str1 = "\\PStatus" wide ascii

  condition:
    filesize < 50MB and
    all of them and
    (
      pe.exports("ModuleStart") and
      pe.exports("ModuleStart64")
    )
}
rule apt_malware_win_nightdoor_dat_encrypted: NIGHTDOOR StormBamboo
{
    meta:
        author = "threatintel@volexity.com"
        date = "2024-09-18"
        description = "Detects NIGHTDOOR related DATs based on the header."
        hash1 = "f6010d7bb39c3ad18e79206102c29ca87f01bf06613528bf78703be1c1c53cb5"
        hash2 = "19877edac4885eabf8bcfd4b6a4ccd2c34ee5201ad98d8ed66180c00962f9953"
        hash3 = "90ec2a2dc6c2379ed66df622cb5197a189797fae72a47b93df1b51b46184ccdb"
        os = "win"
        os_arch = "all"
        scan_context = "file"
        severity = "critical"
        report1 = "TIB-20260731"
        last_modified = "2026-07-31T14:54:58Z"
        license = "See license at https://github.com/volexity/threat-intel/blob/main/LICENSE.txt"
        rule_id = 11041
        version = 1

    strings:
        $h1 = {31 fe 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00}

    condition:
        $h1 at 0
}
rule apt_malware_win_nightdoor_config: NIGHTDOOR StormBamboo
{
    meta:
        author = "threatintel@volexity.com"
        date = "2024-09-18"
        description = "Detects NIGHTDOOR based on the decoded config in memory."
        hash1 = "49e2457135cfddd11d2cbf51e1f1e88ca62ac2312c314652b8e7097a589945ec"
        hash2 = "7505c0a80b16de550df5c8d96ca215d4424f6c2cadd67441278fca3f7c24d0a3"
        os = "win"
        os_arch = "all"
        scan_context = "file,memory"
        severity = "critical"
        report1 = "TIB-20260731"
        last_modified = "2026-07-31T14:55:09Z"
        license = "See license at https://github.com/volexity/threat-intel/blob/main/LICENSE.txt"
        rule_id = 11040
        version = 1

    strings:
        $s1 = "C:\\ProgramData\\Common Files\\WebData\\" ascii wide
        $s2 = "%LOCALAPPDATA%\\SmartHelth" ascii wide
        $s3 = "deviceconfig.dat" ascii wide
        $s4 = "coresources.dat" ascii wide
        $s5 = "devicecoding.dat" ascii wide

        $x1 = "T-KGexpevzSvcvKTxzzxy7Q~{rdK@ruSvcvK" ascii wide
        $x2 = "2[XTV[VGGSVCV2KDzvec_r{c" ascii wide
        $x3 = "sra~trtxyq~p9svc" ascii wide
        $x4 = "txerdxbetrd9svc" ascii wide
        $x5 = "sra~trtxs~yp9svc" ascii wide

    condition:
        3 of ($s*) or 3 of ($x*)
}
rule apt_malware_win_nightdoor_config_loop: NIGHTDOOR StormBamboo
{
    meta:
        author = "threatintel@volexity.com"
        date = "2024-09-18"
        description = "Detects NIGHTDOOR based on loop which decodes the config using XOR."
        hash1 = "7505c0a80b16de550df5c8d96ca215d4424f6c2cadd67441278fca3f7c24d0a3"
        os = "win"
        os_arch = "all"
        scan_context = "file"
        severity = "critical"
        report1 = "TIB-20260731"
        last_modified = "2026-07-31T14:55:14Z"
        license = "See license at https://github.com/volexity/threat-intel/blob/main/LICENSE.txt"
        rule_id = 11039
        version = 1

    strings:
        $chunk_1 = {
            33 C0
            66 83 B0 ?? ?? ?? ?? 17
            83 C0 02
            3D B8 0B 00 00
            72 ??
        }

    condition:
        $chunk_1
}
rule apt_malware_win_nightdoor_dll_a: NIGHTDOOR StormBamboo
{
    meta:
        author = "threatintel@volexity.com"
        date = "2024-09-18"
        description = "Detects NIGHTDOOR related DLL based on strings present in the DLL."
        hash1 = "49e2457135cfddd11d2cbf51e1f1e88ca62ac2312c314652b8e7097a589945ec"
        os = "win"
        os_arch = "all"
        scan_context = "file"
        severity = "critical"
        report1 = "TIB-20260731"
        last_modified = "2026-07-31T14:55:18Z"
        license = "See license at https://github.com/volexity/threat-intel/blob/main/LICENSE.txt"
        rule_id = 11038
        version = 1

    strings:
        $s1 = "Regular output: " ascii wide
        $s2 = "Log output" ascii wide
        $s3 = "tokens.dat" ascii wide
        $s4 = "status.dat" ascii wide
        $s5 = "%s \"%s\",%s %s" ascii wide
        $s6 = "BypassUAC2" ascii wide
        $s7 = "LoadMainCode" ascii wide

    condition:
        4 of them
}
rule apt_malware_win_nightdoor_b: NIGHTDOOR StormBamboo
{
    meta:
        author = "threatintel@volexity.com"
        date = "2024-09-17"
        description = "Detects NIGHTDOOR malware based on DAT and CFG files referenced in the strings."
        hash1 = "b2c660e9fd4c3e8713f185db3a0eacfb99506b04fd796f8b0ec845e1b40deafb"
        os = "win"
        os_arch = "all"
        scan_context = "file"
        severity = "critical"
        report1 = "TIB-20260731"
        last_modified = "2026-07-31T14:54:51Z"
        license = "See license at https://github.com/volexity/threat-intel/blob/main/LICENSE.txt"
        rule_id = 11037
        version = 2

    strings:
        $s1 = "system.dat" wide fullword
        $s2 = "winerr.dat" wide fullword
        $s3 = "memory.dat" wide fullword
        $s4 = "load.dat" wide fullword
        $s5 = "net.dat" wide fullword
        $s6 = "\\green.tmp" wide

        $c1 = "afd.cfg" wide
        $c2 = "rapid.cfg" wide
        $c3 = "winserver.cfg" wide
        $c4 = "winscreen.cfg" wide
        $c5 = "once.cfg" wide

        $m = "Global\\C099A505-9AF6-4C50-AAFB-58C1DCAFA47B" wide

    condition:
        4 of ($s*) or
        4 of ($c*) or
        $m
}
rule apt_malware_win_nightdoor_dll: NIGHTDOOR StormBamboo
{
    meta:
        author = "threatintel@volexity.com"
        date = "2024-09-17"
        description = "Detects NIGHTDOOR related DLL based on strings present in the DLL."
        hash1 = "9766877a0fb6770d0f2faf2469dc513ceeecf26db3fe88717820fdb9ce2487ba"
        os = "win"
        os_arch = "all"
        scan_context = "file"
        severity = "critical"
        report1 = "TIB-20260731"
        last_modified = "2026-07-31T14:55:22Z"
        license = "See license at https://github.com/volexity/threat-intel/blob/main/LICENSE.txt"
        rule_id = 11036
        version = 1

    strings:
        $s1 = "schtasks /Create /RU SYSTEM /SC ONSTART /TR" ascii wide
        $s2 = "C:\\ProgramData\\Intel\\iusbmon.exe" ascii wide
        $s3 = "(=^..^=)" ascii wide
        $s4 = "201ef99a-7fa0-444c-9399-19ba84f12a1a" ascii wide

    condition:
        3 of them
}
rule apt_malware_win_nightdoor_a: NIGHTDOOR StormBamboo
{
    meta:
        author = "threatintel@volexity.com"
        date = "2024-09-17"
        description = "Detects NIGHTDOOR malware based on strings present in the malware."
        hash1 = "b2c660e9fd4c3e8713f185db3a0eacfb99506b04fd796f8b0ec845e1b40deafb"
        os = "win"
        os_arch = "all"
        scan_context = "file"
        severity = "critical"
        report1 = "TIB-20260731"
        last_modified = "2026-07-31T14:55:26Z"
        license = "See license at https://github.com/volexity/threat-intel/blob/main/LICENSE.txt"
        rule_id = 11035
        version = 1

    strings:
        $s1 = "/reqfilelist" ascii wide
        $s2 = "/reqfileupload" ascii wide
        $s3 = "/reqfileoffset" ascii wide
        $s4 = "/reqfiledownload" ascii wide
        $s5 = "/reqdeletefile" ascii wide

    condition:
        all of them
}
rule apt_malware_win_nightdoor: NIGHTDOOR StormBamboo
{
    meta:
        author = "threatintel@volexity.com"
        description = "Detects the Nightdoor malware used by StormBamboo."
        date = "2024-07-24"
        hash1 = "5c52e41090cdd13e0bfa7ec11c283f5051347ba02c9868b4fddfd9c3fc452191"
        os = "win"
        os_arch = "all"
        reference = "https://www.welivesecurity.com/en/eset-research/evasive-panda-leverages-monlam-festival-target-tibetans/"
        scan_context = "file,memory"
        severity = "critical"
        report1 = "TIB-20260731"
        last_modified = "2026-07-31T14:55:30Z"
        license = "See license at https://github.com/volexity/threat-intel/blob/main/LICENSE.txt"
        rule_id = 10839
        version = 1

    strings:
        $pdb1 = "\\SZFKClient"
        $pdb2 = "\\NetMM.pdb"

        $str1 = "[ BAD  ]" wide
        $str2 = "is 0000-1111" wide

    condition:
        any of ($pdb*) or
        all of ($str*)
}

rule apt_malware_linux_darkdrop: DARKDROP StormBamboo
{
    meta:
        author = "threatintel@volexity.com"
        date = "2024-03-05"
        description = "Detects the DARKDROP Linux sample based on strings present in the malware."
        hash1 = "443b19f0db47af6c1c2df3b9806f70e071b35f0295eb8097f4ea2ed3a24d05f6"
        os = "linux"
        os_arch = "all"
        scan_context = "file,memory"
        severity = "critical"
        report1 = "MAR-20260721"
        last_modified = "2026-07-13T07:43:36Z"
        license = "See license at https://github.com/volexity/threat-intel/blob/main/LICENSE.txt"
        rule_id = 10301
        version = 4

    strings:
        $str1 = "\x00WATERDROP\x00"
        $str2 = "\x00DARKWOODS"

        $file1 = "/sunspls"
        $file2 = "/sunspnes"
        $file3 = "/lsxxxssswwdd11vv"
        $file4 = "/mainpasteheader"
        $file5 = "/recoverpasteheader"

    condition:
        all of ($str*) or
        3 of ($file*)
}