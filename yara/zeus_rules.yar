/*
   =====================================================================================
   zeus_rules.yar  -  Custom YARA rules for Zeus (Zbot) artefacts
   SOC Diploma Project - Phase 5 (Signature-Based Detection)

   Targets : (1) binaries / droppers   (2) configuration files   (3) memory dumps
   Usage   : yara -s -r -d filename=<name> zeus_rules.yar <path>
             vol -f mem.lime linux.vmayarascan.VmaYaraScan --yara-file zeus_rules.yar   (Volatility 3)

   All "ZeusLab_*" rules were tested against the lab artefacts produced by the
   safe Zeus emulator (see ../lab). "Zeus_Generic_*" rules encode publicly documented
   Zeus 1.x/2.x indicators so the rule set is also useful against real PE samples.
   =====================================================================================
*/

import "pe"

/* ---------------------------------------------------------------- 1. BINARIES ---- */

rule ZeusLab_Dropper_Script
{
    meta:
        description = "Zeus emulator dropper/loader: combination of Zeus file names, persistence key and C2 gate"
        author      = "SOC Diploma Team - Threat Hunter"
        mitre       = "T1105, T1547.004, T1071.001"
        target      = "binaries / scripts"
    strings:
        $f1 = "sdra64.exe" ascii wide nocase
        $f2 = "lowsec" ascii wide nocase
        $f3 = "local.ds" ascii wide
        $f4 = "user.ds" ascii wide
        $p1 = "Winlogon" ascii wide
        $p2 = "Userinit" ascii wide
        $c1 = "gate.php" ascii wide
        $c2 = "config.bin" ascii wide
        $ua = "MSIE 7.0; Windows NT 5.1" ascii wide
    condition:
        filesize < 2MB and 2 of ($f*) and all of ($p*) and 1 of ($c*) and $ua
}

rule ZeusLab_Masqueraded_Binary
{
    meta:
        description = "Non-PE (ELF) executable dropped with a Windows system-binary name (sdra64.exe / svchost.exe) - masquerading"
        author      = "SOC Diploma Team - Threat Hunter"
        mitre       = "T1036.005"
        note        = "requires external variable: yara -d filename=<basename>"
    condition:
        uint32(0) == 0x464c457f and filename matches /^(sdra64|svchost|ntos|oembios)\.exe$/i
}

rule Zeus_Generic_PE_Indicators
{
    meta:
        description = "Generic Zeus/Zbot 1.x-2.x PE indicators (public reporting: file names, mutex/stores, gate)"
        author      = "SOC Diploma Team - Threat Hunter"
        reference   = "Public Zeus analyses (Symantec Zbot, abuse.ch ZeuS Tracker)"
        status      = "reference rule - no live PE sample used in this lab (safety policy)"
    strings:
        $s1 = "sdra64.exe" ascii wide nocase
        $s2 = "ntos.exe" ascii wide nocase
        $s3 = "oembios.exe" ascii wide nocase
        $s4 = "lowsec\\local.ds" ascii wide nocase
        $s5 = "lowsec\\user.ds" ascii wide nocase
        $s6 = "_AVIRA_" ascii wide
        $s7 = "gate.php" ascii wide
        $s8 = "userinit.exe," ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and pe.number_of_sections > 2 and 3 of them
}

/* ------------------------------------------------------ 2. CONFIGURATION FILES ---- */

rule ZeusLab_Encrypted_Config_Store
{
    meta:
        description = "Zeus lowsec\\local.ds / user.ds config store - lab magic + RC4 (static key) ciphertext of the JSON header"
        author      = "SOC Diploma Team - Threat Hunter"
        mitre       = "T1027, T1005"
        technique   = "Known-plaintext: static RC4 key => deterministic ciphertext prefix"
    strings:
        $local = { 5A 4C 44 53 09 77 AF F8 0A 2B 12 D2 46 4F 3A DC }   // "ZLDS" + RC4('{"botnet": "')
        $user  = { 5A 55 44 53 5A 30 A0 E7 0A 3C 57 C0 0B 07 77 }      // "ZUDS" + RC4('(empty form')
    condition:
        ($local at 0) or ($user at 0)
}

rule ZeusLab_Encrypted_Config_Download
{
    meta:
        description = "Zeus config.bin downloaded from C2 (RC4 with static key) - ciphertext of '{\"botnet\": \"' anywhere in file/pcap"
        author      = "SOC Diploma Team - Threat Hunter"
        mitre       = "T1105, T1573.001"
    strings:
        $cfg = { 09 77 AF F8 0A 2B 12 D2 46 4F 3A DC }
    condition:
        $cfg and filesize < 200MB
}

rule ZeusLab_Persistence_Registry_Export
{
    meta:
        description = "Registry export showing Winlogon Userinit hijacked with sdra64.exe"
        author      = "SOC Diploma Team - Threat Hunter"
        mitre       = "T1547.004"
    strings:
        $k = "Windows NT\\CurrentVersion\\Winlogon" ascii wide nocase
        $v = /"Userinit"="[^"]*userinit\.exe,[^"]*sdra64\.exe"/ nocase
    condition:
        $k and $v
}

/* ---------------------------------------------------------------- 3. MEMORY ---- */

rule ZeusLab_Memory_Decrypted_Config
{
    meta:
        description = "Decrypted Zeus configuration resident in process memory (injected RWX region)"
        author      = "SOC Diploma Team - Threat Hunter"
        mitre       = "T1055, T1185"
        target      = "memory dumps / Volatility yarascan"
    strings:
        $hdr  = "ZEUS_CONFIG botnet=" ascii
        $gate = /gate=http:\/\/[a-z0-9\.\-]+\/gate\.php/ ascii
        $inj  = "webinject=https://" ascii
        $key  = "key=Zeus-Lab-RC4-Key-2026" ascii
    condition:
        $hdr and $gate and ($inj or $key)
}

rule ZeusLab_Memory_C2_Report
{
    meta:
        description = "Plain-text Zeus bot report / form-grab record built in memory before RC4 encryption"
        author      = "SOC Diploma Team - Threat Hunter"
        mitre       = "T1056.003, T1041"
    strings:
        $r1 = /botid=[A-Z0-9\-]+_[0-9A-F]{16}&botnet=/ ascii
        $r2 = "&type=formgrab&url=" ascii
        $r3 = "&ver=2.0.8.9" ascii
    condition:
        $r1 and ($r2 or $r3)
}

rule ZeusLab_Simulation_Marker
{
    meta:
        description = "Safety marker embedded in every artefact of the emulator (proves the sample is the lab simulation)"
        author      = "SOC Diploma Team"
    strings:
        $m = "ZEUS-LAB-SIMULATION :: NOT MALWARE" ascii wide
    condition:
        $m
}
