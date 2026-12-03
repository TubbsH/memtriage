/*
   memtriage starter YARA rules (MIT License, part of memtriage).

   A small, deliberately specific set so that YARA scanning finds something useful out of
   the box. For real coverage, add a community rule set as a rules folder, for example
   YARA Forge (https://yarahq.github.io/), which packages hundreds of maintained public
   rule sources.

   Each rule's meta "score" (0-100) sets how much a match adds to a process's suspicion
   score (see yara_match in scoring.yaml). Generic ransom-note and shadow-copy-deletion
   text is already scored by the file_iocs rule, so it is not repeated here.
*/

import "pe"

rule MT_WannaCry_Ransomware
{
    meta:
        description = "WannaCry ransomware: its file names, zip password, ransom window title or setup commands"
        family = "WannaCry"
        author = "memtriage"
        score = 100
    strings:
        $password = "WNcry@2ol7" ascii
        $name1 = "WanaCrypt0r" ascii wide
        $name2 = "Wana Decrypt0r" ascii wide
        $name3 = "WanaDecryptor" ascii wide
        $file1 = "c.wnry" ascii wide
        $file2 = "t.wnry" ascii wide
        $file3 = "s.wnry" ascii wide
        $file4 = "r.wnry" ascii wide
        $file5 = "u.wnry" ascii wide
        $file6 = "b.wnry" ascii wide
        $cmd1 = "tasksche.exe" ascii wide
        $cmd2 = "icacls . /grant Everyone:F /T /C /Q" ascii
        $cmd3 = "attrib +h ." ascii
    condition:
        $password or 3 of them
}

rule MT_Mimikatz_Credential_Tool
{
    meta:
        description = "Mimikatz credential-dumping tool (command names or author strings)"
        family = "Mimikatz"
        author = "memtriage"
        score = 90
    strings:
        $c1 = "sekurlsa::logonpasswords" ascii wide nocase
        $c2 = "lsadump::sam" ascii wide nocase
        $c3 = "kerberos::golden" ascii wide nocase
        $c4 = "privilege::debug" ascii wide nocase
        $a1 = "gentilkiwi" ascii wide
        $a2 = "mimikatz" ascii wide nocase
    condition:
        2 of them
}

rule MT_Reflective_DLL_Loader
{
    meta:
        description = "PE exporting ReflectiveLoader: a DLL built to load itself from memory without touching disk (Metasploit, Cobalt Strike and similar frameworks)"
        author = "memtriage"
        score = 70
    condition:
        uint16(0) == 0x5A4D and pe.exports(/ReflectiveLoader/)
}

rule MT_Tor_Client_Code
{
    meta:
        description = "Tor client code. Normal inside Tor Browser; suspicious when renamed or dropped by other software, as malware uses Tor to reach its servers"
        author = "memtriage"
        score = 40
    strings:
        $t1 = "Tor is not an HTTP Proxy" ascii
        $t2 = "torproject.org" ascii wide
        $t3 = "Tor can't help you if you use it wrong" ascii
    condition:
        2 of them
}
