/*
   Warden Stealer: binary YARA rules (loader and stealer stage).
   Independent research, TLP:CLEAR. Author: Rhishav, independent threat research.
   Built from static analysis of 9 public MalwareBazaar samples (see provenance log).
   Tested against the 9 samples, 8 statically rebuilt stage-2 DLLs and a clean corpus of
   335 files: 111 Windows x64 PE files from Python wheels (many of them Rust builds) and the
   OpenJDK 25 Windows runtime, including a genuine jli.dll. Requires YARA 4.x with the pe module.

   Obfuscation features used below (confirmed in the samples):
     - mixed boolean-arithmetic "x ^ y ^ y" identities, compiled as two identical
       64-bit XOR instructions back to back;
     - flattened control flow: dispatcher targets computed with ROL/ADD/SUB from .data
       constants, selected with CMOVcc and reached with an indirect JMP register.
*/
import "pe"

private rule Warden_Obfuscator_Shape
{
    meta:
        description = "CMOVcc + JMP-register dispatchers and ROL-computed jump targets typical of the Warden build obfuscator"
    strings:
        $cj = /[\x48\x49\x4c\x4d]\x0f[\x40-\x4f][\xc0-\xff]\x41?\xff[\xe0-\xe7]/
        $rj = /[\x48\x49\x4c\x4d]\xc1[\xc0-\xc7][\x00-\xff][\x00-\xff]{4,40}\x41?\xff[\xe0-\xe7]/
    condition:
        uint16(0) == 0x5A4D and
        #cj >= 3 and #rj >= 40
}

rule Warden_Stealer_Loader_Encoded_Payload
{
    meta:
        description = "Warden Stealer loader (formats A and B): obfuscated x64 PE carrying the stage-2 DLL as one long shifted-Base64 text blob in .rdata"
        author = "Rhishav, independent threat research"
        date = "2026-12-04"
        tlp = "TLP:CLEAR"
        reference = "Gen Threat Labs, Warden Stealer analysis, 8 Oct 2026"
        hash1 = "fdd903d07811d9e1c843a8c4527936468e54d827cf8cfcc4ff896792c9fced76"
        hash2 = "1c852cc5ab0847f57908869ad14b2c1385bec46a8377f67b779aada5a5d59dc0"
        hash3 = "55cd3d36fdcc58016a64398357b2c9724a060da9f0d09266e537a61ec9552e4f"
        hash4 = "74a28581cdc96b69d58c1b2f640c2f3c6932d11eb4b53fb5bf9cf2e89ac30dd4"
        hash5 = "a24930f4cd5e31f065adac70def28a03d6b5b449fd0ba417d3d0f678ead3e4e5"
    strings:
        $blob = /[A-Za-z0-9+\/_\-]{1000}/
    condition:
        pe.is_pe and pe.machine == pe.MACHINE_AMD64 and not pe.is_dll() and
        filesize < 3MB and pe.number_of_imports <= 6 and
        Warden_Obfuscator_Shape and #blob >= 50
}

rule Warden_Stealer_Stage2_DLL
{
    meta:
        description = "Warden Stealer stage-2 stealer DLL (rebuilt from a loader or dumped from memory): single DllMain export, heavy flattening, encoded string pool, C2 hosts XORed with a per-host byte"
        author = "Rhishav, independent threat research"
        date = "2026-12-04"
        tlp = "TLP:CLEAR"
        note = "Matches stage-2 DLLs rebuilt from format A and B loaders (Aug to Sep 2026 builds). The on-disk loader carries this DLL encoded. Does not match the Oct 2026 memory dump fea95380 (different obfuscation profile)."
        derived1 = "aa8fd3d889f68cce0f761251036ba0d92256e6b55943c15e951899040ed23509 (stage 2 of fdd903d0)"
        derived2 = "ca57beab3eb26d7002dec58117f1d0003c3b3179a6af552878287664edce36c0 (stage 2 of 1c852cc5)"
    strings:
        $xx00 = { 48 31 c1 48 31 c1 }
        $xx01 = { 48 31 c8 48 31 c8 }
        $xx02 = { 48 31 f0 48 31 f0 }
        $xx03 = { 4c 31 e8 4c 31 e8 }
        $xx04 = { 48 31 e8 48 31 e8 }
        $xx05 = { 48 31 d1 48 31 d1 }
        $xx06 = { 4c 31 f8 4c 31 f8 }
        $xx07 = { 48 31 f8 48 31 f8 }
        $xx08 = { 48 31 c2 48 31 c2 }
        $xx09 = { 48 31 ca 48 31 ca }
        $xx10 = { 4c 31 f0 4c 31 f0 }
        $xx11 = { 49 31 c1 49 31 c1 }
        $xx12 = { 48 31 d8 48 31 d8 }
        $xx13 = { 4c 31 e0 4c 31 e0 }
        $xx14 = { 48 31 f2 48 31 f2 }
        $xx15 = { 48 31 d9 48 31 d9 }
        $cj = /[\x48\x49\x4c\x4d]\x0f[\x40-\x4f][\xc0-\xff]\x41?\xff[\xe0-\xe7]/
        $rj = /[\x48\x49\x4c\x4d]\xc1[\xc0-\xc7][\x00-\xff][\x00-\xff]{4,40}\x41?\xff[\xe0-\xe7]/
        $pool = /[A-Za-z0-9_\-]{6}[A-Za-z0-9_\-=]{10,80}==[A-Za-z0-9_\-]{6}[A-Za-z0-9_\-=]{10,80}==[A-Za-z0-9_\-]{6}/
    condition:
        uint16(0) == 0x5A4D and filesize < 2MB and
        pe.is_dll() and pe.number_of_exports == 1 and pe.exports("DllMain") and
        Warden_Obfuscator_Shape and (#xx00 + #xx01 + #xx02 + #xx03 + #xx04 + #xx05 + #xx06 + #xx07 + #xx08 + #xx09 + #xx10 + #xx11 + #xx12 + #xx13 + #xx14 + #xx15) >= 20 and #cj >= 10 and #rj >= 300 and #pool >= 100
}

rule Warden_Stealer_JLI_Sideload_Loader
{
    meta:
        description = "Warden Stealer sideload loader posing as jli.dll (Java launcher library): few JLI_* exports, DllMain-less TLS start, large encoded blob"
        author = "Rhishav, independent threat research"
        date = "2026-12-04"
        tlp = "TLP:CLEAR"
        hash1 = "f61de4d38d3422349be477f71adf431bc7318794abaa0587fa687e44ba863c37"
        hash2 = "0e0596763d99dfc8bc71c45a51c3a2a03e96c3cf7efcfade2926a29f30e0ad0b"
        tested = "No match on a genuine OpenJDK 25 jli.dll (jdk4py wheel) or the 95 other OpenJDK runtime binaries"
    strings:
        $blob = /[A-Za-z0-9_\-]{1000}/
    condition:
        pe.is_pe and pe.is_dll() and pe.machine == pe.MACHINE_AMD64 and filesize < 3MB and
        pe.exports("JLI_Launch") and pe.exports("JLI_CmdToArgs") and pe.number_of_exports < 20 and
        not pe.imports("msvcrt.dll") and
        pe.number_of_imports <= 4 and #blob >= 50
}

rule Warden_Stealer_JLI_Era_String_Codec
{
    meta:
        description = "Warden Stealer late-2026 builds (jli.dll sideload loaders and their stage 2 DLLs): constants of the seeded-alphabet text codec used for strings and the embedded payload"
        author = "Rhishav, independent threat research"
        date = "2026-12-04"
        tlp = "TLP:CLEAR"
        hash1 = "f61de4d38d3422349be477f71adf431bc7318794abaa0587fa687e44ba863c37"
        hash2 = "0e0596763d99dfc8bc71c45a51c3a2a03e96c3cf7efcfade2926a29f30e0ad0b"
        hash3 = "a3782955e8b341e490a8ce9ff0c3f5ca74d461b27e665cb913b7bc8ea6d6af06"
        hash4 = "7a60e07eee9335c543545afa6ca30c9f66b3a7e22749d81ee862f0fe0fde2b2d"
    strings:
        // newer codec (0e059676 build, Nov 2026)
        $n1 = { 8c 92 a4 82 d1 6c b3 ca }
        $n2 = { a4 79 e3 64 51 16 54 a9 }
        $n3 = { 99 34 74 10 9d 73 cd f1 }
        $n4 = { 18 cc 6b 18 de f4 ab c9 }
        // older codec (f61de4d3 build, Oct 2026)
        $o1 = { d1 d4 2e d4 e3 e0 c3 7d }
        $o2 = { 55 24 00 09 70 cd 8e 3b }
        $o3 = { db 28 b4 a0 d1 7e 03 e7 }
        $o4 = { c9 62 e1 1d cd e2 84 f2 }
        $o5 = { ec 99 b9 a0 2f 85 5a 25 }
    condition:
        uint16(0) == 0x5A4D and filesize < 3MB and pe.is_64bit() and
        (3 of ($n*) or 3 of ($o*))
}

rule Warden_Stealer_Loader_Printable_Blob
{
    meta:
        description = "Warden Stealer format A and B loaders, including the format B build in a C++ host (dd1c3b2b) that the obfuscator-based rule misses: the stage-2 DLL stored as one run of several hundred thousand printable characters"
        note = "Matches all six format A and B loaders. 0 hits on 662 unique clean PE files (PyPI win_amd64 wheels and the OpenJDK 25 runtime)"
        author = "Rhishav, independent threat research"
        date = "2026-12-04"
        tlp = "TLP:CLEAR"
        hash1 = "dd1c3b2bfe32b41902ffe875e568f52f44f0900209b9cb447c9ae4444a5dce4e"
    strings:
        $p = /[\x21-\x7e]{1000}/
    condition:
        pe.is_pe and pe.machine == pe.MACHINE_AMD64 and not pe.is_dll() and
        filesize < 3MB and #p >= 300
}

rule Warden_Stealer_Loader_Backdated_Header_Timestamp
{
    meta:
        description = "Hunting rule. x64 EXE whose COFF header TimeDateStamp is at least one day older than its first debug directory TimeDateStamp (Warden group 1 and 2 loaders back-date the header only)"
        tlp = "TLP:CLEAR"
        author = "Rhishav, independent threat research"
        confidence = "medium: generic heuristic, pair with the Warden payload rules"
        tested = "5 of the 6 group 1 and 2 loaders (not dd1c3b2b, C++ host); 0 of 662 unique clean PE files, of which only 26 are x64 EXEs with a debug directory"
    condition:
        uint16(0) == 0x5a4d and
        pe.machine == pe.MACHINE_AMD64 and
        not pe.is_dll() and
        pe.data_directories[pe.IMAGE_DIRECTORY_ENTRY_DEBUG].virtual_address != 0 and
        uint32(pe.rva_to_offset(pe.data_directories[pe.IMAGE_DIRECTORY_ENTRY_DEBUG].virtual_address) + 4) > pe.timestamp + 86400 and
        uint32(pe.rva_to_offset(pe.data_directories[pe.IMAGE_DIRECTORY_ENTRY_DEBUG].virtual_address) + 4) < pe.timestamp + 40 * 86400
}
