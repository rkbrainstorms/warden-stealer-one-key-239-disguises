rule Warden_Stealer_Decoded_Dynamic_Config
{
    meta:
        description = "Decoded Warden Stealer dynamic configuration (C2-delivered target list) in memory dumps or carved files. Strings are u64-length-prefixed."
        author = "Rhishav (independent research)"
        date = "2026-12-02"
        reference = "https://github.com/gendigitalinc/ioc/tree/main/WardenStealer"
        tested_on = "f03cd4abb35d302c2249fe33d76d4e32d8428ea86e2ca28b6a3e5957a3103ef9 (Gen example config)"
    strings:
        $t1 = { 0E 00 00 00 00 00 00 00 43 6C 61 75 64 65 20 44 65 73 6B 74 6F 70 }  // "Claude Desktop"
        $t2 = { 0B 00 00 00 00 00 00 00 43 6C 61 75 64 65 20 43 6F 64 65 }  // "Claude Code"
        $t3 = { 09 00 00 00 00 00 00 00 43 6F 64 65 78 20 43 4C 49 }  // "Codex CLI"
        $t4 = { 0A 00 00 00 00 00 00 00 47 65 6D 69 6E 69 20 43 4C 49 }  // "Gemini CLI"
        $t5 = { 12 00 00 00 00 00 00 00 4B 65 79 20 26 20 57 61 6C 6C 65 74 20 46 69 6C 65 73 }  // "Key & Wallet Files"
        $t6 = { 14 00 00 00 00 00 00 00 52 6F 6E 69 6E 20 57 61 6C 6C 65 74 20 44 65 73 6B 74 6F 70 }  // "Ronin Wallet Desktop"
        $t7 = { 0B 00 00 00 00 00 00 00 44 69 73 63 6F 72 64 20 50 54 42 }  // "Discord PTB"
        $t8 = { 0F 00 00 00 00 00 00 00 41 79 75 47 72 61 6D 20 44 65 73 6B 74 6F 70 }  // "AyuGram Desktop"
        $r1 = { 04 00 00 00 00 00 00 00 48 4B 43 55 36 00 00 00 00 00 00 00 53 6F 66 74 77 61 72 65 5C 53 69 6D 6F 6E 54 61 74 68 61 6D 5C 50 75 54 54 59 5C 53 65 73 73 69 6F 6E 73 5C 44 65 66 61 75 6C 74 25 32 30 53 65 74 74 69 6E 67 73 }  // HKCU PuTTY default session
        $g1 = { 03 05 00 00 00 00 00 00 00 66 69 6C 65 73 }  // file-grabber label "files"
    condition:
        5 of ($t*) and ($r1 or $g1)
}
