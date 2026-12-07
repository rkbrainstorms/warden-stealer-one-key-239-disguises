#!/usr/bin/env python3
"""
warden_emu.py: recover the stage 2 stealer and its C2 hosts from late-2026 Warden loaders
by EMULATION (Speakeasy on Unicorn). Nothing runs natively: every instruction is emulated,
every Windows API is a Python stub, and network calls never leave the emulator. Run it
inside a network namespace with no interfaces as well:

    unshare -rn python warden_emu.py SAMPLE OUTDIR

Steps:
 1. Loader (EXE): emulate until it writes the stealer into "explorer.exe" with
    WriteProcessMemory; hooks make FindWindowA("Shell_TrayWnd") succeed and answer any
    non-standard environment-variable check (the loader's run gate) with "1".
 2. Rebuild a file-layout DLL from the injected, mapped image.
 3. Emulate the stealer DLL. BCrypt hashing is implemented with hashlib so the host
    fingerprint step completes; WinHTTP calls are hooked to record host, port, verb,
    path and the request body (written to OUTDIR/body_*.bin).
A standalone stage 2 DLL (no exports) skips step 1.
"""
import sys, os, json, struct, hashlib, re, time
import speakeasy, pefile
from speakeasy.config import SpeakeasyConfig

STD_ENV = {"systemdrive", "systemroot", "windir", "computername", "username", "userprofile",
           "appdata", "localappdata", "temp", "tmp", "programdata", "programfiles",
           "programfiles(x86)", "public", "homedrive", "homepath", "path", "comspec",
           "allusersprofile", "processor_architecture", "number_of_processors", "os",
           "userdomain", "logonserver", "pathext", "commonprogramfiles", "onedrive"}


def cfg(seconds):
    c = SpeakeasyConfig().model_dump()
    c["limits"]["per_run_time"] = seconds
    c["limits"]["total_time"] = seconds + 60
    c["limits"]["instructions"] = 0
    c["limits"]["api_calls"] = 300000
    c["code"]["coverage"] = False        # per-instruction tracing makes Unicorn ~50x slower
    c["memory"]["accesses"] = False
    c["memory"]["strings"] = False
    return c


def rd(emu, p, w=2):
    try:
        return emu.read_mem_string(p, w)
    except Exception:
        return None


def env_hook(log):
    def h(emu, name, func, argv):
        nm = rd(emu, argv[0], 2) if "W" in name else rd(emu, argv[0], 1)
        if nm and nm.lower() not in STD_ENV:
            log.append(nm)
            val = ("1\0").encode("utf-16le") if "W" in name else b"1\0"
            if argv[2] >= 2 and argv[1]:
                emu.mem_write(argv[1], val)
                return 1
            return 2
        return func(argv) if func else 0
    return h


def unmap(img, base):
    img = bytearray(img); img[0:2] = b"MZ"
    pe = pefile.PE(data=bytes(img), fast_load=True)
    struct.pack_into("<Q", img, pe.DOS_HEADER.e_lfanew + 0x30, base)
    hdr = pe.OPTIONAL_HEADER.SizeOfHeaders
    end = max(s.PointerToRawData + s.SizeOfRawData for s in pe.sections)
    out = bytearray(end); out[:hdr] = img[:hdr]
    for s in pe.sections:
        out[s.PointerToRawData:s.PointerToRawData + s.SizeOfRawData] = img[s.VirtualAddress:s.VirtualAddress + s.SizeOfRawData]
    return bytes(out)


def relocate(buf, pe, delta):
    """Apply DIR64 base relocations in place (raw = virtual layout of a memory dump)."""
    rva = pe.OPTIONAL_HEADER.DATA_DIRECTORY[5].VirtualAddress
    end = rva + pe.OPTIONAL_HEADER.DATA_DIRECTORY[5].Size
    n = 0
    while rva + 8 <= end:
        page, size = struct.unpack_from("<II", buf, rva)
        if size < 8: break
        for k in range((size - 8) // 2):
            e = struct.unpack_from("<H", buf, rva + 8 + 2 * k)[0]
            if e >> 12 == 10:
                o = page + (e & 0xFFF)
                v = struct.unpack_from("<Q", buf, o)[0]
                struct.pack_into("<Q", buf, o, (v + delta) & 0xFFFFFFFFFFFFFFFF); n += 1
        rva += size
    return n


def restore_iat(buf, pe):
    """In a memory dump the IAT holds resolved addresses; copy the lookup table back over it."""
    rva = pe.OPTIONAL_HEADER.DATA_DIRECTORY[1].VirtualAddress
    n = 0
    while rva and rva + 20 <= len(buf):
        oft, _, _, name, ft = struct.unpack_from("<IIIII", buf, rva)
        if not (oft or ft): break
        if not (oft < len(buf) and ft < len(buf)): break   # garbage descriptor in a damaged dump
        if oft:
            i = 0
            while True:
                if max(oft, ft) + 8 * i + 8 > len(buf): break
                v = struct.unpack_from("<Q", buf, oft + 8 * i)[0]
                struct.pack_into("<Q", buf, ft + 8 * i, v)
                if v == 0: break
                i += 1; n += 1
        rva += 20
    return n


def run_loader(path, outd, seconds):
    se = speakeasy.Speakeasy(config=cfg(seconds))
    writes, envs = {}, []
    def findwin(emu, name, func, argv): return 0x5151
    def gwtpid(emu, name, func, argv):
        ex = [p for p in emu.get_processes() if p.name.lower().startswith("explorer")][0]
        if argv[1]: emu.mem_write(argv[1], struct.pack("<I", ex.pid))
        return 0x777
    def wpm(emu, name, func, argv):
        try: writes[argv[1]] = emu.mem_read(argv[2], argv[3])
        except Exception: pass
        return func(argv) if func else 0
    allocs, snap = {}, {}
    def vae(emu, name, func, argv):
        r = func(argv) if func else 0
        if r: allocs[r] = argv[2]
        return r
    def at_entry(emu, addr, size):
        # first instruction of the stage 2 entry point: image is decrypted, mapped,
        # relocated and its imports resolved, but none of its own code has run yet
        if "img" not in snap:
            lo, pe_at, soi = snap["where"]
            try:
                snap["img"] = emu.mem_read(lo + pe_at, soi); snap["ep"] = addr
            except Exception: pass
            emu.stop()
        return True
    def on_write(emu, access, addr, size, value):
        snap["n"] = snap.get("n", 0) + 1
        if "where" in snap or snap["n"] % 64: return True
        for lo, sz in allocs.items():
            if lo <= addr < lo + 0x8000:
                head = emu.mem_read(lo, min(sz, 0x8000))
                t = head.find(b".text\0\0\0")
                if t > 0x108:
                    sig = t - 0x108
                    ep = struct.unpack_from("<I", head, sig + 0x28)[0]
                    soi = struct.unpack_from("<I", head, sig + 0x50)[0]
                    pe_at = sig - 0x40
                    for back in range(0x40, 0x200, 8):
                        if struct.unpack_from("<I", head, sig - back + 0x3C)[0] == back: pe_at = sig - back; break
                    if 0 < ep < soi:
                        snap["where"] = (lo, pe_at, soi)
                        emu.add_code_hook(at_entry, begin=lo + pe_at + ep, end=lo + pe_at + ep + 1)
        return True
    def crt(emu, name, func, argv):
        for lo, sz in allocs.items():
            emu.add_mem_write_hook(on_write, begin=lo, end=lo + min(sz, 0x8000))
        return func(argv) if func else 0x99
    def rpm(emu, name, func, argv):
        # Some builds read the target's PEB first and give up if ImageBaseAddress is 0,
        # which is what Speakeasy's stand-in "explorer" has. Report a mapped image instead.
        r = func(argv) if func else 1
        try:
            if 0x18 <= argv[3] < 0x400 and emu.mem_read(argv[2] + 0x10, 8) == b"\0" * 8:
                emu.mem_write(argv[2] + 0x10, struct.pack("<Q", 0x140000000))
        except Exception: pass
        return r
    se.add_api_hook(rpm, "kernel32", "ReadProcessMemory")
    se.add_api_hook(vae, "kernel32", "VirtualAllocEx")
    se.add_api_hook(crt, "kernel32", "CreateRemoteThread*")
    se.add_api_hook(findwin, "user32", "FindWindowA")
    se.add_api_hook(gwtpid, "user32", "GetWindowThreadProcessId")
    se.add_api_hook(wpm, "kernel32", "WriteProcessMemory")
    se.add_api_hook(env_hook(envs), "kernel32", "GetEnvironmentVariable*")
    mod = se.load_module(path)
    t = time.time()
    try: se.run_module(mod)
    except Exception as e: pass
    info = dict(loader_emulation_s=round(time.time() - t, 1), env_gates=sorted(set(envs)), writes=len(writes))
    if not writes:
        try:
            rep = json.loads(se.get_json_report())
            skip = {"kernel32.GetProcessHeap", "kernel32.HeapAlloc", "kernel32.HeapFree", "kernel32.HeapReAlloc",
                    "kernel32.EnterCriticalSection", "kernel32.LeaveCriticalSection", "kernel32.InitializeCriticalSectionEx"}
            info["loader_tail"] = [(e.get("api_name", e.get("event")), [str(x.get("display"))[:50] for x in (e.get("args") or [])][:3], e.get("return_value"))
                                   for run in rep.get("runs", []) for e in run.get("events", []) if e.get("api_name", e.get("event")) not in skip][-25:]
            info["loader_errors"] = [str(run.get("error"))[:200] for run in rep.get("runs", []) if run.get("error")]
        except Exception as e:
            info["loader_tail"] = str(e)
        return None, info
    if "img" in snap:
        lo, pe_at, soi = snap["where"]
        img = snap["img"]
        info.update(snapshot="at stage 2 entry point", injected_base=hex(lo), image_offset=hex(pe_at), size_of_image=hex(soi))
        return (img, lo + pe_at), info
    # Fallback: the final contents of the VirtualAllocEx regions after the remote thread ran.
    region, lo = None, None
    for tag, base, size, is_free, proc, data in se.get_memory_dumps():
        if tag and "VirtualAllocEx" in tag and b".text\0\0\0" in data:
            region, lo = bytearray(data), base; break
    if region is None:
        lo = min(writes); hi = max(a + len(b) for a, b in writes.items())
        region = bytearray(hi - lo)
        for a, b in writes.items(): region[a - lo:a - lo + len(b)] = b
    open(os.path.join(outd, "injected_region_%x.bin" % lo), "wb").write(region)
    # The loader writes the image with the MZ and PE signatures blanked: find the section table.
    t = region.find(b".text\0\0\0")
    if t < 0: return None, info
    sig = t - 0x108                      # PE32+: 4 + 20 (file header) + 0xF0 (optional header)
    pe_at = sig - 0x40 if sig >= 0x40 else 0
    for back in range(0x40, 0x200, 8):    # prefer the e_lfanew stored in the blanked DOS header
        if sig - back >= 0 and struct.unpack_from("<I", region, sig - back + 0x3C)[0] == back:
            pe_at = sig - back; break
    region[pe_at:pe_at + 2] = b"MZ"; region[sig:sig + 4] = b"PE\0\0"
    soi = struct.unpack_from("<I", region, sig + 0x50)[0]
    img = bytearray(bytes(region[pe_at:pe_at + soi]).ljust(soi, b"\0"))
    pref = struct.unpack_from("<Q", img, sig - pe_at + 0x30)[0]
    inj = lo + pe_at
    # Were pointers already relocated to the injection address? Count 8-byte values in the
    # image that fall inside each candidate range (the stub may have wiped .reloc).
    votes = {pref: 0, inj: 0}
    for o in range(0x1000, len(img) - 8, 8):
        v = struct.unpack_from("<Q", img, o)[0]
        for bse in votes:
            if bse <= v < bse + soi: votes[bse] += 1
    base = max(votes, key=votes.get)
    info["reloc_votes"] = {hex(k): v for k, v in votes.items()}
    img = bytes(img)
    info.update(injected_base=hex(lo), image_offset=hex(pe_at), size_of_image=hex(soi))
    # pointers inside the image were relocated by the loader's stub to the address it chose;
    # we take that from the most common high dword of .data pointers if the stub ran, else 0x180000000
    return (img, base), info


def run_stage2(path, outd, seconds):
    se = speakeasy.Speakeasy(config=cfg(seconds))
    net, envs, HS, nxt = [], [], {}, [0x4400]
    def newh(): nxt[0] += 4; return nxt[0]
    def b_open(emu, n, f, a): emu.mem_write(a[0], struct.pack("<Q", newh())); return 0
    def b_create(emu, n, f, a):
        h = newh(); HS[h] = hashlib.sha256(); emu.mem_write(a[1], struct.pack("<Q", h)); return 0
    def b_data(emu, n, f, a):
        if a[0] in HS and a[2]: HS[a[0]].update(emu.mem_read(a[1], a[2]))
        return 0
    def b_fin(emu, n, f, a): emu.mem_write(a[1], HS.get(a[0], hashlib.sha256()).digest()[:a[2]]); return 0
    def b_zero(emu, n, f, a): return 0
    se.add_api_hook(b_open, "bcrypt", "BCryptOpenAlgorithmProvider")
    se.add_api_hook(b_create, "bcrypt", "BCryptCreateHash", argc=7)
    se.add_api_hook(b_data, "bcrypt", "BCryptHashData", argc=4)
    se.add_api_hook(b_fin, "bcrypt", "BCryptFinishHash", argc=4)
    for n in ("BCryptDestroyHash", "BCryptCloseAlgorithmProvider"): se.add_api_hook(b_zero, "bcrypt", n, argc=2)
    def w_conn(emu, n, f, a):
        net.append(dict(api="connect", host=rd(emu, a[1]), port=a[2] & 0xFFFF)); return f(a) if f else 1
    def w_req(emu, n, f, a):
        net.append(dict(api="request", verb=rd(emu, a[1]), path=rd(emu, a[2]))); return f(a) if f else 1
    def w_write(emu, n, f, a):
        try:
            body = emu.mem_read(a[1], a[2]); fn = os.path.join(outd, "body_%02d.bin" % len([x for x in net if x["api"] == "write"]))
            open(fn, "wb").write(body)
            net.append(dict(api="write", size=a[2], sha256=hashlib.sha256(body).hexdigest(), file=os.path.basename(fn)))
        except Exception: pass
        return f(a) if f else 1
    se.add_api_hook(w_conn, "winhttp", "WinHttpConnect")
    se.add_api_hook(w_req, "winhttp", "WinHttpOpenRequest")
    se.add_api_hook(w_write, "winhttp", "WinHttpWriteData", argc=4)
    se.add_api_hook(env_hook(envs), "kernel32", "GetEnvironmentVariable*")
    mod = se.load_module(path)
    t = time.time()
    try: se.run_module(mod)
    except Exception: pass
    tail = []
    try:
        rep = json.loads(se.get_json_report())
        skip = {"kernel32.GetProcessHeap", "kernel32.HeapAlloc", "kernel32.HeapFree", "kernel32.HeapReAlloc",
                "kernel32.LoadLibraryA", "kernel32.GetProcAddress"}
        for run in rep.get("runs", []):
            ev = [e for e in run.get("events", []) if e.get("api_name", e.get("event")) not in skip]
            tail.append(dict(run=run.get("type"), instructions=run.get("instruction_count"), error=str(run.get("error"))[:200] if run.get("error") else None,
                             last=[(e.get("api_name", e.get("event")), [str(x.get("display"))[:60] for x in (e.get("args") or [])][:3]) for e in ev[-12:]]))
    except Exception as e:
        tail.append(str(e))
    return dict(stage2_emulation_s=round(time.time() - t, 1), network=net, stage2_env_gates=sorted(set(envs)), stage2_runs=tail)


def main(path, outd, loader_s=1500, stage2_s=300):
    os.makedirs(outd, exist_ok=True)
    data = open(path, "rb").read()
    res = dict(sample=hashlib.sha256(data).hexdigest())
    pe = pefile.PE(data=data, fast_load=True)
    pe.parse_data_directories([0])
    exports = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
    if pe.is_dll() and not exports:
        res["kind"] = "stage2 DLL"; s2path = path
        pe.parse_data_directories([9])
        tls = getattr(pe, "DIRECTORY_ENTRY_TLS", None)
        tsec = [s for s in pe.sections if s.Name.rstrip(b"\0") == b".tls"]
        ib, soi = pe.OPTIONAL_HEADER.ImageBase, pe.OPTIONAL_HEADER.SizeOfImage
        if tls and tsec and not ib <= tls.struct.StartAddressOfRawData < ib + soi:
            # memory dump whose pointers were relocated to another base: recover that base
            base = tls.struct.StartAddressOfRawData - tsec[0].VirtualAddress
            fixed = bytearray(data)
            if len(fixed) < soi:  # truncated dump: pad to SizeOfImage so late relocations stay in range
                fixed += bytes(soi - len(fixed)); res["padded_bytes"] = soi - len(data)
            new = 0x180000000
            res["relocations_applied"] = relocate(fixed, pe, (new - base) & 0xFFFFFFFFFFFFFFFF)
            res["iat_entries_restored"] = restore_iat(fixed, pe)
            struct.pack_into("<Q", fixed, pe.DOS_HEADER.e_lfanew + 0x30, new)
            s2path = os.path.join(outd, "stage2_rebased.bin"); open(s2path, "wb").write(fixed)
            res["dump_base"] = hex(base)
        elif all(x.PointerToRawData == x.VirtualAddress for x in pe.sections):
            fixed = bytearray(data)
            res["iat_entries_restored"] = restore_iat(fixed, pe)
            s2path = os.path.join(outd, "stage2_iat.bin"); open(s2path, "wb").write(fixed)
    else:
        res["kind"] = "loader"
        lpath = path
        upx = [s for s in pe.sections if s.Name.startswith(b"UPX")
               and not s.Characteristics & 0x80000000]
        if upx:
            # UPX-packed loaders whose UPX sections lack the write flag. Speakeasy enforces
            # section protection and stops at the stub's first write; give those sections
            # the write flag in a copy (emulator workaround, the sample itself is unchanged).
            fixed = bytearray(data)
            for s in upx:
                struct.pack_into("<I", fixed, s.get_file_offset() + 36, s.Characteristics | 0x80000000)
            lpath = os.path.join(outd, "loader_upx_writable.bin"); open(lpath, "wb").write(fixed)
            res["upx_write_flag_added"] = [s.Name.rstrip(b"\0").decode() for s in upx]
        got, info = run_loader(lpath, outd, loader_s); res.update(info)
        if not got:
            json.dump(res, open(os.path.join(outd, "result.json"), "w"), indent=1); return res
        img, base = got
        # Which base were the image's pointers relocated to? Try the image's own preferred
        # base and the injection address; keep the one that makes .reloc targets land inside.
        s2 = unmap(img, base)
        s2path = os.path.join(outd, "stage2.bin"); open(s2path, "wb").write(s2)
        res["stage2_sha256"] = hashlib.sha256(s2).hexdigest()
    p2 = pefile.PE(s2path, fast_load=True)
    res["stage2_pe_time"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(p2.FILE_HEADER.TimeDateStamp))
    res.update(run_stage2(s2path, outd, stage2_s))
    res["c2_hosts"] = sorted({n["host"] for n in res["network"] if n["api"] == "connect" and n["host"]})
    json.dump(res, open(os.path.join(outd, "result.json"), "w"), indent=1)
    return res


if __name__ == "__main__":
    r = main(sys.argv[1], sys.argv[2])
    print(json.dumps({k: v for k, v in r.items() if k != "network"}, indent=1))
