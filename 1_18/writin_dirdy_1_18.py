#!/usr/bin/env python3
"""
writin_dirdy_118_build.py  --  portable, from-scratch SD-image builder for the
diag/dev-menu v1.18 (Boot-IRD) SD-restore ("writin' dIRDy") exploit on NDEV/RVT
hardware.

  * No base image required -- generates the whole FAT32 card image itself.
  * No binaries embedded: the stage-1 PPC stub is the proven 1.22A word list
    (TEMPLATE) with only its 8 address-carrying words recomputed for v1.18.
  * --save-id picks the save directory name the menu lists.
  * --elf drops in your homebrew. Two payload modes, chosen by --loader:
      direct (no --loader): payload (<= 512 KiB) -> A:/BOOT.DOL, run in place.
      staged (--loader)   : savezelda loader.bin -> A:/BOOT.DOL ; your ELF ->
                            BOOT.ELF, streamed by savezelda uncapped (HackMii etc.).

Usage:
    python3 writin_dirdy_118_build.py --elf game.dol -o card.img
    python3 writin_dirdy_118_build.py --elf boot.elf --loader loader.bin -o card.img

Then flash the WHOLE image to an SD card (dd / Win32DiskImager), power-cycle the
NDEV, reset+Z into the dev menu, SD menu -> title list -> select the save ->
A -> "Overwrite OK?" -> A.  The stub loads A:/BOOT.DOL.

----------------------------------------------------------------------------
HOW THE EXPLOIT WORKS  (diag/dev menu v1.18 / Boot-IRD)

1. THE BUG.  Same class as 1.22A.  The menu's SD-restore path converts each
   entry's FAT long filename (UTF-16LE) to CP932 (Shift-JIS) into a fixed stack
   buffer with no length check.  One entry ("L01" inside the save) carries a
   130-byte CP932 long filename; converting it overruns the frame and overwrites
   two saved return addresses (name byte offsets 92 and 124), both set to
   STUB_BASE.

2. WHERE STUB_BASE POINTS.  Not menu code -- it is +0x40 inside the FAT driver's
   root-directory block cache (BLOCK_CACHE), which still holds the card's ROOT
   sector when the smash fires.  We plant the PPC stub at +0x40 of the root
   sector, so it lives at BLOCK_CACHE+0x40 in that cache and runs when the
   smashed return pops.

3. STAGE-1 STUB.  Raw PPC (never touches the CP932 converter).  It fopen()s
   "A:/boot.dol" with the menu's own file I/O, fread()s it in 0x4000-byte chunks
   into MEM1 staging at 0x81740000 (cap 0x817C0000 = 512 KiB), parses the DOL
   (text/data sections, BSS), flushes caches, and jumps to the DOL entry.
   With --loader, A:/BOOT.DOL is instead a 1-section DOL wrapping savezelda's
   loader.bin (entry 0x90000020); the stub stages and runs it, and savezelda
   streams BOOT.ELF from the card root uncapped -- same two-stage as the 1.10
   ports, which lifts the 512 KiB payload cap.

4. SAVE STRUCTURE.  The save dir (default RABA) carries '.', '..', two decoy
   subdirs, then the LFN entries + short entry "L01" with the overflow name.
   The overflow fires while converting L01's name, so the save's deeper contents
   are never needed.  Change the save name freely with --save-id.

----------------------------------------------------------------------------
PORT NOTES  (ndev_target/content01.app, DOL load 0x8132FFE0)

Ported from the hardware-proven 1.22A builder by masked capstone function
matching (menu122a.app -> content01.app).  Static v1.18 addresses:

    walker     0x8133FDB0   (0x600 frame; ctx r1+0x194, LFN r1+0x3CE; recursion;
                             sprintf path join -- verified)
    fopen      0x8136F3F8   (wrapper -> core 0x8136EB6C; 1.22A delta -0x1C24)
    fread      0x8136F424   (tail-branch -> core 0x8136EBBC; same delta)
    OSReport   0x813433E0
    arena      [0x814DC1C0, 0x814EA1C0)   (DEADBABE-magic driver arena,
                             init @ 0x8137E4B0; same 0xE000 size as 1.22A)

BLOCK_CACHE is the ONE runtime (not static) value.  On 1.22A the FAT driver's
root-directory block cache sits at arena_start + 0xDC40 = 0x814EEE80 (verified).
The v1.18 arena has the same size and allocator, so this assumes the identical
layout: 0x814DC1C0 + 0xDC40 = 0x814E9E00.

    *** BLOCK_CACHE CONFIRMED = 0x814E9E00 (Dolphin MEM1 dump). ***

Verified end-to-end against content01.app (sha1 0ff6200d...): running the menu
in Dolphin with a card from this builder, the FAT driver cached the card's root
sector at exactly 0x814E9E00, the stub landed at STUB_BASE 0x814E9E40
byte-for-byte, and the exploit fired. STAGE/CAP (0x81740000 / 0x817C0000) are
scratch addresses the stub chooses, not menu-derived; fopen/fread/OSReport were
matched statically in the binary (fopen wrapper -> 0x8136EB6C, fread -> 0x8136EBBC).

Build-specific: every menu address here is diag/dev menu v1.18.  Does nothing on
retail Wii or any other menu revision.  Flashing erases the whole SD card.
----------------------------------------------------------------------------
"""

import struct, argparse, sys, hashlib
from pathlib import Path

# ----- geometry (identical to the proven 1.22A image) ------------------------
SECTOR     = 512
PART_START = 2048
TOTSEC32   = 262144                 # partition sectors (128 MiB)
RSVD, NFATS, FATSZ, SPC, DATA_SEC = 32, 2, 2032, 1, 4096
IMG_SECTORS = PART_START + TOTSEC32

# ----- exploit constants (NDEV menu v1.18) -----------------------------------
STUB_OFF    = 0x40
BLOCK_CACHE = 0x814E9E00            # v1.18 arena 0x814DC1C0 + 0xDC40 (see header)
STUB_BASE   = BLOCK_CACHE + STUB_OFF           # 0x814E9E40
STAGE       = 0x81740000
CAP         = 0x817C0000
STAGING_LIMIT = CAP - STAGE
FOPEN       = 0x8136F3F8
FREAD       = 0x8136F424
OSREPORT    = 0x813433E0
RABA_CLUS, L01_CLUS, D1_CLUS, D2_CLUS = 3, 31, 32, 33

# ----- savezelda two-stage (optional, --loader) ------------------------------
SAVEZELDA_ENTRY   = 0x90000020      # loader.bin link addr + entry (MEM2)
BOOTELF_DIRENT_OFF = 0x1A0          # where BOOT.ELF's dirent sits in the root block
LOADER_SHA1 = "e79af9feff38ce2ec217efce228a888d0a7b1166"   # savezelda loader.bin

# ----- DOL / ELF -------------------------------------------------------------
DOL_TEXT, DOL_DATA, DOL_HEADER, PF_X = 7, 11, 0x100, 0x1

# ----- stage-1 stub ----------------------------------------------------------
# Same 74-word stub as 1.22A (disassembly in writin_dirdy_122a.py); the eight
# address-carrying words are recomputed for v1.18 below, everything else is
# copied verbatim from the hardware-proven word list.
TEMPLATE = [
    0x3c60814f, 0x3863efe8, 0x3c80814f, 0x3884eff8, 0x4be821b1, 0x2c030000,
    0x418200fc, 0x7c7a1b78, 0x3f608174, 0x3ba04000, 0x3f80817c, 0x7f63db78,
    0x38800001, 0x7fa5eb78, 0x7f46d378, 0x4be821b5, 0x7f7b1a14, 0x7c03e840,
    0x40820010, 0x7c1be040, 0x40800008, 0x4bffffd8, 0x3fe08174, 0x83df00e0,
    0x3c60814f, 0x3863f008, 0x7fc4f378, 0x7cbfd850, 0x4be54831, 0x3b200000,
    0x2c190012, 0x40800064, 0x5738103a, 0x7effc214, 0x82d70000, 0x82b70048,
    0x82970090, 0x2c140000, 0x41820040, 0x7ed6fa14, 0x3a600000, 0x7c13a000,
    0x40800014, 0x7e5698ae, 0x7e5599ae, 0x3a730001, 0x4bffffec, 0x3a600000,
    0x7c13a000, 0x40800014, 0x7c1598ac, 0x7c159fac, 0x3a730020, 0x4bffffec,
    0x3b390001, 0x4bffff9c, 0x82bf00d8, 0x829f00dc, 0x3a400000, 0x3a600000,
    0x7c13a000, 0x40800010, 0x7e5599ae, 0x3a730001, 0x4bfffff0, 0x7c0004ac,
    0x4c00012c, 0x7fc803a6, 0x4e800020, 0x3c60814f, 0x3863effc, 0x4be54785,
    0x48000000, 0x00000000,
]

def _bl(site, target):
    li = (target - site) & 0x03FFFFFF
    return 0x48000001 | li

def _addi(rd, rs, imm):
    return (14 << 26) | (rd << 21) | (rs << 16) | (imm & 0xFFFF)

def build_stub():
    w = list(TEMPLATE)
    # string runtime addresses (root sector cached at BLOCK_CACHE)
    path_addr = BLOCK_CACHE + 0x168   # "A:/boot.dol"
    mode_addr = BLOCK_CACHE + 0x178   # "r"
    fail_addr = BLOCK_CACHE + 0x17C   # "LOADFAIL\r\n"
    jump_addr = BLOCK_CACHE + 0x188   # "JUMP %x %x\r\n"
    hi = (BLOCK_CACHE + 0x10000) & 0xFFFF0000      # lis base the template uses (0x814F0000)
    # word 0/1: lis r3,hi(hi) ; addi r3,r3,lo(path)
    assert TEMPLATE[0] == 0x3c60814f and TEMPLATE[2] == 0x3c80814f
    w[1] = _addi(3, 3, path_addr - hi)
    w[3] = _addi(4, 4, mode_addr - hi)
    # word 4: bl FOPEN from STUB_BASE+0x10
    w[4] = _bl(STUB_BASE + 0x10, FOPEN)
    # word 15: bl FREAD from STUB_BASE+0x3C
    w[15] = _bl(STUB_BASE + 0x3C, FREAD)
    # word 24/25: lis r3,hi ; addi r3,r3,lo(JUMP fmt)
    assert TEMPLATE[24] == 0x3c60814f
    w[25] = _addi(3, 3, jump_addr - hi)
    # word 28: bl OSREPORT from STUB_BASE+0x70
    w[28] = _bl(STUB_BASE + 0x70, OSREPORT)
    # word 69/70: lis r3,hi ; addi r3,r3,lo(LOADFAIL)
    assert TEMPLATE[69] == 0x3c60814f
    w[70] = _addi(3, 3, fail_addr - hi)
    # word 71: bl OSREPORT from STUB_BASE+0x11C
    w[71] = _bl(STUB_BASE + 0x11C, OSREPORT)
    return w

STUB_WORDS = build_stub()
STUB_CODE = b''.join(struct.pack('>I', w) for w in STUB_WORDS)
assert len(STUB_CODE) == 0x128                       # +0x40 .. +0x168

def build_strings():
    reg = bytearray(SECTOR - 0x168)
    def put(abs_off, data): reg[abs_off-0x168:abs_off-0x168+len(data)] = data
    put(0x168, b'A:/boot.dol\x00')
    put(0x178, b'r\x00')
    put(0x17C, b'LOADFAIL\r\n\x00')
    put(0x188, b'JUMP %x %x\r\n\x00')
    return bytes(reg)

def build_root_stub():
    block = STUB_CODE + build_strings()
    assert len(block) == SECTOR - STUB_OFF
    return block

# ----- FAT32 reserved structures (byte-for-byte the proven image) ------------
def build_mbr():
    s=bytearray(SECTOR)
    pe=bytearray(16)
    pe[0]=0x00; pe[1:4]=bytes.fromhex('feffff'); pe[4]=0x0C; pe[5:8]=bytes.fromhex('feffff')
    struct.pack_into('<I',pe,8,PART_START); struct.pack_into('<I',pe,12,TOTSEC32)
    s[0x1BE:0x1CE]=pe; s[0x1FE:0x200]=b'\x55\xaa'; return bytes(s)

def build_bpb():
    s=bytearray(SECTOR)
    s[0:3]=bytes.fromhex('eb5a90'); s[3:11]=b'MSWIN4.1'
    struct.pack_into('<H',s,0x0B,SECTOR); s[0x0D]=SPC
    struct.pack_into('<H',s,0x0E,RSVD); s[0x10]=NFATS; s[0x15]=0xF8
    struct.pack_into('<H',s,0x18,9); struct.pack_into('<H',s,0x1A,2)
    struct.pack_into('<I',s,0x1C,PART_START)
    struct.pack_into('<I',s,0x20,TOTSEC32)
    struct.pack_into('<I',s,0x24,FATSZ)
    struct.pack_into('<I',s,0x2C,2)
    struct.pack_into('<H',s,0x30,1); struct.pack_into('<H',s,0x32,6)
    s[0x40]=0x80; s[0x42]=0x29
    struct.pack_into('<I',s,0x43,0x1a053106)
    s[0x47:0x50]=b'DOLPHINSD'; s[0x52:0x5A]=b'FAT32   '
    s[0x1FE:0x200]=b'\x55\xaa'; return bytes(s)

def build_fsinfo():
    s=bytearray(SECTOR)
    struct.pack_into('<I',s,0x000,0x41615252)
    struct.pack_into('<I',s,0x1E4,0x61417272)
    struct.pack_into('<I',s,0x1E8,258048)
    struct.pack_into('<I',s,0x1EC,3)
    struct.pack_into('<I',s,0x1FC,0xAA550000); return bytes(s)

def build_reserved():
    r=bytearray(RSVD*SECTOR)
    bpb=build_bpb(); fsi=build_fsinfo()
    r[0:SECTOR]=bpb; r[SECTOR:2*SECTOR]=fsi
    r[6*SECTOR:7*SECTOR]=bpb; r[7*SECTOR:8*SECTOR]=fsi
    return bytes(r)

# ----- FAT dirents + LFN -----------------------------------------------------
def dirent(name11,attr,clus,size):
    e=bytearray(32); e[0:11]=name11; e[11]=attr
    e[0x14:0x16]=struct.pack('<H',(clus>>16)&0xFFFF)
    e[0x1A:0x1C]=struct.pack('<H',clus&0xFFFF)
    e[0x1C:0x20]=struct.pack('<I',size); return bytes(e)

def lfn_cksum(name11):
    s=0
    for ch in name11: s=(((s&1)<<7)+(s>>1)+ch)&0xFF
    return s

LFN_POS = (1,3,5,7,9,14,16,18,20,22,24,28,30)

def overflow_stream():
    s=bytearray(b'A'*130)
    s[0]=0x2F
    struct.pack_into('>I',s,92,STUB_BASE)
    struct.pack_into('>I',s,124,STUB_BASE)
    s[128]=0x2F; s[129]=0x41
    s=bytes(s)
    assert s.decode('cp932').encode('cp932')==s, "overflow name must round-trip CP932"
    assert 0x00 not in s and 0x80 not in s and 0xA0 not in s
    return s

def build_cluster3():
    stream = overflow_stream()
    uni = stream.decode('cp932')
    units = [ord(c) for c in uni] + [0x0000]
    units += [0xFFFF]*(130-len(units))
    short = b'L01        '
    ck = lfn_cksum(short)
    sec = bytearray(SECTOR)
    sec[0x00:0x20] = dirent(b'.          ',0x10,RABA_CLUS,0)
    sec[0x20:0x40] = dirent(b'..         ',0x10,2,0)
    sec[0x40:0x60] = dirent(b'D1         ',0x10,D1_CLUS,0)
    sec[0x60:0x80] = dirent(b'D2         ',0x10,D2_CLUS,0)
    NENT=10
    for seq in range(1,NENT+1):
        e=bytearray(32)
        e[0]=seq|(0x40 if seq==NENT else 0)
        e[11]=0x0F; e[12]=0; e[13]=ck
        chunk=units[(seq-1)*13:seq*13]
        for pp,u in zip(LFN_POS,chunk): struct.pack_into('<H',e,pp,u)
        off=0x80+(NENT-seq)*0x20
        sec[off:off+32]=e
    sec[0x1C0:0x1E0]=dirent(short,0x10,L01_CLUS,0)
    return bytes(sec)

def empty_dir(self_clus):
    sec=bytearray(SECTOR)
    sec[0x00:0x20]=dirent(b'.          ',0x10,self_clus,0)
    sec[0x20:0x40]=dirent(b'..         ',0x10,RABA_CLUS,0)
    return bytes(sec)

# ----- ELF -> DOL ------------------------------------------------------------
def elf_to_dol(elf):
    if not (elf[:4]==b'\x7fELF' and elf[4]==1 and elf[5]==2):
        sys.exit("--elf is not an ELF32 big-endian (PPC) file")
    e_entry=struct.unpack_from('>I',elf,24)[0]
    e_phoff=struct.unpack_from('>I',elf,28)[0]
    e_phentsize=struct.unpack_from('>H',elf,42)[0]
    e_phnum=struct.unpack_from('>H',elf,44)[0]
    text,data=[],[]; bss_lo=bss_hi=None
    for i in range(e_phnum):
        o=e_phoff+i*e_phentsize
        if struct.unpack_from('>I',elf,o)[0]!=1: continue
        p_off  =struct.unpack_from('>I',elf,o+4)[0]
        p_vaddr=struct.unpack_from('>I',elf,o+8)[0]
        p_filesz=struct.unpack_from('>I',elf,o+16)[0]
        p_memsz =struct.unpack_from('>I',elf,o+20)[0]
        p_flags =struct.unpack_from('>I',elf,o+24)[0]
        if p_filesz>0:
            (text if (p_flags&PF_X) else data).append([p_vaddr,elf[p_off:p_off+p_filesz]])
        if p_memsz>p_filesz:
            lo,hi=p_vaddr+p_filesz,p_vaddr+p_memsz
            bss_lo=lo if bss_lo is None else min(bss_lo,lo)
            bss_hi=hi if bss_hi is None else max(bss_hi,hi)
    if not text and not data: sys.exit("--elf has no loadable (PT_LOAD) segments")
    if len(text)>DOL_TEXT: sys.exit("ELF has %d code segments > DOL's %d text slots"%(len(text),DOL_TEXT))
    if len(data)>DOL_DATA: sys.exit("ELF has %d data segments > DOL's %d data slots"%(len(data),DOL_DATA))
    header=bytearray(DOL_HEADER); body=bytearray()
    def place(secs,off_f,addr_f,size_f):
        for i,(addr,seg) in enumerate(secs):
            body.extend(b'\x00'*((-len(body))%0x20))
            struct.pack_into('>I',header,off_f +i*4,DOL_HEADER+len(body))
            struct.pack_into('>I',header,addr_f+i*4,addr)
            struct.pack_into('>I',header,size_f+i*4,len(seg))
            body.extend(seg)
    place(text,0x00,0x48,0x90); place(data,0x1C,0x64,0xAC)
    if bss_lo is not None:
        struct.pack_into('>I',header,0xD8,bss_lo); struct.pack_into('>I',header,0xDC,bss_hi-bss_lo)
    struct.pack_into('>I',header,0xE0,e_entry)
    return bytes(header)+bytes(body)

def load_homebrew(path):
    raw=Path(path).read_bytes()
    if raw[:4]==b'\x7fELF':
        dol=elf_to_dol(raw); src="ELF -> DOL"
    else:
        dol=raw; src="DOL (used as-is)"
    if len(dol)>STAGING_LIMIT:
        sys.exit("homebrew DOL is %d bytes; the stub stages into %d bytes (512 KiB). "
                 "Shrink it or strip sections." % (len(dol),STAGING_LIMIT))
    return dol,src

# ----- savezelda wrapper + loader discovery ----------------------------------
def savezelda_wrap(loader_bin, entry=SAVEZELDA_ENTRY):
    """Wrap savezelda's loader.bin as a 1-section DOL: text @ entry, run at entry.
    The stage-1 stub stages this as A:/BOOT.DOL, copies the section to `entry`
    (0x90000020, MEM2) and jumps there; savezelda then streams BOOT.ELF uncapped."""
    dol = bytearray(DOL_HEADER)
    struct.pack_into('>I', dol, 0x00, DOL_HEADER)      # text0 file offset
    struct.pack_into('>I', dol, 0x48, entry)           # text0 load address
    struct.pack_into('>I', dol, 0x90, len(loader_bin)) # text0 size
    struct.pack_into('>I', dol, 0xE0, entry)           # entry point
    return bytes(dol) + loader_bin

def find_loader(arg):
    cands = []
    if arg:
        cands.append(Path(arg))
    here = Path(__file__).resolve().parent
    cands += [here/'loader.bin', Path.cwd()/'loader.bin']
    for c in cands:
        if c.is_file():
            return c
    sys.exit("savezelda loader.bin not found. Put it beside this script or pass --loader PATH.\n"
             "(Same loader.bin as the other writin'dirdy / freebird builds; sha1 " + LOADER_SHA1 + ")")

# ----- main ------------------------------------------------------------------
def clus_off(n): return PART_START*SECTOR + (DATA_SEC+n-2)*SECTOR

def main():
    ap=argparse.ArgumentParser(description="writin'dirdy SD image builder, NDEV menu v1.18.")
    ap.add_argument('--elf',required=True,help='homebrew: direct -> A:/BOOT.DOL (ELF converted, or ready DOL); with --loader -> streamed as BOOT.ELF')
    ap.add_argument('--save-id',default='RABA',help='save directory name the menu lists (1-8 chars, default RABA)')
    ap.add_argument('--loader',nargs='?',const='',metavar='loader.bin',
                    help="savezelda loader.bin -> two-stage, for payloads over the 512 KiB staging cap "
                         "(bare --loader searches beside this script, or ./loader.bin)")
    ap.add_argument('-o','--out',default='writin_dirdy_118_card.img',help='output image path')
    a=ap.parse_args()

    sid=a.save_id.upper().encode('ascii','replace')
    if not (1<=len(sid)<=8) or any(c in b' \x00' for c in sid):
        sys.exit("save-id must be 1-8 non-space ASCII chars")
    name11=sid.ljust(8,b' ')[:8]+b'   '

    # ---- payload mode: direct (A:/BOOT.DOL) or savezelda two-stage (--loader) ----
    boot_elf=None
    if a.loader is not None:
        loader_path=find_loader(a.loader or None)
        loader=loader_path.read_bytes()
        if hashlib.sha1(loader).hexdigest()!=LOADER_SHA1:
            print("warning: loader.bin sha1 != the known-good savezelda loader", file=sys.stderr)
        boot_elf=Path(a.elf).read_bytes()
        if boot_elf[:4]!=b'\x7fELF':
            print("warning: --elf is not an ELF; savezelda streams an ELF as BOOT.ELF", file=sys.stderr)
        dol=savezelda_wrap(loader); src="savezelda wrapper of %s"%loader_path
        if len(dol)>STAGING_LIMIT:
            sys.exit("savezelda wrapper is %d bytes > 512 KiB staging cap"%len(dol))
    else:
        dol,src=load_homebrew(a.elf)

    img=bytearray(IMG_SECTORS*SECTOR)
    img[0:SECTOR]=build_mbr()
    img[PART_START*SECTOR:PART_START*SECTOR+RSVD*SECTOR]=build_reserved()

    dol_clusters=(len(dol)+SECTOR-1)//SECTOR
    dol_start=82
    be_start=be_clusters=None
    if boot_elf is not None:
        be_start=dol_start+dol_clusters
        be_clusters=(len(boot_elf)+SECTOR-1)//SECTOR
    last_clus=2+(TOTSEC32-DATA_SEC)-1
    end_clus=(be_start+be_clusters-1) if boot_elf is not None else (dol_start+dol_clusters-1)
    if end_clus>last_clus:
        sys.exit("homebrew too large for the image")

    fat=bytearray(FATSZ*SECTOR)
    def setfat(cl,val): struct.pack_into('<I',fat,cl*4,val&0x0FFFFFFF)
    setfat(0,0x0FFFFFF8); setfat(1,0x0FFFFFFF)
    for c in (2,RABA_CLUS,L01_CLUS,D1_CLUS,D2_CLUS): setfat(c,0x0FFFFFFF)
    for i in range(dol_clusters):
        setfat(dol_start+i, (dol_start+i+1) if i<dol_clusters-1 else 0x0FFFFFFF)
    if boot_elf is not None:
        for i in range(be_clusters):
            setfat(be_start+i, (be_start+i+1) if i<be_clusters-1 else 0x0FFFFFFF)
    for n in range(NFATS):
        o=(PART_START+RSVD+n*FATSZ)*SECTOR
        img[o:o+len(fat)]=fat

    r=clus_off(2)
    img[r:r+32]       = dirent(name11,0x10,RABA_CLUS,0)
    img[r+32:r+64]    = dirent(b'BOOT    DOL',0x20,dol_start,len(dol))
    img[r+STUB_OFF:r+SECTOR] = build_root_stub()
    if boot_elf is not None:
        # savezelda scans root for BOOT.ELF; no 0x00 slot may precede its dirent
        for q in range(STUB_OFF,BOOTELF_DIRENT_OFF,32):
            if img[r+q]==0x00:
                sys.exit("0x00 at root slot 0x%X would hide BOOT.ELF from savezelda"%q)
        img[r+BOOTELF_DIRENT_OFF:r+BOOTELF_DIRENT_OFF+32]=dirent(b'BOOT    ELF',0x20,be_start,len(boot_elf))

    c3=build_cluster3()
    img[clus_off(RABA_CLUS):clus_off(RABA_CLUS)+SECTOR]=c3
    for cn in (L01_CLUS,D1_CLUS,D2_CLUS):
        img[clus_off(cn):clus_off(cn)+SECTOR]=empty_dir(cn)

    for i in range(dol_clusters):
        o=clus_off(dol_start+i)
        img[o:o+SECTOR]=dol[i*SECTOR:(i+1)*SECTOR].ljust(SECTOR,b'\x00')
    if boot_elf is not None:
        for i in range(be_clusters):
            o=clus_off(be_start+i)
            img[o:o+SECTOR]=boot_elf[i*SECTOR:(i+1)*SECTOR].ljust(SECTOR,b'\x00')

    # ---- self-verification ----
    assert img[r:r+11]==name11
    assert img[r+32:r+43]==b'BOOT    DOL'
    assert struct.unpack_from('>I',img,r+STUB_OFF)[0]==STUB_WORDS[0]
    assert struct.unpack_from('>I',overflow_stream(),92)[0]==STUB_BASE
    assert struct.unpack_from('>I',overflow_stream(),124)[0]==STUB_BASE
    assert img[r+0x168:r+0x173]==b'A:/boot.dol'
    assert img[r+0x17C:r+0x184]==b'LOADFAIL'
    if boot_elf is not None:
        assert img[r+BOOTELF_DIRENT_OFF:r+BOOTELF_DIRENT_OFF+11]==b'BOOT    ELF'
    # disassembly cross-check of the patched words
    try:
        from capstone import Cs, CS_ARCH_PPC, CS_MODE_32, CS_MODE_BIG_ENDIAN
        md=Cs(CS_ARCH_PPC,CS_MODE_32|CS_MODE_BIG_ENDIAN)
        dis=list(md.disasm(STUB_CODE,STUB_BASE))
        def blt(idx):  # target of bl at word idx
            i=dis[idx]
            li=STUB_WORDS[idx]&0x03FFFFFC
            if li&0x02000000: li-=0x04000000
            return (i.address+li)&0xFFFFFFFF
        assert blt(4)==FOPEN,  'fopen bl wrong'
        assert blt(15)==FREAD, 'fread bl wrong'
        assert blt(28)==OSREPORT and blt(71)==OSREPORT, 'osreport bl wrong'
        # string loads form the right absolute addresses
        def li_addi(i_lis,i_addi):
            hi=(STUB_WORDS[i_lis]&0xFFFF)
            hi=(hi-0x10000)<<16 if hi>=0x8000 else hi<<16
            lo=STUB_WORDS[i_addi]&0xFFFF
            lo=lo-0x10000 if lo>=0x8000 else lo
            return (hi+lo)&0xFFFFFFFF
        assert li_addi(0,1)==BLOCK_CACHE+0x168
        assert li_addi(2,3)==BLOCK_CACHE+0x178
        assert li_addi(24,25)==BLOCK_CACHE+0x188
        assert li_addi(69,70)==BLOCK_CACHE+0x17C
        print('  stub cross-check: fopen/fread/OSReport bls and string addrs OK')
    except ImportError:
        print('  (capstone not found, skipped disassembly cross-check)')
    Path(a.out).write_bytes(img)
    print("wrote %s  (%d bytes)" % (a.out,len(img)))
    print("  save id   : %s  -> directory '%s'" % (sid.decode(), name11.decode().rstrip()))
    if boot_elf is not None:
        print("  mode      : savezelda two-stage")
        print("  A:/BOOT.DOL: %s (%d bytes @ cluster %d)" % (src,len(dol),dol_start))
        print("  BOOT.ELF  : %s (%d bytes, %d clusters @ cluster %d) -- streamed by savezelda, uncapped" % (a.elf,len(boot_elf),be_clusters,be_start))
    else:
        print("  mode      : direct")
        print("  A:/BOOT.DOL: %s (%s, %d bytes, %d clusters @ cluster %d, <=512 KiB cap)" % (a.elf,src,len(dol),dol_clusters,dol_start))
    print("  BLOCK_CACHE 0x%08X  stub @ 0x%08X (root +0x40)" % (BLOCK_CACHE,STUB_BASE))
    print("  menu calls: fopen 0x%08X  fread 0x%08X  OSReport 0x%08X" % (FOPEN,FREAD,OSREPORT))
    print("Flash the whole image to SD, power-cycle, reset+Z, SD menu -> title list -> '%s' -> A -> A." % sid.decode())

if __name__=='__main__':
    main()
