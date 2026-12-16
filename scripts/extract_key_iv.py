#!/usr/bin/env python3
"""Generic static-analysis extractor: finds the EVP_EncryptInit_ex call
in a stripped binary's disassembly, identifies which rip-relative
constant feeds the key argument (rcx, per SysV x86-64 ABI 4th arg) and
which feeds the iv argument (r8, 5th arg), then reads those 16 bytes
out of .rodata. Pure objdump + regex, no symbols needed beyond the
dynamic PLT entry name (which `strip` does not remove)."""
import re
import subprocess
import sys

binpath = sys.argv[1]

disasm = subprocess.run(["objdump", "-d", binpath], capture_output=True, text=True, check=True).stdout
lines = disasm.splitlines()

call_idx = None
for i, l in enumerate(lines):
    if "EVP_EncryptInit_ex@plt" in l and "call" in l:
        call_idx = i
        break
if call_idx is None:
    sys.exit("EVP_EncryptInit_ex@plt call not found")

found = {}
lea_re = re.compile(r"lea\s+0x[0-9a-f]+\(%rip\),%(\w+)\s*#\s*([0-9a-f]+)")
for l in lines[max(0, call_idx - 15):call_idx]:
    m = lea_re.search(l)
    if m:
        reg, addr = m.group(1), int(m.group(2), 16)
        found[reg] = addr

key_addr = found.get("rcx")
iv_addr = found.get("r8")
if key_addr is None or iv_addr is None:
    sys.exit(f"could not identify key/iv registers, found={found}")

rodata = subprocess.run(["objdump", "-s", "-j", ".rodata", binpath], capture_output=True, text=True, check=True).stdout
blob = {}
for l in rodata.splitlines():
    m = re.match(r"^\s*([0-9a-f]+)\s+((?:[0-9a-f]{2,8}\s+){1,4})", l)
    if not m:
        continue
    base = int(m.group(1), 16)
    hexpart = m.group(2).split()
    off = 0
    for chunk in hexpart:
        for i in range(0, len(chunk), 2):
            byte = chunk[i:i+2]
            blob[base + off] = int(byte, 16)
            off += 1

def read16(addr):
    return bytes(blob[addr + i] for i in range(16))

key = read16(key_addr)
iv = read16(iv_addr)
print("key_addr", hex(key_addr), "iv_addr", hex(iv_addr))
print("KEY:", key.hex())
print("IV: ", iv.hex())
