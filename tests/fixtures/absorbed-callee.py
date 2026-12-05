#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""TI-assembled calls, in flight with a jump, to code that saves B3 and calls: IMAGE CASES.json [be].

Requires TI's C6000 assembler (TI_C6000_BIN as in pipeline-predicate-facts.py).
Each case is f(a, b) = b ? c(a) + 16 : a + 9, in one section loaded at 0x1000 + 0x200 * index;
C6000AbsorbedCalleeTest.java prepare declares f and h, as ELF symbols would, but not c.
f jumps to x on [A0] and two cycles later branches to c on [A2], a copy of A0, then rewrites A0
in that branch's window. Where both go, the jump lands first, ADDKPC at x sets the link, and
the branch to c lands with it (SPRUFE8B 3.4, 4.2.6): a call that returns to x's next packet.
c saves B3, calls h(x) = 2x with a link of its own, gets B3 back and returns through it:
c(a) = 2a + 3. Known-bad: with c in f's body, the link is vetoed because c writes B3 (issues
#112, #113), and c stays part of f as a jump. The check wants c a function of its own, outside
f, and f's C to call it. In pair and guard, c's own call to h is issued beside a jump on the
opposite predicate, guard's rewritten through a copy, so the walk must show the two do not both
go. pairsave saves B3 with STDW as the odd half of B3:B2; stub is a far-call trampoline that
puts h's address in B31 and branches through it (SPRAB89B 3.7); stubleaf does the same with MVK
and MVKH to a leaf no symbol names, which the walk follows to its return. Controls, known-good as jumps:
c that gets B3 from a slot it did not store it to (its caller's), or that never gets it back; a
pair whose branches can both go (both, flip); a return issued before the reload has landed
(close, closeland: SPRUFE8B 4.2.5, four delay slots); a direct jump into h (direct, issue #112);
a trampoline after a write to B3 (stubb3). MVKL/MVKH are assembled once with labels and again
with the label addresses, so the object needs no relocation. Full32 only, so BE swaps each
word's bytes.
"""
from pathlib import Path
import importlib.util
import json
import os
import re
import subprocess
import sys

SIZE = 0x200
LINK = re.compile(r"(MVK[LH]?\s+\.S[12]\s+)([A-Za-z_]\w*)")
CALLER = """{n}:
        STW     .D2T2   B3,*B15--[2]
||      MV      .L1X    B4,A0
        MV      .L1     A0,A2
  [ A0] BNOP    .S1     {n}_x,0
        NOP             1
  [ A2] B       .S1     {n}_c
        CMPEQ   .L1     0,A4,A0
        NOP             2
        ADDK    .S1     9,A4
        LDW     .D2T2   *++B15[2],B3
        NOP             4
        B       .S2     B3
        NOP             5
{n}_x:
        ADDKPC  .S2     {n}_ret,B3,1
{n}_ret:
        ADDK    .S1     16,A4
        LDW     .D2T2   *++B15[2],B3
        NOP             4
        B       .S2     B3
        NOP             5
{n}_c:
"""
CALL = """        B       .S1     {n}_h
        ADDKPC  .S2     {n}_cr,B3,4
{n}_cr:
        ADDK    .S1     3,A4
"""
H = """{n}_h:
        B       .S2     B3
        ADD     .L1     A4,A4,A4
        NOP             4
"""
# c's call issued beside a jump on the opposite predicate, the link in their shared window:
# c(a) = a ? 2a + 3 : a.
PAIR = """        MV      .L1     A4,A1
  [!A1] B       .S1     {n}_cs
  [ A1] B       .S1     {n}_h
        ADDKPC  .S2     {n}_cr,B3,4
{n}_cr:
        ADDK    .S1     3,A4
{n}_cs:
"""
# The same with the predicate rewritten in the jump's window through a copy that keeps its truth,
# so only the copy shows the call cannot go with the jump: c(a) = a ? a : 3.
GUARD = """        MV      .L1     A4,A0
        MV      .L1     A0,A1
  [ A0] BNOP    .S1     {n}_cs,1
  [ A1] MVK     .S1     1,A0
  [!A0] B       .S1     {n}_h
        ADDKPC  .S2     {n}_cr,B3,4
{n}_cr:
        ADDK    .S1     3,A4
{n}_cs:
"""
# Controls: the call's predicate is not tied to the jump's, or is cleared so both go.
BOTH = PAIR.replace("[ A1] B       .S1     {n}_h", "[ B1] B       .S1     {n}_h")
FLIP = GUARD.replace("[ A1] MVK     .S1     1,A0", "        MVK     .S1     0,A0")
# c a far-call trampoline: h's address in B31, a branch through it, B3 untouched (SPRAB89B 3.7).
STUB = """        MVKL    .S2     {n}_h,B31
        MVKH    .S2     {n}_h,B31
        B       .S2     B31
        NOP             5
"""
# Controls: a direct jump into h, which stays a way out of local code (issue #112); B3 set first.
DIRECT = """        B       .S1     {n}_h
        NOP             5
"""
STUBB3 = "        MVK     .S2     5,B3\n" + STUB
STACK = "        STW     .D2T2   B3,*B15--[2]\n"
REG = "        STW     .D2T2   B13,*B15--[2]\n        MV      .L2     B3,B13\n"
REGBACK = ("        MV      .L2     B13,B3\n        B       .S1     {n}_ce\n        NOP             5\n{n}_ce:\n"
           "        BNOP    .S2     B3,5\n||      LDW     .D2T2   *++B15[2],B13\n")
# name, call expected, c's save, c's restore and return[, c's call]
CASES = [
    # B3 on the stack, reloaded from the same slot
    ("stack", True, STACK,
     "        LDW     .D2T2   *++B15[2],B3\n        NOP             4\n        B       .S2     B3\n        NOP             5\n"),
    # B3 kept in B13 (B13 itself on the stack), copied back, out through c's own epilogue
    ("reg", True, REG, REGBACK),
    # the call paired with a jump, B3 kept in B13
    ("pair", True, REG, REGBACK, PAIR),
    ("guard", True, REG, REGBACK, GUARD),
    # B3 saved as the odd half of a pair, reloaded with it
    ("pairsave", True, "        STDW    .D2T2   B3:B2,*B15--[1]\n",
     "        LDDW    .D2T2   *++B15[1],B3:B2\n        NOP             4\n        B       .S2     B3\n        NOP             5\n"),
    ("stub", True, "", "", STUB),
    # the same built with MVK and MVKH, to a leaf no symbol names
    ("stubleaf", True, "", "{n}_l:\n"
     "        B       .S2     B3\n        ADD     .L1     A4,A4,A4\n        NOP             4\n",
     STUB.replace("MVKL", "MVK ").replace("{n}_h", "{n}_l")),
    # control: the return issues three cycles after the reload, while B3 still holds h's link
    ("close", False, STACK,
     "        LDW     .D2T2   *++B15[2],B3\n        NOP             3\n        B       .S2     B3\n        NOP             5\n"),
    # control: the reload issues in a jump's last delay slot, the return where the jump lands
    ("closeland", False, STACK,
     "        B       .S1     {n}_ce\n        NOP             4\n        LDW     .D2T2   *++B15[2],B3\n{n}_ce:\n"
     "        B       .S2     B3\n        NOP             5\n"),
    # controls: a direct jump into h; B3 written before the trampoline
    ("direct", False, "", "", DIRECT),
    ("stubb3", False, "", "", STUBB3),
    # control: B3 reloaded from the caller's slot, not the one c stored it to
    ("stackother", False, STACK,
     "        LDW     .D2T2   *++B15[4],B3\n        NOP             4\n        B       .S2     B3\n        NOP             5\n"),
    # control: B3 kept in B13 but never copied back, so c returns through h's link
    ("regnone", False, REG,
     "        LDW     .D2T2   *++B15[2],B13\n        NOP             4\n        B       .S2     B3\n        NOP             5\n"),
    # controls: both branches of the pair can go
    ("both", False, REG, REGBACK, BOTH),
    ("flip", False, REG, REGBACK, FLIP),
]


def assemble(compiler, source, object_file, log):
    command = [str(compiler), "-mv6740", "--abi=eabi", "--no_compress", "-c",
               str(source), "--output_file=" + str(object_file)]
    completed = subprocess.run(command, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    log.write_text(completed.stdout)
    if completed.returncode:
        raise RuntimeError("TI assembly failed; see " + str(log))


def main():
    if len(sys.argv) not in (3, 4) or len(sys.argv) == 4 and sys.argv[3] != "be":
        raise SystemExit("Usage: absorbed-callee.py IMAGE CASES.json [be]")
    image_path, manifest_path = map(Path, sys.argv[1:3])
    image_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    prefix = image_path.parent / (image_path.stem + ".absorbed-callee")
    assembly, object_file, log = (Path(str(prefix) + suffix) for suffix in (".asm", ".obj", ".log"))
    binary = Path(os.environ.get("TI_C6000_BIN", "/Applications/ti/ti-cgt-c6000_8.3.15/bin"))
    tool = (lambda name: binary / name) if binary.is_dir() else (lambda name: binary.with_name(name))
    sections = []
    for name, _, save, restore, *call in CASES:
        body = CALLER.format(n=name) + save + (call[0] if call else CALL).format(n=name) + restore.format(n=name) + H.format(n=name)
        sections.append(' .sect ".pf_' + name + '"\n .nocmp\n' + body)
    text = "\n".join(sections)
    assembly.write_text(text)
    assemble(tool("cl6x"), assembly, object_file, log)
    listed = subprocess.run([str(tool("nm6x")), str(object_file)], text=True, stdout=subprocess.PIPE, check=True).stdout
    offsets = {parts[2]: int(parts[0], 16) for parts in map(str.split, listed.splitlines())
               if len(parts) == 3 and parts[1] in "tT" and not parts[2].startswith(".")}
    # MVKL/MVKH take the label's load address, so the object needs no relocation.
    base = {name: 0x1000 + index * SIZE for index, (name, *_) in enumerate(CASES)}
    def address(label):
        return base[next(n for n in base if label.startswith(n + "_"))] + offsets[label]
    assembly.write_text(LINK.sub(lambda m: m.group(1) + hex(address(m.group(2)) & (0xffff if m.group(1).startswith('MVK ') else 0xffffffff)), text))
    assemble(tool("cl6x"), assembly, object_file, log)
    spec = importlib.util.spec_from_file_location(
        "predicate_facts", Path(__file__).with_name("pipeline-predicate-facts.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    code = module.object_sections(object_file)
    image = bytearray(len(CASES) * SIZE)
    manifest = []
    for index, (name, call, *_) in enumerate(CASES):
        words = code[".pf_" + name]
        if len(words) > SIZE:
            raise ValueError("Section too long for " + name)
        image[index * SIZE:index * SIZE + len(words)] = words
        at = lambda label: 0x1000 + index * SIZE + offsets[label]
        manifest.append(dict(name=name, entry=at(name), callee=at(name + "_c"), h=at(name + "_h"), call=call))
    if len(sys.argv) == 4:
        image = b"".join(image[index:index + 4][::-1] for index in range(0, len(image), 4))
    image_path.write_bytes(image)
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n")
    print("ABSORBED_CALLEE_FIXTURE_OK cases=" + str(len(manifest)))


if __name__ == "__main__":
    main()
