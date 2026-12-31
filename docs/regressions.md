# Synthetic regression fixtures

Run the [release verification suite](verification.md#reproducing-release-verification)
for the curated checks, or use the generator and Ghidra script pairs below for focused
work. Unless stated otherwise, generate with `IMAGE CASES.tsv [be]`, import at `0x1000`
in the corresponding default C6000 language, and pass the manifest to the test script.
Run both endian modes. Counts describe each fixture's declared cases, not a new release
measurement.

For packet timing, see [exact schedules](pipeline-schedules.md),
[post-loop dispatch](post-loop-dispatch.md),
[closed-call traces](closed-call-traces.md) and
[caller continuations](caller-continuation-traces.md). Their refusal checks are part of
the contract.

## Flow references and ownership

`tests/fixtures/delayed-call-timing.py IMAGE CASES.json [be]` and
`C6000DelayedCallTimingTest.java prepare|check CASES.json` cover 235 independent
cases per language and byte order for issues #23, #24 and #30. The release runner
executes all four language variants through normal auto-analysis. Tests cover
E5 B3 clobbers after ADDKPC, preceding and same-packet loads, pair/base aliases,
all six predicate registers and both polarities, predicate writes across E5,
local/cross-path register targets, writer order, compact slots, fetch boundaries
and protected loads. `cl6x`-encoded `MPY32`, `ADDSP`, `MPYI`, `LL` and `CMTL` B3 writers
beside the B and one to four cycles before it check that each result lands after its
delay slots, including after the callee is entered; a not-taken `BNOP` beside a target
load, and one between a B3 load and the B with N = 0 to 5, check its idle cycles. A null row target
means the call is proved but its register target is not. Read-only recognition must agree with native call references
and function creation; false calls preserve return data, including untyped words.
Two additional analyzer passes check stable references and no spurious target
functions (SPRUFE8B 3.5, 3.6, 3.10.2.2, Tables 4-6/4-10/4-11).

`tests/fixtures/closed-call.py IMAGE CASES.json [be]` and
`C6000ClosedCallTraceTest.java CASES.json RESULTS.json` cover 48 contracts per endian
(14 executed schedules and 34 refusals). Split MVK/MVKH targets and links,
B5/B3/cross-path calls, target overwrites, callee branches and an internal counter loop
are checked alongside ownership, physical layout and late effects. Early correct links
now execute, including ADDKPC with four inserted NOPs; wrong link identities still
refuse.

`tests/fixtures/pipeline-calls.py IMAGE CASES.json [be]` and
`C6000PipelineCallsTest.java CASES.json RESULTS.json` cover 55 checks per endian
(35 executed schedules and 20 refusals). Execution covers full32/compact CALLP on both
S units, both RS settings, peers before/after CALLP, next-packet links across headers,
repeated and distinct callees, and saved return links in A0. Store observations check
captured pending effects and maturity before a second callee can mask the first store.
Unsafe unknown/conditional/late/clobbered links, nonlocal returns, simultaneous link
writers, pending branches and conflicting NOP generators remain refusals. The four
previously documented capability gaps now have execution checks. See the
[production round-trip](multi-call-roundtrip.md).

`tests/fixtures/pipeline-call-contracts.py IMAGE CASES.json [be]` and
`C6000PipelineCallContractTest.java CASES.json RESULTS.json` check six normal
closed-call activations and fourteen refusals per endian. The installed injection
library and stock native decompiler receive pending-store traces for both S units,
compact/header forms and repeated/distinct helpers. The fixture executes the injected
p-code, checks the returned C, preserves separate owners/references/comments, and
checks idempotence, persisted plan/hazard round trips and review/record/analyzer
activation. Stale source/plan/ownership/selector changes and alternate interior entries
refuse; incomplete, cancelled and unsafe activations leave no options or binding.

`tests/fixtures/jump-table.py` and `C6000JumpTableTest.java` check that a switch table's
bound comes only from an unsigned compare of the index the table is read with, whose
result keeps the dispatch from issuing past it. 1000 is guarded by a default branch that
lands before the dispatch issues, 1400 by the dispatch's own `[!B0]` predicate; each gets
exactly its three cases although its table continues with valid code addresses. 1200
adds a later `CMPLTU 5,B6,B1` of another register: taking the last compare as the bound
gave the dispatch two extra cases. 1600's compare result guards nothing, so no table is
read. 1800 compares a biased copy (`ADD -3,B4,B6`) and folds the bias into an address
built by `SHL`/`ADD`, 1a00 builds the address by `SHL`/`ADD` from the compared index, and
1e00 folds one entry less than it compares, so its cases start at the table's second
entry. 1c00 compares a biased copy of another register, so no table is read. 2000 takes
the biased copy in the packet that shifts the index in place (the copy reads the old
value) and folds the bias with `ADDK`; 2200 holds the bias in a register. 2400 sets the
table base, the shifted index and the folded bias in the delay slots of a `[!B0]` jump into
a dispatch tail that nothing falls into, with `[B1] MVK 1,B0` between the compare and the
jump and a `[B0]` write of another table beside the last slot; known-bad 2600 writes
`[B1] MVK 0,B0` instead, which could let an index out of range through, so no table is
read. Each guarded switch must decompile as a `switch`.

`C6000SwitchOwnershipTest.java` runs after `C6000JumpTableTest.java` on the existing
`tests/fixtures/jump-table.py` image. Run both with little- and big-endian languages.
Six checks cover stable override label IDs on repeat analysis, lossless rehoming,
retention when a branch has no function owner, idempotence, preservation of mismatching
manual cases, and detached duplicates when the correct owner already has a table. The
test checks that repairs do not change instructions, flow or function bodies.

`tests/fixtures/constant-branch-target.py IMAGE CASES.tsv [be]` and
`C6000ConstantBranchTargetTest.java` check adjacent `MVK` /`MVKH` branch-target
references. Run the script before auto-analysis with `prepare CASES.tsv`, then after
analysis with `check CASES.tsv`. Four cases require exactly the constructed address;
a ninth puts a later `MVK` of the same register in the branch's own execute packet, where
the branch still reads the address built before it (the adjacent-pair check let the later
value in as a second target); four ensure that predicated high-half writes, same-execute-packet writes, alternate
entries and non-word-aligned target values do not get over-filtered. Run with both
`C6000:LE:32:default` and `C6000:BE:32:default`. Expected values come from SPRUFE8B's
MVK/MVKL and MVKH descriptions (pp. 381, 383-385) and branch pipeline Table 4-11, not
from observed disassembler output.

`tests/fixtures/elf-local-label.py IMAGE [be]` writes a TI-style ELF whose code labels
are local, size-0 `STT_FUNC` symbols, as `cl6x` emits them. Import it with `ElfLoader`
and auto-analysis (no base address or entry script), then run
`C6000ElfLocalLabelTest.java`. It checks that the jump to `$C$L1` keeps a plain jump
flow with no override, and that `$C$L1`, `$C$RL1` and `$C$RL2` keep their names inside
the containing function instead of starting functions. `$C$RL3`, which no flow reaches,
must still be decoded and must not start a function. Four local, size-0 `STT_FUNC` controls stay functions under their
names: the static function `h` (hidden, as `cl6x` emits it), the far-call trampoline
`$Tramp$S$$g` (as the TI linker emits it, SPRAB89 §5.3.2), and the near-miss names
`$C$L` and `$C$L1a`. The calls to `g` and to `$C$L2` keep their call references, and
the called label `$C$L2` is a function. Run with both languages.

`tests/fixtures/elf-asm-label.py IMAGE [be]` writes the same kind of ELF with
hand-written label names, imported the same way, for `C6000ElfAsmLabelTest.java`. A
label reached by a conditional branch (`a_else`), one fallen into and also the target of
an unconditional `B` (`a_join`), a loop head (`b_loop`) and a call's return point
(`d_ret`) must sit inside the function that reaches them, and the `B` to `a_join` must
stay a plain jump. `c_tail`, reached only by an unconditional `B`, the called `d_help`,
also reached by a conditional branch, and `e_static`, which nothing reaches, must stay
functions. Run with both languages.

`tests/fixtures/elf-compact.py IMAGE [be]` writes `cl6x` compact fetch packets into the
same kind of ELF, with a non-allocated `.TI.section.flags` section that Ghidra loads as
an `OTHER` overlay (issue #33). Import it with `ElfLoader` and auto-analysis, then run
`C6000ElfCompactTest.java`: every compact slot must decode in `dis6x` order with no
error bookmarks and `q1`, `f2` and `f3` must be functions, in both byte orders
(issue #31).

`tests/fixtures/coff-exec.py IMAGE [be]` writes a linked TI COFF2 executable. Import it
with `CoffLoader` and no language, auto-analyse it, then run `C6000CoffExecTest.java`: the
loader opinion must select the byte order's `default` language, the entry point and symbols
must land in `.text`, and the call analyzer must accept the file header's overlay block.

`tests/fixtures/upgrade-v1.py IMAGE [be]` copies a packed program of the same ELF saved
with the version 1 languages (`tests/fixtures/data/`). Import it with Ghidra's GZF loader
and run `C6000ElfCompactTest.java upgraded`: the big-endian program must migrate to
language version 2 through `C6000BeDefaultLanguageTranslator`, the little-endian one
through Ghidra's default translator (8-byte `contextreg`), and both must decode in
`dis6x` order.

`tests/fixtures/upgrade-v3.py IMAGE [be]` copies a packed program saved with the version 3.0 languages,
with compact slots, a protected load, latched branches and a staged write. `C6000UpgradeV3Test.java`
checks that every instruction and context field is as it was saved.

Hand-built fixtures list compact slots in execution order, one halfword per address.
`tests/fixtures/compact_order.py` rewrites their big-endian images so each compact
word's first slot is its 16 LSBs, as the hardware stores it.

`tests/fixtures/register-branch-tail.py IMAGE [be]` holds the `B B3`, `B B5` and
`BNOP B3,5` shapes of issue #32 with data after each delay window. Run
`C6000RegisterBranchTailTest.java prepare` as a pre-script (it marks the three entries
as functions) and `check` after auto-analysis: no function body holds anything past a
delay window, the delay slots are decoded, and neither later entry lies inside another
function.

`tests/fixtures/delay-window-forms.py IMAGE [be]` is the `cl6x` repro of issue #34: a
`B` call whose slots load its arguments and return link, and a predicated `B` whose
slots run on both paths. `C6000DelayWindowFormsTest.java prepare` marks the two entries;
`check` requires 20- and 12-byte `c_flow_delay` windows, the call's fallthrough at its
return point, and decompiled C that passes `2` to the callee and adds 5 on both paths.

## Memory and arithmetic

`tests/fixtures/pipeline-resources.py IMAGE CASES.json [be]` and
`C6000PipelineResourcesTest.java CASES.json` check 244 cases per language and
byte order: 148 executed schedules and 96 refusals. The release runner exercises
all four timing variants. Refusals cover all eight functional units, all six
predicate registers, complementary and proven-false guards, and LDW/STW transfer
path conflicts. Controls execute legal packets using separate units or T1/T2,
including complementary writes to one destination on different units. Compact
C674x memory forms exercise both RS selections; testing them under C67x timing
profiles does not establish C67x ISA legality. Every executed case checks all GPRs,
the return address and guarded memory words. Refused activations must leave context,
review metadata and the modification number unchanged (SPRUFE8B 3.6/3.8.1/3.8.5;
SPRU733A 3.6/3.7.1/3.7.4).

`tests/fixtures/pipeline-c67x.py IMAGE CASES.json [be]` and
`C6000PipelineCpuTest.java CASES.json` execute 15 cases per language and byte
order. The release runner imports the same bytes with `default`, `analysis`,
`c67x` and `c67x-analysis`. Hand-counted pipeline advances, stall edges and
register values cover both cross paths, enabled/disabled E1 writers, incoming
hazards, local reads, E1 updating-load bases, E5 load destinations, a pending load during a stall and
an E2 DP cross-port read. The AMR case retains its separate stall. A normal
injection, native decompilation, a review with the wrong language ID, and the
analysis-language conversion script exercise profile binding. Conversion preserves
the CPU family, is idempotent, and refuses to reuse the old language's review
(SPRU198K 6.3.2.2; SPRUFE8B 3.8.4).

`tests/fixtures/pipeline-bnop.py IMAGE CASES.json [be]` and
`C6000PipelineBnopTest.java CASES.json` check 118 schedules per endian.
The 28 fixed-five Sbu8/Sbu8c cases retain their literal display without a
scalar operand. Variable counts 0-5, both register sides, both RS selections,
both predicate polarities, zero/nonzero predicates, backward displacements,
BR-independent compact register targets and full-width register targets
provide controls. Displacement schedules take 15 hand-counted cycles; register
returns take seven. Each completes an
E5 load during the branch window, returns to B3 and checks that fallthrough
guards execute only for false predicates (SPRUFE8B 4.2.5-4.2.6 and Figures
F-17/F-18/F-20/F-21/F-32). The TI-assisted `caller-tail.py` /
`C6000CallerTailTest.java` fixture additionally checks fixed-five entry
evidence on both S units and rejects wrong idle counts and stale hazards.

`tests/fixtures/pipeline-andn.py IMAGE CASES.json [be]` and
`C6000PipelineAndnTest.java CASES.json` exercise 234 cases per endian mode:
228 native/scheduled checks and six functional-unit collision refusals.
All six `.L`/`.S`/`.D` units cover both cross paths, destination/source
aliases, both predicate polarities with zero/nonzero values, parallel source
and predicate writers, and consumers before and after E1 writeback. CSR and
AMR remain unchanged. Opcode fields, expected results and the single-cycle
contract follow SPRUFE8B pp. 145-146. This is a core release regression.

`tests/fixtures/pipeline-pointer-branch.py IMAGE CASES.json [be]` and
`C6000PipelinePointerBranchTest.java CASES.json` check `cl6x` 8.3.15 words: `B IRP`,
`B NRP` and their predicated forms (taken) must return to the control register's value,
0x9100, and a plain `B B3` return must still be scheduled (SPRUFE8B pp. 155, 157).

`tests/fixtures/pipeline-scalar-ops.py IMAGE CASES.json [be]` and
`C6000PipelineScalarOpsTest.java CASES.json` exercise 333 cases per endian mode:
330 raw/scheduled checks and three functional-unit collision refusals (.M, .L, .S).
All sixteen 16 × 16 multiplies, both ADDU and SUBU forms, SUBC, INTSPU, RCPSP and
RSQRSP run on both sides, the second through its cross path. Each case lists a
parallel writer first: a source or predicate it overwrites keeps its E1 value, and a
same-packet reader sees the old destination. Readers in every following cycle see
the old destination until E2 (multiplies) or E4 (INTSPU); FADCR/FAUCR events match the raw
p-code. Opcode fields match `cl6x` 8.3.15; results follow independent oracles and the
manual's INTSPU, RCPSP, RSQRSP and SUBU examples (SPRUFE8B pp.135-136, 278, 320-350,
411-412, 420-421, 539-540, 546-547).

`tests/fixtures/pipeline-sat.py IMAGE CASES.json [be]` and
`C6000PipelineSatTest.java CASES.json` check 36 scheduled cases and two refusals per
endian mode with `cl6x` 8.3.15 words. SAT on .L1, .L2 and under `[B0]` saturates both
signs or passes the low word, with same-packet and next-packet readers. `SAT .L1 ||
SAT .L2` must keep both units' SSR bits and CSR.SAT. `MVC CSR` the cycle after a
saturating SAT reads the old CSR and the cycle after that the new one; an `MVC` clear
in SAT's own packet lands first. An `MVC` to CSR in the next packet, and a SAT in a
return's last delay slot, are refused (SPRUFE8B p. 437, Table 2-9, 2.9.13).

`tests/fixtures/compact-memory.py IMAGE CASES.json [be]` and
`C6000CompactMemoryTest.java CASES.json` execute 960 native instruction checks
and 960 exact-schedule checks per endian mode. They cover compact offset,
indirect, post-increment and pre-decrement loads/stores for byte, halfword,
word, doubleword and nonaligned word/doubleword transfers, including signed
and unsigned loads. Linear, BK0 and BK1 cases exercise all four eligible
pointers on both register sides, both data files and both RS selections.
The 192 overlapping cases include stores whose source is the updated pointer
and doubleword transfers whose even or odd data register is the pointer.
Scheduled observers check the E1 pointer before E5 load writeback and the data
after E5. All GPRs, AMR, CSR, the captured return target and guarded memory
bytes are checked. Nonaligned accesses wrap each byte independently across
the buffer edge (SPRUFE8B 2.8.3, 3.9.2, 4.2.5-4.2.6 and Figures C-8..C-15).
This fixture is part of the core release suite and requires no external image
or assembler.

`tests/fixtures/circular-addressing.py <image.bin> <cases.tsv> [be]` and
`C6000CircularAddressTest.java <cases.tsv>` execute 36 cases per endian mode. They check
BK0/BK1 wraparound, underflow, pre/post updates, noneligible base registers, a
full-width BK0 field, and byte/halfword store truncation. With every AMR field set,
each of A4-A7/B4-B7 wraps and A3, A8, B3, B8 and B15 stay linear; a load or store
through a linear base must not read AMR in its p-code. The register forms of
ADDAB/ADDAH/ADDAW/ADDAD and SUBAB/SUBAH/SUBAW use the local `.D` source register, as the
opcode map specifies. `tests/fixtures/nonalign-circular.py <image.bin> <cases.tsv> [be]`
and `C6000NonalignedCircularTest.java <cases.tsv>` execute six cases per endian mode.
They verify that `LDNW` /`LDNDW` and `STNW` /`STNDW` wrap every transferred byte across
a circular-buffer edge and remain linear when AMR is disabled or the base register
cannot use circular addressing. `tests/fixtures/analysis-nonaligned.py <image.bin> <cases.tsv> [be]`
and `C6000AnalysisNonalignedTest.java <cases.tsv>` run in all four language variants: the
analysis languages must lift each transfer as one access of its whole width, the exact ones
byte by byte, and with AMR zero all four must move the same bytes from an odd address.

`tests/fixtures/float-dp-arithmetic.py <image.bin> <add.tsv> <mul.tsv> [be]` generates
exact-rational `ADDDP` /`SUBDP`/`MPYDP` results and FADCR/FMCR flags.
`C6000FloatAddTest.java <add.tsv>` and `C6000FloatMultiplyTest.java <mul.tsv>` exercise
840 add/subtract and 640 multiply cases per endian mode, including `MPYSPDP`, all four
rounding modes, reversed `SUBDP` forms, special values, and widely separated operands.
`tests/fixtures/subdp-cross.py <image.bin> <cases.tsv> [be]` and
`C6000FloatAddTest.java <cases.tsv>` check the cross-path `SUBDP.L` operand order and
arithmetic on both register sides. tests/fixtures/sshl.py
<image.bin> <cases.tsv> [be]` and `C6000SatArithmeticTest.java <cases.tsv>`
check register and immediate `SSHL.S`, including CSR.SAT, in both endian modes.

## Scalar decode and compact operands

`tests/fixtures/mvkh.py <image.bin> <cases.tsv> [be]` and
`C6000MvkhTest.java <cases.tsv>` check the `.S1` /`.S2` encodings, high-half writes,
retained low half, predication and the contrasting `MVK` low constant in both endian
modes.

`tests/fixtures/sub-reverse.py <image.bin> <cases.tsv> [be]` and
`C6000ReverseSubTest.java <cases.tsv>` check six local and cross-path reverse-operand
`SUB.S1/S2` cases per endian, including predication. The encoding's `x` bit selects
either source register bank.
`tests/fixtures/long-shifts.py <image.bin> <cases.tsv> [be]` and
`C6000LongShiftTest.java <cases.tsv>` check twelve 40-bit `SHL` /`SHR`/`SHRU` forms and
three rejected pair encodings per endian. The pair shifts use the low 40 bits, clear the
high register's upper 24 bits, and sign-extend bit 39 for arithmetic right shifts.

`tests/fixtures/compact-move-memory.py IMAGE CASES.tsv [be]` and
`C6000CompactMoveMemoryTest.java CASES.tsv` check 1,792 cases per endian. They sweep
every explicit five-bit register value of LSDmvto/LSDmvfr across both RS values,
register sides, cross paths and .L/.S/.D units. Guarded aligned/nonaligned doubleword
cases distinguish unscaled offset/indirect addresses from scaled increment/decrement
updates (SPRUFE8B G-1/G-2 and C-9/C-11/C-13/C-15). All other registers and adjacent
memory bytes are checked.

`tests/fixtures/compact-operands.py IMAGE CASES.tsv [be]` and
`C6000CompactOperandsTest.java CASES.tsv` check 558 cases per endian mode. They cover
every compact Dstk offset with both data files, both register sets and loads/stores,
including operand order and guarded memory effects; post-increment
byte/halfword/word/doubleword accesses and pointer updates; guarded byte/halfword stores
through offset, indirect and predecrement forms; three-operand compact ADD/XOR displays;
and every signed five-bit .L/.D MVK constant with predication edge cases. Expected
fields and effects follow SPRUFE8B Figures C-8/C-10/C-12/C-13/C-14/C-16/G-4, MVK pp.
380-381, and the STB/STH descriptions. The fixture contains synthetic encodings only and
runs without firmware or an external assembler.

`tests/fixtures/compact-predicated-mvk.py IMAGE CASES.json [be]` and
`C6000CompactPredicatedMvkTest.java CASES.json` cover all four Figure G-3 predicate
forms, both constants, .L/.S/.D units, both data register files and both header RS
values. The 120 synthetic encodings include writes to the predicate itself. Each
runs with predicate values zero, one and `0xffffffff`, checking 360 raw instruction
executions and 360 exact-schedule executions per endian mode. Disabled writes must
preserve the destination; enabled writes must install the constant, with unrelated
predicates, register-bank shadows and CSR preserved. Scheduled functions must return
to the captured B3 target. This fixture is part of the core release suite and needs
neither firmware nor TI's assembler.

Compact saturation regression fixtures are generated by
`tests/fixtures/compact-saturation.py <image.bin> <cases.tsv> [be]` and executed with
`C6000CompactSaturationTest.java <cases.tsv>` after importing the raw image at `0x1000`
with the matching C6000 language. The 23 cases per endian cover SADD/SSUB overflow, four
SMPY halfword selections, SSHL saturation and count boundaries, compact forms whose SAT
header bit is ignored, and S-unit formats with the BR header bit set. The processor spec
declares a synthetic `PC` for Ghidra's emulator; architectural `PCE1` remains a separate
control register. P-code updates `CSR.SAT` as an instruction effect; cycle-accurate
placement of that write belongs to a pipeline model.

`tests/fixtures/compact-header-collision.py <image.bin> [be]` and
`C6000CompactHeaderTest.java` verify that an E-prefixed word outside the header position
stays undefined, while a compact word containing an E-prefixed upper halfword still
decodes as two 16-bit instructions. Run both endian variants.

## Integer and floating-point execution

`tests/fixtures/long-arith.py <image.bin> [be]` and `C6000LongArithmeticTest.java` check
both endian variants of 32-bit `NORM` and `SUBU`. The seven cases include the 40-bit
register-pair forms, sign boundaries, and a negative 40-bit subtraction result.

`tests/fixtures/exact-fp-selection.py <image.bin> <cases.tsv> [be]` and
`C6000ExactFloatSelectionTest.java <cases.tsv>` execute 14,688 default-language SP
arithmetic cases per endian mode. An exact-rational oracle checks ADDSP, SUBSP and
MPYSP, all four rounding modes, destination/source aliases and unconditional, true and
false predicates (including inverted predicates). Source registers, the other status
register and sticky status bits are checked. The script also rejects opaque arithmetic
userops and more than the single architectural predicate branch per instruction. Run
with `-noanalysis` after raw import at `0x1000` using the matching `C6000:LE:32:default`
or BE language. The `float-addsub-sp.py` / `C6000FloatAddTest.java`, `mpysp.py` and
`mpysp2dp.py` / `C6000FloatMultiplyTest.java`, and `dpsp.py` and `int-to-sp.py` /
`C6000ConvertStatusTest.java` suites cover the other consumers of these shared helpers,
including cross paths and register-pair results.

Overflow follows IEEE 754: it is judged after rounding with an unbounded exponent.
SPRU733A gives the overflow results per RMODE but not when overflow occurs. The SP, DP
and DPSP oracles therefore include LFPN plus a tiny source, plus half an ULP (a tie,
which overflows in round-to-nearest) and plus a quarter ULP (which rounds back to LFPN).

`tests/fixtures/fp-int.py <image.bin> <cases.tsv> [be]` and
`C6000FpConvertTest.java <cases.tsv>` check `SPINT` and `SPTRUNC` in both endian modes.
The 27 cases per mode cover all FADCR rounding modes, ties to even (including negative
ties with an odd truncation, issue #40), signed overflow, NaN, infinity, denormals, and
the separate `.L1` /`.L2` warning bits. The SLEIGH settles ties itself because
`FLOAT_ROUND` rounds halves away from zero in the decompiler but up in the Java emulator.

`tests/fixtures/dp-int.py <image.bin> <cases.tsv> [be]` and
`C6000DpConvertTest.java <cases.tsv>` check `DPINT` and `DPTRUNC` with register-pair
sources. The 26 cases per mode cover rounding, exceptions, warning bits, signed 32-bit
result limits (a source above 2^31 − 1 overflows before rounding, note 2), and nonzero pairs for `DPINT`, `DPTRUNC`, and `DPSP`. TI `cl6x` 8.3.15
and GNU `as` 2.47 encode the pair's odd register in `src2` and its even/low register in
`src1`, the port that reads the low word; see
[binutils gas/15094](https://lists.gnu.org/archive/html/bug-binutils/2013-02/msg00037.html).

`tests/fixtures/dp-convert-src1.py <image.bin> <cases.tsv> [be]` and
`C6000DpConvertSourceTest.java <cases.tsv>` check that this form decodes and executes on
the named pair, and that every other `src1`, `x = 1` and an even `src2` stay undefined.
No assembler emits `src1 = 0` with another pair (as the opcode diagram shows) or an even
`src2`, and for those words `dis6x` names the pair from `src1` where GNU uses `src2`;
`dis6x` leaves any odd `src1` undefined.

`tests/fixtures/unary-dp-src1.py <image.bin> <cases.tsv> [be]` and
`C6000UnaryDpSourceTest.java <cases.tsv>` check `ABSDP`, `RCPDP` and `RSQRDP` source
pairs in both endian modes. TI `cl6x` 8.3.15 and GNU `as` 2.47 encode the pair's odd
register in `src2` and its low register in `src1`, the port that reads the low word, and
the decoder accepts that form. It also keeps the even-`src2`, `src1` = 0 form that main
already decoded as `src2`+1:`src2`, for compatibility only: no assembler emits it, the
Picarro image has none, and by the same port split it would read its low word from A0 or
B0. Every other `src1` and `x = 1` stay undefined. `dis6x` names the pair from `src2`
whatever `src1` holds and ignores `x`, but for an odd `src1` it shows `RCPDP` as `ADD`
and leaves `RSQRDP` undefined; GNU decodes any `src1` and rejects `x = 1`. Both halves
are read in E1 and a cross path carries one 32-bit operand per cycle (SPRUFE8B 2.4).
Each accepted form runs on the named pair and must match the even form's result and
FAUCR, plain, under `[A1]` and `[!A1]` (the skipped run must leave both untouched), and
with a flag-setting SNaN; reserved `creg` 7 stays undefined.

`tests/fixtures/packed-arith.py <image.bin> <cases.tsv> [be]` and
`C6000PackedArithmeticTest.java <cases.tsv>` execute 140 packed arithmetic, comparison,
average, saturating multiply, min/max, byte merge, and pack cases per endian mode. They
cover cross-path sources, signed/unsigned lane boundaries, the signed and mixed-sign
high/low halfword multiplies, signed and unsigned dot products (including rounded
variants), saturating 8/16-bit lane arithmetic, and `SPACK2` /`SPACKU4` clamping without
changing `CSR.SAT`.

`tests/fixtures/mpy2.py <image.bin> <cases.tsv> [be]` and
`C6000Mpy2Test.java <cases.tsv>` execute four signed packed multiplication cases per
endian mode. They verify that the two 32-bit products go to the correct halves of a
64-bit destination pair. The same script executes four `MPYHI` cases per endian mode
from `tests/fixtures/mpyhi.py`, checking a signed upper-halfword times signed 32-bit
product in a register pair. Four `DOTP2` pair cases from `tests/fixtures/dotp2-pair.py`
cover the full-width signed dot product, including the positive `0x80000000` boundary.
Four `SMPY2` cases from `tests/fixtures/smpy2.py` cover both 32-bit products in a pair
and `CSR.SAT` when either lane saturates. Four `MPYSU4` /`MPYU4` cases from
`tests/fixtures/packed-byte-mul.py` check all four 16-bit products in a 64-bit pair,
including signed byte boundaries. Four `DDOTP4` cases from `tests/fixtures/ddotp4.py`
check both signed halfword-by-byte dot products and their placement in a 64-bit pair.
`tests/fixtures/ddot-pair.py <image.bin> <cases.tsv> [be]` and
`C6000PairAluTest.java <cases.tsv>` execute 12 `DDOTPH2` /`DDOTPL2` cases, including the
rounded `R` forms, per endian mode. They check source-pair selection, cross-path input,
saturation, and the `CSR.SAT` /`SSR.M1`/`SSR.M2` effects against TI's worked examples.
Five `CMPY` cases from `tests/fixtures/cmpy.py` check the signed complex products, pair
result, and M-unit saturation flags in both endian modes. Eight `CMPYR` /`CMPYR1` cases
from `tests/fixtures/cmpyr.py` check rounding, packing, and M-unit saturation against
every TI worked example in both endian modes. Eight `MPYSPDP` /`MPYSP2DP` cases from
`tests/fixtures/mixed-float-mpy.py` check mixed-precision sources, cross-path register
pairs, and double-precision outputs in both endian modes. Five `GMPY4` cases from
`tests/fixtures/gmpy4.py` check TI's default polynomial examples and changed `GFPGFR`
polynomial/field-size settings in both endian modes.

`tests/fixtures/paired-alu.py <image.bin> <cases.tsv> [be]` and
`C6000PairAluTest.java <cases.tsv>` execute 13 `ADDSUB`, `ADDSUB2`, `SADDSUB`,
`SADDSUB2`, `DMV`, and `UNPKLU4` cases per endian mode. They check pair destination
order, cross-path sources, signed and lane saturation, and `CSR.SAT` /`SSR.L1`/`SSR.L2`
effects.

`tests/fixtures/mpyid.py <image.bin> <cases.tsv> [be]` and
`C6000MpyidTest.java <cases.tsv>` check four signed 32-by-32 multiplication cases per
endian mode. They cover 64-bit register-pair results, a cross-path source, and signed
five-bit constants. `tests/fixtures/rounded-mpy.py <image.bin> <cases.tsv> [be]` and
`C6000RoundedMultiplyTest.java <cases.tsv>` check eight `MPYHIR` /`MPYLIR` cases per
endian mode, including TI's worked examples, cross-path operands, signed boundaries and
the `0x4000` rounding bias.

`tests/fixtures/arithmetic-forms.py`, `compare-forms.py`, and `mvc-control.py` with
their matching `C6000*Test.java` scripts check signed and unsigned 40-bit
ADD/SUB/compare forms, operand ports, and the direction and high address bits of 32-bit
`MVC` control-register encodings in both endian modes. MVC writes to ICR and ISR clear
and set IFR15–4, ECR clears EFR, and CSR keeps its read-only CPU ID, REVISION ID and EN
fields; MVC can clear SAT but not set it (SPRU733A 2.7.5, 2.7.9, Table 2-7; issue #40).

`tests/fixtures/reciprocal.py <image.bin> <cases.tsv> [be]` runs
`C6000UnaryStatusTest.java` on RCPSP, RSQRSP, RCPDP and RSQRDP: TI's examples, every
special-value note, and inputs just above 1.0 whose result must keep exponent 126.
The single-precision seed is computed and truncated in double precision.

The rounded multiply test
displays the encoded `MPYLIR` name and source order; `MPYILR` is its reversed-operand
assembler pseudo-op.

`tests/fixtures/mvc-tscl.py <image.bin> <cases.tsv> [be]` runs `C6000MvcControlTest.java`
on the `cl6x` 8.3.15 and GNU `as` 2.47 encodings of `MVC` to and from `TSCL`/`TSCH` in
both endian modes. The test interprets each plain, cross-path or predicated write and
read for both predicate values: its userop must run exactly when the predicate holds,
and no other register may be read or written. `.S1`, x=1 read, nonzero-crhi and `TSCH`
write forms stay undefined.

`tests/fixtures/pair-unary.py` and `C6000PairUnaryTest.java` check scalar `ABS`
saturation and 40-bit `ABS` /`NEG`/`MV` operand pairs, upper-bit masking, and invalid
odd-pair or cross-path forms in both endian modes. `tests/fixtures/linked-word.py` and
`C6000LinkedWordTest.java` check the C64x+ `LL` /`SL`/`CMTL` encodings and linked-memory
event p-code.

`tests/fixtures/reserved-predicate.py <image.bin> <cases.tsv> [be]` and
`C6000ReservedPredicateTest.java <cases.tsv>` decode 15 cases per endian mode in the
release suite. Unconditional-only `SMPY32` and `RPACK2` use the reserved `creg=0, z=1`
encoding (SPRUFE8B Table 3-9) and must not be shadowed by their predicated twins `MPY32US`
and `DMV`, which are decoded unpredicated and under several predicates. The shadowing only
shows with an even destination, which the twin's register pair can also encode, so the
cases use even and odd destinations. The seven `SMPY32`/`RPACK2` cases reuse values from
`remaining-arith.py` and also execute, checking the result, `CSR.SAT` and `SSR`.

`tests/fixtures/sat-arith.py <image.bin> <cases.tsv> [be]` and
`C6000SatArithmeticTest.java <cases.tsv>` execute 15 `SADD` and `SSUB` cases per endian
mode. They cover 32-bit and 40-bit saturation, signed constants, register-pair results,
and both `src1` and `src2` cross paths.

`tests/fixtures/packed-shifts.py <image.bin> <cases.tsv> [be]` and
`tests/fixtures/variable-shifts.py <image.bin> <cases.tsv> [be]` run through
`C6000PackedShiftTest.java <cases.tsv>`. The 12 `SHR2` /`SHRU2` and 14 `SSHVL` /`SSHVR`
cases per endian mode check immediate and register counts, cross-path sources, counts
beyond 15/31, signed direction changes, saturation, and `CSR.SAT`. Seven `XPND2`
/`XPND4` cases from `tests/fixtures/xpnd.py` use the same script to check
bit-to-halfword and bit-to-byte mask expansion.

## Regenerating decode tables

The generated 32-bit decode table can be rebuilt from the public TI PDF: run
`pdftotext -layout sprufe8b.pdf /tmp/c6000ref/sprufe8b.txt`, then
`python3 tools/build_encodings.py /tmp/c6000ref/sprufe8b.txt` and
`python3 tools/gen_decode.py`. The intermediate `.research/` tables are gitignored.
`tools/build_encodings.py` expands the manual's grouped `LDB(U)` and `LDH(U)` headings
into distinct signed and unsigned opcodes; the generator rejects unconstrained opcode
fields so a malformed parse cannot create a broad, false decode pattern.

## Proven delay-window regression

`return-delay.py IMAGE CASES.tsv [be]` and `C6000ReturnDelayTest.java CASES.tsv` check
17 synthetic return/interrupt windows: parallel stores, scalar delay stores, multi-cycle
NOPs, BNOP counts, target sampling, RINT, mixed widths and crossed fetch headers and
PROT-load NOP cycles. Expected byte windows and guard stores are independent of
recovery. The native listing p-code is executed, tail effects must precede transfer, and
each recovered function must decompile within 15 seconds. Instruction stepping is also
checked for the uniform 32-bit cases. The test preserves all five comment classes, label
IDs and user references, including on initially undefined tail bytes, and requires
idempotence.

`C6000DelaySafetyTest.java` refuses nested control transfers, defined data and another
function's entry, and an oversized execute packet, IDLE and conflicting multicycle NOP
generators (six refusal cases), and recovers a window with a predicated PROT load.
`packet-call.py IMAGE CASES.tsv [be]` and `C6000PacketCallTest.java CASES.tsv` check six
CALLP cases across both link registers, including mixed-width companions that read the
old link. Run all three scripts in both endian modes. Reuse direct-flow,
predicated-register, delayed-call and switch-ownership fixtures as dependent checks. Raw
auto-analysis fixtures require `C6000SetEntry.java 1000` as a pre-script.
`call-packet-slots.py IMAGE [be]` and `C6000CallPacketSlotsTest.java` check that a `B` call
with a parallel companion (`B f || STW`, `B f || MV`) decodes its delay slots and return
point, and that the caller owns them (GNU-assembled, checked against TI dis6x). Without
the fix, 0x1020 onward stays undecoded.
`packet-window-fallthrough.py IMAGE [be]` and `C6000PacketWindowFallthroughTest.java`
(pre-script `prepare`) hold two hand-encoded compact fetch packets, checked against TI
dis6x 8.3.15. A 32-bit `[A1] B` in parallel with a compact `ADD` keeps the packet primer's
two-byte window (a return in its slots keeps the full window unproved). A 32-bit `[A1] B`
has a proved 10-byte window of two 32-bit slots and a compact `NOP 3`. Each jump must fall
through to the next execute packet after its window (0x1006 and 0x102e) and its function
must hold the whole window. Without the fix, Ghidra's generic fall-through gives 0x1004
for the first jump (Ghidra #10242); without the body extension, its function loses the
slot at 0x1004.

`tail-call-slots.py IMAGE [be]` and `C6000TailCallSlotsTest.java` (pre-script `prepare`,
which marks 0x11c0 no-return as an ELF `exit` would be and enters 0x1300) check that
`CALL_RETURN` tail calls keep their delay slots in the caller, including an epilogue
`LDW ...,B3`, and that a branch whose B3 is set is not recovered as a tail call: a register
call with ADDKPC in its window, a call at 0x1244 whose ADDKPC returns past its window, and
a `BNOP` at 0x1308 whose B3 was set to its return address before the packet, which Call
Recognition makes a call returning to 0x1314 (issue #69). Without the fix, 0x1104 stays undecoded. Admitting every `CALL_RETURN`
window, or dropping the B3-write test, makes 0x1248 a tail-call slot; dropping the load
exception leaves 0x1104 undecoded. The 0x1244 branch sits after an `MV` so that Shared Return Calls, which skips jumps
at a function entry, marks it `CALL_RETURN`.

Regenerate `c6000_flow_delay.sinc` with `python3 tools/gen_flow_delay.py`;
`gen_decode.py` and `gen_compact.py` own their corresponding branch constructors. The
generated delay choices cover at most 254 bytes. Longer or unsupported windows remain
outside native delay recovery.

## If/else call pairs by issue cycle and target ownership

`delayed-call.py` 1900 is an if/else pair whose jump arm (1924) issues three cycles but
28 bytes after its call arm (1908), past two wide execute packets: the call arm is still
in flight when the jump arm issues, so they are partners and the jump arm stays a jump,
with no function at its local target 1940. Matching partners by a 24-byte distance made
it a call. 19a8/19ac is the reverse layout: the call targets 19c0, a function of its own
declared by the check, which is nearer than the jump arm's target, the caller's loop head
at 1984. The arm whose target is another function's code is the call; choosing the
nearer target as the local block made 19a8 a jump and gave 1984 a function. Target
distance decides only while the function bodies cannot.

`delayed-call.py` 1a08 is a call whose B3 is finished by `ADDK 4,B3` in its window
after `MVK`/`MVKH 0x1a10`: it returns to 1a14. Constants come from each instruction's
p-code with the known registers as inputs; tracking only `MVK`, `MVKL`, `MVKH`, `ADDKPC`
and copies lost B3 at the `ADDK` and made 1a08 a tail call.

A call's return address is B3 when the branch lands, after what the hardware issues
until then: the rest of its packet and each next packet for six cycles, with constants and
predicates followed in that order. It is a call when that address is where this arm, or
the other arm of its if/else pair, stops issuing (a fetch-packet header may lie between).
`delayed-call.py` 1a48 is a known-bad: B3 points at 1a54, which issues in the B's third
delay cycle, so a return there would run its last slots twice; the old window walk
stopped at the address B3 held and made it a call. The if/else pairs at 1040 and 1060 now
end their later arm with `NOP 5`: with `NOP 4` the shared return `B B3` issued in that
arm's fifth delay cycle, which the same early stop hid. Once a call's slots are laid, its
fall-through is that return address.

The look-back does not carry a register constant or a fall-through fact across code that
a jump from elsewhere enters, unless every entering jump arrives with the same value or
has not written the register since it last passed that label (a loop's back edge).
`delayed-call.py` 1a90 is a register call entered with B5 = 0x1100 by fall-through and
0x1ae0 by a jump: it is a call with no known target, where the look-back alone gave it
0x1100. 1b10 is entered with 0x1100 both ways and keeps its target.

Across an earlier call the look-back keeps only the registers a callee must preserve
(A10-A15 and B10-B15, C6000 EABI): `delayed-call.py` 1b90 calls through B5, loaded before a
call, and has no known target; 1bd0 does the same through B10 and keeps 0x1100. Code after
a jump or return that always goes is reached only by the jumps that enter it, so the
registers there come from those jumps.

`tests/fixtures/same-packet-hazard.py` now also checks the decompiled C of the cases whose
packets are staged: `ps0`, `timer` and `reviewed` return `b - a`, `predicate` returns
`a + 1` only for a nonzero `a`, and `chain`, three members of which two read the old A5 and
the last also the old A6, returns `b + c` (lifted in order it was `3 * a`). None of them
is warned any more; `rounding`, a control-register read, still is. `reviewed` then
activates an exact schedule, which must compile the instructions without staging and
give the same C.

## Delayed-call predicate facts

`delayed-call.py IMAGE [be]` and `C6000DelayedCallTest.java` (with
`C6000SetEntry.java 1000`) check ten sites in nine routines at 0x1d00-0x2100 for the compiler's
if/else-call predicate rewrite. `cl6x` 8.3.15 (`-mv6740 --abi=eabi -O2`) emits this
for one of our own tests (unrelated parallel instructions omitted):

```
   [!A0]   B       .S2     $C$L31
||         MV      .L1     A0,A1             ; guard predicate rewrite
   [ A0]   CALL    .S1     f1
|| [!A0]   CMPGT   .L1     A10,10,A0
   [ A1]   MVK     .L1     1,A0              ; nullify predicate
   [!A0]   BNOP            $C$L32,2
           ADDKPC  .S2     $C$RL134,B3,0
```

On the call path A0 is nonzero. The parallel `[!A0] CMPGT` reads its guard at E1 with
the call and does not run, and `[A1] MVK 1,A0` writes 1 or nothing, so A0 stays nonzero
whatever A1 holds. The `[!A0] BNOP` is never taken and `ADDKPC` sets B3 in the call's
last delay slot (SPRUFE8B 3.5, 3.6, 3.12 MVK/BNOP/ADDKPC, 4.2.6). Ghidra marks a
branch's parallel followers with the `_` delay-slot prefix; the predicate proof must
read their guard through it. 1d08 is this routine, 1f08 the same with the write under
A2, and 1d88 the `[!A0]` form, where `[!A1] ZERO A0` keeps A0 zero. 1e14 is the
opposite case: `[!A0] CALL || [A0] ZERO A0`, then `[!A1] ZERO A0` and `[A0] B`. Either
`ZERO` would clear A0, so on the `B`'s taken path neither ran and the `CALL` was not
taken; the two form an if/else pair and the near arm, 1e14, is the jump, not a call at
the `CALL`'s return. The controls 1e88 and 1f88 put `[A1] ZERO A0` and `[A2] ZERO A0`
under an `[A0]` call. Either can clear A0 on the call path, so the `BNOP` may be taken
and neither is a call.

`dis6x` also lists `SUB A0,A0,A0` as `ZERO A0` (SPRUFE8B 3.12 SUB, ZERO): 2008 is 1d88
with that form, a call, and 2088 the control with `SUB A0,A2,A0`, which can set A0 on
the call path. 210c checks the backward step: B3 is set under `[A0]` before an
unconditional `MVK 1,A0`, and A0 being true at the call says nothing about its value
when B3 was written, so 210c is not a call.

The independent `delayed-call-safety.py` / `C6000DelayedCallSafetyTest.java` fixture
also checks native `_[predicate]` followers through both the read-only recognizer
and the analyzer. Thirty-six cases vary all six predicate registers, both senses,
and matching/skipped/unknown guards on a parallel B3 low-half writer. Nine more
cover guarded ADDKPC links, high-half replacements and register-copy clobbers.
A skipped or unknown write cannot supply a return link; a skipped copy must retain
an already known link. Each case requires the actual native delay-slot prefix so a
plain instruction cannot accidentally stand in for the regression. Together with
its existing controls, this fixture checks 72 cases per endian (24 accepted and
48 refused). These follow SPRUFE8B 3.5, 3.6 and 4.2.6.

## Calls returning to earlier caller code (issue #41)

`idle-call.py IMAGE [be]` and `C6000IdleCallTest.java` (with `prepare` as a pre-script,
which declares the fourteen functions) check fourteen `B` sites in `cl6x` 8.3.15 words. A `B`
to another function's entry whose delay slots set B3 to earlier code of the same
function is a call that returns there, as in `for (;;) run(*tbl);`. 1004 (B3 is the
caller's entry), 1028 (a mid-function label) and 109c (B3 set in the slots of the jump
into it) must be calls with their whole window in the caller. B3 untouched (1044) or
still the previous call's link (10d4) stays a tail call, B3 naming another function
(1064) or a local target (1084, #11's shape) is not a call, and a predicated `B` (10e8)
keeps its not-taken path (SPRUFE8B 4.2.6, B).

A register `B` (1148) stays a jump with its native window: under a CALL override a
register branch gets no window, so a return to 1140 would skip the argument load at 114c.
With its target already a reference (1208; the test adds it, as a resolved computed
branch's would be) it is still not a call returning to 1200. CALLP (1164) and BNOP 5
(1180) leave no delay slots, so B3 written after them is fresh and 1168 and 118c are
calls (SPRUFE8B 3.12, BNOP and CALLP). Nullified writes to B3 (11b8, 11bc) or a lone MVKH
(11f0, which keeps the low half) leave the earlier link: 11c0 and 11f4 stay tail calls.

`wide-call-window.py IMAGE [be]` and `C6000WideCallWindowTest.java` (with `prepare` as a
pre-script) check two `B` calls in `cl6x` 8.3.15 words. At 1000 the window holds 47
instructions, the rest of an eight-instruction branch packet and five full packets, the
most a window can hold: the `B` must be a call returning to 10c0 with 10bc its last delay
slot. At 1104 the `B` ends its packet and the window holds five full packets (40): it must
be a call returning to 11a8, and the return at 11b0 must be classified in `wide40`
(SPRUFE8B 3.5, 4.2.6).

## 64-bit arguments and results in register pairs

`abi-pairs.py IMAGE [be]` and `C6000AbiPairsTest.java` (with `prepare` as a pre-script,
which declares the six functions) check `cl6x` 8.3.15 words. Undeclared `pass` hands its
untouched A4 to `sink` beside B4 and A6, and the call must keep all three arguments.
Declared `double second(int k, double y)` must take k in A4 and y in B5:B4 and return
through A5:A4, not slide y into a hidden return pointer. Undeclared, `twice64` (which
writes A5 and A4 separately) and `neg64` (which writes them as a pair) must keep a 4-byte
A4 result. Declared `long long twice64(long long x)` must keep x in A5:A4 and return 8
bytes, and both 64-bit calls in `callit` must pass one 8-byte argument. Declared with a
16-byte struct result, a function must take its hidden result pointer in A3 and `x` in
A4; with an 8-byte struct result it must return through A5:A4, as `cl6x` 8.3.15 does.

## Encoding identity and updating-load phases

`tests/fixtures/full32-encoding-info.py <image.bin> <cases.tsv> [be]` and
`C6000Full32EncodingInfoTest.java <cases.tsv>` check 110 synthetic cases per endian in
the default language, including 96 emulated scalar moves/zeros. They distinguish ADD/OR
move primitives and cross paths, exercise both predicate outcomes and inversion,
preserve all three status registers, retain equal-source SUB and 40-bit MV, and
distinguish identical-spelling address forms. Metadata checks cover ordinary/header
full32 branch scaling, including a header with zero layout and BR bits. Run after raw
import at 0x1000 with `-noanalysis`; the script primes packet context explicitly.

`pipeline-load-alias.py IMAGE CASES.json [be]` and
`C6000PipelineLoadAliasTest.java CASES.json` check 19 cases per endian: 16
native/scheduled executions and three simultaneous-write refusals. They cover pre/post
updates, aliased base/index/pair words, circular and nonaligned access, compact loads
and captured predicates.

`pipeline-predicated-collision.py IMAGE CASES.json [be]` and
`C6000PipelinePredicatedCollisionTest.java CASES.json` check `cl6x` 8.3.15 words: an
LDW and an E1 writer of B5 that land in one cycle under `[!B0]` and `[B0]` (or a copy
of B0) are scheduled and executed for B0 = 0, 1 and ~0. The same pair stays refused when
B0 is rewritten in between, through a copy of the new value, with the same sense, on
another predicate register, unpredicated, or when B0 becomes known nonzero (SPRUFE8B
3.6, 3.8.8).

`pipeline-caller-continuation.py` and `C6000CallerContinuationTest.java` cover 21 closed
trace contracts per endian, with six executions, 15 refusals and six wrong-entry-B3
refusals. See [trace contracts](caller-continuation-traces.md).

## Calls through a register

`register-call.py IMAGE [be]` and `C6000RegisterCallTest.java` (with `prepare` as a
pre-script, which declares the five functions) check `cl6x` 8.3.15 words of `B reg`
calls whose delay slots set B3 and the arguments: through an argument register
(`rcall`, 1004), through MVK/MVKH with ADDKPC in the slots (`rknown`, 104c), and
predicated (`rpred`, 10b0, whose not-taken path also continues after the slots). Each
must return after its window with every slot in the caller, and every A4, B4 and B3
write from the slots must precede the CALLIND. A register `B` that leaves B3 untouched
(`rtail`, 1088) must not become a returning call (SPRUFE8B 4.2.6, B).
`C6000DelayedCallTest` expects its register calls to return after their windows too,
and a window ending before a fetch-packet header to return past the header.

## MVK low-half references

`low-half-reference.py IMAGE [be]` and `C6000LowHalfReferenceTest.java` (with `prepare` as
a pre-script, which declares the five functions) check `cl6x` 8.3.15 words in which each
MVK loads 0x1068, the address of `g`. The MVK must lose its data reference when an MVKH
completes the register to 0x11068, in straight code (1000) and as a return address in a
call's delay slots (1028). It must keep it when the MVKH completes the same address
(1008), when the register is read first (1010), when a `B` (1040) or a `BNOP` (1080)
lands before the MVKH issues, and when the MVKH would issue in the sixth cycle, where a
`B` beside the MVK lands (10a0) (SPRUFE8B pp. 380, 383, 4.2.6).

## Low halves outside memory

`min-absolute-reference.py IMAGE [be]` and `C6000MinAbsoluteReferenceTest.java` (with
`prepare` as a pre-script, which declares `f` and an uninitialized block at 0x10000) check
`asm6x` 8.5.0 words in which `[B0] MVK`/`[B0] MVKH` pairs build 0x10100 and 0x1f100 for two
`[B0] LDW`s. The constant walk follows each predicate on its own, so one of its paths runs the
MVK and skips the MVKH. Each load must keep its reference to the completed address and have
none to the low half alone: 0x100, below the lowest block, and 0xfffff100, as near the top
of the space (SPRUFE8B MVK, MVKH).

## Calls through B3 (issue #39)

`b3-call.py IMAGE [be]` and `C6000B3CallTest.java` (with `prepare` as a pre-script, which
declares the four functions) check `cl6x` 8.3.15 words. `viaptr` (1008: `MV A4,B3 ; B B3`)
and `direct` (1038: `MVK/MVKH callee,B3 ; B B3`) set B3 to the address past the window in
their delay slots, so each `B B3` must be a call returning there, with its slots and return
point in the caller and the B3 write before the CALLIND; `direct` must call `callee`
(105c). `callee`'s own `B B3` (1060) stays a return, and `selfjmp` (1070), whose B3 held
the address past the window before the branch, must not become a call (SPRUFE8B 4.2.6,
B). An exact schedule of `viaptr` or `direct` must be refused, while `callee`'s compiles.

## Delay windows entered from outside

`entered-window.py IMAGE [be]` and `C6000EnteredWindowTest.java` (with `prepare` as a
pre-script, which declares the five functions) check `cl6x` 8.3.15 words of branches
whose delay slots are also a jump target (issue #52). A jump into a packet in another
branch's delay slots runs those slots in sequence (SPRUFE8B 3.5, 4.2.6). The decompiler
re-reads such a native window with an "overlaps instruction" warning and still produces
correct C, so the register call at 1018 (entered at 1028), the predicated displacement
branch at 1050 (entered at 1058) and the unentered `rplain` call at 1084 keep their
five-slot windows; `rentry` must decompile with `sink(6)` and `dentry` with the 15 of its
`a == 0, b != 0` path. `dmany` (10b8) holds five entered windows: Ghidra 12.2 counts each
overlap as bad data and abandons a function after four, so the `C6000 Entered Delay
Windows` analyzer must release exactly one of them (bookmarked, depth 0) and `dmany` must
then decompile. On earlier Ghidra versions, which only warn, nothing is released. The
released branch must then be latched (it falls through, the instruction behind its fifth
slot is a jump, and its note says it was latched), and `dmany` must decompile to its
hardware result, `a ? a + 70 : 75`, with no test of `c`: each `[A2] B` lands just behind
its slots, and a branch that transferred before them dropped their ADDs from one path.
A second release pass must change nothing, and delay-window recovery must not lay a
released window again.

`entered-idle-tail.py IMAGE [be]` and `C6000EnteredIdleTailTest.java` (with `prepare` as a
pre-script) check `cl6x` 8.3.15 words of a function, `idle(a, b, c)`, with five windows
(1010, 102c, 1048, 1064, 1080) entered only at their trailing `NOP 2`. A NOP only idles
(SPRUFE8B p. 388), so on Ghidra 12.2 exactly one window must end before its `NOP 2`
(bookmarked, depth 3) instead of being released, none may be released, and `idle` must
decompile to `b ? a : a + 15` with no test of `c`. A released window would lift its ADDs
after the branch, dropping them from one path. A second pass must change nothing, and
recovery must keep the shorter window. On earlier Ghidra versions no window changes.
## Cancelling delay-window recovery

`delay-cancel.py IMAGE CASES.json [be]` and `C6000DelayCancelTest.java CASES.json` run
delay-window recovery and release inside a transaction that stands in for auto-analysis
and already holds code, functions and a label. Each case runs once uncancelled, which
counts the monitor's polls (`checkCancelled` and `isCancelled`), then once cancelled at
each poll in turn. The enclosing transaction must not be aborted and must keep its
earlier work, `CancelledException` must propagate, and each listed window must match
either its state before the run or after the uncancelled run. `cl6x` 8.3.15 words give
`recover`, a predicated branch with five `ADD` slots followed by `B B3 ; NOP 5` (both
windows must be laid), and `relieve`, `entered-window.py`'s five entered windows (one
released on Ghidra 12.2, none before). In `put-back`, `B B3` precedes a fetch-packet
header (SPRUFE8B 3.10.2) that another function owns, so extending the window's owner
fails after the window is laid; the failure must propagate and the window must be
exactly as before.

## A change far from the delay window it decides

`far-entry.py IMAGE CASES.json [be]` and `C6000FarEntryTest.java CASES.json` check that the
recovery pass right after a change re-proves a window the change decides, however far away
it lies. `cl6x` 8.5.0.LTS words give a `B callee ; NOP 5` at 102c whose look-back sets B3 to
its return point before a label at 1028, and a jump to that label at 1808, 2 KB away, whose
own look-back sets B3 to the same address. With the `B` marked a tail call, recovery refuses
its window while B3 holds the link on both ways in (SPRUFE8B 4.2.6). Recovery runs until a
pass changes nothing; then the jump's `MVKL` is changed to another constant, so B3 is unknown
when the `B` lands, and the next pass must lay the window. No function owns the code, and
the change lies outside the 512-byte reach of a distance rule: only the `B`'s read set (the
jump's look-back, followed from the label) selects it. The confirming full pass must agree.

## Additional decoder accuracy checks

The release runner includes compact stack offsets (`compact-dstk`), unscaled
NDW offsets (`compact-ndw`), low comparison destinations (`compact-cmpdst`), and
NOP counts (`nop-count`). These retain independent checks for fixes already in
language 1.1. `compact-cross` verifies the `X` functional-unit suffix across the
compact D/L/M/S formats, while the existing move/memory and comparison sweeps
also check the corrected spellings.

`long-arith` executes both SUBU cross-operand forms. `gmpy4` assembles an
unconditional opcode and executes five polynomial/field-size examples.
`word-shifts` executes register counts 0, 1, 31, 32, 63, 64, 65 and
`0xffffffc1`, plus immediate controls, for SHL/SHR/SHRU. `dp-int` includes
DPSP INEX on rounding. All run in both byte orders.

## Jumps preempted by a return in their delay window

`preempted-jump.py IMAGE [be]` and `C6000PreemptedJumpTest.java` (with `prepare` as a
pre-script, which declares the functions) check `cl6x` 8.3.15 words of a `[p] B T` whose
delay window issues a return, where T only idles until that return lands. In `padret`
(1004) and `padtail` (10a0, no fall-through) the jump must be overridden to its own
fall-through with no edge to T, the return's window must end where the jump lands, and
the functions must return `a ? 0x111 : 0x333` and `0x333`. The jump keeps its target when
T runs code (`padcode`), the return is under another predicate (`padother`), the
predicate is rewritten in the window (`padwritten`), T has too few NOP cycles
(`padshort`), the return is unconditional and its last slots run code when the jump is
not taken (`padleak`, whose return also keeps its whole window), or a call under the
jump's predicate preempts it (`padcall`) (SPRUFE8B 3.5, 4.2.6, B and NOP). It also keeps
its target when the return's shortened window cannot be proven, here because a function
starts inside it (`padentry`, a copy of `padret`). `prepare` gives `padcode`'s jump an
analysis override, which must be removed with its edge restored, and `padshort`'s jump a
user override, which must stand. A continued jump's return must hold the cut window: in
`padenter` (1300) five jumps enter that window, issue #52 releases it on Ghidra 12.2, and
the jump keeps its target. The check then copies the image to 5000 and runs one
`recover()` with no analysis pass after it: a planted `RELEASED` bookmark on the copy of
`padret`'s return keeps its jump's target; decoding `padfar`'s window gives `padpre`'s
return (13c0, 1380) an incoming jump after its cut was proven, and `padpre`'s jump may
continue only if that return still holds its cut; and one `relieveOverlaps()` that
releases the copy of `padenter`'s return gives its jump the target back. `padheader`
(1400, hand-encoded) is `padret`'s shape in a fetch packet with a header: the return's
cut window runs past the header, and once that window is laid the header decodes as
`_CPKT`. The jump must stay continued, its return must hold the window cut at 1423, and
the function must return `a ? 0x111 : 0x133`; before the fix, recovery restored and
re-continued the jump on every pass and auto-analysis never finished (SPRUFE8B 3.10).
`padbnop` (1480) is `padret` with the return written `[A1] BNOP B3,1`: its NOP cycle
delays the rest by one, the jump continues, the return's cut window holds three
instructions and the function returns `a ? 0x111 : 0x333`. A preemption is accepted when
the proposed lifting (the jump continued, the return's window cut at the jump's
landing) runs what the hardware runs on every path; the old acceptance admitted only a
`B` return, so `padbnop` kept its target.

## Predicated register jumps and returns (issue #70)

`tests/fixtures/predicated-register-jump.py` assembles four functions `f(c, t, p)` with
`cl6x` 8.3.15, one per 0x40 bytes from 0x1000; `C6000PredicatedRegisterJumpTest.java`
(`prepare` declares them) decompiles each. In `jump` (`[A1] B B4` with `MVK 5,A5` and
`STW A5,*A6` in its window) and `return` (the same through `[A1] B B3`, then `*p = 7` on
the fall-through path) the store's `MVK` must be a delay slot and `*p = 5` must precede
the condition. In `after` and `return_after` the store follows a `NOP 5` window, so it
must not be a slot and must follow the condition. Without the fix `jump` fails; admitting
jumps but not returns fails `return`. Both endians.

## Same-packet hazards (issue #71)

`tests/fixtures/same-packet-hazard.py` assembles eleven functions with `cl6x` 8.3.15, one
per 0x40 bytes from 0x1000; `C6000SamePacketHazardTest.java` (`prepare` declares them)
checks the `C6000 Same-Packet Hazard` bookmarks in each, and that the decompiled C
carries the header warning exactly when there is one. Issue #71's `ps0` (`MV B4,A4 ||
MV A4,A5`), `timer` (the same with `MVC B5,TSCL` in the packet) and `branch` (`MV B5,B3
|| B B3`), `rounding` (`MVC B0,FADCR || ADDSP`, whose rounding mode is the old one) and
`predicate` (`[!B0] MVK 1,B0 || [B0] ADD`, where the writer sets the reader's predicate)
must be warned at their reader. `sticky` (two `ADDSP`s, which only OR flags into FADCR),
`exclusive` (`[!B0] MVK 5,A4 || [B0] ADD A4,1,A4`, of which at most one runs), `slot`
(the same pair in a return's delay window, whose mnemonics Ghidra prefixes with `_`), `order`
(the reader first) and `serial` (separate packets) must have none. `reviewed`, `ps0` after an `MVK` packet (an active schedule
lifts the whole function at its entry), is warned until the check activates a reviewed
schedule for it and runs the analyzer again, which must clear the bookmark and the
warning line. Without the analyzer, skipping no reviewed function,
comparing members in both orders, ignoring the p-bit, dropping the header line, warning
sticky-flag pairs, exempting every control register, warning opposite predicates, exempting
them when the writer sets the predicate, or missing the `_` prefix each fail. Both endians.

## ADDDP/SUBDP upper-word read timing (issue #20)

Both lower source words are sampled in E1 and both upper words in E2, before
that cycle's writes (SPRUFE8B Table 4-16; SPRU733A Table 4-12). This applies
to both displayed source operands, including reversed .S SUBDP encodings.
The correction leaves result write phases and raw arithmetic unchanged.

`pipeline-dp-read-timing.py` supplies independent cases for parallel E1 writers,
preceding E2 multiply writeback, preceding E5 load writeback, writes after the
read boundary, low-word snapshots, destination aliases, captured predicates,
and cross-path read stalls in both endian modes. `C6000PipelineDpTest.java`
executes the schedules, checks bit-exact arithmetic/status results and stall
counts, and decompiles selected reviewed schedules through the native engine.

## Packet context beside ELF overlays (issue #33)

The ELF loader adds initialized overlay blocks over OTHER for sections such as
`.TI.section.flags`. Rounding one of them out to a fetch packet left the overlay
space, so the packet analyzer gave up on the whole program and compact code in
`.text` stayed undecoded. Only loaded memory spaces are primed now.
`C6000PacketScopeTest.java` reuses the `compact-dstk` image, adds such an
overlay, runs the packet analyzer over every initialized byte as auto-analysis
does, and checks each compact slot decodes. It runs in both byte orders.

## Exact schedules over a refused nested window

`nested-window-schedule.py IMAGE [be]` with `C6000NestedWindowScheduleTest.java` (also
the `prepare` pre-script, which declares the functions) and `C6000WindowNeighbourTest.java`
checks `cl6x` 8.3.15 words. In `retjump` (1000) `B tail1` issues `B B3` in its last
slot, so native recovery refuses its window and the slots 1008-1013 belong to no
function. Review must accept them, activation must absorb them, and the C must return
22, also once `retjump` is declared with no parameters and an undefined return: with every
unpredicated write still behind its always-true guard, the decompiler, which may then not
read A4 on entry, drops the return. `ldret` (1180), declared the same way, must return the
word its `LDW` lands in A4: with the raw-write guard still around the load it prints `void`.
Review must refuse adjacent unowned covered code when the body does not own the
code before it, or when another function owns it. `absorber` (112c) has the same shape,
and its slots share the fetch packet of `neighbour` (1120): a batch with both must
refuse the absorber and enable the neighbour, and once the neighbour is recorded the
absorber alone is refused too. `callee` (10c0) reads that packet only through a pinned
entry-source window, which its source hash also reads: the absorber must be refused in a
batch with it and while its review is recorded. A jump into the slots from another
function is refused as an alternate entry.

## Transfers native lifting cannot place (issues #64-#66)

`tests/fixtures/nested-window.py` assembles 16 functions with `cl6x` 8.3.15, each with
its own `h(x) = 2x`, one per 0x100 bytes from 0x1000; `C6000NestedWindowTest.java`
(`prepare` declares the functions) checks the `C6000 Nested Delay Window` warnings in
each. Each known-bad must have one warning, at its first labelled transfer, and every
labelled transfer must be at a warning or named in one, since a chain of nested
transfers gets a single warning: issue #64's `callret`, `busytgt`, `indep` and `tri` (two
nested branches, one chain), issue #65's `pjcall` and `pjreg`, issue #66's `loopcall`
(the predicated call), and `bnop4`, a branch in the last delay cycle of a `BNOP 4` beside
an `ADD` that also runs when the `BNOP` is taken. The known-goods must have none: an
ordinary call (`plain`), a predicated call returning past its window (`predcall`), a loop
branch to its own head with B3 set there (`loopjump`), a branch in the cycle after a
window (`adjacent`) or after a `BNOP 5` (`bnop5`), `bnop4idle` (`bnop4` without the `ADD`:
taken, the `BNOP`'s delay cycle does nothing, so the hardware and the lifted listing run
the same instructions on every path and the C, `x == 0 ? 1 : x`, is exact), a jump and a
return in one execute packet (`samepkt`), and issue #50's continued jump with its
preempting return (`preempt`), which matches the lifted listing once the jump is
continued. `relloop` (known-good) issues a call before a counted loop that lands in the
row the loop's own call lands in, with five windows entered: on Ghidra 12.2 one is released
and latched beside the loop's latches, and the C must make the first call inside the loop's
first pass, behind the loop head's packet, and keep the loop's own call. Both endians.
continued. `zra` and `ztail` (known-bad on development, which warns and calls nothing) issue
a jump and, a cycle later, a call on the same predicate: the jump lands at an `ADDKPC` that
writes the call's link, the call lands behind it, and the call's own landing is one no run
makes. Each must be latched, unwarned, with the call in its C (`c ? 2a + 64 : a` for `zra`).
`aft3c` (a nest behind a `CALLP`), `comp` (a loop that leaves through a `CALLP`'s packet) and
`tworet` (two returns that land behind a function's last instruction, with another function
next, declared) are known-bad on development, which warns at each; latched, they must be
unwarned, `aft3c` with the call to h on its taken path and `comp` with its loop and the
`CALLP` behind it. `twostub` is `tworet` with a tail-call stub of no function behind the last
row; its C must not hold the stub's call (`0x32`), which no run reaches. Both endians.

`nested-window` now also has lifted cases: `callret`, `tri` and `bnop4` are no longer
warned, because their branches are latched (issue #73), and the check requires a latched
branch in each and the hardware's result in the C: `a ? h(b + 1) : b + 1` for `callret`,
`a ? 3 : b ? 0x13 : 0x43b` for `tri` and `x ? x + 1 : 1` for `bnop4`. `busytgt`, `indep`,
`pjcall` and `pjreg`, where two branches are both taken, keep their warning.

Issue #111 adds `sureland`, where a sure landing has no fall-through and the code after it
is reached only by the other predicate's landing: it must be latched with the C of
`a ? a + 7 : 107`. Its control `sureland0`, without the jump whose landing is sure, must
have no warning. Without the fix the relift cannot decode past the sure landing and
`sureland` keeps its warning.
Issue #116 adds `localsub`, `callret` with the call made to a label in the function, where
no function is declared: the `B B3` must be a return, so the C has `a ? 2(b + 1) + 16 :
b + 1`. Its guard `localptr` sets B3 to `h` before the pair, so the `B B3` must stay a call
to `h`. Without the fix `localsub` calls through the caller's return address.
Issue #109 adds `owntail`, whose inner branch lands behind the last native delay slot of a
branch outside the nest: it must be latched, the slot's owner with it, with the C of
`b ? (a ? a + 0x1f0 : 0x5d8) : (a ? a + 0x187 : 0x56f)`. Its control `owntail0`, with the
owner replaced by a `NOP`, must have no warning. Without the fix `owntail` is refused; with
only the planner's half it still keeps its warning, since the owner's window must be
relifted as plain code too.
Issue #110 adds `callarm`: a jump, a call on the other predicate in its window with its
link set before both, and a second jump on the jump's predicate in the call's window. It
must be latched, with the C of `a ? 2b + 16 : b + 103`; so must `callarml0`, the same after
an earlier jump. `callarm0`, without the second jump, must have no warning. `callarml`
writes the link's low half before the earlier jump, where the B3 scan does not reach, and
must keep its warning. Without the fix `callarm` and `callarml0` are warned.
`winrun` has a call in a jump's window and a `BNOP` there that lands in the jump's target code, where
the next nest starts. It must be latched, with every call in its C; without growing the stretch over
the next nest it is warned. `threeway` (three ways into
one block, each with its own predicate), `callzero` and `valret` (a call's result tested where the
call's argument was a constant) guard the other side: their C must keep both arms. So do `cmpone` (a
comparison under a predicate that is zero says nothing about its result) and `bnopnot` (a `BNOP 4` that
is not taken still fills the window, so the write behind it has not run where the first branch lands). The test reports
every failing case, not the first.

## BNOP calls (issue #69)

`tests/fixtures/bnop-call.py` assembles six functions with `cl6x` 8.3.15, each with its
own `f(x) = 2x`, one per 0x80 bytes from 0x1000; `C6000BnopCallTest.java` (`prepare`
declares the functions) checks each `BNOP`. `addkpc` (`BNOP f,1` with `ADDKPC ret,B3,3` in
its window), `mvk` (`MVK/MVKH ret,B3` before `BNOP f,3`) and `register` (the same through
`BNOP .S2X A3,3`) must be calls to `f` with a `CALL` override, falling through to the
return point in the caller, and their C must call `f`. `late` (`BNOP f,5`, then an `ADDKPC`
that never runs), `elsewhere` (B3 set in the window to another address) and `tail` (B3
untouched) must not be calls. Counting five delay cycles after a `BNOP`'s NOPs makes `late`
a call; admitting only `BNOP.S1` leaves `register` a jump. Both endians.

## Return points of calls past the call analyzer's rescan (issue #107)

`tests/fixtures/lost-fallthrough.py` assembles two functions
`f(a) = h(h(h(a) + 18) + N + 1) + 0x30` with `cl6x` 8.3.15, each with its own `h(x) = 2x`,
one per 0x200 bytes from 0x1000; `C6000LostFallthroughTest.java` (`prepare` declares `f`
and `h`) checks that every return point is decoded in `f`'s body and that the C returns
`iVar1 + 0x30` with no unrecovered jump. Calls 0 and 1 set B3 in their windows, call 2
before its `B`. In `far` (N = 36), call 2's `B` is 43 words after call 1's, past the 40
words `C6000 Delayed Calls` rescans after its own decodes, so its window is laid as a
jump's before the call is recognised; `near` (N = 18, 25 words) is the control. Without
the fix `far` fails. Both endians.

## BDEC and BPOS delay slots

`tests/fixtures/counter-branch-window.py IMAGE CASES.tsv [be]` writes `BDEC` and `BPOS` with full delay
slots: taken, not taken, under a true and a false predicate, with a parallel reader of the counter, and
four loops. Import it raw at 0x1000, auto-analyse it, then run `C6000CounterBranchWindowTest.java
CASES.tsv` beside `C6000ParallelInputsTest.java`. The slots must run on both paths. `sum-loop` must
decompile as a `do`/`while` that adds, and `late-load`, whose last slot loads the result, must return
that load and not the one before it (SPRUFE8B 3.4, 4.2.6). `kept-guard` and `kept-guard-slot` write
the result under `[A1]` beside a loop that sets it first: the C must still test A1, because the way out
reads the result. Both endians.
