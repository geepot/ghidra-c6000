# Status and known limitations

The extension provides instruction decode, p-code and C6000-specific analysis. Its
models have different timing and execution guarantees. Use the
[verification guide](verification.md) to check the behaviors you depend on.

## Release 1.1.1: decompilation and round trips

Normal Ghidra decompilation can consume an explicitly reviewed complete closed-call
schedule through `enableClosedCalls`. This is an opt-in function-level capability.
Installing the extension, importing an image or migrating its language version does
not create entry proofs or activate schedules across the image. Default instruction
lifting can still expose a parallel result too early or omit its actual latency.

The call model accepts one to sixteen sequential nonrecursive leaf calls, including
repeated callees, proved register destinations, split return links and supported
callee branches/ordinary counter loops. Nested calls, arbitrary function pointers,
return links restored through memory, general caller branches and software loops
inside closed-call traces remain refused. Helpers retain separate database owners,
but the recovered C may inline their effects rather than preserve call expressions.
A callee cannot independently enable another schedule inside the root trace.

Normal activation requires a complete caller return, exact declared caller ownership,
no unowned spans and explicit drained-entry/incoming-hazard assumptions. Calls do not
flush the pipeline. Pending effects at the final return still need a supported
observation contract; closed-call and post-return store-tail contracts cannot be
combined. Changed source bytes, plans, ownership, context or references invalidate
the binding and require renewed review. Schedule limits are 4,096 states and one
million p-code operations; closed-call windows are bounded to 4 KiB each.

The `bitstream_flush` round trip matched 1,056 tested LE boundary/random/AMR cases
with TI compilation and compression enabled. It is evidence for that function and
corpus, not whole-image recovery, identical machine bytes, exhaustive semantic
equivalence or hardware validation. The emitted C still contains low-level AMR
expressions and signed arithmetic; matching the selected TI output does not establish
portable-C overflow safety. See the [experiment report](multi-call-roundtrip.md).

## Processor families

**C67x selection currently controls cross-path stalls.** Select `c67x` or
`c67x-analysis` explicitly for C67x/C67x+ exact schedules; `default` and `analysis`
retain C64x/C674x cross-path timing. All variants use the shared C674x-superset
decoder, without per-device ISA legality filtering. In particular, TSCL/TSCH MVC
reads still decode on C67x selections, and C67x's one-cross-path-reader resource
limit is not newly checked. See [processor timing selection](pipeline-schedules.md#processor-timing-selection).

**C66x-specific instruction coverage is a known gap.** There is no C66x language
variant. C66x code using common C674x instructions can decode with the existing
superset, but C66x additions such as wide SIMD, complex/matrix operations and
fast floating-point opcodes are not implemented as a C66x ISA. A successful decode
of shared instructions does not establish C66x support. Future coverage should
use [TI SPRUGH7](https://www.ti.com/lit/ug/sprugh7/sprugh7.pdf) with independent
encoding, semantics and timing fixtures. C66x retains the cross-path stall
(SPRUGH7 3.8.5), so a future C66x profile must not inherit C67x's stall exemption.

## Decode and analysis

**Existing call overrides need review.** Updated recognition applies when the call
analyzer classifies a branch. It does not automatically remove existing manual
or previously inferred call overrides. For an image already affected by a false
call or target, use a fresh import or review and clear the suspect flow override
and analysis-generated references before rerunning analysis.

**Resource checks are bounded.** Exact schedules reject functional-unit and T1/T2
memory-transfer conflicts within an execute packet, even under complementary or
known-false predicates. These checks do not establish complete device-specific
resource legality; the C67x cross-path-reader limit remains unmodeled.

**Coverage is not exhaustive.** Decode covers the documented full32 opcode maps and
supported compact formats, including legacy MVC and C64x+ LL/SL/CMTL. Unknown encodings
remain undefined. A successful sample or corpus run does not establish coverage of every
architectural encoding.

**Compact decode needs packet context.** The packet analyzer normally primes it before
disassembly. Tools that bypass auto-analysis must call `C6000PacketContext.prime` before
decoding compact slots. The `noflow` context fields prevent one instruction's header
parameters from leaking into another; see
[compact packet internals](internals.md#compact-16-bit-fetch-packets).

**Big-endian compact slots decode from context.** Each word's first compact instruction
is its 16 LSBs (SPRUFE8B 3.10.2.3, Table 3-16), at byte offset +2 in big-endian memory,
so the primed context carries each slot's halfword (issue #31). The listing's bytes
column still shows the memory at the slot's own address, which is the word's other
instruction. Ghidra's generic delay-slot depth for a big-endian compact branch can read
0; the delay-slot marks, fallthrough and p-code come from each slot's own context.

**Constant propagation is bounded.** Each walk is limited to 512 bytes to bound memory
use. A register-built target carried across a longer span, loaded from memory or
supplied by another routine may remain unresolved. Raw imports also need an explicit
entry before code discovery can begin.

**Some hand-written TI labels still start functions.** In a TI ELF, a local label in
hand-written assembly has the same symbol type, size and binding as a C static function.
`C6000 Local Code Labels` turns it back into a label only when reached code falls into it
or a conditional branch reaches it and nothing calls it. A label reached only by an
unconditional `B` stays a function, because the `B` may be a tail call to a static
function; so does a static function reached by a conditional tail call, or one that code
falls into.

## Packet timing and control flow

| Model | Supported behavior | Boundary |
|---|---|---|
| Default instruction p-code | Instruction effects and proved native B/BNOP/CALLP delay windows. | Parallel instructions are lifted individually; ordinary writeback latency is not scheduled. A member that reads what an earlier member of its packet writes is warned (`C6000 Same-Packet Hazards`, issue #71). |
| [Exact packet schedules](pipeline-schedules.md) | Supported parallel reads, pending branches and register/memory/status phases through E10; normal software loops. | Reviewed drained entry and incoming E1 hazards; only unchanged recorded contracts activate automatically. Unsupported or stale contracts are refused. |
| [Loop replay](software-loop-conformance.md) | Buffer issue order, masks, loop counters and supported drain/restart behavior. | Does not execute instruction p-code, retire writes or enter interrupt handlers. |
| Closed-call schedules | Pending effects through explicitly proved caller/callee boundaries; normal decompiler injection for complete reviewed callers. | Sequential leaf calls and pinned ownership/entry assumptions; explicit activation only. |
| Read-only caller continuations | Pending effects through explicit immutable caller windows. | Bounded plans and entry proofs; not automatically installed as callee-only schedules. |

Native lifting stages same-packet writes: where a member of an execute packet reads a
register an earlier member writes, the write is held until the last such reader has run
(`C6000 Packet Staging`), so the member reads the old value as on hardware. A result with delay slots is held
the same way past a later member that writes its register sooner, and lands only if its instruction ran (issue #243). It stages one
whole A or B register, or one register pair, per writer and commits at most two results
after one member. A
same-packet read it cannot stage, such as one of a control register, keeps its
`C6000 Same-Packet Hazards` warning.

A result that lands cycles after its instruction issues is written at once by native
lifting. For a load (four delay slots) and a multiply (one or three), where a later instruction
issues before the result lands and reads its register, or writes it and must be overwritten
by it, the write is held the same way until the last such instruction has run (issue #152).
That is done where control cannot come in or leave between the two, or where every jump that comes in
brings a result of its own for the register that lands in the same cycle; elsewhere the reader keeps a
`C6000 Same-Packet Hazards` warning that says why. Several results in flight into one register or pair, and any
result a floating-point instruction writes or reads, are held word by word to where they land (`C6000LateQueue`),
where control neither comes in nor leaves. A predicated register pair, and more than seven results at once in the
even or in the odd registers, are not held and keep the warning. So does most often a software-pipelined loop that uses a value
loaded in an earlier iteration.

A software-pipelined loop is lifted as a loop whose body runs once per iteration in the order it is
listed. That is what the hardware computes unless an iteration uses a value the one before it has not
written yet in that order, or writes after a later one has read. `SPLOOPW` is taken to end after the pass
whose last write clears its condition register: code that clears it too late for the hardware's test, three
cycles before the stage boundary (SPRUFE8B 7.10.2), runs one more iteration than the C shows. The iterations an
`SPLOOPW` loop has started when it ends run on to that point on the hardware (7.10), so a pointer it steps can be
further there. Where an instruction
that runs on every pass reads a register before the write of a masked one has landed, in its packet or its delay slots, it
has the `C6000 Same-Packet Hazards` warning. A nested or reloading loop
(a predicated `SPLOOP`, `SPKERNELR`, `SPMASKR`), a body with a branch in it, a body with an instruction of no
fixed cycle count, and a loop with a branch before it that lands after its second iteration has started keep one
pass; the `C6000 Software Loop` bookmark names the reason.

Where `C6000 Predicate Regions` moves an instruction out of a branch's delay slots, the C of that function has
the decompiler's note `Removing unreachable block` at the branch: that block is the instruction's own p-code, which now
stands in front of the region. Nothing is missing there.

`C6000 Code Pointers` follows an address built by `MVK`/`MVKH` and a word of data that holds
one, to the start of code no function owns and nothing falls into. A branch's own target is
not such an address: a latched branch leaves it as a data reference, and the block it jumps to
is no callback. Words that name the cases of a switch lead to the routine that dispatches through
them, where its undecoded code stands just before a case. Any other function named nowhere in the
image is not found; `C6000 Unowned Code` notes decoded code that belongs to no function.
one, to the start of code no function owns and nothing falls into. A function named nowhere
in the image is not found; `C6000 Unowned Code` notes decoded code that belongs to no function.

The interrupt service table is found where code copies `PCE1`, the address of its own fetch
packet, into `ISTP` (start-up code in the reset vector does): the sixteen fetch packets from
there become entry points, `vector_RESET` to `vector_INT15`. So is a table that `ISTP` is
pointed at by an address the code builds or loads from an initialized word, where every path
into the write gives the same address and the table's 512 bytes are loaded, executable, and
not yet anything else. A table copied to its address at run time, over memory that holds other
code or nothing in the image, is not followed, nor is an address that reaches `ISTP` any
other way (through a call, or a word the code writes first).

`C6000 Prototypes` gives sizes and registers, not types: `undefined4` and `undefined8`. It runs once,
behind the other analyzers, and leaves any signature that is not Ghidra's default alone, its own
included; a function found later has none until the analyzer is run again. It takes no struct returned
through A3 and no argument on the stack beyond what the decompiler finds, and a function without callers
is judged by its own code alone. With a set signature the decompiler gives a later write to a
parameter's register a variable of its own.

`C6000 Unreferenced Functions` is a guess, and off by default. Enabled, it first decodes what
follows a return (`BNOP B3,5`, or the last delay slot of `B B3`), where that passes for a
subroutine and nothing refers to it: whether unreferenced code is decoded at all is otherwise
an accident of how the routine before it ends. It then makes a function at the start of each
run of decoded code that no function owns, nothing falls into and nothing jumps to, one at a
time, tags it `C6000_UNREFERENCED` and bookmarks it. Against a hand-reviewed program of one
firmware it made 100 functions, 93 of which the review has; a guess that another function
later turns out to jump to is taken back. Code behind a tail call or a jump is never decoded
for this: against the same review none of 109 such places started a function.

`C6000 Auto-Init Tables` applies the TI EABI copy tables of a raw image (`__TI_cinit_table`
and `__TI_handler_table`: run-length, LZSS, plain copy and zero fill), so that variables hold
their start-up values and the addresses among them can be read. Nothing in a raw image names
the tables, so they are taken only where everything fits: every record decodes under one
format per handler index and ends where the next load image or a table begins, the handlers
are code, and the variables lie on word boundaries outside the tables' own section. Tables
that fail any of that are left alone, with no note. The COFF form is read too (`cinit`:
records of a size, an address and that many bytes on eight-byte boundaries, ended by a zero
size), where at least four records chain exactly to that end with zero padding between them
and the variables lie apart from each other and from the list. `.binit` copy tables are not
read. Variables are written into new memory where the image has none at their run address,
into a block of their own split out of memory that is there but not initialised, and over
zeros; memory that already holds other bytes is left as it is.

`C6000 Device Memory Map` gives the registers of the C674x and C64x+ megamodule (SPRUFK5A,
SPRU871) a volatile block and their names. The C64x shares these languages without a
megamodule, but has cache control registers of the same names (SPRU610). So in Auto the
analyzer decides from the code alone, and cache registers alone are not enough: it counts
register addresses that MVK(L) and MVKH build into the same register in straight-line code, and
needs them from at least two of the interrupt selector and exception registers, the power-down
controller, the IDMA and bandwidth registers, and the cache and memory-protection registers. An
address built any other way, or only the event registers at the start of the space, does not
count; set the option to C674x/C64x+ megamodule for such a program. Where memory already covers
part of 0180 0000h..0184 FFFFh no block is made and only the registers inside that memory are
named. AEGMUX0 and AEGMUX1 are not named: they exist on devices with advanced event triggering
only, and both guides give them at 0181 0140h, outside the interrupt controller.

A device map (C6742, C6746, C6748, C6745, C6747) has the blocks of the data sheets' memory maps,
named, and their registers by the TRMs (SPRUH79C, SPRUH91D), as SYSCFG0_KICK0R. Where the
remaining devices' manuals differ (PLLC0 RSCTRL, OCSEL and OSCDIV; the silicon revision
register, CHIPREVIDR or CHIPREVID) the register is not named until the device is narrowed or
chosen. Names are labels only: no structure types are applied, so a PaRAM set or a USB endpoint
reads as separate words. Where a manual misprints a name or an address (MPU2 PROG7_MPEAR; three
of VPIF channel 1's names) the layout of the other instances is used. In Auto it is applied only
on evidence of the family (the SYSCFG unlock, or three peripheral blocks addressed with one
system block) on top of the megamodule's, and narrowed by the peripheral blocks the code
addresses. An address counts where MVK(L) and MVKH build it or where constant propagation's
reference reads or writes it, as a store through a block's base loaded from a variable; with the
variable not yet initialised (no cinit applied), that address is unknown and does not count.
Code that addresses only blocks every device has gets only what every device has (L2 RAM of 64K,
the C6742's, and no SPI1, which the two families place differently). Choose the device for its
full map. NAND mode (NANDFCR) is not read: what the code stores is not followed, only the
addresses it builds or references, so a NAND window counts only where the code reads or writes
in it (a constant built in its range is not enough: 6666 6667h, in CS5, is the multiplier that
divides by ten) or addresses its CEnCFG. EMIFA SDRAM (CS0) is not made from addresses in it, as
its range 0x4000 0000..0x5FFF FFFF is also that of the float constants from 2.0 up: in Auto only
where the program's image lies in it or the code addresses SDCR; its option forces it. A memory
the program holds at both of its addresses is filled at each and not mapped. In Auto an L1/L2
memory gets its local address only where the code reads or writes there by a reference, and
otherwise its second address alone (0x0080 0000, the local L2 RAM, is also FLT_MIN); an address
only built as a constant is not enough. A device chosen by the option gets both. The blocks are
made late in analysis, after Create Address Tables; constant propagation then runs a second time
over the code, which takes a few seconds on a large image. Code found after that is checked
with the blocks in place: Ghidra's Data Reference analysis makes a pointer of a word of code it
cannot decode yet where the word reads as an address in memory. `C6000 Device Map Pointers`
removes such a pointer in executable memory where its value is in the megamodule or a peripheral
block at no named register; a pointer to a named register stays, and so does one into a memory
or an EMIFA window, where any address may hold data. An instruction word that reads as a named
register's address is still taken for a pointer. An address window counts as holding
the image only where loaded bytes lie in it. The OMAP-L138's DSP side has the C6748's map
(SPRS586J); its ARM's blocks are not part of it.

The DM6446's map (SPRS283H, the C64x+ side) is by the option alone, in either byte order. Auto does
not choose it: its system module, PLL controllers and PSC lie where the C674x has MMC/SD0 and SPI0,
and its DM643x and DM644x siblings share those addresses, so an address in them does not tell the
device. Named are the megamodule's registers and those of EDMA3, the UARTs, I2C, the timers, PWM, the
system module, the PLL controllers, the PSC, SPI, GPIO, EMIFA, the ASP, MMC/SD, the DDR2 controller and
the video and imaging coprocessor (VICP); USB, ATA/CF, HPI, VPSS, EMAC, MDIO and VLYNQ have blocks but no
names. No TI manual describes the VICP's registers: their names are Code Composer Studio's, and their
addresses are where TI's own DM644x code uses them. The VICP's memories get a block at 1110 0000h only:
their local address, 0010 0000h..001F FFFFh, is also the range of many plain numbers. DDR2, at
8000 0000h, gets no block for the same reason: packed 16-bit pairs and saturation constants such as
8000 8008h fall in it. Add one for a program that uses DDR2 outside its own sections. Each EMIFA
async window has two addresses, 0200 0000h and up and its shadow 4200 0000h and up, made as two blocks,
each on its own evidence; the VLYNQ windows are not made.

Native lifting latches branches issued in each other's delay windows where that is what
the hardware runs on every path (`C6000 Nested Branch Lifting`): each such branch records
its predicate and target as it issues, and the instruction it lands behind transfers. Two
branches that are both taken are covered: the second lands in the first one's target code.
It does not cover a loop that comes round with a branch still in flight (software-pipelined
loops), a landing behind an instruction in another branch's native delay slot, a call that
lands with another branch still in flight, a `CALLP` issued with a branch still pending, which
SPRUFE8B says should not occur (3.12 CALLP: "no other branches should be pending"), `BDEC` or
`BPOS`; those keep the `C6000 Nested Delay Windows` warning, which says why latching does
not fix them. A landing at a latched register target in another branch's target code is left
as an unresolved indirect jump. A `CALLP` stays native: a stretch ends before it, and
nothing of it is in flight behind its packet. A branch that would land only past that cut, in code an earlier
branch went to, gets no landing in the stretch, jump or return alike: code entering late with
it in flight would reach the `CALLP` with a branch pending, which SPRUFE8B 3.12 says should
not occur. A landing no run makes stays, for code that comes in late; where the plan with
every landing does not run what the hardware runs, a call's landing that only code
entered late would take is left out, and the stretch gets a `C6000 Late Entry` note.
The note's plan was compared with the hardware from every way in the analysis knows: the
stretch's first instruction, each label a jump from outside the stretch reaches, and each
function entry, entry point and address referenced as data (one code holds a pointer to) in
it. Code that comes in at another address in the stretch, one nothing names (an unresolved
computed jump, a caller the analysis has not seen), may lose the left-out call in its C. If you
know of such a way in, declare a function there before analysis, as a symbol table or a seed
list does: the stretch is then compared from there too, and where the plan does not hold for
it the nest is warned instead of latched (`nested-window` case `fnmid`). A stretch already
latched is not planned again: a function made in it after analysis, though the analyzer runs
again on it, leaves the stretch latched as it was.

Native delay recovery remains conservative for nested transfers and BDEC/BPOS.
Native lifting cannot place a
branch issued in another branch's delay window, which lands after it, or a predicated
call whose return address in B3 is at or before it, which needs both that return and
the not-taken path as successors (SPRUFE8B 3.5, 4.2.6). The C is then wrong, so the
`C6000 Nested Delay Windows` analyzer puts a warning bookmark on each such transfer
(issues #64-#66), one per chain of transfers each nested in the one before, as in a
software-pipelined loop's prolog. A nested transfer is warned only where native lifting
runs something other than the hardware: for each consistent outcome of the predicates
involved, the analyzer builds the hardware's issue order (packets, idle cycles, landings,
calls) and the listing's lifted order (laid windows, lifted flows and fall-throughs) and
compares the instructions run and where control goes. The warning names the first
difference. Predicates are known from other transfers on the same stable register, or
from the last constant written to it (evaluated from p-code) before it is read, and
never across a call. Shapes seen in `cl6x` output: a call and a return on complementary
predicates one cycle apart; a call issued with a jump, landing in the jump's target; a
second jump on an independent predicate; overlapping returns chosen by a predicated
write; a jump onto `NOP 5` whose window issues a call (a return there is continued
instead, issue #50); and a counted loop of calls that return to the loop head. Functions
with an active reviewed schedule get no warning. Ghidra's stock instruction-step
emulator can fail on mixed-width delay windows; direct listing p-code execution and
native decompilation have separate checks. A native window that a jump from outside
enters decompiles correctly with an "overlaps instruction" warning, but Ghidra 12.2
abandons a function after four such overlaps; the `C6000 Entered Delay Windows`
analyzer then releases only the windows the decompiler names (bookmarked), and `C6000
Nested Branch Lifting` latches each released branch behind its slots. One it cannot latch
stays released, its note saying why, and lifts its slots after the transfer (issue #52).
Ghidra measures a delay window by re-parsing its slots with the branch's context (Ghidra
[#10242](https://github.com/NationalSecurityAgency/ghidra/issues/10242)): delay-window
recovery corrects conditional jumps' fall-throughs and function bodies, but selecting
code across such a window and disassembling it, or re-disassembling a whole program, can
skip the instruction after it.

`C6000 Nested Branch Lifting` plans a stretch from where nothing is in flight. Where an
earlier branch is still in flight, the stretch takes it in. The planner does not use that the
later branches are false whenever the earlier one is taken, so such a longer chain can be
refused and warned where lifting its later part alone would run as the hardware does. A row
where only returns land loses its fall-through only before other code (see
[internals](internals.md#latched-branches)); code it gives up that no call, jump or pointer
names is left in no function, and `C6000 Unowned Code` notes it.
A call's link is taken as the callee's when the callee returns through B3 unwritten, or saves
B3 on the stack or in a callee-saved register and gets it back from there before it returns.
A callee that saves it some other way (a pair store, or a helper such as `__C6000_push_rts`,
SPRAB89B 4.4.4.1), whose window holds a branch on another register than the one that opened
it, or that leaves through another register (a far-call trampoline through B30/B31, SPRAB89B
3.7) stays in its caller's body when the caller's function took it in along the native jump.
A reload of B3 counts when it issues, though it lands in E5 (SPRUFE8B 4.2.5): a `B B3` issued
within four cycles of it goes to the old value on the hardware, but is taken as a return through
the reloaded link.
A call's link is taken as the callee's when the callee returns through B3 unwritten, saves B3
on the stack (also as the odd half of an `STDW` pair) or in a callee-saved register and gets it
back from there before it returns, or leaves through a far-call trampoline, a constant built in
another register (SPRAB89B 3.7), to code that does so in turn. A callee that saves B3 through a
helper such as `__C6000_push_rts` (SPRAB89B 4.4.4.1), or one with a branch in another branch's
window that the predicate facts do not show to stay put when the first goes (two registers
neither of which is a copy of the other, say), stays in its caller's body when the caller's
function took it in along the native jump. A direct jump from such code into another function
is still a way out of it (issue #112), not a return.

Trace and activation contracts are documented for
[closed calls](closed-call-traces.md),
[caller continuations](caller-continuation-traces.md) and
[strict caller/store tails](caller-tail-traces.md). A function boundary or ABI prototype
does not establish an empty incoming pipeline.

## Memory and addressing

**Aligned LDW requires a word-aligned address.** Its p-code clears the low two address
bits so a propagated misaligned value cannot form an invalid four-byte RAM range in the
decompiler. Actual hardware behavior outside the documented alignment requirement is not
established by this model.

**AMR effects are modeled at instruction level.** Eligible A4–A7/B4–B7 bases wrap
through BK0/BK1, including bytewise wrapping of nonaligned transfers. The analysis languages
lift a nonaligned transfer as one access at its first byte's address instead, so it can
differ from the hardware only when it crosses the end of a circular buffer. Stores capture
their source before a base update. Packet timing involving AMR writes is not generally
modeled. The exact compiler refuses unsupported control-register effects and buffered
missed-stall conditions.

**The time-stamp counter is not modeled.** `TSCL` writes and `TSCL`/`TSCH` reads lift
to `c6000_tsc_start`, `c6000_tscl_read` and `c6000_tsch_read`; the stock emulator needs a
userop handler to run them.

**Linked-word operations require an external memory monitor.** LL and SL expose the
CPU-visible transfer and named link events. CMTL receives success from a userop; the
stock instruction emulator cannot infer another core's link state.

## Floating point and arithmetic

Selected instructions model rounding modes, special values and status events, but
status-register coverage is not complete across the ISA. ADDSP/SUBSP and ADDDP/SUBDP use
FADCR; MPYSP, MPYSPDP and MPYDP use FMCR. Supported DP arithmetic uses a quad-precision
intermediate to retain DP rounding. See the
[fixture catalog](regressions.md#integer-and-floating-point-execution) for
instruction-specific execution checks.

Reciprocal estimates implement documented special cases and FAUCR flags with an
eight-bit-accurate seed. TI does not publish the seed lookup table, so ordinary results
are not proven bit-exact against hardware.

The `analysis` language variants simplify floating-point arithmetic and use an opaque
status userop. They are reading aids; use the default languages for emulation and exact
rounding/status checks.

The published RPACK2 execution rule and compiler guide specify a saturating left shift.
For the manual's `0xFEDCBA98` example this yields upper halfword `0xFDB9`, while the
worked example prints `0xFDBA`. The implementation follows the stated operation.

## Loops, interrupts and exceptions

Software-loop instructions lift to named userops and receive analyzer bookmarks. The
loop replay helper models buffer control separately from instruction execution. The
exact compiler supports normal counted/while loops, but nested reload and loop
interrupt/restart remain unsupported there. Detailed callback, reload and handoff
contracts are in the [loop-conformance guide](software-loop-conformance.md).

DINT/RINT update modeled TSR/CSR interrupt-enable fields. B IRP restores GIE and B NRP
sets NMIE; the remaining ITSR/NTSR-to-TSR restore is not modeled. IDLE emits a scheduler
event; the stock emulator does not suspend until an interrupt on its own.

SWE/SWENR transitions are instruction-level models. `NRP = inst_next` is exact when SWE
ends its execute packet. Parallel companions and simultaneous exception priority require
a packet-aware executor.

## Function ID

Only the [database generator](internals.md#function-id) is shipped. A database derived
from TI's run-time library is not distributed because its licensing must be assessed
separately.

## Flow type `INVALID` on an instruction that carries two landings

A latched nest can make one instruction carry two transfers: two branches that land behind it, or
a call and the jump to where it returns. Ghidra has a flow type for one kind of transfer per
instruction, so such an instruction's flow type reads `INVALID`. Its references have the right
types and its p-code is what the decompiler uses, so function bodies and C are not affected; code
that asks `getFlowType()` for it (a script, another analyzer) is told nothing useful.

## Ghidra 12.1.4: `Unable to find unique hash for varnode`

On Ghidra 12.1.4 the decompiler gives up on an occasional function with this error; Ghidra 12.2
decompiles the same functions. One such function appeared when `LDW` stopped masking its address
(issue #162). The mask was not put back: it made the C of other functions wrong without any
error, on both versions.

The error, and its relative `Trying to build dynamic symbol on locked varnode`, come from the
12.1.4 decompiler naming a variable by a hash of the operations around it, which fails where
one address holds many alike. A delay window that is also jumped into gives it such an
address: its instructions reach the decompiler twice, inside their branch and on their own,
which is what the hardware does. There is no workaround on 12.1.4 short of 12.2.

The bit-exact floating-point models used to do the same, with one `MPYSP` or `SUBSP` a long run
of operations that depended on an unknown rounding mode. With round to nearest known at every
function entry (below) the decompiler folds most of that away, and those functions decompile on
12.1.4 too.

On one firmware image this is three functions of 783 (one in v1.4.0-rc3, three in v1.4.0-rc2).

## Rounding mode: round to nearest is assumed at every function entry

The calling conventions set `FADCR` and `FMCR` to zero where a function is entered, and list
them as unchanged by a call. The EABI says so of behaviour, not of the registers by name: "The
rounding mode is round to nearest. Dynamic rounding precision modes are not supported", and "No
floating-point exceptions are supported" (SPRAB89B 8.1). Code that writes another rounding mode
into `FADCR` or `FMCR` and then calls a function is outside the ABI, and the callee's C will show
round to nearest all the same; inside the function that writes the register, the C follows the
write. The status bits of both registers start at zero in the C for the same reason; compiled
code does not read them (SPRU187U 7.3, Table 7-2).
