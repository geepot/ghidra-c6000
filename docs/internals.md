# Internals

How the module models the parts of the C6000 that do not map directly onto SLEIGH:
compact fetch packets, execute packets, delay slots and branch targets, plus the ABI,
the analysis language variants and the source layout.

## Languages

| Language | Use |
|---|---|
| `C6000:LE:32:default` | little-endian C674x / C64x+ / C64x cross-path timing, shared superset decode |
| `C6000:BE:32:default` | big-endian variant (C6000 supports both byte orders) |
| `C6000:LE:32:analysis`, `C6000:BE:32:analysis` | same decode, simplified single-precision p-code for reading float-heavy code (see [below](#floating-point-decompilation)) |
| `C6000:LE:32:c67x`, `C6000:BE:32:c67x` | C67x / C67x+ cross-path timing with exact floating-point p-code |
| `C6000:LE:32:c67x-analysis`, `C6000:BE:32:c67x-analysis` | C67x / C67x+ cross-path timing with concise floating-point p-code |

An ELF loader opinion maps `EM_TI_C6000` (e_machine 140) to `C6000:LE:32:default`, so a
little-endian C6000 ELF picks it automatically. The opinion only matches little-endian
files; for a big-endian ELF or a raw binary, choose the language and (for raw images)
the base address yourself.

The TI assembler gives every label in a code section a size-0 `STT_FUNC` symbol,
local unless the label is declared global, so Ghidra's ELF loader starts a function at
each one. Shared-return analysis then marks every jump to such a label as a tail call,
although B and BNOP only load the PC (SPRUFE8B §3.12). `c6000.C6000_ElfExtension`
loads the compiler's branch and return labels (`$C$L<n>`, `$C$RL<n>`) as code labels.
Other labels have the same symbol type, size and binding as a C static function, so the
extension records them and `c6000.C6000LocalLabelAnalyzer` (`C6000 Local Code Labels`)
removes such a function once reached code falls into its entry or a conditional branch
reaches it, provided nothing calls it. Its name stays as a label and the function that
reaches it is refit. Entries nothing reaches (an address-taken static) and targets of only
an unconditional `B` (possibly a tail call) stay functions; see
[limitations](limitations.md#decode-and-analysis).

C674x is the union of the C64x+ and C67x+ instruction sets (SPRUFE8B §1.1), so one
description serves the older parts, which are subsets. C67x/C67x+ imports must
explicitly select a `c67x` variant to omit C64x cross-path stalls in opted-in exact
schedules. The eight language definitions share four compiled SLEIGH files; the
variants do not filter per-device instruction legality. See
[processor timing selection](pipeline-schedules.md#processor-timing-selection).

## Native CodeBrowser plugin

`C6000Plugin` is a released `ProgramPlugin` with native program-context actions and
a dockable `C6000Provider`. `C6000ScheduleDialog` previews explicit entry contracts;
`C6000ProgramActions` calls the shared compiler/review APIs, native disassembly and
function commands, and analysis workers. It does not invoke scripts. Program
listeners are detached on activation changes and disposal; queued tasks retain a
consumer for the target program until completion. See the [native tools guide](native-ui.md).

## Compact 16-bit fetch packets

A fetch packet is eight 32-bit words (32 bytes). It is a **compact** packet exactly when
bits 31–28 of its eighth word are `1110`; that word is then a *header* rather than an
instruction, its layout field says which of the other words hold two 16-bit
instructions, and its expansion field supplies the register set (`RS`), LD/ST data size
(`DSZ`), saturation (`SAT`) and branch-mode (`BR`) parameters that a 16-bit opcode
cannot express (§3.10.2).

The header sits **after** the instructions it describes. SLEIGH fixes an instruction's
length from the tokens it matches, so a constructor that peeked at word 7 would have to
declare every compact instruction 32 bytes long. The decode context is therefore primed
out of band:

* `c6000.C6000PacketAnalyzer` runs before Ghidra's disassembly pass and writes
  the per-slot context (`c_is16`, `c_isheader`, `c_rs`, `c_dsz`, `c_sat`, `c_br`, `c_prot`, `c_pfollow`)
  for every compact packet.
* `c6000.C6000PacketContext.prime(program, monitor)` is the same logic as a
  static helper, so scripts and headless runs can call it directly; the corpus
  test does exactly that.
* Tools that bypass auto-analysis must prime context before decoding compact
  slots; treating them as independent full32 words does not recover the header
  parameters.

A word's first compact instruction is its 16 LSBs in either byte order (SPRUFE8B
3.10.2.3, Table 3-16). In big-endian memory that halfword is at byte offset +2, and the
second instruction is before the slot that executes it, where SLEIGH cannot read. The
big-endian languages therefore widen `contextreg` to 64 bits and add `c_h16`, which the
primer sets to each compact slot's halfword. `tools/gen_compact_context.py` mirrors every
`insn16` field onto `c_h16`, and a 16-bit pad token keeps each compact instruction two
bytes long. Little-endian languages keep the `insn16` token (issue #31). Java readers use
`C6000PacketContext.halfword`.

`contextreg` is 256 bits in both byte orders and each field has the same position in both.
Bits 0-23 hold the decode and recovery fields and big-endian bits 32-47 hold `c_h16`; bits
24-31 and 48-62 hold the packet staging fields and bits 63-122 the latched-branch fields
(landing displacements are 20 bits). Bits 123-255 are unused. Big-endian Ghidra fails to load
a language with a context field in the register's last five bits, which were 123-127 while it
was 128 bits, so keep 251-255 free. New fields are `noflow` with a `c_` prefix, unless they
really must flow. Give a new field bits above those of every other: SLEIGH packs the fields into
the register in the order of their bits, so one in between moves all behind it, and a program
that was saved before then has their values in the wrong fields.

Only the eighth word of a compact fetch packet decodes as a 4-byte `CPKT` instruction.
The `1110` prefix in bits 31..28 is the reserved predication encoding `creg=7, z=0`
(Table 3-9), so no valid 32-bit instruction matches it.

## Execute packets, delay slots and parallel semantics

Bit 0 of a full32 opcode is its p-bit. Compact instructions take their p-bits from bits
13–0 of the fetch-packet header. A set p-bit chains the following instruction into the
same execute packet, including across fetch boundaries.

Default lifting handles instructions individually. A reader may therefore see a parallel
writer's value too early, and ordinary result latencies are not scheduled. Supported
functions can instead use an explicitly enabled
[exact packet schedule](pipeline-schedules.md), with a proved entry contract.

### Native delay windows

`C6000DelaySlots` proves finite `B`/`BNOP`/`BDEC`/`BPOS` windows, including IRP/NRP
forms. It accounts for execute cycles, implied BNOP cycles, multicycle NOP/ADDKPC,
protected loads and crossed compact headers. The physical byte count is stored in
`c_flow_delay`; `tools/gen_flow_delay.py` generates the constant `delayslot(n)` choices
because SLEIGH counts delay bytes, rather than instructions.

Targets and predicates are captured before delay work. Native parsing is checked before
listing changes; recovery preserves comments, symbols, references and
explicit fallthrough overrides. Re-decoding a window never polls the task monitor, so a
cancel lands between windows. A window whose rewrite fails part-way is put back as it was
(instructions, decode context, annotations) before the failure propagates. Recovery and
release never end their transactions uncommitted: in Ghidra an uncommitted nested
transaction aborts the enclosing auto-analysis transaction. Nested transfers, defined data and conflicting function
ownership prevent recovery. Predicated displacement `B`/`BNOP` and displacement and register `B`
calls, predicated or not, are recovered, and so is a `CALL_RETURN` tail call when nothing in
its packet or window writes B3 except a load and the delayed-call proof finds no return
address in B3; a call's fallthrough moves to the next execute packet after its window.
A jump whose target is only NOPs that fill the remaining delay cycles of a return
issued in the jump's window, taken whenever the jump is, is continued: a
`JUMP_OVERRIDE_UNCONDITIONAL` reference sends its branch to its own fall-through and the
edge to the NOPs is dropped, so no jump enters the delay slots of the return that owns them.
The jump is continued only once the return's window is proven to end where the jump lands
on every path and that window is laid, and an analysis override whose condition no longer
holds is removed. When issue #52's release takes the return's window, the jump gets its edge back.
Predicated register jumps and returns get their whole window too (issue #70); a return's
cut window that no continued jump supports any more is released if the whole window is
not proven. `BDEC`/`BPOS` test their predicate and signed counter, and `BDEC` counts down,
before the slots run (SPRUFE8B 4.2.6); a packet member that reads the counter gets the old
value, by packet staging. Without a window they keep the plain form, which the exact
scheduler reads. Exact scheduling handles its own supported branch phases.

CALLP supplies five implied idle cycles. Its parallel companions execute before the
side-specific A3/B3 link is written; the next execute packet is the return point.
Ghidra's generic delay-depth counter can apply the branch's compact context to its
followers, so the late pass corrects fallthrough using the proved physical window.
Mixed-width stock-emulator stepping remains limited; listing p-code and decompilation
use address-specific context.

Native p-code lifts an execute packet's members one after another, but every member reads
its operands before any member writes (SPRUFE8B 3.5). `C6000SamePacketHazardAnalyzer`
(`C6000 Same-Packet Hazards`) bookmarks each member that reads a register an earlier
member writes, and puts one `WARNING: C6000 same-packet hazard` line in the function's
header comment, replacing its own line on each pass. A branch reads only its target and
predicate; its p-code holds its window. Two members that both read-modify-write a control
register only OR in sticky flags (CSR SAT, FADCR/FAUCR/FMCR), which commute, so that pair
is not warned, and neither is a pair under opposite predicates on one register that the
writer leaves alone, since at most one of them executes. Functions with an active
reviewed schedule are skipped (issue #71).

### Branch targets

C6000 direct transfers are PCE1-relative: the base is the start of the containing
32-byte fetch packet, `inst_start & 0xFFFFFFE0`. This applies to B, CALLP, BNOP, BDEC,
BPOS and ADDKPC. Full32 BNOP displacement counts words in ordinary packets and halfwords
in header-based packets. The primed `c_hdrpkt` context selects that scale. Targets are
exported in RAM so Ghidra can follow them as code references.

### Code in address tables

Ghidra's Create Address Tables reads words that are not yet decoded and makes a table of
consecutive words whose values fall in memory. Two code words can pass for one; when the flow
reaches them, the decoder stops at the table ("conflicting data") and the routine ends there.
`C6000TableFallAnalyzer` clears such a table and decodes it as code where the instruction before
it falls into it, the decoder failed there on the table, and nothing but a flow names it: data is
never run into. The function containing the instruction before it gets its body made again.

### Latched branches

`C6000NestedLiftAnalyzer` takes each branch the nested-window comparison would warn about
and asks `Walker.liftPlan` for a lifting of its stretch: every transfer from where nothing
is in flight to the end of the windows issued there is latched, and lands behind the last
instruction that issues, in address order, before its sixth cycle. `Walker.liftMismatch`
runs the same hardware model as the warning against that lifting, for every consistent
outcome of the predicates; only a match is applied. `C6000DelaySlots.relift` decodes the
stretch again as straight-line code with the fields set: `c_inert_wrap`, `c_inert` and
`c_latch_t` on a branch select a form of the instruction that writes `C6000_LATCH_T<n>`
(and `C6000_LATCH_PC<n>` for a register target) and holds no transfer. Those forms are
generated from the ordinary `B` and `BNOP` constructors, 32-bit (`tools/gen_latched.py`)
and compact (`tools/gen_compact.py`); the ordinary ones require `c_inert_wrap=0`, because
SLEIGH does not prefer the more specific of two matching patterns. Eight latches are
reused as branches land; `c_land1`/`c_land2`
with a kind, a latch and a displacement on the landing instruction append a conditional
jump, call or return. A landing clears its latch, the latches are zero at every function
entry (`c6000.pspec`) and unaffected by calls (`c6000.cspec`), so an instruction can carry
a landing that only some paths use: `liftPlan` runs the hardware model for every outcome
and adds a landing wherever a branch lands outside its own stretch, in the code an earlier
taken branch went to. A transfer that lands with a constant written to `B3` since the last
call is a call returning there, in the hardware model and so in the plan. `c_landN_sure`
makes a landing unconditional where the plan's own runs always reach it with the latch
set and nothing outside the plan enters the code they run from the issue of the earliest
branch still in flight when its branch issued (a fetch packet header, which is no
instruction, is no way in, and nor is a branch of the plan's own that the listing does not
show yet); only landings inside the
stretch qualify, because a run stops outside it once nothing is in flight. Returns that land
together are the exception (`returnsTogether`): two or more returns latched to land behind one
instruction, where every run that passes it has one of them set though none on every run, are
made sure together, also past the stretch, where a run that arrives with nothing in flight
counts as none set. A return issued past the stretch on a way no run takes counts where it is
unpredicated and lands in its own straight-line window. Ways in are checked against the
union of the returns' paths, since a run may fall onto the landing from where another of them
is in flight, and a `CPKT` header is stepped over there as well. A return landing that every
run passes with its latch clear is dropped from the plan (`dropDead`), so the instruction keeps
its fall-through and the C loses a dead return; a call's landing and a jump's are kept. A
landing that no run reaches at all, while its branch lands elsewhere on every run, is dropped
too, but only where it would sit beside a landing of another kind, a mix Ghidra cannot type. The
listing is then checked again and put back if it does not match. Where a lifting leaves a sure
landing, the function's body is refitted: narrowed to the plugin's own reach (`fromEntry`,
which follows a latched branch's fixed target, steps over packet headers and small undecoded
gaps, takes in a jump's delay window and stops at another routine's entry), never widened, and
a stored switch whose branch left the body moves to the function that now holds it. An
instruction outside the stretch may carry another stretch's landings beside the plan's, two at
most, only on a plain instruction and only of the plan's own kind (issues #139, #140).
After the liftings, a row where only returns land is made sure as well when no way runs
on past it: every way in issues a latched branch that lands there, or falls in from an
unpredicated jump or return of the listing's own whose last delay cycle the row issues
(`Walker.windowEndsIn`; a multicycle NOP is cut short there, SPRUFE8B 4.4.2). Latches are
reused: code that falls through a row has every latch landed there clear, and code that a
landing's jump brings in has that landing's latch clear, so a branch beyond on the same latch
does not land on this row. A way that comes in with none of the row's latches set keeps the
fall-through. The jumps into a row are taken from the landings, each of which says where it
goes, and from the flow references whose instruction's p-code still jumps there (or jumps
through a register, a switch): a lifting puts a stretch's references back after decoding it
again, so a row whose landing has moved since keeps a reference to where it used to jump. The
walk does not follow predicates: a way on which a landing could fire only if two jumps on the
same condition went different ways still counts, and the row keeps its fall-through. Only rows
before other code qualify: a function's entry, another function's body, code no function
owns, or code of the row's own function that no jump reaches. That code is then given up
(`CreateFunctionCmd.fixupFunctionBody`), and a switch override left in it is moved off the
function (`C6000JumpTableAnalyzer.repairDetachedOverrides`). Where code of the function is
still jumped to behind the row, the fall-through stays and the decompiler settles it. Every
branch that lands on a settled row is compared with the hardware again, and the row is put
back if one no longer matches. The look-back that finds what is in flight before a stretch
(`Walker.before`, `linkReach`) steps over a `CPKT` header, which issues nothing.
The two routes compose: `returnsTogether` decides while planning, where the runs show it, and
the settle pass takes only rows with no sure landing yet, so it covers what the planner could
not see, such as a return of the listing's own beside a latched one.

Code like `if (a) f(); if (b) g();` compiles to windows that each issue the next one's branch while one
of their own is in flight, so no stretch up to the end of the first windows closes. Where a plan is
refused for a branch issued just past the stretch, the stretch grows to the end of that branch's window
and is planned again (`growTo`, at most `MAX_GROW` times). A grown plan that would land in another
function is not taken.

The plan is made from the runs that start where nothing is in flight, with what the code physically
before the stretch left in the registers. That is one way in. `waysIn` runs the comparison again for
every jump into the stretch, to its start or to a label in it, with what runs before that jump and in
its delay slots, and with nothing known where a function starts or a call returns. Where only jumps come to
the stretch, the code in front of it in memory gives no facts at all. A landing is made
sure only where it is on every way; a plan that does not hold on one of them is made again with the
runs of all, and refused where that does not hold either. A native nest counts as right on the same
terms. Where a branch issued before such a jump may go with it, and so land first (`overtaken`), the
jump lands in the code that branch went to: that is one more way in, with nothing known. Where it is not
known whether that branch goes, the jump is decided once more with the branch taken as going; where the
jump then does not go, as when the branch's own packet clears the jump's predicate, the branch cannot land
first and that way is not counted (a predicate is read in E1, SPRUFE8B 3.6, and the target issues six
cycles after the branch, 4.2.6). A call in front of the jump is none of those, since nothing of the
caller's is in flight in a callee. Each way's run starts from what is known of the code before the
stretch on that way (`preFacts`), so a call there whose predicate is false hides nothing the nest's first
packet writes.

Only outcomes that can happen are run. Whether a predicate is known comes from the branches decided so
far and from the values (`holds`, `zeroAt`, `valueOrigin`): copies, constants, predicated writes whose
own predicate is known, and results that are zero whatever the other inputs hold, found by evaluating
the instruction's p-code with several values for them (`withZero`). Nothing is followed across a call.
The path is in address order, so what a taken branch cuts out, from its landing up to its target, is
left out (`cutOut`).

A jump can go into code that is another latched nest, with a branch still in flight. Where a nest has no
plan of its own that holds, it is planned together with that one (`intoNext`): its landings go beside the
other's, on latches the other does not use (`Beside`), the runs follow both, and the other nest's
branches are compared with the hardware again afterwards. There a jump's landing may also stand on a
branch the other nest has latched. A sure jump goes last on its instruction, behind the other landings.
A stretch ends at another function's entry once a jump that always goes has landed before it. A
function that is not declared yet is found only later, by a call. So where a plan that holds lands
outside its function, one that ends before code nothing known goes to is tried as well (`endEarly`),
and taken if it holds.

A nest left native (its plan refused or dropped, or a user's override standing) still runs its
window: after the liftings of a pass, each native branch with a nested transfer whose window is
not decoded gets its missing slots decoded as plain code, from each slot itself, and added to its
function's body, before the settle pass walks the rows. The nest keeps its warning.

After the nests, each branch whose window `C6000 Entered Delay Windows` released (issue
#52) is latched with the same plan and check, so it lands behind its slots. It goes beside
the latches already in the rows it uses: a landing there is the released branch's own only
when it reads the latch that branch holds (`own`), so one for the same target from another
latch stays. The lifting is taken back if a branch latched beside it, around the stretch or
landing where it writes, ran as the hardware does before and no longer does (`kept`). That
recheck is for released windows only; a nest's lifting rechecks its own outer branch.
A latched branch reports no flow to Ghidra, and its landing instruction does, so every
analysis that models the hardware asks `C6000PacketStagingAnalyzer.hardware`, `flow` and
`inert` instead of the listing. The constant-reference analyzer accepts a register
landing's target only when it is what the latched branch provably read.

The lifter plans a function's branches when its code is in the set it is given, and passes a
branch that native lifting runs right. Two things can make a later plan hold where the first
did not: a refusal that rests on code elsewhere (a callee of the nest, say) that analysis
changes later, and a branch native lifting ran right that is no longer right once another
nest of its function is latched (it is then "not latched with the others"). Neither brings
the function back. A one-time step queued behind every analyzer, after the delay-window
confirmation, plans once more the branches that still carry a `C6000 Nested Delay Window`
warning and the branches whose window holds one. Where one now plans and its plan runs what
the hardware does, the function goes back to the lifter and then to the warnings; the lifter
queues the step again. Each branch goes back once, and a plan the lifter dropped (issue
#140) stays dropped.

Context fields must never be attached to register lists or share bits: Ghidra then treats
them as following flow whatever `noflow` says. `tools/gen_stage.py` generates tables
that pick the register from the field instead, and `C6000SamePacketHazardTest` checks that
no context field follows flow.

### Staged execute-packet writes

`C6000PacketStagingAnalyzer` takes each read of a register that an earlier member of the
same execute packet writes (`C6000SamePacketHazardAnalyzer.oldReads`, from p-code) and
sets context fields on two instructions. The writer gets `c_staged`, `c_defer` and
`c_defer_reg`: a wrapper constructor saves the register, builds the instruction, moves the
result to `C6000_NEW_<reg>` and restores the register. The last reader gets `c_cm1` or
`c_cm2` with the register: the wrapper copies `C6000_NEW_<reg>` into the register after
the instruction, or, for a branch, the `CFlowDelay` table does so right after the branch
has read its predicate and target. `C6000DelaySlots.recontext` decodes the instruction
unit again with the new fields and keeps its overrides, references and comments. The
analyzer then checks from p-code that the write is held and committed, and takes back
anything that is not. `C6000PacketStagingAnalyzer.hardware` gives the instruction without
staging; the call analyzer, the hazard analyzer, the low-half and jump-table analyzers
and the exact-schedule compiler and its hashes use it, so staging never changes what they
see.

Where another member up to the last reader writes the held register too, the two are on opposite
predicates (SPRUFE8B 3.6). The writer then records in `C6000_RAN_<reg>` whether its predicate, as the packet
reads it, holds (`c_defer_ran`, `c_defer_creg`, `c_defer_z`), and the commit moves the result only then
(`c_cm1_ran`, `c_cm2_ran`).

`C6000ResultsInFlight` answers two questions about a result that is held to its landing: which writers bring the same
result on the other ways in at a label before it lands (`carried`: they are held for the one commit), and whether a
branch in whose delay slots the write stands has always been overtaken by branches issued before it (`landsFirst`).
Each answer is a proof; without one the reader keeps its warning.

A register with several late results in flight (loads into it in successive cycles) needs more than one waiting value,
and so does one word of a pair that lands before the other. `C6000LateQueue` takes the whole run of overlapping late
writes, checks that control neither enters nor leaves before the last one lands, and gives each a slot of its own:
`c_defer_slot`, `c_cm1_slot` and `c_cm2_slot` select `C6000_HOLD1`-`7` (an even register) or `C6000_HOLDO1`-`7` (an odd
one) instead of the register's `C6000_NEW` (slot 0), so a pair takes one slot. Words count apart: each is committed behind
the last access that comes before it lands and in front of the first one after, as late as that allows, or as early
where the slots or the two commits an instruction can carry run out otherwise. In a software loop a result that lands
behind the body is committed at its end if the next pass, an initiation interval later, and the code behind the loop
cannot tell. A run it cannot hold whole is left as it was, with its warning.

### Implied guards

A compiler sets a predicate register under another predicate and tests it later:
`[A0] MVK 0,A1 || [!A0] CMPLT 0,A11,A1` then `[A1] STW A11,...`. The store's predicate implies
A0 == 0, but the decompiler sees two writes of A1 joined before the store and shows the
store with A11 as it was on the path that never stores. `C6000Guards` proves such an
implication from p-code on a straight line of instructions ending at the instruction (each
falls through to the next, nothing else flows into any but the first, no staged or
latched instruction): for one value of a register Q, the last write of the predicate
register R that runs there is a constant under which the instruction does not run, and Q
is not written from that write to the instruction. `C6000ImpliedGuardAnalyzer` (behind
the functions, windows, staging and loops) sets `c_guard`, `c_guard_reg` (Q as a creg) and `c_guard_nz` on the instruction
through `C6000DelaySlots.recontext`, and clears them where the proof no longer holds. The
`Guard` table, built at the start of `Cond`, then branches to the next instruction where Q
says the instruction does not run, ahead of the instruction's own test; the decompiler
puts the instruction in the block where Q holds. A guard never changes where an
instruction runs. Only an instruction with no flow of its own, outside any delay window,
neither staged nor latched nor marked for a software loop, gets one, since the branch skips all of its p-code. The guard
fields are lifting fields: `C6000PacketStagingAnalyzer.hardware` leaves them out, so the
pipeline models, the call analyzer and the schedule hashes do not see them.

### Branch pairs

Two latched branches on one predicate register, one in the other's delay slots, make an if/else. `C6000BranchPairAnalyzer`
has the later one record the earlier one's latch (`c_lcopy`, `c_lcopy_t`), negated for the opposite sense
(`c_lcopy_neg`), instead of testing the register again; the `LatchCopy` table does it. That needs the register to read the
same at both: no write of it lands from the earlier branch's packet up to the later one's, none is in flight before
them, nothing flows in between, and the earlier latch is neither landed nor filled again. The value recorded is the same as
before; the decompiler then has one test for both landings. Lifting fields too.

Whether a write is still in flight before the pair is counted in cycles (`settled`). Every packet scanned back from the
pair counts, the pair's own included, with the idle cycles of a `NOP`, `BNOP` or `ADDKPC` count or a protected load in
it (`C6000ExecutionPackets.cycles`; SPRUFE8B 4.4.2, 3.10.2.2), and a write is done once its delay slots have passed (SPRUFE8B 3.4, Table 3-8: four for a load, nine for `MPYDP`), so a load
with a `NOP 4` behind it is done. The scan goes back as far as the slowest write of the register in the function needs
(`slowestWrite`). It stops at the function's entry, and at a branch landing it cannot account for: before one, no write
that takes more than a cycle passes.

### Predicate drops

`C6000PredicateDropAnalyzer` sets `c_drop` on a predicated instruction that may as well run where its predicate fails, and
the `Cond` table then leaves its test out. The proof starts behind the instruction with its predicate false and has
`C6000PathWalk` search for a read of the old value: a call reads its arguments (its prototype's, or every argument
register), `B3`, `B14` and `B15`; a return the callee-saved registers and the function's result. A search that cannot be
finished drops nothing. The instruction may write general registers only and must not load, store or transfer. Two shapes
keep their predicate whatever the paths say: an instruction that reads what it writes (`MVKH` keeps the low half), and one
whose execute packet has another writer, or behind it a reader, of the register.

Regions and guards come after the drops and see a dropped instruction as an unpredicated one. The second pass, behind
`C6000 Prototypes`, only adds drops.

### Predicate regions

A region is a straight line in p-code order whose members are 32-bit instructions predicated on one register and
the transfer of a branch on it; nothing in it writes that register. `C6000RegionAnalyzer` takes each unpredicated
instruction between two members and moves it in front of the first, where nothing it passes writes what it reads or
reads or writes what it writes, and no load or store passes a store. It is marked `c_hoisted` and has no p-code in
place (in a delay slot its p-code is passed over by a jump inside the branch's, or undone for the link that
`ADDKPC` writes; `c_hoist_n` says which); `C6000HoistPayload` gives its hardware p-code to the userop `c6000_hoist` behind an anchor, the nearest
instruction before the region that is unpredicated and outside any delay window (`c_hoist`, `c_hoist_n`). An
instruction that is staged, latched or marked for a software loop ends a region, and so does one with a flow or a userop.
These are lifting fields too.

### Software-pipelined loops

The loop buffer runs an SPLOOP body once per initiation interval, several iterations at a time, without a
branch in the code. `C6000SoftwareLoops.modelLoop` lifts it as a loop that runs its body once per iteration,
in the order it is listed. `C6000LoopBuffer` decodes the body, and context fields (`c_spany` marks an
instruction that has one) carry the rest to the p-code:

* The `SPLOOP` starts the loop's state (`c_sphead`): whether this is the first pass, and how many passes
  `SPLOOPD` makes before `ILC` counts (SPRUFE8B Table 7-4).
* The last instruction of the `SPKERNEL` packet goes back to the body (`c_spback`, `c_spback_disp`), while
  `ILC` counts down or while the condition of `SPLOOPW` holds.
* An `SPMASK`ed instruction runs from program memory, on the first pass only (7.11). Where it commutes with the
  body before it, its p-code moves to the end of the `SPLOOP` packet (`c_spmoved`; the userop `c6000_sphoist`,
  filled in by `C6000SploopHoistPayload`), so the decompiler sees no choice inside the loop; elsewhere it stays
  and tests for the first pass (`c_spmasked`).
* A masked write whose value only one other masked instruction reads on the hardware, though later passes would
  see it in listed order, runs with that reader: `c_spsave` marks both, `c6000_sprename` saves the register and
  runs the write, and `c6000_sprestore` puts the register back (`C6000SploopRenamePayload`). A replay of the loop
  buffer decides which write that is (`C6000SoftwareLoops.renames`).
* An `SPLOOP` with `ILC` 0 runs none of its buffered instructions (7.9.1): it leaves for the code behind the
  loop (`c_spexit_disp`) or, where a masked instruction stays in the body, the others are skipped (`c_spbuf`).

A branch that lands in the loop's first pass idles the loop buffer (7.14). `C6000DelaySlots` counts an `SPLOOP`
or `SPMASK` packet as one cycle and lays the branch's window through the body as listed, as long as the
second iteration has not started; the loop then keeps its masked instructions in place, since the landing skips them.

They are lifting fields, like the staging ones: `C6000PacketStagingAnalyzer.hardware` leaves them out, so the
schedule models and the other analyzers see the instruction as it is.

### Call and return recovery

The call analyzer recognizes a B or BNOP transfer as a returning call when its delay
window establishes B3 as the return address. B3 is evaluated from each instruction's
p-code in hardware issue order, up to the cycle the branch lands, and must be where this
arm or its if/else partner stops issuing. A `BNOP n`
window is the 5 - n delay cycles after its NOPs (SPRUFE8B 3.12 BNOP). It can decode
undiscovered delay slots, apply a CALL override, add a register-built call-target
reference, and repair the caller's body. Predicated calls remain conditional; B/BNOP
through the ABI return register B3 remain returns.

B3 must match the end of its delay window, or the complete window of a proved
complementary call partner. A window holds at most 47 instructions: the rest of an
eight-instruction branch packet and five full packets (SPRUFE8B 3.5). Full-width windows may skip only a header exactly at
the boundary; a header elsewhere does not justify return-address slack. Incoming
jump propagation requires a complete delay window and no alternate entry into
the preceding slot sequence. Predicate constraints apply only while their register
is unchanged; uncertain conditional writes invalidate constants. Constant recovery
uses a packet E1 snapshot, then commits writes atomically. Load destinations are
invalidated in E5, including pair aliases; updating bases still change in E1.
Pending writes retire through multicycle NOP/ADDKPC and protected-load idle spans.
Predicate proofs account for the actual load write cycle, including loads issued
before the predicate query (SPRUFE8B 3.5, 3.6, 3.10.2.2, Tables 4-6/4-10/4-11).

Target recovery walks preceding straight-line code, follows MV and ADD/OR of zero, and
skips writes predicated opposite to the branch. Calls are revisited when preceding code
becomes available. The analyzer also handles complementary if/else call pairs: only the
call arm becomes a call when the other arm jumps to a local block. Terminal calls and
callees marked no-return retain their existing treatment.

The processor spec disables Ghidra's heuristic **Non-Returning Functions – Discovered**
analyzer. Its fallthrough heuristic can misclassify a returning call before C6000 delay
slots have been decoded. The name-based **Known** analyzer still runs.

An early pass classifies B3 returns before switch analysis. Register branches retain
conservative fallthrough during discovery, then are redecoded as terminal branches or
returns before switch analysis. A late pass revisits code discovered while switches are
being recovered.

### The same result every time

`C6000SwitchAnalyzer` takes the place of Ghidra's **Decompiler Switch Analysis**, which the
processor spec leaves off by default. Ghidra's applies each decompiled function's switches
(references, labels, disassembled cases, the function's body) from the thread that decompiled
it, while others still decompile, so the order depends on the load. Ours decompiles every
function on the unchanged program, in parallel, and applies the results on the analysis
thread in address order, with Ghidra's own `DecompilerSwitchAnalysisCmd`.

An analyzer here must not let any of these reach the program: the order in which threads
finish; the order of a `HashSet` or `HashMap` of `Function` objects, which hash by identity
(so do the sets `Function.getCalledFunctions` returns); the order of `Set.of` or `Map.of`, which
changes with every start of Java; a time limit, unless it is logged when it strikes.

### Switch dispatch

`C6000JumpTableAnalyzer` recognizes a guarded table lookup: a CMPLTU/CMPGTU bound, an
MVK/MVKH table base, scaled index, predicated LDW and register B/BNOP. The index may reach
the load through MV, ADD or SUB of a constant (immediate or a known register), ADDK and
SHL, members of one execute packet reading the values from before it (an address built as
`(idx << 2) + table`), and the compare may test a biased copy of it (`idx - k`, the bias
folded into the address): both are followed as `scale * idx + offset` of the same index
value. It reads at most the guard's `K + 1` entries, from the entry the compared value
selects, stops at invalid targets, and creates computed-jump references and a jump-table
override. Without a proved guard it recovers no table.

When the straight-line code before the dispatch finds no table, each jump into it gives
another path: what precedes the jump, the jump and its delay slots, then the dispatch tail.
Past the jump, an instruction predicated against the jump's predicate does not run while
the flag is unchanged, and the jump's own predicate can be the guard. A path starts after
the window of any unpredicated jump or return that lands before the dispatch, since nothing
falls through there. Between the compare and the guard, the flag may also be set to a
nonzero constant (`[B1] MVK 1,B0`): that sends any index to the default, never past the
bound.

New functions are considered as analysis discovers them. Unchanged overrides and bodies
are not rewritten, avoiding repeated analysis. Override ownership is checked separately
as described [below](#switch-override-ownership).

### Bounded propagation and regression checks

The C6000 constant-reference analyzer limits each propagation walk to 512 bytes to bound
memory use on large control-flow graphs. Values carried only across a longer span may
require manual references or additional evidence. Raw images also need an entry point;
`C6000SetEntry.java` supplies one before auto-analysis. Packet context is primed before
entry-point disassembly.

Ghidra's Scalar Operand References analyzer takes an MVK's sign-extended immediate for
an address. `C6000LowHalfReferenceAnalyzer` deletes that analysis reference when an
unpredicated MVKH completes the register to another value within five cycles, with
nothing reading or writing the register first and no branch landing in between
(SPRUFE8B pp. 380, 383). A branch lands six cycles after it issues (4.2.6, Table 4-11),
so only branches issued in the five cycles before the MVK can land inside that window.
A gap, a fetch-packet header, IDLE or a loop-buffer instruction keeps the reference.

The constant walk follows each unknown predicate on its own, so one of its paths can run an
MVK and skip the MVKH that completes it, under the same predicate. The analyzer's Min
absolute reference defaults to the distance from the ends of the address space to the
nearest memory block (at least Ghidra's 4), and a target below it or as near the top is
refused. A low half alone is below 0x10000 or at 0xffff8000 and up, so where no block lies
that close to an end it never becomes a reference. The distance is taken from the memory as
each analysis run starts, since options are registered before the loader makes the blocks; a
value set in the options stands.

The synthetic fixtures exercise these behaviors in both endian modes:

| Fixture | Checks |
|---|---|
| `branch-flow.py` | Direct targets, flow types and compact-header BNOP scaling. |
| `delayed-call.py` | ADDKPC and register-built calls, complementary predicates, caller bodies and call/jump distinction. |
| `call-packet-slots.py` | Delay slots and return point of a call with a parallel companion. |
| `tail-call-slots.py` | Tail-call delay slots in the caller, and B3-setting `B` and `BNOP` calls kept out of tail-call recovery. |
| `packet-window-fallthrough.py` | Fall-through and function body of conditional jumps whose windows mix 32-bit and compact instructions. |
| `jump-table.py` | Guarded three-case tables (also through a biased index, an `SHL`-built address, and a jump into the dispatch tail), an adjacent valid address outside the bound, and native switch output. |
| `return-delay.py` / `packet-call.py` | Captured targets, tail effects, packet links and mixed-width windows. |

See [verification](verification.md) and the [fixture catalog](regressions.md) for
commands and test scripts.

### Floating-point decompilation

`C6000UseAnalysisLanguage.java` switches a comparison copy to the matching endian
and CPU family's concise language without running auto-analysis: `default` becomes
`analysis`, and `c67x` becomes `c67x-analysis`. Repeating it on either concise
variant is a no-op. The language change invalidates existing exact-schedule reviews,
which require renewed review. Keep the original exact-language
program: the concise language deliberately approximates floating-point status and
special rounding. Changing the language is a reading aid, not a fix to the exact
floating-point model.

The default `C6000:LE:32:default` and `C6000:BE:32:default` languages retain the
detailed floating-point rounding and status-register model. Its SP add/subtract,
multiply and DP-to-SP rounding helpers use mask selections instead of internal p-code
branches. All four rounding modes, signed zeros, NaNs, denormal handling, sticky status
bits and the lost-small-addend correction remain explicit; no opaque arithmetic userop
is introduced. This keeps repeated instructions from multiplying the decompiler block
graph. The inputs are captured before the destination is written, including aliases.
Pure speculative p-code arithmetic on special values is discarded before architectural
results or flags are selected (SPRUFE8B sections 2.10.1, 2.10.3 and 3.12
ADDSP/SUBSP/MPYSP/DPSP execution descriptions).

For reading float-heavy functions, explicitly select `C6000:LE:32:analysis` or
`C6000:BE:32:analysis` for C64x/C674x, or the corresponding `c67x-analysis`
variant for C67x/C67x+, when importing a program. These variants use native
single-precision p-code for `INTSP`, `INTSPU`, `MPYSP`, `ADDSP`, `SUBSP`, and the SP
comparisons. It represents status-register effects with the opaque `c6000_fp_status`
userop, so its flag values and special rounding cases are not suitable for emulation.
`ABSSP`, `ABSDP`, `ADDDP`, `SUBDP`, `MPYDP`, `MPYSPDP`, `MPYSP2DP`, `SPDP`, `DPSP`,
`SPINT`, `SPTRUNC`, `DPINT`, `DPTRUNC` and the DP comparisons are native p-code too,
with the same opaque status update: round to nearest, with `SPINT`/`DPINT` halfway cases
rounded away from zero, as compiled C runs them. Exact schedules accept the status
update as a write to the status register's event bits at the instruction's writeback,
so float functions get exact schedules in the analysis languages too.
Use these languages to inspect control and data flow, then use the corresponding
exact language (`default` or `c67x`) for
detailed arithmetic and status checks.

## Switch override ownership

Ghidra stores switch metadata as `function::override::jmp_<branch>::switch` and
`case_<n>` labels. A body repair can leave those labels under the former function.
Passing the detached override to the native decompiler can crash it even when the
instruction listing is valid.

The jump-table and register-branch passes now verify ownership. Repair is limited to
canonical metadata whose ordered cases match the table recovered from the instructions
and bytes. A table moves to its current function owner; if no owner exists or that owner
already has a table, its namespace moves under `C6000_detached_switches`. Existing label
IDs, names and addresses stay intact. Unverified manual case choices stay unchanged. The
standalone `C6000RepairSwitchOverrides.java` script applies the same repair to a legacy
comparison copy.

## Calling convention

`data/languages/c6000.cspec` implements the C6000 C ABI:

| ABI role | Registers |
|---|---|
| arguments | A4, B4, A6, B6, A8, B8, A10, B10, A12, B12, then the stack from SP+4 |
| 32-bit return | A4 |
| return address | B3 |
| stack pointer | B15 |
| frame pointer | A15 |
| data pointer | B14 |
| callee-saved | A10–A15, B10–B15, ILC, RILC |

Stack arguments follow SPRAB89B 3.3 and SPRU187U 7.4.1. Only the function's own
convention, `__c6000`, has the stack entry. `__c6000_unknown`, which the decompiler assumes
for a callee without a committed prototype, has none: a function whose calls need no stack
arguments has an empty outgoing-argument area, so its locals start at SP+4 (SPRAB89B 4.4),
and a store there before such a call is no sign of an argument. Ghidra places a stack slot
relative to SP+4, so a typed 8-byte argument that comes first on the stack is shown at SP+4,
where the compilers use SP+8.

`C6000PrototypeAnalyzer` (`C6000 Prototypes`) sets the prototype of each function whose signature
nobody has set, after every other analyzer and callees first. It weighs two sides:

* **The callers' instructions.** For each argument register, how many call sites write it on the way to
  the call or in its delay slots, how many show it unset by an earlier call, and how many hand on their
  own; and how many read A4 or A5 behind the call before writing it. All instructions of an execute
  packet read before any result lands (SPRUFE8B 3.5), so reads and writes are taken per packet. What happens to a
  result behind the call is a question about paths: `C6000PathWalk` searches those the hardware can take, with what
  is known of the predicate registers and the latches on each and the cycles until a result in flight lands. A search
  that meets something it cannot follow answers nothing, and that call site does not count.
* **The function's own decompiled code.** Which argument registers it really uses, and whether it
  computes A5 of a result itself.

Arguments are positional (SPRAB89B 3.3), so an unused one below a used one stays as a placeholder. A
function that jumps on through a register or straight into other code hands on every argument register,
so its prototype is left open.

## Function ID

`tools/gen_fid.py` builds a Function ID database from a TI run-time library. The
**`.fidbf` is deliberately not shipped**: the TI code generation tools' licence does not
clearly permit redistributing a database derived from TI's RTS, and the safe default is
to ship the generator and let each user build it from their own CGT install. Read the
script's header before redistributing anything it produces.

## Repository layout

```
build.gradle, settings.gradle, extension.properties, Module.manifest
data/languages/          c6000.sinc (framework), c6000_decode.sinc (generated),
                         c6000_manual.sinc, c6000_compact.sinc, c6000_memory.sinc,
                         c6000_nonalign.sinc (generated), c6000_semantics.sinc,
                         c6000_placeholders.sinc (generated), c6000_{le,be}[_analysis].slaspec,
                         ldefs/pspec/cspec/opinion
ghidra_scripts/          C6000*Test.java checks (one per fixture family), C6000CorpusTest.java,
                         C6000LoopReplay.java, analysis/decompiler audits
src/main/java/c6000/     packet context, packet/call/return/register-branch/software-loop
                         analyzers, software-loop model (C6000SoftwareLoops, C6000LoopBuffer),
                         exact pipeline compiler/injection, encoding metadata, TI ELF symbols
tests/fixtures/          generators for the fixture images and expected-result tables
tests/test_release_tools.py  archive and verification failure-detection checks
docs/                    verification, fixture catalog, release checklist, internals,
                         limitations, packet/trace and software-loop contracts
tools/                   build.sh, verify.py, check_archive.py, generators
                         (gen_*.py, build_encodings.py, parse_encodings.py), GNU-oracle audits
.github/                 workflows/build.yml, issue templates
```

`c6000_decode.sinc` and `c6000_placeholders.sinc` are generated by `tools/gen_decode.py`
from an encoding table parsed out of SPRUFE8B §3.12 (`tools/build_encodings.py`);
`c6000_memory.sinc` and `c6000_nonalign.sinc` come from `tools/gen_memory.py` and
`tools/gen_nonalign.py`. They are committed so the extension builds without the manual;
edit their generators rather than the generated files.

For specialized workflows, see [parallel-peer recovery](recover-parallel-peers.md),
[closed direct calls](closed-call-traces.md),
[caller continuations](caller-continuation-traces.md) and
[strict caller/store tails](caller-tail-traces.md).

## Lossless full32 encoding identity

SPRUFE8B section 3.12's scalar `MV` opcode maps cover distinct ADD-zero and OR-zero
encodings. The full32 decoder displays the actual primitive and an explicit zero
operand; cross-path variants of these constructors include X in the unit suffix. This is
a display change: their existing move p-code is retained. The separate 40-bit
register-pair move keeps its MV spelling, and an equal-source SUB is not collapsed into
an assembler-chosen ZERO alias.

TI-compatible text alone still cannot select every address form. In particular, small
B14/B15 offsets may use short5 or long15 forms with identical spelling. The public
`C6000EncodingInfo.describe(Instruction)` utility returns that form, encoded element
offset and scale, short-memory addressing mode, base/offset registers, predicate and p
fields, known scalar-move cross paths, and numeric packet layout/expansion/p bits.
C6000ExportEncodingInfo.java
<output.jsonl> [start end]` exports these alongside ordinary listing text.
It does not invent a TI suffix or emit raw opcode directives.

The packet description distinguishes unavailable header bytes from a known ordinary
packet. A full32 BNOP's displacement scale is two bytes in a header-based packet and
four in an ordinary packet; B, BDEC and BPOS remain four-byte scaled. An unknown BNOP
context has a null scale. These rules are from SPRUFE8B 3.10.2 and the section 3.12
opcode/execution descriptions; address-form fields follow 3.9.3 and the ADDAW/scalar
load/store opcode maps. Compact-specific form details are intentionally left to their
compact decoder.

`C6000EncodingInfo.registerCopySource(Instruction)` identifies conservative,
unconditional MV or integer ADD/OR-zero copies with zero in either operand position.
Constant-call recovery uses it so `ADD.Dx src,0,dst` retains the same known register
value as its former MV spelling. Unknown cross-path metadata is null; the API does not
assume every bit 12 is a cross selector.

### Language prototype migration

Big-endian languages are version 2.0 (issue #31). `data/languages/old/` describes the
version 1 `default` and `analysis` languages, and `C6000BeDefaultLanguageTranslator` /
`C6000BeAnalysisLanguageTranslator` carry each context field over by name. After
Ghidra's re-disassembly they prime `c_h16` and re-disassemble again, which keeps
references, overrides and comments. Re-run auto-analysis afterwards so delay windows and
calls are recovered from the corrected order. The big-endian C67x variants were never
released at version 1.

All eight languages are version 3.1: `contextreg` grew from 128 to 256 bits. That takes a step of the
minor version only. For one Ghidra needs no old language and no translator: it keeps the stored context,
which it fits to a wider register at the end where the fields start, and decodes every instruction
again from it (`ProgramDB.setLanguage`, `RegisterValue.adjustBytes`). No field moved, so all keep their
values. The step is needed: Ghidra also keeps the context of each instruction's prototype, as a plain
number that is read into the wrong bits of a wider register, so a program opened without it shows its
compact code as other instructions.

Decoding again keeps no flow the analyzers set by hand: a jump with a return in its delay slots goes to
its listed target again, and its C can show paths the hardware does not take. Run auto-analysis again
after opening such a program.

Version 3.0: `contextreg` grew from 64 to 128 bits for latched
branches. `data/languages/old/` describes each version 2 language. Little-endian ones
have a `.trans` file, and Ghidra's default translator carries each field over by name.
Big-endian ones have a Java translator (`C6000Be*V2LanguageTranslator`) that also primes
`c_h16` again after Ghidra's re-decode, as the version 1 to 2 step does; with only a
`.trans` file a version 1 big-endian program came out with its compact code undecoded. The notes below on re-analysis and reviewed schedules apply to
this step too.

Little-endian languages became version 2.0 in v1.3.0: `contextreg` grew from 32 to 64 bits. The
old field positions are unchanged, but SLEIGH numbers context bits from the most
significant end, so every stored value moves. `data/languages/old/` describes all four
version 1 little-endian languages (1.0 to 1.2 differ only by added fields), and Ghidra's
default translator carries each field over by name; no Java translator is needed. A
reviewed exact schedule or parallel-peer plan hashes the context register's value, so
review an upgraded program's schedules again: until then an active schedule fails
loudly ("Exact C6000 schedule failed") instead of lifting.

Ghidra's upgrade re-disassembly can lose the instruction just after a native delay window
whose last slot is compact, or fail that window's branch with a Bad Instruction bookmark.
On the stock image this happened at three windows in about 30,000 instructions. The cause
is in Ghidra ([#10242](https://github.com/NationalSecurityAgency/ghidra/issues/10242)):
`SleighInstructionPrototype.getFallThroughOffset` and `getDelaySlotDepth` re-parse each
delay slot with the branch's own context, not the slot's, so a window that mixes 32-bit
and compact instructions is measured at the wrong length. `CodeManager.addInstructions`
uses that length for the range it reports as disassembled and for its conflict check.
Any whole-program re-disassembly does this, upgrade or not. Run auto-analysis again after
it: `C6000 Delay Slots` decodes an instruction such a window left out. A fetch packet header
left out can stay missing. Re-import when the listing must match a fresh analysis exactly.

The same miscount gives a conditional jump with a window a wrong default fall-through,
and Ghidra's `FollowFlow` counts a window's slots with `getDelaySlotDepth` when it computes
function bodies. Delay-window recovery therefore sets every windowed conditional jump's
fall-through to the next execute packet after its native window, the packet primer's
parallel-peer windows included, and keeps the whole window in the function's body.

The 1.2 language minor version forces Ghidra's native re-disassembly upgrade. This is
necessary when a corrected compact operand partition distinguishes bits that an older
shared persisted prototype ignored. Updating the extension alone can leave old programs
with stale operand text and p-code. Preserve a packed backup and annotation inventory
before upgrade. Native migration can remove existing Bad Instruction error bookmarks;
retain/restore those from the backup if preserving every annotation is required. Audit
actual processor context and instruction extents as well as symbols, functions and
references.
