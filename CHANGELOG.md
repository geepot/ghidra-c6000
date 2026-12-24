# Changelog

## Unreleased

### Changed

* Gradle's `buildExtension` compiles the SLEIGH languages itself, and new tasks `installExtension`,
  `uninstallExtension` and `runInGhidra` use Ghidra's per-user extensions directory. By antoniovazquezblanco.

* A load or multiply that shares its execute packet with a sooner write of its register, as in
  `[A1] LDW *A8,A4 || MVK 7,A4`, lands last if it runs, as on the hardware (SPRUFE8B 3.4, 3.6). Listed first, its
  result was lost with no warning. `C6000 Packet Staging` holds it past the other write; a predicated register pair
  now also records whether it ran. Issue #243, reported with its test cases by keithdawson. New fixture
  `parallel-inputs`.

* `C6000 Prototypes` no longer takes a register to survive a call that may change it. What a callee writes left out the
  functions it jumps on to, and for functions that call each other it depended on which was asked about first. Now it is
  what every function reachable by calls and tail jumps writes; a jump to unknown code may write anything. The fixture
  `prototypes` has both cases.

* `C6000 Nested Branch Lifting` checks at the end of analysis that nothing still warned about would be latched now. The
  lifter plans a function's branches only while its code is being analyzed, and passes a branch that native lifting runs
  right. A refusal can rest on code that changes later, and such a branch can stop being right once another nest of the
  function is latched; neither brought the function back, so the nest kept its `C6000 Nested Delay Windows` warning.
  A one-time step behind every analyzer plans the warned branches again and sends a function whose plan now holds back
  to the lifter, once per branch. New fixture `latch-after-nest`. See `docs/internals.md`.

* A faster import, with the same results: on a large firmware image imported with entries the analysis takes about a
  third less time, and the listing, references, functions, symbols, data, bookmarks and C are byte for byte the same.
  The flow and read caches take a new map instead of clearing one, and a prototype's name, base name and result delay
  are kept per prototype. A change that names no memory address (a symbol in register or stack storage, a data type,
  a source archive or a bookmark type added) no longer makes the next delay-window pass a full one. A pass walks the
  listing once for four of its five scans. The nested lifter looks up the containing function only for references
  from outside the function. Context fields come from one read of an instruction's context. The walker keeps each
  path's timing for the predicate proofs, and `stable` visits only the instructions that write the register.

* New analyzer `C6000 Predicate Drops`, on by default. Where a predicated instruction does not run, its register keeps
  the old value, and the decompiler merges the two, though often nothing reads the old one: it is written again first. The
  analyzer searches every path on which the instruction does not run, and where none reads the old value, the
  instruction runs either way in the C (context field `c_drop`). Only for instructions that write general registers and
  nothing else. The guards of an `SPLOOPW` loop's body that test the loop's own condition go where they always hold: a
  loaded value was merged with one from before the function. `C6000 Predicate Drops After Prototypes` does it once more when
  the callees' prototypes say what a call reads. New fixtures `predicate-drop`, `-latched`, `-late`, `-amr`,
  `-window`, `-compact`, `-self`, `-mate` and `-sploop`. See `docs/internals.md`.

* `C6000 Prototypes` follows the paths the hardware takes to see what a caller does with a call's result. It read on
  from the call in address order, so a read of `A5` or `A4` on a path that cannot be taken made a callee return 8 bytes,
  or a value nothing uses. The search now splits on the predicate registers, runs delay slots before their branch,
  lands latched branches where the lifting puts them, counts the cycles each packet takes until a load or multiply
  lands, and steps over software-pipelined loops by their first iteration. What it cannot follow gives no answer. A
  conditional call by branch that sets no link of its own is judged where `B3` already points. New fixtures
  `result-use-may`, `result-use-compact`, `call-packet-args`, `walk-clock`; `wrapper-return` has more cases.

* New analyzer `C6000 Branch Pairs`, on by default. An if/else call of two branches on one predicate register, a
  cycle or two apart, is lifted with a latch for each. The landings test the two latches, and the decompiler did not
  see that one is the other's opposite: it kept a path through the first callee and then the second, or showed the pair
  as a loop. A later branch now records the earlier one's latch, or its negation, where the register has not changed
  in between. New fixture `latched-pair`. See `docs/internals.md`.

* `C6000 Branch Pairs` counts exactly whether a write of the predicate register is still in flight. A load with a `NOP 4`
  behind it is done, the most common way a loaded value is tested; such pairs were left alone. A double-precision product
  takes nine delay slots, not five. New fixture `latched-pair-late`.

* Several loads in flight into one register each keep their value until they land (`SPRUFE8B` 3.4). `C6000 Packet
  Staging` held one waiting result per register, so in `LDW *A4[0],A3`, `LDW *A4[1],A3`, `LDW *A4[2],A3` a later
  load was shown over an earlier one that had not been read yet. Such a run is now held whole, each result until it
  lands. Only where control neither comes in nor leaves meanwhile; elsewhere the `C6000 Same-Packet Hazard`
  warning stays. New fixture `late-queue`.

* `C6000 Packet Staging` holds late results that a floating-point instruction writes or reads, and those of register
  pairs, to where they land. Nothing was held or warned for them: `MPYSP`, `MPYSP`, `MPYSP` into one register gave its
  last value to every reader, and a loop over `LDDW`s used one pair for all. Each word counts apart: a double-precision
  result writes its low word a cycle before its high one, and a double-precision reader reads them in different cycles
  (`SPRUFE8B` Table 3-8, 4.2.7-4.2.16). Where a result cannot be shown to be held right, its reader has the warning now.
  The four-cycle multiplies (`MVD`, `MPYLI`, `MPY32`, `DOTP2` and the others of `SPRUFE8B` Table 4-9) count too, and
  `SSHVL` and `SSHVR` have one delay slot, not three. New fixture `late-words`.

* `C6000 Packet Staging` holds a late result past a label where every way in brings one for the same register,
  landing in the same cycle: a loop that loads its next element in its branch's delay slots and still uses the
  one before it. It read the next one, and had the `C6000 Same-Packet Hazard` warning. A branch in whose delay slots
  the result is written in address order no longer counts as a way out where other branches always land first, as
  in a one-cycle loop entered with a branch in each cycle before it. New fixture `late-carried`.

* `C6000 Packet Staging` puts a result it held into the register only where the instruction that made it ran, if another
  member of the packet writes that register too. In `[A0] CMPGT 0,B4,A0 || [!A0] MVK 1,A0` exactly one of the two
  writes `A0`. The compare's result was held until the `MVK` had read `A0`, and then written back over the 1 also
  where the compare had not run, so `a == 0 || b < 0` came out as `a != 0 && b < 0`. New fixture `staged-pair-commit`.

* New analyzer `C6000 Predicate Regions`, on by default. Compiled code puts unrelated work between instructions on one
  predicate, most of all in the delay slots of a conditional call: `[A0] B f`, `[A0] MVK 5,B4`, `MVK 3,A5`,
  `[A0] MVK 7,A4`. The decompiler joins two tests of a predicate only where nothing runs between them, so an argument
  reached the call merged with what its register held before, and the function got a parameter it does not have. The
  analyzer moves such an instruction in front of the region where nothing in between depends on it. New
  fixture `predicate-region`. See `docs/internals.md`.

* New analyzer `C6000 Implied Guards`, on by default. Where an instruction's predicate register was set under another
  predicate (`[A0] MVK 0,A1 || [!A0] CMPLT 0,A11,A1`, then `[A1] STW A11,...`), the predicate implies a test of
  that other register, which the decompiler did not see. It joined the two writes before the store and showed the
  store with the value of the path that never stores, an `unaff_` or `in_` register. The analyzer proves the
  implication and gives the instruction that test in front of its own, so the decompiler places it where it runs. New
  fixtures `implied-guard`, `implied-guard-loop`. See `docs/internals.md`.

* A masked write on a software loop's first pass that only a masked instruction reads no longer shows in the
  passes behind it. The hardware runs iterations over each other, so such a write lands after the second one has
  read the register and is written over before anything else reads it; in listed order it reached every later
  pass. It now runs together with its reader, and the register keeps its value. New fixtures `sploop-save`,
  `sploop-save-mate`.

* A software-pipelined loop in a branch's delay slots, or right behind another loop, is lifted as a loop too. A
  branch whose delay slots run into a loop also keeps what they do: its window ended at the `SPLOOP`, and an
  instruction in the slots was missing where the branch is taken. The window goes on through the loop's first pass as
  listed, up to where the second iteration starts; the landing idles the loop buffer (`SPRUFE8B` 7.14, Example 7-16). A
  predicated call that returns elsewhere than behind its delay slots gets no such window. New fixtures `sploop-land`,
  `sploop-b2b`, `sploop-call`.

* `C6000 Software Loops` lifts a software-pipelined loop (`SPLOOP`, `SPLOOPD`, `SPLOOPW`) as a loop. Its body ran
  once in the C: a count the loop keeps came out as a constant, and code that depends on it was removed as
  unreachable. The `SPKERNEL` packet now goes back to the body: `ILC` times for `SPLOOP`, `ILC` plus the forced
  passes for `SPLOOPD`, while its condition register holds for `SPLOOPW` (`SPRUFE8B` 7.4.3, 7.9, 7.10). `SPMASK`ed
  instructions run on the first pass only, moved in front of the loop where that makes no difference. A nested or
  reloading loop and one with a branch in its body keep the single pass, and the bookmark at the `SPLOOP` says why.
  New fixtures `sploop-ilc`, `sploop-count`, `sploop-wcond`, `sploop-mate`. See
  `docs/internals.md` and `docs/limitations.md`.

* `contextreg` is 256 bits in all eight languages. The 128-bit register had no free field left that
  big-endian Ghidra accepts, and the analyzers need more room for what they record per instruction. No
  field moved. See `docs/internals.md`.

* All eight languages are version 3.1, for the wider context register. A program saved with 3.0 is decoded
  again when it is opened, and keeps every context field; one saved with an earlier version is upgraded
  as before. Once saved, it no longer opens in an older build, so keep a packed copy. Review exact
  schedules again after the upgrade, because a review hashes the context register. New fixture
  `upgrade-v3`.

* `C6000 Delay Slots` decodes the instruction behind the window of a 16-bit branch whose delay slot is a 32-bit
  instruction. Ghidra measures the slots with the branch's context (Ghidra #10242), counts that one as two and takes the
  first instruction behind the window along, without decoding it. The path on which the branch does not go ran into
  the gap, and one instruction was missing in the C. New fixture `compact-window-follow`.

* `C6000 Nested Branch Lifting` follows more ways into a nest. An earlier branch still in flight whose going shows that the
  jump does not go cannot land before it, and a call just before the nest that did not go no longer hides what the nest's
  first packet writes. Nests behind such a jump were refused. New fixture `latch-known-way`.

* `C6000 Nested Branch Lifting` takes nothing as known from the code in front of a nest that only jumps come to. That code
  always leaves, so it is no way in. What it leaves in a predicate decided which branches of the nest can go, and a call
  that lands in another branch's code had no landing there. New fixture `latch-front-code`.

* `C6000 Nested Branch Lifting` no longer lands in code behind the nest that turns out to be another function. Where that
  function was not declared yet when the nest was lifted, its first instructions carried landings of the nest: its return
  was none in the listing, it flowed into the other function, and its C got a warning for each block there. A plan that ends before such code is taken instead, where it holds
  as well. New fixture `latch-next-nest-late`.

* A latched jump that always goes and lands right before another function has no fall-through, in every plan. It had one
  where the nest stands behind a `CALLP`, or where two jumps land there on ways of their own, and the C ran on into the
  other function. Two opposite writes of a predicate that land together, twice, are no longer taken for one value: the run
  on which a jump does not go was missed. New fixture `latch-before-entry`.

* `C6000 Nested Branch Lifting` no longer takes two kinds of branch for calls: a return through `B3` with another branch's
  link written behind it, and a jump to code that gives `B3` a value of its own before it can return, such as a
  function's own tail that was declared a function. New fixture `latch-not-a-call`.

* `C6000 Nested Branch Lifting` knows more on the way into a nest: what the code behind the last returned call writes, and
  that a predicated jump before the nest did not go, since control would be elsewhere. New fixture `latch-way-facts`.

* `C6000 Nested Branch Lifting` plans a nest with the ways control really comes in by where the plan does not hold
  otherwise. Every label in a nest was also run as if the code before it fell in with nothing in flight. Behind a jump
  that always goes, or where a branch is always in flight, no such way exists, and on it a call could land without its
  link: the nest was refused. The point a call of the nest itself comes back to is no way in either. Every real way must
  still be followed and hold. New fixture `latch-real-ways`.

* `C6000 Nested Branch Lifting` lifts a nest whose jump goes into another one with a branch still in flight, also where that
  one is latched already. It was refused, and native lifting drops the branch in flight: a wait that jumps back to its
  test with the next jump in its last delay slot ran once in the C, and calls behind such a jump were missing or shown as
  a jump. The two liftings are checked together and use different latches; the other nest must go on holding. New fixture
  `latch-next-nest`.

* A predicate stays known past a call that is known not to go. New fixture `latch-untaken-call`.

* The 16-bit `BNOP` with a fixed count of five (`SPRUFE8B` F.4) has a delay window again: its count is no operand, and nests
  near it were not lifted. New fixture `compact-bnop-five`.

* `C6000 Nested Branch Lifting` drops the landing a jump has in address order where no way in makes it and it comes before
  the landing the hardware makes. It ended the nest too early on every plan, so the nest was not lifted. Only where the
  plan without it is shown to run right on every way in. New fixture `latch-late-landing`.

* `C6000 Nested Branch Lifting` takes whether a branch goes from the instructions that ran before it. It was chosen along
  the addresses only, where an instruction a jump passes over may write the predicate again: a call that always finds
  its link was then taken to land without one, and the nest was not lifted. A call that has not landed yet no longer
  hides what is known there. New fixture `jumped-over-write`.

* No split link warning for a branch whose own delay slots always write `B3`: what the register held before is not used
  then (`SPRUFE8B` 3.4, 4.2.6). New fixture `split-link-own`.

* The look-back follows a branch latched in another's delay slots back from its target. It took the data reference such a
  branch can have to its own target for an unknown way in, and counted a fetch packet's header between the branch and
  its landing as a cycle; either way it lost the registers set before the branch, and a switch that needs them. New
  fixture `latch-look-back`.

* `C6000 Nested Branch Lifting` keeps the reference of a landing on a branch it latches. Latching took every flow reference
  off the instruction, that of an earlier branch landing there too, so an analysis that finds ways in by references
  missed one. The references of a register branch move to its landing as what it lands there: a call's are calls.
  `named-landing-reach` checks it; new case `landbr` in `nested-window`.

* `C6000 Nested Branch Lifting` follows values through a nest. Whether a branch can go was known only from an earlier test
  of the same register, a copy of it, or a constant. It now also follows predicated writes whose predicate is known, and
  a result that is zero whatever its other inputs hold, such as `AND A4,A10,A0` with `A10` zero. What a taken branch cuts
  out is no longer read as if it ran: the code behind its landing, before its target. Nests that were refused for an
  outcome that cannot happen are lifted. New fixture `chained-calls`, new cases `cmpone` and `bnopnot` in
  `nested-window`.

* `C6000 Nested Branch Lifting` and `C6000 Nested Delay Windows` take a nest for right only where it is right on every way
  into it. A nest that ran as the hardware does behind the code in front of it was taken for right, also where a jump comes
  in with another value of a predicate; it was neither lifted for that nor warned. And a jump that another branch may
  overtake lands in that branch's code: what its own delay slots leave is not all that can arrive with it. Such a way in
  now counts as one of which nothing is known. New fixture `latch-overtaken-jump`.

* `C6000 Nested Branch Lifting` looks at every way into a stretch, not only at the code physically before it. Where
  that code leaves a predicate zero, a branch on it was taken to go always, though a jump from elsewhere may bring the
  other value. A landing is now sure only where it is on every way in, and a plan that does not hold on one of them is
  made again with all of them. A way in through a jump also has the branches that jump leaves in flight, in its delay
  slots, and nothing is taken to fall into a label behind a jump that always goes. A latched call's landing that no way
  in sets is left out: a call behind a jump on the same register goes only where the jump goes too, and lands there, but
  the C had it once more behind the packet next in address order, often as a loop. A call that returns to different
  places by where it lands keeps each. New fixtures `latch-way-in` and `latch-gone-call`.

* `C6000 Nested Branch Lifting` keeps the code a predicated call returns to in two cases where it was in no function
  and missing from the C. A call among nested branches is told from a jump by its target's code, which must save `B3`
  and take it back: the 16-bit push and pop (`STW .D2 B3,*B15--[2]`, `LDW .D2 *++B15[2],B3`) now count as that, as the
  32-bit ones did. And a nest first lifted with the branch as a jump is lifted again as a call once its target is a
  function: the first lifting's own landings were kept or counted as another stretch's, or its tail-call override
  stayed, and the function ended at the call. New fixtures `call-return-push`, `call-return-relift` and
  `call-return-relift-shared`.

* `C6000 Nested Branch Lifting` takes a landing for one that is always made only where every path makes it. Two were
  missed. After a call, a register held the callee's result, but the value written before the call was used, also for a
  latched call and at the point it returns to (`SPRAB89B` 3.1.1, 3.2). And a path that leaves the stretch with nothing
  in flight can fall onto a landing later. A jump there was shown as one that always goes, and the code behind it, calls
  included, was in no function. New fixture `latch-sure-reach`.

* `C6000 Nested Branch Lifting` lifts a chain of nests. Code like `if (a) f(); if (b) g();` compiles to windows that each
  issue the next one's branch while one of their own is in flight, so no stretch up to the end of the first windows
  closes, and all of them were refused and warned. The stretch now grows over the window that blocked it and is planned
  again, up to eight times. New cases `winrun`, `threeway`, `callzero` and `valret` in `nested-window`, whose test now
  reports every failing case, not the first.

* New analyzer `C6000 Switch Analysis`, in place of Ghidra's `Decompiler Switch Analysis`, which the processor
  specification now leaves off by default for these languages. Ghidra's decompiles on several threads, and each puts
  its switches into the program as soon as it is done, so what was decoded could differ from run to run, up to a
  stretch of code that was missing without a word. The new one does the same work, but puts the results in one after
  the other, in address order, once all are there. A decompile that runs out of time is tried again alone, and
  reported if that fails too. Ghidra logs `Analyzer 'Decompiler Switch Analysis' ... disabled by PSPEC file override`;
  that is expected. A script that turned `Decompiler Switch Analysis` off has to turn this one off now. New fixture
  `switch-order`.

* `C6000 Prototypes` takes the functions that call each other in address order. Their order depended on object hashes,
  so it could differ between runs. A decompile that runs out of time there or in `C6000 Entered Delay Windows` is
  reported.

* `C6000 Delay Slots` decodes a branch that was left out of the listing though its delay slot is there. Ghidra adds the
  slots first and can stop before the branch; whether it does depends on the order code is reached in, which can differ
  from one import to the next. The branch and all code only it leads to were then missing, without a warning. Only where
  control goes to the branch's address. A failed attempt to decode a stretch again also puts back the delay slots past
  its end, which clearing the last branch takes along, and what cannot be put back is logged. New fixture
  `slot-without-branch`.

* New analyzer `C6000 Prototypes`, on by default, behind every other one. It sets the prototype of each
  function whose signature nobody has set, from evidence on both sides of its calls: which argument
  registers the function's own code uses and its callers set, and whether callers read `A4` or `A5` after
  the call (`SPRAB89B` 3.3, 3.4). A 64-bit argument or result then shows as one, not as `in_A5` or
  `extraout_A5` beside half of it, and a call shows its arguments. Reads and writes are taken per execute
  packet, whose instructions all read before any result lands, and the delay slots of jumps, returns and
  calls count. A function that jumps on through a register gets no signature, and one that has a
  signature keeps it. New fixtures `prototypes`, `wrapper-return`. See `docs/internals.md` and
  `docs/limitations.md`.

* A call through a stub in the caller's own code, which goes on to another function through a register, is a call
  where the link is written for it: the function comes back by the calling convention, also where its own end is not
  followed. It could be latched as a jump, and the code behind it was lost. New fixture `stub-call-link`.

* `C6000 Returns` takes a branch through a copy of `B3` in a register a call may change as a return
  where nothing its callees can run writes that register. Before, every path of a callee had to be
  followed to its return, which failed for far-call trampolines and for hand-written helpers with
  several branches in flight, and the branch was shown as a switch that could not be recovered. A
  copy made in the delay slots of the function's first branch counts too, and so do the callees of
  latched calls, which were not checked. New fixture `link-copy-return`.

* `C6000 Code Pointers` no longer leaves a callback alone because code that no function owns reads or
  writes its address: constant tracking that runs on past a function's end gives such code references that
  are not its own. New fixture `code-pointer-stray`.

* `C6000 Code Pointers` joins the halves of a callback's address in two cases it missed. Where a fetch
  packet's header lies between the call that takes it and the `MVKH` beside it, the header no longer ends
  the execute packet. And a branch no longer counts as a write of the register: the results Ghidra lists
  for one are its delay slots', whose own rows are read. New fixtures `code-pointer-header`,
  `code-pointer-slots`.

* `C6000 Code Pointers` also finds an interrupt service table that `ISTP` is pointed at by an
  address the code builds (`MVK`/`MVKH`) or loads from an initialized word, as start-up code
  that keeps the table's address in a variable does. The table is at that address's 1K-byte
  boundary (ISTB). A table can be copied to its address at run time (`SPRUFE8B` 5.1.2.2,
  Example 5-1), so it is followed only where every path into the `MVC` gives the same address
  and the table's 512 bytes are loaded, executable, and not yet code, data or a function. A
  table's vectors, also those found from `PCE1`, are decoded within the table: a service fetch
  packet is exactly 8 words (5.1.2.1), and the last one's delay slots no longer run on into
  what follows (a bad-instruction error there kept Ghidra from typing the pointers behind it).
  New fixture `interrupt-table-word`.

* `C6000 Code Pointers` finds the routine of a switch that nothing calls, jumps to or names, as dead code
  a linker keeps. The words of its table made each case a function of its own and left the routine
  undecoded. Where the undecoded bytes just before a case hold the TI compiler's dispatch (`MVK`/`MVKH` of
  the table's address, `LDW` through it, a branch to the word read), the routine is decoded from its entry
  and made a function, and `C6000 Jump Tables` gives it its cases. New fixture `switch-head`.

* The compiler specification lists the control registers whose state outlives a function as global: `CSR`,
  `IER`, `IFR`, `ISTP`, `IRP`, `NRP`, `TSR`, `ITSR`, `NTSR`, `ECR`, `EFR`, `IERR`, `TSCL` and `TSCH`
  (`SPRUFE8B` 2.8, 2.9). A write nothing read before the return, as `DINT`, `RINT` or `MVC` to `CSR`,
  `IER` or `ICR` makes, was dead to the decompiler, so functions that enable or disable interrupts came
  out empty. `AMR`, `FADCR` and `FMCR` stay as they were: the EABI fixes them at call boundaries.
  New fixture `control-writes`.

* `C6000 Data Page` runs on new instructions and decides again whenever they write B14, taking
  back a value it gave before. It ran once, on the bytes, before code reached later (start-up
  code found through a pointer in data) was disassembled, and then saw no load of B14 at all:
  every function kept `unaff_B14`. New fixture `data-page-late`.

* `C6000 Jump Tables` finds a guard's limit in a register that was set before the tree of compares the
  guard is in, past what a look-back decodes, where it is the same on every way to the guard. New
  fixture `switch-far-limit`.

* `C6000 Jump Tables` finds three more shapes of switch, where instructions that do not run on the way to
  the dispatch also write the index or the guard's flag: one predicated on a copy of an exit branch's
  flag made beside that branch or behind it, not only before it; and one on the flag of a branch not
  taken, where the jump the path comes in by tests that register too. Their cases had become functions
  of their own. A compare that may not have run no longer bounds a table, unless it runs on its own
  flag being zero. New fixture `switch-path-flags`.

* `C6000 Jump Tables` reads a latched dispatch that lands on its own row, and removes flows to
  addresses outside the program from a dispatch whose table it has. Ghidra's switch analysis may set
  such flows from an intermediate listing; they stayed, and the function lost its cases. New fixture
  `latched-switch-flows`.

* `C6000 Jump Tables` also bounds a table by a signed range: the TI compiler tests a switch's
  cases inside a tree of signed compares (`CMPGT idx,hi` whose flag branches away, `CMPGT lo,idx`
  whose flag keeps the jump into the dispatch from going), not with one unsigned compare. A lower
  and an upper compare of the index both keep the dispatch from issuing; the tightest of each
  bounds the table, so the words behind it are not read as cases. A predicated compare counts
  only where an earlier branch on the other sense of its flag was not taken. A compare's limit
  is read as its execute packet reads it, before any member's result lands (`SPRUFE8B` 3.4), for
  the unsigned guard too: a limit register written beside the compare still holds the old value.
  The decompiler had given up ("Too many branches") and left the cases' code outside every
  function, or split cases off as functions of their own. New fixtures `signed-range-switch`,
  `signed-range-switch-protected`.

* A predicated load in a protected fetch packet (header `PROT` bit) counts five cycles, like any other
  load there, in every analysis. It was left untimed, as if its four NOP cycles might depend on the
  predicate; but `SPRUFE8B` 3.10.2.2 adds them after each load, and the TI assembler folds the
  `NOP 4` after a predicated load into that bit. `C6000 Packet Staging` held such a load's result
  back past the packets that read it, and a branch with one in its delay slots had no complete
  window, so the nested branches behind it were not lifted: a switch could be dispatched on the
  value from before its own load. New fixtures `protected-load-branch`, `protected-load-window`.

* `C6000 Device Memory Map` gives Ghidra's operand reference analysis the references to words whose value
  lies in a block it has just made once more. That analysis types such a word as a pointer only where the
  address is memory when it looks, and it looks once: an initialized variable that holds a peripheral's
  base, referred to by an auto-init record made before the map, stayed an untyped word. Only words outside
  executable memory, referred to from data, are given again: an undecoded word in code may be a routine a
  callback's address names. New fixture `device-map-variable`.

* `C6000 Device Memory Map`, in Auto, applies a device's map on the family's own evidence (the
  SYSCFG unlock, or addresses in three peripheral blocks with a system block among them) whether
  or not the code also builds the addresses of two megamodule parts. A C6747 firmware that
  reaches the megamodule through its cache registers alone got no map at all.

* `C6000 Unowned Code` keeps a function a person named, and its body. A `USER_DEFINED` name no
  longer keeps a function at a switch's case only where the name is Ghidra's own case label
  (`case_N`, which `JumpTable.writeOverride` writes with that source): any other name stays, since
  a hand-reviewed program holds functions that only a branch through a register goes to. And a
  function with a `USER_DEFINED` name keeps what its body holds, as one with an `IMPORTED` name
  does, and gains what it runs from its entry. Re-analysing a reviewed program of 889 functions
  loses none this way; without it one was folded into its caller and 62 bodies lost code.

* The calling conventions give `FADCR` and `FMCR` the value zero where a function is entered and
  list them as unchanged by a call: the EABI's floating-point behaviour is round to nearest,
  with no dynamic rounding modes and no floating-point exceptions (SPRAB89B 8.1). Before, the
  bit-exact models read the rounding mode from an unknown `in_FADCR` or `in_FMCR`, and every
  floating-point function's C carried the other three modes. A program that sets another
  rounding mode is outside the ABI; its C now shows round to nearest (see `docs/limitations.md`).

* `CLR`, `LMBD` and the bit-exact single- and double-precision compares (`CMPEQSP`, `CMPGTSP`,
  `CMPLTSP` and the `DP` forms) have no p-code branches, as `SET` and the plain compares already
  had none. A branch on a constant of the opcode left the decompiler an unreachable block to
  report at every use. Semantics are unchanged. The bit-exact conversions to integer (`SPINT`,
  `SPTRUNC`, `DPINT`, `DPTRUNC`) have none either: every case's result is computed and the one
  that applies is selected.

* `C6000 Data Page` still gives B14 its value where a function borrows B14 as a spare register:
  one that stores B14 to memory, writes it, loads it back and calls nothing returns the page,
  and no function is entered meanwhile (SPRAB89 3.2). Hand-written routines do this, and one
  of them left every function of an image with `unaff_B14`. And where the loads of B14 give
  several values, each block of memory is taken by itself (several images in one program, each
  with its own page), if code enters it from outside only at a function that loads B14. One
  value still means one page for the whole program. On one firmware image the functions that
  show an unaffected register went from 254 of 779 to 81.

* `tools/verify.py` fails a case whose headless log says the analysis timed out, and passes
  `-analysisTimeoutPerFile 120` for `switch-case-past-end`, so an analysis that does not end
  fails in about two minutes.
* In the analysis languages (`analysis`, `c67x-analysis`), floating-point instructions compute
  their status bits (FADCR, FAUCR, FMCR) in plain p-code, from the bit-exact models, instead of
  through the userop `c6000_fp_status`. The decompiler never removes a userop call, so every
  float instruction left one in the C, with an input variable for the status register, even
  where nothing reads it. The bits now drop out of the C wherever nothing reads the register.

* The analysis floating-point model's add, subtract, conversion and compare macros, the integer
  compares (32- and 40-bit) and `SET` compute their results without p-code branches, with the
  same semantics (SPRUFE8B 3.12). Their selector parameters are constants and their conditions
  plain comparisons, so the decompiler removed a dead arm at each and warned "Removing
  unreachable block" at the instruction itself. The exact model is unchanged.
* The calling conventions follow the C6000 ABI for stack arguments and the loop counters.
  Arguments after the tenth are on the stack from SP+4 (SPRAB89B 3.3; SPRU187U 7.4.1), so a
  function that reads one gets it as a parameter instead of `in_stack_00000004`. The stack
  entry is in `__c6000` only: in `__c6000_unknown`, assumed for callees without a committed
  prototype, it took a caller's locals at SP+4 for arguments (SPRAB89B 4.4). ILC and RILC are
  callee-saved (SPRAB89B 3.2; SPRU187U Table 7-2). New fixture `abi-stack-ilc`.

* A late-result `C6000 Same-Packet Hazard` warning says why the write could not be held back:
  another write to the register, control coming in (and where), or a transfer landing between
  the two (and which).

* `tools/verify.py --jobs 2` gives each endian run its own temp directory. Each Ghidra
  launch resets its user temp directory to owner-only permissions in steps that briefly
  deny the owner too, so the run sharing it could fail to create a temp file (`IOException:
  Permission denied`) and fail a fixture at random.
* `tools/verify.py` removes its run's copy of Ghidra (`scratch/verify-*/ghidra`, about the
  size of Ghidra) after a passing run; a failed run keeps it. Every run left one behind.
  `--keep-install` keeps it after a pass too.
* The call walker remembers, until the program next changes, the answers it asks for again
  and again: an instruction's flow, the registers it writes, its parallel bit and extra
  cycles, whether an entry or a jump from elsewhere reaches it, and its pseudo-disassembly
  in undecoded words. Its predicate proof evaluates an instruction's p-code only when that
  instruction writes the predicate register. Analysis of a large image takes about 55% of
  the time it did and allocates about 40% as much. The static instruction caches are
  released when analysis ends, so they no longer keep a closed program's objects alive.
* Delay-window recovery re-proves only the branches and jumps near what changed since its
  previous pass (512 bytes either side, and the functions a change touched), and one full
  pass, queued behind every analyzer, confirms the windows before analysis ends. Analysis
  of a large image takes about two thirds of the time it did. A window that a body fix-up
  undid after the last pass is now laid again by the confirming pass, so its function's
  body keeps the call's delay slots. `-Dc6000.delayWindows.incremental=false` makes every
  pass a full one again.
* Delay-window recovery re-proves only the branches, jumps and windows whose last proof read
  something that changed since its previous pass, and one full pass, queued behind every
  analyzer, confirms the windows before analysis ends. Analysis of a large image takes
  about two thirds of the time it did. A window that a body fix-up undid after the last
  pass is now laid again by the confirming pass, so its function's body keeps the call's
  delay slots. `-Dc6000.delayWindows.incremental=false` makes every pass a full one again.

* Every exact schedule's p-code changes: an unpredicated write is no longer wrapped in its
  always-true commit guards (the predicate test, and for a load or store without an internal
  branch the raw-write test), as issue #101 did for native lifting. Until the decompiler
  removed those dead edges, the value from before the write merged into it, so a function
  declared with no parameters and an undefined return lost its return. Recorded reviews pin
  the generated p-code, so each enabled schedule is refused as stale until it is reviewed
  and enabled again.
* The p-code operation cap of exact schedules is a setting,
  `C6000PipelineCompiler.maxPcodeOps`, by default the builder's one million. Decompile
  time follows schedule size only loosely and grows fast (on one cl6x image, 54,000
  operations took 3 s, 88,000 took 335 s), so a caller with a timeout may lower it.
* The analysis languages lift `LDNW`, `LDNDW`, `STNW` and `STNDW` as one 4- or 8-byte
  access instead of one access per byte. The decompiler merged the byte loads step by
  step and could keep some of them, so a device word read through `LDNDW` was read twice
  in the C. The default and c67x languages keep the bytewise model, which wraps each byte
  in a circular buffer (SPRUFE8B 3.9.2.3).
* Loads and stores through A4-A7 and B4-B7 no longer hide switches and clutter the C with
  the AMR circular-addressing mask. `c6000_circular_mask` computed the mask with four
  conditional branches, inlined at every such access, so the decompiler's jump-table
  recovery stopped at "Too many branches" on a dispatch that loads its index and its table
  through those registers. The mask is now computed without branches, with the same value.
  The cspec states what the EABI guarantees (SPRAB89 3.2): AMR is zero at each function's
  entry and is unchanged by a call, so the mask folds away in compiled code. Circular
  addressing is still modelled exactly where code sets AMR.

* An unpredicated instruction is lifted with no predicate guard. Every ordinary instruction
  had one constructor whose semantics sat behind `if (Cond == 0) goto <skip>`, a constant
  test when there is no predicate. The decompiler works out a call's arguments before it
  folds that test away, so a register loaded just before a second call looked conditional
  and the argument was dropped (issue #101). `tools/gen_decode.py` now emits an unguarded
  constructor for `creg=0, z=0` beside the predicated one, and 14 hand-written forms are
  split the same way. The listing text is unchanged; the p-code of every unpredicated
  instruction is, so a reviewed exact schedule may need recording again. Side effects seen
  in the fixtures: constant propagation no longer offers the low half of an `MVK`/`MVKH`
  pair as a branch target when the `MVKH` is unpredicated, and the decompiler recovers an
  undeclared 64-bit result as a pair where it sees both halves written (and, for one leaf
  that rewrites `A5` after a 40-bit `SUBU`, as no result).

* The call walker reads each instruction's context once to tell whether staging or a latch
  changed it, takes its flow type once, and decides whether two instructions share an
  execute packet from the issue cycles it already has. Analysis is about a third faster on
  a large image, with the same results.
* Where jumps from elsewhere enter the call walker's look-back, it no longer follows the
  entering jumps once it holds no register value to merge, and it checks whether the label
  is an entry only once. With the change above, analysis takes about 57% of the time it
  did, with the same results.
* Delay-window recovery, which runs over the whole program, returns at once when the
  program is unchanged since a recovery that changed nothing. With the two changes above,
  analysis takes under half the time it did, with the same results.
* The analyzers read an instruction's mnemonic once per instruction prototype instead of
  printing it again on every call, check it before reading the latch fields, and find the
  switch overrides to repair by name instead of walking every symbol. With the three
  changes above, analysis takes about a third of the time it did, with the same results.
* The `analysis` and `c67x-analysis` languages give `ABSSP`, `ABSDP`, `ADDDP`, `SUBDP`,
  `MPYDP`, `MPYSPDP`, `MPYSP2DP`, `SPDP`, `DPSP`, `SPINT`, `SPTRUNC`, `DPINT`, `DPTRUNC`
  and the DP comparisons plain floating-point p-code, as they already did for the
  single-precision arithmetic. The bit-exact models with rounding modes and status
  flags made each of these a long block of integer code in the decompiled output. The
  plain forms round to nearest and report status through the same opaque
  `c6000_fp_status` userop; the `default` and `c67x` languages keep the exact models.
* Exact schedules accept the analysis languages' `c6000_fp_status` update as the
  instruction's status write (its result joins the register's event bits at writeback).
  Before, any float instruction in an analysis-language function refused the schedule as
  "opaque semantics".

* All eight languages are now version 3.0: the context register is 128 bits, which makes
  room for the latched-branch fields (bits 64-122). Programs saved with version 2, or with
  version 1, upgrade on open with every context field carried over by name. As with
  version 2.0, review the exact schedules of an upgraded program again, and note that
  Ghidra's re-disassembly during the upgrade can drop an instruction after a delay window
  that mixes 32-bit and compact instructions (Ghidra #10242).

### Added

* TI COFF files (target id 0x0099) now select the matching little- or big-endian
  `default` language on import (SPRAAO8).
* `C6000 COFF Functions` starts a function at each external code symbol of a TI COFF
  file. TI gives those symbols no function type, so Ghidra kept them as labels and
  dropped entries, including the program entry, whose calls it could not follow. The
  linker's names for the bounds of the section, `.text` and `etext`, make no function.

* `C6000 Device Memory Map`: the registers of the C674x and C64x+ megamodule (TI SPRUFK5A,
  SPRU871: interrupt controller, power-down controller, IDMA, bandwidth management, cache
  control, MAR and memory protection, 502 registers at 0180 0000h..0184 C064h) get a volatile,
  uninitialised `megamodule` block and their names. Without a block the decompiler treats them
  as memory: a read-back nothing uses is deleted, and a polled register is read once. The
  analyzer's option *Device memory map* is Auto, None or C674x/C64x+ megamodule. Auto applies
  the map only where the code builds, with MVK(L) and MVKH, register addresses from two of the
  megamodule's parts: the C64x shares these languages without a megamodule, and has cache
  control registers of the same names (SPRU610). Memory that is already there is left as it
  is. See docs/limitations.md.

  The option also offers the C6742, C6746, C6748, C6745 and C6747. A device's map comes from its
  data sheet's memory map (SPRS587F, SPRS591F, SPRS590G, SPRS377F): its peripheral register
  blocks, volatile; its memories (L2 ROM read-only, L2 RAM, L1P, L1D, on-chip RAM, SDRAM or
  DDR2), not volatile, with L2 and L1 at their second address mapped onto the same memory (in
  Auto a local address only where the code reads or writes there, and otherwise the second
  address alone: 0080 0000h is also FLT_MIN, and a global holding it would be taken for a
  pointer); and the EMIFA windows, SDRAM at CS0 and async at CS2..CS5, each by its own option
  (Auto, Memory, Device, None). In Auto a window is memory where the program's image lies in it;
  an async window is a volatile block where the code reads or writes in it (not a constant built
  in its range, as the divide-by-ten multiplier 6666 6667h in CS5) or addresses its CEnCFG, and
  SDRAM is memory where the code addresses SDCR (an address in SDRAM's range is no evidence: it
  is also a float constant from 2.0 up). Auto applies a device map on evidence of the family:
  the SYSCFG unlock (the keys built and written to SYSCFG0's KICK0R/KICK1R, SPRUH79C 10.5.5), or
  addresses in three peripheral blocks, one of them SYSCFG, a PSC or a PLL controller. An
  address counts where the code builds it with MVK(L)/MVKH or reads or writes it by a
  constant-propagation reference, as through a block's base loaded from a variable. Each
  peripheral block the code addresses rules out the devices without it there; what all remaining
  devices share is made. Blocks fill only the gaps the program leaves. The analyzer runs after
  Create Address Tables, which with these blocks in place would take code words whose values
  fall in them for pointer tables and lose the code; constant propagation runs again once blocks
  are made, for the references that need the memory to exist. References that pass adds to
  addresses outside memory and outside every device's map (small integers a register held, as
  32h) are removed. Ghidra's Data Reference analysis takes the address of code it cannot decode
  yet for a pointer where the word there reads as an address in memory, and an instruction word
  can read as one in a register block (MVK 40h,A3 is 0180 2028h); `C6000 Device Map Pointers`
  removes such a pointer in executable memory where no register is at its value, so the code
  becomes a function as without the block. A pointer to a named register stays.

  The peripheral registers are named in their blocks, with the block's name in front
  (SYSCFG0_KICK0R, UART1_LSR), from the register tables of SPRUH79C (C6742/C6746/C6748) and
  SPRUH91D (C6745/C6747): the system blocks, GPIO, timers, EDMA3 (with the PaRAM by set and
  entry, EDMA3_CC0_PARAM5_OPT, and the shadow regions), the serial ports, USB, EMAC, video, PWM
  and capture units, memory controllers and protection units. Registers that share an address
  (UART1_RBR and UART1_THR) get both names. Each block's base carries the block's own name as
  its primary label: a pointer to the base reads GPIO, not the register at offset 0. A register
  is named only where every remaining device has it at that offset by that name. Blocks that
  hold data (the McASP and McBSP data ports, the EMAC control module RAM) are not named.

* `C6000 Data Page`: B14, the data page pointer, gets the value the start-up code loads into it
  at every function but the one that loads it, so B14-relative accesses to near data read as
  the globals they address instead of offsets from `unaff_B14`. The value is taken only where
  every write of B14 in the program keeps it: the same constant load, a dispatcher's copy of DP
  from a constant address that holds the value, or a restore from the stack after a save.
  Otherwise B14 gets no value, and the analysis log says why.

* `C6000 Auto-Init Tables`: the TI EABI auto-initialisation tables of a raw image are found,
  checked and applied. `__TI_Handler_Table_Base`, `__TI_CINIT_Base` and `__TI_CINIT_Limit` are
  labelled, each handler is named for its format (`__TI_decompress_rle24`, `__TI_decompress_lzss`,
  `__TI_decompress_none`, `__TI_zero_init`) and made a function, each load image becomes a byte
  array, and the variables get their start-up values: run-length, LZSS, plain copy and zero fill.
  `C6000 Code Pointers` then reads the addresses among them. On a cl6x-compiled test image the
  seven `HOST*` functions of the run-time library's device table, which only its packed
  `.fardata` names, are found. See docs/limitations.md for what is taken and what is left.
* The interrupt service table: where code copies `PCE1` into `ISTP`, the sixteen fetch packets
  from that packet are made entry points and functions (`vector_RESET` .. `vector_INT15`), in
  `C6000 Code Pointers`.
* `C6000 Unreferenced Functions`, off by default: decodes what follows a return that has no
  delay-slot instruction, where it passes for a subroutine and nothing refers to it, and makes
  a function at the start of each run of decoded code that no function owns and nothing falls
  into or jumps to, tagged `C6000_UNREFERENCED` and bookmarked. A guess; see
  docs/limitations.md for how often it is right.
* `C6000 Auto-Init Tables` also reads the COFF form (`cinit`: size, address and bytes per
  record, a zero size last), and gives a variable in memory that is not initialised a block
  of its own, split out of the block that holds it, where it used to make the whole block
  initialised.

* `B IRP` and `B NRP` are returns in ordinary exact schedules, through the control
  register read when the branch issues. Interrupt and exception handlers were refused
  for an unresolved branch target.
* A jump into another function that is reached with a link of its own function in B3 on one
  path and something else on another is warned (`C6000 Split Link`, issue #151): the callee
  returns to that address on the first path and to the caller on the other, and the jump is
  lifted one way.

* `C6000 Unowned Code` notes each run of decoded code that belongs to no function, at its first
  instruction that is not padding. Such code is not decompiled or checked; where nothing calls
  it, jumps to it or names it, nothing says where a function starts in it, so making one is
  left to the user.

* `C6000 Code Pointers` analyzer. A function passed as a callback or stored in a pointer is
  only named by its address. Where an instruction of a function takes an address as a value
  and that address starts code that no function owns, this makes it a function. It leaves
  alone an address written to `B3` (a return link), one inside an execute packet, one that
  other code reads or writes as data, and one that a function's own code jumps or falls
  into; an address with no code yet must decode as a subroutine.

* Exact schedules accept `SSHL`, `SHR2`, `CMPEQ2` and `PACKHL2` (single-cycle) and the
  `MPY32`, `MPY32U`, `MPY32US`, `MPY32SU`, `DOTP2` and `DOTPU4` forms (result in E4, 32-
  or 64-bit). They were refused as an unimplemented phase contract. `pipeline-scalar-ops`
  checks each form's writeback cycle, source capture and E1 predicate sampling against an
  independent oracle and the instruction's own p-code.

* Latched branches (issue #73). A branch issued in another branch's delay window lands
  after it, and native lifting gives each branch one window that holds no other branch.
  Where the hardware and the listing then run different instructions, the new `C6000
  Nested Branch Lifting` analyzer latches the branches of the stretch: each records its
  predicate, and its register target, as it issues and does not transfer, and the
  instruction it lands behind carries its jump, call or return. A lifting is kept only when
  it runs what the hardware runs on every consistent outcome of the predicates, by the same
  comparison that decides the nested-window warning. It covers 32-bit and compact branches,
  up to eight in flight, including two that are both taken: the second then lands in the
  code the first went to, behind the instruction the hardware lands it behind. A branch
  that lands with a return link freshly written to `B3` is lifted as a call that returns
  there. A landing whose branch is taken on every path that reaches it is unconditional,
  so flow stops where the hardware leaves. A loop that comes round with a branch still in
  flight, a landing in a native delay slot, `CALLP`, `BDEC` and `BPOS` keep the warning,
  which now says why latching does not fix it. A branch with a user's flow override is
  left alone.
* Staged execute-packet writes. Every member of an execute packet reads its operands before
  any member writes (SPRUFE8B 3.5), but p-code runs the members in order. Where a member
  reads a register that an earlier member of its packet writes, the new `C6000 Packet
  Staging` analyzer now holds that write: the register keeps its old value and the result
  waits in a `C6000_NEW_` register until the last member that reads the old value has run.
  A branch that is the last such reader commits the result after reading its predicate and
  target. The decompiled C is then the hardware's, for example `b - a` for
  `MV B4,A4 || MV A4,A5` followed by `SUB A4,A5,A4`, which was `0`. One whole A or B
  register or one register pair per writer, and two commits per member, are staged; anything else, such as a
  control register, keeps its same-packet hazard warning. Exact schedules and the
  analyzers that model the pipeline read the instruction without staging. New context
  fields `c_staged`, `c_defer`, `c_defer_reg`, `c_cm1`, `c_cm1_reg`, `c_cm2` and `c_cm2_reg`
  use bits 24-31 and 48-61 in both byte orders.
* A `C6000 Nested Delay Windows` warning bookmark where native lifting cannot place a
  transfer, so the function's C is wrong with no other sign: a branch issued in a delay
  cycle of another branch, which lands after it, and a predicated call whose return
  address in B3 is at or before it (SPRUFE8B 3.5, 4.2.6; issues #64, #65, #66). Functions
  with an active reviewed schedule are skipped, and so is a jump continued past the
  return that preempts it (#50). A transfer is warned only where native lifting runs
  something other than the hardware: on each consistent outcome of the predicates
  involved, the analyzer compares the hardware's issue order (packets, idle cycles,
  landings, calls) with the listing's lifted order, and the warning names the first
  difference. A chain of transfers each nested in the one before, as in a
  software-pipelined loop's prolog, gets one warning naming them all.
* A `C6000 Same-Packet Hazards` warning where a packet member reads a register that an
  earlier member of its execute packet writes. Every member reads before any writes
  (SPRUFE8B 3.5), but native lifting runs them in order, so the C uses the new value. The
  reader gets a warning bookmark, and the function's header comment, which the decompiler
  shows, gets a warning line. Two updates that only OR sticky flags into CSR, FADCR,
  FAUCR or FMCR commute and are not warned, and neither are members under opposite
  predicates on a register the writer leaves alone, of which at most one runs. Functions with an active reviewed schedule
  are skipped (issue #71).

* `C6000:LE:32:dm642` and `C6000:BE:32:dm642`, language variants for the TMS320DM642. They decode like
  `default` and add the chip's peripheral memory map from SPRS200N: its 25 register windows and 9 data
  ports as volatile memory blocks, and the 642 registers of its register tables by name. Without volatile
  blocks the decompiler treats a register as RAM, so a store to `L2WBINV` followed by a poll that waits for it
  to clear decompiled to an endless loop and everything after it was dropped as unreachable.
* The *C6000 Peripheral Registers* analyzer defines every named, volatile register of the language as a
  data item of its width, so the decompiler shows `EMIFA_SDCTL = ...;` rather than `Ram01800018 = ...;`.

### Fixed

* `C6000 Packet Staging` masks an `LDW` whose base register is a copy of one that holds a constant
  that is no word address (`MVK -1,A5; MV A5,A3; LDW *A3,A4`), also in a branch's delay slots. Only
  registers the constant was written to were looked at, and the decompiler gave up on such a function
  once its load was not lost to a later write of its packet. Fixture `ldw-align-call`.

* The constant walk no longer makes data references to the low half of an MVK/MVKH address. It follows each unknown
  predicate on its own, so one of its paths can run a predicated MVK and skip the MVKH that completes it; the load then
  got a reference to the low half as well as to the address. Min absolute reference now defaults to the distance from
  the ends of the address space to the nearest memory block, so such targets, never memory, are refused. New fixture
  `min-absolute-reference`.

* `C6000 Jump Tables` recovers a switch whose index, guard or a clobber of the index is predicated
  on a copy of the flag of a branch that leaves before the dispatch can issue. Where the dispatch
  runs, that branch was not taken, so its flag was zero (or, under [!R], nonzero) when it was
  tested, and so was a register moved from that flag before the branch, with neither changed in
  between (SPRUFE8B 3.6, MV). Only the flag itself was known, so a write on the copy was taken to
  clobber the index or lower the guard, and the dispatch stayed a register jump whose cases became
  functions of their own. New fixture `copied-flag-switch`.

* `C6000 Nested Branch Lifting` moves a switch override with the register branch it describes
  when it latches that branch: the branch's references already went to where it lands, where its
  indirect jump now runs, but the override stayed at the branch, which has no indirect jump. The
  decompiler process died on such a function. Now the landing has the switch, with the table's cases.
  New fixture `latched-switch`.

* `C6000 Jump Tables` recovers a switch whose out-of-range flag is cleared on the predicate of a
  branch that leaves before the dispatch can issue, one packet or more before that branch. Where the
  dispatch runs, that branch was not taken, and since a condition register is tested at the
  beginning of E1 for every instruction (SPRUFE8B 3.6), an instruction before it on the same
  predicate, with that register unchanged between them, did not run either. Only instructions behind
  such a branch were known not to run, so the clear was taken to lower the flag, the guard did not
  bound the table, and the dispatch stayed a register jump: its cases became functions of their own
  that read the dispatcher's registers. New fixture `early-guard-switch`.

* `C6000 Unowned Code` fits every function's body to what it runs from its entry, p-code jumps
  included, whatever its name says. A function with a USER_DEFINED name kept only what its body
  reached by references, so where a branch latched behind another lands, which only the landing's
  p-code says, its code was left in no function: a switch's dispatch there, and the case behind it,
  bookmarked as code nothing jumps to. A label list names functions so, and Ghidra its own switch
  labels. A function the binary's symbol table made (IMPORTED) still keeps its body and only gains.
  New fixture `named-landing-reach`.

* `C6000 Unowned Code` no longer gives a function the code behind a latched return's landing.
  Where a return issued in another branch's delay window is latched, the instruction it lands at
  carries the return's flow in the listing, and the walk of what a function runs from its entry
  took that for a branch issued there and added the five delay cycles behind it. Code that no
  flow reaches stayed in the function instead of being noted as code in no function. New fixture
  `landing-window`.

* `C6000 Nested Branch Lifting` lands a latched branch as a call where its target, code it reads as
  the caller's own, saves B3 and comes back through it. A link to such code is kept only where a
  walk shows the code returns through B3, and that walk gave up at the branches cl6x puts in a
  jump's delay window. It now runs such a window as the hardware does. Where a jump and a call on
  one predicate are a pair, the jump lands first, the code there sets the link, and the call comes
  back where it lands; a branch on the other predicate in the pair's window is followed where the
  jump does not go. A branch that surely goes (the other predicate, not written since) ends the
  walk at its target. A return through B3 issued in the window, on the jump's predicate or on
  none, is the callee's return where B3 holds the entry link as it issues. Where a branch goes,
  the walk goes on with what issues in its window on its predicate run and what issues on the
  other one not. Two branches are shown apart from the code after the callee's last call of its
  own, where the walk gave up on any path with a call in it. Before, a cl6x callee with such a
  window, reached by a branch whose link ADDKPC set, was lifted as a jump: the C kept the return
  address as a value and lost the code behind the call. New fixture `latched-call-link`.

* `C6000 Nested Branch Lifting` no longer takes a write that reads its own guard for a constant.
  To decide a branch's predicate, the planner evaluates the last write to the register with the
  guard given two sample values, and kept what both gave: `[A0] CMPEQ 2,A0,A0` gives 0 for both,
  so a second `[!A0] B` behind the first was taken as always going. Its landing then had no test
  and no fall-through, and code that runs when neither branch goes was in neither the C nor the
  body. A write whose p-code reads the guard again, beyond the predicate's test, now gives no
  constant. New fixture `predicate-rewrite`.

* `C6000 Packet Staging` masks an `LDW` to a word address only where its base register may hold,
  as the load runs, a constant that is no word address. It follows the constants through the
  p-code the decompiler reads, from the entry: a call leaves only the registers the calling
  convention keeps, and paths join by union. Before, one such constant anywhere in a function
  masked every `LDW` through that register, so loads through a call's result or a reloaded
  pointer decompiled as `*(uint *)((int)p - ((uint)p & 3))`. Loads the walk cannot reach are
  masked as before. New fixture `ldw-align-call`.

* `C6000 Unowned Code` gives a function made at a switch's case back to the switch's function
  whatever its name, unless the binary's symbol table made it (IMPORTED). Ghidra names a switch's
  cases with USER_DEFINED labels, and a function at a case takes that name, so such a function was
  taken for one a person named and stayed. New fixture `named-case-fold`.

* `B IRP` and `B NRP` are returns. They leave an interrupt or exception handler for the code it
  interrupted (SPRUFE8B 3.12), and were lifted as computed jumps: the decompiler looked for a
  jump table behind each and reported that it found none.

* `C6000 Constant Reference Analyzer` gives the same result at every Max Threads setting. Ghidra's
  walks ran side by side and read what the others were writing: a speculative reference to an
  address outside memory is kept only where a reference already goes there, which another walk
  might just have made, and data and disassembly at a walk's targets appeared while other walks
  read the listing. The walks now run in batches whose function windows do not overlap: within a
  batch each walk sees the program as the batch began, its data and disassembly follow at the
  batch's end in address order, and a walk that left out a reference outside memory walks again
  once the batch has made one there, as it would have seen it walking after the others. New
  fixture `batch-shared-target`, which failed at the default of two threads and passed at one.

* `C6000 Shared Return Calls` takes the place of Ghidra's Shared Return Calls (turned off in the pspec):
  the same analysis, but a switch's branch through a register, with several computed targets, is no jump
  to one target. Ghidra's scan kept the first flow, made a function of a case past the next
  function and cut it out of the switch's function, and where that function could not be made the
  cut stayed. New fixtures `switch-cases-past-function` and `tail-jump-stub`.

* An instruction that a latched jump through a register and a latched call or return both land
  behind decompiles. The decompiler rejects a relative branch over a call or a return to the
  end of an instruction's p-code where an indirect jump comes earlier in it ("Bad relative
  branch"), so those landings end in an operation, as the jump's own already did. Every pair of
  landings is now decompiled by a test (`landing-pairs`).

* A function made at a switch's case is given back to the switch's function where the only
  calls of it are jumps that Ghidra's Shared Return Calls turned into tail calls because the
  function stood there. Those jumps are jumps again. Before, they counted as calls, the case
  stayed a function and the other cases were left in no function (seen on Ghidra 12.1.4).

* `C6000 Nested Branch Lifting` takes the instructions it decodes in a delay window for its own when
  it asks whether anything comes in between a branch and its landing. Native disassembly leaves a
  window with another transfer in it undecoded, and the planner decodes it itself, but each of its
  instructions counted as a way in: the landing of an unconditional loop-back with a call in its
  window was not sure, the window's last instruction fell through into the next function, and a
  return landing behind it lost its sure bit too. The lifting also decodes a latched jump's target
  where nothing has. New fixture `nest-window-sure`.

* `C6000 Unowned Code` keeps the switch tables a function stored when it gives that function back
  as a switch's case. Removing the function removed its namespace, and the tables in it, so a
  switch inside the case lost its table once the case joined the switch's function. `C6000 Jump
  Tables` does not always write the table again: a nest latched since can hide the bound from
  it. The decompiler then gave "Could not recover jumptable" and treated the switch as a call. A
  table now goes to the function that holds its branch, unless that one has its own. New fixture
  `case-function-switch`.
* `C6000 Code Pointers` makes no function at a switch's case where no function owns the switch.
  A settled return landing (`C6000 Nested Branch Lifting`) gives up the code behind it, a
  recovered switch included, and its jump table still names each case: every case became a
  function of its own, named `caseD_N`, that nothing calls. A case a switch jumps to is that
  switch's code, whoever owns the switch. New fixture `settled-switch-cases`.

* `C6000 Code Pointers` and `C6000 Unreferenced Functions` take code that is not decoded yet for
  a routine where it decodes, one instruction after another, up to a branch that is always
  taken and through its delay slots, and the same from every address its branches name.
  Before, only Ghidra's own subroutine check decided, which follows the language's raw flow: a
  delayed branch falls through there, so the check ran on out of a routine's end and refused
  most of them, a lone `BNOP B3,5` included. A function named only by a word of data, such as an
  entry of a table of handlers, was then missed. On three compiled codec libraries, 28 more of
  about 450 named functions are found with the default options.

* `C6000 Unreferenced Functions` looks past the padding behind a return: words of zero, and a
  fetch packet header, which belongs to the packet before it (SPRUFE8B 3.10.1).

* A switch is recovered where its index or its range flag is written on a predicate that is
  false wherever the dispatch issues: on the other predicate of the jump the path takes into
  the dispatch, or on the predicate of an earlier branch that lands before the dispatch can
  issue and so was not taken (SPRUFE8B 3.6, 4.2.6). And a jump into the dispatch's code is
  followed where the instruction it lands on carries a latched branch's landing. Before, the
  switch stayed a computed jump, and `C6000 Code Pointers` made a function of each case its
  table names.

* `C6000 Unowned Code` gives a function the code it runs on into once: code it gave that
  another analyzer took away again stays away. Ghidra's Shared Return Calls cut a switch case
  past a function's end out of the body, failed to make a function of it, and the refit gave it
  back on every pass, so analysis never ended. The case stays in no function. Fixture
  `switch-case-past-end`.
* `C6000 Code Pointers` makes a function of a callback that starts where a return lands, with a
  fetch packet header in the return's delay window. Walking back through code no function owns,
  it counted the header as a cycle, so the window seemed to end one cycle late and the callback
  was taken for code run on into (SPRUFE8B 3.10.1: the header replaces the packet's eighth word
  and is no instruction). Fixture `callback-past-header`.
* `C6000 Code Pointers` no longer makes a function at a branch's own target. A latched branch
  issues no flow of its own, and its target operand is left as a data reference, which was
  taken for an address the code holds: the block it jumps to became a function.
* `C6000 Code Pointers` keeps an address built in two halves when the other register of its pair
  is written between them: `MVKL x,B5; MVK y,B4; MVKH x,B5`, as compiled code does when it
  registers a callback. A write ended the low half of every register on the same base register,
  so the pair's other register lost its own, and a callback named only that way stayed in no
  function. A write now ends the register itself and a pair that holds it. A half put together
  in a call's execute packet is kept too (`MVK x,A6; CALLP g || MVKH x,A6`): it issues with the
  call, before the callee may change the register, where the join forgot it at the call.
* The look-back of `C6000 Nested Branch Lifting` before a stretch steps over a compact fetch
  packet header, as the walk forward does. Decoded as `CPKT`, the header took a cycle, so all
  that issued before it seemed to issue a cycle early: a load seemed to land between two jumps
  on opposite outcomes of its register and the nest was refused, or a branch in an earlier
  branch's last delay slot seemed to issue after it landed and its stretch was latched as if
  nothing were in flight. A header issues nothing (SPRUFE8B 3.10.2).

* A row where only latched returns land, and where every way in issues one of them with its
  latch still set or falls in from the end of an unpredicated jump's or return's window, has no
  fall-through. Each lifting
  sees only its own stretch, so the landing kept one, and the decompiler took the code behind
  into the function: another function's body as dead code and its registers as parameters, or a
  routine nothing names, whose value then hid the function's return (`void`). The last return
  on such a row is made sure where the code behind is a function's entry, another function's
  body, code no function owns, or code of its own function that nothing but that fall-through
  enters; the function's body is then fitted again, and a switch override left in the code it
  gives up is moved off it. Where a branch that lands there no longer runs what the hardware
  runs, the row is put back.
* A call issued while a jump on a copy of its predicate is in flight keeps its callee when the
  callee saves its link and makes calls of its own: on the stack or in a callee-saved register
  (SPRAB89B 3.1.3, 3.2; also an `STDW` pair), got back from the same place before it returns
  through B3, or when it is a far-call trampoline through another register to such code
  (SPRAB89B 3.7). The
  link was vetoed as for code that sets B3 (issues #112, #113), and the callee stayed in its
  caller's body. A call and a jump on opposite predicates in one window are followed where the
  predicate facts show only one goes. A reload of B3 counts once it has landed, four delay
  slots after it issues (SPRUFE8B 4.2.5).
* `C6000 Auto-Init Tables` applies a COFF `cinit` list that an earlier pass decoded as code, as
  happens behind a return: the stray code is cleared first, unless a function that starts
  elsewhere runs into the list. Typing the first record failed on that code, nothing was
  written, and the `cinit` label, set before the failure, kept the list from being looked for
  again. The label is now set last.
* `C6000 Code in Address Tables` decodes an address table that the code before it falls into.
  Ghidra's Create Address Tables reads words not yet decoded, and two code words whose values
  fall in memory passed for a table; the decoder then stopped there, and the rest of the
  routine was lost. Where the instruction before a table falls into it, decoding failed there
  on the table, and nothing else names it, the table is cleared, the code decoded and the
  function's body made again.

* An entry point someone declared is disassembled. Ghidra decodes one only where the code from
  it looks like a subroutine, which a reset vector does not, and the entry of a raw image stayed
  undefined bytes.

* `C6000 Unowned Code` tries to make a function of code that others jump to once per address:
  where none could be made, it asked again on every run and analysis never ended.

* A named function's body only gains code when bodies are fitted; a function nothing named is
  fitted to what it runs from its entry. A body is not cut down while code it jumps to is still
  undecoded.

* A function's body is fitted to what it runs from its entry. A body Ghidra computed follows
  the listing's fall-through out of a return's last delay slot, through padding, into the next
  routine where that was no function yet, and a far jump through a register; fitted from the
  entry, such code is left to be a function of its own. The flows followed are fall-throughs,
  displacement jumps, the jumps of the p-code (a latched landing may have no reference) and a
  switch's cases; the code behind a register jump nothing has resolved stays where the body
  had it.

* `C6000 Jump Tables` follows an index copied by `OR 0,src,dst`, which is how a move is encoded
  and listed: a switch whose index is copied between its compare and its use is recovered, and
  its cases are no longer made functions from the table's words.
* A function made at a call's own return point is given back: the instruction a latched call
  lands behind (an `ADDKPC` that writes its link) names that address, and Ghidra typed it as the
  call's target.
* A latched call that lands on a way which wrote no link for it is not taken to come back to
  the listing's return point: the nest is warned, not lifted (a jump can leave a call's window
  before the link is written).
* A function made at a switch's case, because a word of the jump table named it before the
  switch was recovered, is given back to the function whose switch jumps to it. Only a function
  nothing calls and no person or symbol table named.

* `LDW` through a register its function also gives a constant that is no word address (cl6x's
  `_args_main` tests `__c_args__` against -1) made the decompiler give up on the function
  ("Trying to construct memory range beyond end of address space"), since `LDW` stopped masking
  its address (issue #162). `C6000 Packet Staging` marks those loads (a context bit), and only
  they drop the low address bits, by subtraction, which the decompiler still follows as a
  pointer. Every other `LDW` loads from its address as it is.
* A latched landing is unconditional where nothing comes in between the issue of the earliest
  branch still in flight when its branch issued, taken or not, and the landing, also in a stretch
  that code outside it reaches elsewhere: a return that always lands no longer falls through, in
  the listing, into the code behind it. A function entered between two such branches runs only
  the second, so its landing is conditional there. A fetch packet header is no way in: it
  replaces its packet's eighth word and is no instruction (SPRUFE8B 3.10.1), so what falls into
  the word behind it is the instruction before it. Nor is a branch of the plan's own that the
  listing does not show yet (native disassembly leaves a branch in another's window undecoded).
* Code no function owns that a far jump through a register goes to is made a function.

* Function bodies take in the code the function runs on into. A body is fitted when it is
  made, to the delay windows its code has then, and code behind a latched nest or a call's
  return point stayed outside it. `C6000 Unowned Code`, after `C6000 Code Pointers`, now gives
  each function that code: what its fall-throughs and displacement jumps reach, not a far jump
  through a register and not code another function also jumps to.
* `C6000 Unowned Code` no longer says a function falls into the code behind the last delay
  slot of its return or of a jump that always goes.
* No `C6000 Split Link` warning where the jump's target gives B3 a new value before anything
  can leave through it.

* A jump into another function that is reached with a link of its own function in B3 on one
  way and the caller's on another is lifted where the other way is a jump that lands on it
  alone and its window is idle: that jump becomes a tail call of the function itself, and the
  jump is left a call that returns to its link. Other shapes stay warned as `C6000 Split Link`
  (issue #151).

* A jump that lands with an address of its own function in B3, at code that is no function
  yet, is a call that returns there when that code is shown to leave only through B3 as it
  found it, nests in it included. Before, it was a jump, and the callee's `B B3` the
  function's return (follow-up to issue #164).

* A branch has landed in the cycle after its delay slots, and is no longer taken into a nest
  that starts there: a switch's `B B4` was latched with the next function's nest, and the
  decompiler died on its jump-table override (issue #163).
* `C6000 Nested Branch Lifting` and the nested-window warnings no longer follow the listing's
  fall-through out of the last delay slot of a branch that always goes: a callback behind a
  function's return was lifted as that function's code, before it had an owner (issue #164).
* `C6000 Code Pointers` refuses a target that decoded code no function owns yet runs on into:
  a constant that happened to equal an address in the middle of a callback split it.
* Analyzing the same program twice gives the same function bodies. Register Branch Flow,
  Delayed Calls and Jump Tables fixed up the bodies of the functions they had changed in the
  order of a `HashSet`, and a function's hash is its identity hash, which differs between runs.
  One function's new body can claim code that another's then does not, so which function owned
  some code, and on a whole image how many functions there were, changed from run to run. The
  bodies are now fixed up in entry-point order.
* Nine compact constructors (`ADDAW`/`SUBAW` with B15, `SUB … 0,` and `ADD … -1,` on .L and .S,
  `MVK 0,` and `MVK 1,`) printed their operands as part of the mnemonic: `MVK.D1 0, A3` was one
  mnemonic. `C6000CallAnalyzer.mnemonic()` keeps one mnemonic per instruction prototype, so the
  first such instruction asked answered for all others of its prototype, and which one that was
  depended on the order analysis asked in: a change that only made analysis faster could change
  what was decoded. The operands are now operands, as in every other constructor, and
  `mnemonic()` never keeps a mnemonic that holds operand text. A unit test fails on any
  constructor that joins operands to its mnemonic.

* A function whose first instruction is a delayed call is no longer a thunk of the callee.
  Created while the `B` was still a jump, Ghidra took it for one (a lone jump to a
  function); once C6000 Delayed Calls proves the call, the function is made a real one
  again, with its own body and signature.
* `C6000 Split Link` no longer takes code behind a return or jump that always goes as a way
  into what follows it: a link set before the return was reported for a branch that only
  another jump reaches.
* A predicated constant write that changes a predicate register's truth
  (`[A1] MVK 0,B0` while B0 is nonzero or unknown) forks on its own predicate: where it
  ran the register is known, where it didn't it keeps its old value. Without it
  `[A1] B B3` followed by `[B0] B y` looked as if both could be taken, and the return
  looked as if it could land with another branch pending. A write of the truth the
  register already has is left to the existing rule, which keeps the truth with a fresh
  token. The fork costs states and operations, so a function is compiled without it first
  and with it only when that was refused; a function that compiled before keeps its
  schedule. `C6000PipelineCompiler.maxStates` holds the state cap (4096).

* A branch whose delay window was released for Ghidra 12.2 (issue #52) is latched: `C6000
  Nested Branch Lifting` lands it behind its slots, which run first, as the hardware runs
  it (SPRUFE8B 3.12 B (Table 3-19), 4.2.6). Released, it transferred before its slots, so a
  call got none of the arguments set there and a jump dropped their writes from its path.
  Latching is tried after the nests, beside any latch already in the rows it uses: a
  landing there that is not the released branch's own stays, and the lifting is taken back
  if a branch latched beside it no longer runs as the hardware does. The `C6000 Released
  Delay Window` note says whether the branch was latched, or why not; one that is not still
  lifts its slots after the transfer.
* `C6000 Nested Branch Lifting` latches nests beside a `CALLP`. A `CALLP` has no latched
  form, and its execute packet idles for its whole window: the callee comes back behind the
  packet by the calling convention (SPRAB89B 3.1.1), and nothing of the `CALLP` is in flight
  there (SPRUFE8B 3.12 CALLP: an implied NOP 5 in E2-E6). A stretch now ends before a
  `CALLP`, a nest that starts directly behind one is not taken back into its window, and
  the check that compares a plan with the hardware runs a `CALLP` natively, writing its link
  in E1. Before, every nest near a `CALLP` was refused and
  warned, and its C was wrong. A plan cut at a `CALLP` takes only a return to land on every
  run; where two returns land on one instruction and every way there issues one of them,
  that instruction has no fall-through. Before, the decompiler took in the code behind it,
  another function's or a stub's, and lost the value returned.

* `C6000 Nested Branch Lifting` latches a nest one of whose landings no run makes. A jump
  and, a cycle later, a call on the same predicate: taken, the jump lands first and the call
  lands in its target code; not taken, neither runs, so nothing lands the call behind its
  own window. The plan put the call's return jump (kind 4) on that dead landing too, the row
  then held three landings, and the nest was refused and warned though its C was wrong
  without a warning anyway (no call). A return jump now goes only where a run lands the call,
  and a sure return goes on at the next instruction when its latch is not set, so code that
  comes in late runs on as the hardware does in p-code emulation (c6000.sinc `Land`); the
  decompiler ignores a return's target, so its C still ends there. Where a plan with every
  landing still does not run what the hardware runs, a second one leaves out a call's landing
  that only code an earlier branch went to would take; the stretch then gets a `C6000 Late
  Entry` note, as it does where an idle landing splits a multicycle NOP: code that comes in
  between its branches and that nothing names would lose its call. In such a plan only a
  return is taken to land on every run.

* `LDW` loads from its address as it is. The alignment mask it had hid a pointer into the
  frame from the decompiler, which dropped the frame stores such a load reads (issue #162).
* `C6000 Code Pointers` makes a function of code named by a pointer right behind a tail call
  (a row of far-call trampolines, `MVKL`/`MVKH` into B31 and `B B31`). The tail call's last
  delay slot was taken for code falling into the next stub, as a call's would be, so only the
  first trampoline of a row became a function.
* `C6000 Code Pointers` refuses an address that undecoded code runs on into: a word of data
  equal to an address in the middle of a stub no longer starts a function there (issue #161).

* `C6000 Nested Branch Lifting` follows a function's flow into code no function owns. A body
  is fitted to the windows its code had when it was made, so code behind a call's return point
  that was once another window's delay slot stays outside it, and a nest there was never
  lifted though the decompiler runs it (issue #156).
* An instruction that lands two calls to different functions has no primary call reference:
  Ghidra rewrites every call of an instruction to that reference's target, so the C showed the
  first callee at both (issue #158).

* A held late result of a predicated instruction is no longer held past another write to its
  register (issue #160). The commit runs whether the instruction did or not, and where it did
  not it put the register's old value back over that write: a load under one predicate with a
  write under the opposite one in its delay slots lost the write. Introduced with the hold for
  issue #152.

* A nest that starts at a function's entry is compared with the hardware from that entry. The
  comparison began at the last branch that could still be in flight, which for a function right
  behind another's return window is that return: it has landed before the entry issues, the
  run ended there, and a jump in the function's first execute packet with a branch in its
  window was never looked at (issue #154).

* After a call, B3 is taken to hold the return address only where the callee is followed and
  every way out of it is a branch through B3 itself. It was assumed for every call. A callee
  that returns through a copy of its link, having used B3 for a call of its own (cl6x does
  this within one file), leaves something else there, and so may one that cannot be followed:
  B3 is then unknown, a jump into another function behind such a call stays a tail call, and
  where B3 was not written again it is warned (`C6000 Split Link`).

* A call whose link is an address of its own function other than the end of its delay window
  is a call that returns there (issue #155): it was lifted as a tail call, or predicated as a
  jump into the callee, and everything after the return was lost. A jump into another
  function's entry is now compared with the hardware like a nested branch and lifted by
  latching as the call and a jump to its return point; where that cannot be done it is warned.
  In that comparison a tail call the listing has is a jump whose return B3 decides, and stays
  the tail call it is when B3 holds no address of the function.
* The link known before a stretch is not trusted where the stretch begins on a label that
  another path jumps to.

* A return through a copy of B3 is proven past a callee that leaves for another function with
  B3 as it found it: that function is walked too, to its return (issue #153).
* A landing that every run passes with its latch set is lifted as certain also where unreached
  code lies between it and a later instruction of the plan; such code was taken for a way in.
  The decompiler then no longer sees a path past an unconditional latched return, which hid
  the value the function returns.

* `C6000 Link Copy Warnings` covers a latched branch too: one through a copy of B3 that lands
  as a computed jump, because the call before it is not proven to leave the copy alone, had no
  warning (issue #153).

* A load's result lands four delay slots after it issues, a 16-bit multiply's one. Where a
  later instruction issues before that and reads the register, or writes it and must be
  overwritten by it, native lifting now holds the write until the last such instruction has
  run, as it does for a same-packet read (issue #152). It does so in straight-line code only;
  elsewhere the reader gets a `C6000 Same-Packet Hazards` warning that says why. Before, the C
  read the new value there with no warning.

* `C6000 Code Pointers` follows a word of data that holds the address of code (a table of
  handlers, a pointer a structure keeps), and reads the constants built in decoded code that no
  function owns. The same test as before decides: the start of code no function owns and
  nothing falls into. On a raw image whose functions are reached through such tables this
  finds most of the program; nothing is made where nothing names an address.

* The entries a stretch is planned and checked from include each label inside it that a jump
  from outside the stretch comes in at: such a path runs without what was in flight before the
  label. A plan that left it out passed its check and was dropped after relifting.
* A lifting keeps a branch that another stretch latched inside its stretch, as it keeps that
  stretch's landings.

* A value's origin is not disturbed by a write that has issued and not yet landed, such as a
  load in the packet that copies the register: the copy still has the value from before. Two
  predicates that are copies of one value were not recognised as such there, so an outcome
  that cannot happen was run.

* Code reached only by a jump with another transfer of its window still in flight keeps the registers
  that jump arrives with, for a branch that issues once that transfer has landed: it is reached only
  where the transfer was not taken. They were forgotten for all the code there, so a call whose link
  was set before became a jump, with no warning (issue #137).
* A nest that issues as the last branch of a latched one lands is lifted with it: the landing that one
  put outside the stretch is the plan's own and is replaced, where the latch it reads is set by a
  branch the plan latches, for the same target. The plan was refused (issue #139).
* A predicated branch issued in a jump's target with another branch in flight is run one way only where
  what the run has issued, and the outcomes it took, decide its predicate. The outcome that cannot
  happen was run too, and a nest whose lifting could not carry it kept its warning (issue #141).
* A branch nested in an unconditional jump's window, which is in no function until the nest is lifted,
  is judged as code of the function its stretch starts in: one to that function's own code is a jump,
  not a call that returns to a link written in the window for another branch (issue #136).
* Two writes to a predicate register in one packet under opposite predicates (SPRUFE8B 3.8.8) leave the
  one that runs, where the path says which; it was given up, so an outcome that cannot happen was run
  and a nest kept its warning (issue #138).
* A call two paths join at is recognised where the path falling in writes its link under a predicate
  that the jump it fell through decides. Those facts were dropped for the whole path when the branch,
  or an instruction before it, is a label; they now hold up to the label, where the paths' registers
  are compared. Such a call became a jump, and the code at its return point was left out (issue #135).
  They are compared at a label that is a jump not taken on the way, too: a call could be made there of
  a branch that returns to another place when it is reached by the label.
* A stretch is planned and checked from every place it can be entered, not only from its
  start: code behind a return or an unconditional jump inside it is reached some other way,
  and its branches were latched as jumps without any run saying how they land. Calls there
  are now latched as calls; where such an entry cannot be lifted, the nest is refused with
  its reason instead of being lifted unchecked.

* `C6000 Low-Half References` also drops Ghidra's data reference from an `MVKH` to its bare operand:
  the operand is the register's high half (SPRUFE8B p. 383), so the register never holds that address.
  `C6000 Code Pointers` made a function there, in the middle of any code loaded at the address that
  the high half of a float constant spells (issue #134).
* `C6000 Code Pointers` decodes a callback before making it a function; one found behind words
  that do not decode was a function of one byte that no analyzer had seen. A callback right
  behind the last delay slot of a jump or return that always goes is found too: that slot's
  fall-through is where the listing goes on, not the program (issue #130).

* A nest whose stretch holds a landing of another stretch is lifted: the instruction carries
  that landing beside the plan's own, and the plan takes latches the other stretch does not
  use. Such a plan was dropped without a word (issue #140). Where a plan that passed its check
  is still dropped, the nested-window warning now says why.

* A branch through a scratch register that holds the function's entry link is a return also in a
  function that makes calls, if each callee is proven to leave that register alone: cl6x 8.3.15
  keeps the link in one when it knows what a callee in the same file writes. It was lifted as a call
  through an unrecovered jump table, with no warning (issue #131). Where a callee is not proven to, or
  the copy issues beside the function's first branch or in its delay slots, the new `C6000 Link Copy
  Warnings` analyzer bookmarks the branch.
* The offset of a load or store from DP (`*+B14(offset)`, SPRUFE8B 3.9.3) is no longer taken for an
  address. Where DP was not known, constant propagation gave the instruction a data reference to the
  bare offset, and Ghidra's Scalar Operand References did the same for a large word index, so
  `C6000 Code Pointers` made functions in the middle of code loaded at such addresses (issue #130).
* `C6000 Code Pointers` joins `MVK`/`MVKL` and `MVKH` on one register itself. Ghidra's constant
  tracking gives no reference where the halves are apart or a call lands between them, so a
  callback whose address is loaded that way was missed.
* A `CALLP` whose callee never returns through the link it is given ends its function: the
  callee returns for it, as cl6x's `__c6xabi_pop_rts` does (called with A3, it reloads B3 and
  branches through that). The code after it was taken for part of the function, which hid a
  function that starts right there.

* A switch whose setup is entered through a second jump, or through a latched one, gets its
  table: the search follows the latched branch behind a landing, takes what runs before the
  jump into the tail as an entry path of its own, knows that nothing falls in past two jumps on
  opposite outcomes of one flag, and tracks `SUBAB`/`SUBAH`/`SUBAW`.
* When an earlier jump on a branch's own predicate is still in flight as the branch issues,
  the branch's delay cycles continue at that jump's target once it lands. A link written in
  the code after the branch past that point is not its link (this made two false functions
  inside `__TI_scanfi` of a compiled runtime image); a link the target writes is, which is how
  cl6x gives a call its link through a jump to a shared `ADDKPC`.

* A value left in A3 is no longer printed as the first argument of a call whose callee has no
  committed prototype (issue #132). The compiler spec gains `__c6000_unknown`, the default
  model without the entry for a large result's buffer address, and names it as the model the
  decompiler assumes of a callee whose prototype is not committed. Declared functions, and the
  function being decompiled, keep `__c6000`.
* The pipeline analyses keep each instruction's hardware form between changes to the program,
  which took a third off the analysis time on a compiled test image.

* A call's link is found however far before its branch it was written: the look-back reaches to
  B3's last write in the straight-line code before it, where it stopped 40 words back (issue
  #129) or at the cycles a transfer stays in flight (issue #106's `jcallpre8`).
* A register branch in a latched nest that lands just before the address B3 holds from before
  the nest is the call that link was written for (issue #133).

* A call that does not come back at the next instruction is lifted as the call and a jump to
  where it returns: a predicated call whose link is earlier code (issue #66), a jump into a
  function while B3 still holds an earlier call's return address (issue #105), and a call
  that returns past instructions it skips. B3 is known to hold a call's return address once
  that call has come back.
* A call reached through a jump whose window holds a predicated branch that may go is a call
  again when its link is set in its own window; only a branch that certainly goes makes the
  look-back fall back to the code before the call.
* Switch tables are found when the switch is set up before a jump into a shared dispatch
  tail, with the table base and index written in the jump's delay slots, and when the
  guard's flag is set to a nonzero constant between the compare and the branch it guards.

* A counted SPLOOP whose counter may stop it before SPKERNEL is loaded (an early exit)
  no longer resumes program fetch at the SPKERNEL delay. That draining never reaches a
  kernel stage boundary, so fetch resumes only when the buffer is idle (SPRUFE8B 7.8.2,
  7.9.4). Code after such a loop was scheduled into the epilog's cycles and refused as a
  functional-unit collision; `loop-counter-proof`'s unknown-counter, small-counter,
  unknown-predicate and late-load cases now compile, and the first three run to the
  expected state. A normal exit still resumes at the SPKERNEL delay, so a new
  `loaded_exit_unit_collision` case (the same loop run to completion, its `.D1` unit one
  bundle earlier) stays refused, keeping that check tested.

* A predicate's known value carries to another register that holds the same value: both are
  copies of one write, as `MV A4,A1` and `MV A4,A2` at a function's entry are. With it, a
  branch in a jump's window whose predicate that path has cleared is known not to go, the
  look-back through the jump reaches a call that nothing falls into with its link intact, and
  the call is a call instead of a tail call (issue #114). The code a landed call returns to
  is decoded if it never was.
* Asking the decompiler whether a lifting pushed its function past the overlap limit (issue
  #99) is done only when a landing's target is a native delay slot. It was done for every
  lifting, which cost minutes on a large function.

* A branch the hardware issues in the code a jump went to, while a branch of the nest is
  still in flight, is nested with it too: the comparison runs both outcomes of its
  predicate and the lifting latches it, outside the stretch (issue #123).
* Whose link is in B3 when a transfer lands is decided by what its target does with it:
  another function returns through it by the calling convention; code of the same function
  does only if every way through it ends in a branch through B3 with B3 unwritten. A jump to
  code that sets B3 or issues the call itself is a jump (issue #112), and so #65's
  jump-and-call pair is lifted.
* Two landings behind one instruction fire in the order their branches issued.

* A branch that is not first in its execute packet gets its delay window in code no
  function owns too (issue #115).
* A function that jumps into another function's code carries a `C6000 Nested Delay Window
  (entered)` warning on that jump when the code has a nested-window warning: the decompiler
  follows the jump, so its C has the same fault (issue #108).

* A second transfer in a branch's own execute packet counts as nested with it, like one in
  its delay cycles: both land after the packet's delay cycles, and native lifting gave
  neither its window, with no warning (issue #98). A call the listing already recognises is
  latched with the others where that is what the hardware runs; `C6000 Delayed Calls`'s
  `CALL` flow then sits on the instruction the call lands behind.
* A branch through a register that holds the link its function was entered with is a return
  (`C6000 Link Copy Returns`, issue #104).
* After a callee returns, B3 holds the address it returned through until something writes
  it. A branch to another function's entry while B3 still holds such an address returns
  there: a nest with its link set before its branches is latched with the call as a call
  (issue #106), and a predicated one that returns to earlier code is warned (issues #105,
  #66).

* A lifting whose landing enters another branch's native delay window is taken back when it
  pushes the function past the decompiler's overlapping-instruction limit: the function
  then failed to decompile at all (issue #99). The nest keeps its warning.

* A predicated write was evaluated as if its predicate register held 1, when all that is
  known is that it is not zero. `[B0] SUB B0,1,B0` came out as the constant 0, so a second
  branch on `B0` counted as never taken, paths with two taken branches were left out of
  the nested-window comparison, and a software-pipelined loop was latched as if it ran
  once (issue #103). The value is now a constant only if it does not depend on which
  nonzero value the register holds.

* A latched branch no longer keeps a flow override. One that also carries another branch's
  landing had that landing changed by its own `CALL` or `RETURN` override, so a jump could
  lift as a call and its target become a function. What a latched branch is now comes from
  the landing that reads its latch, and the call analyzer leaves latched branches alone.
* A jump that lands with a fresh link in `B3` is not a call when it goes to its own
  function's code and a branch on the opposite predicate shares the link: it is the
  else-branch, and the link is the other arm's.
* The instructions a lifting puts landings on are reported to auto-analysis, so a call that
  lands there gets a function at its target.

* Code that the call, delay-window and switch-table analyzers decode themselves is now
  reported to auto-analysis. It was not, so no analyzer saw it and a call in it never got
  a function at its target: on a cl6x-compiled test image 39 called addresses with decoded
  code had no function. That image goes from 116 functions to 167.
* A switch table whose dispatch sits behind a label that only one jump reaches is found by
  following that jump: the table's address is often built in its delay slots. Ghidra's own
  switch analysis found these until the jump was latched with others (issue #73). The
  analyzer also reads compact `LDW` loads, which list base and offset as separate operands,
  and tells a delay carrier by its prototype: `getDelaySlotDepth()` is 0 for some windows,
  and a carrier's followers' writes were then counted as its own.

* Latched returns (issue #73). A `B B3` latched in another branch's delay window is a
  return wherever it issues, so the instruction it lands behind now returns instead of
  making a computed jump; a caller that jumps in with B3 set to a link no longer fails to
  decompile ("Bad relative branch"). `C6000 Returns` now skips latched branches: its
  return override on a branch that also carries an earlier jump's landing turned that jump
  into a return, and the code after it was removed as unreachable.
* Switch tables are found again when the index reaches the table load through `SHL` and
  `ADD` (`(idx << 2) + table`), or when the compare tests a biased copy of the index
  (`idx - k`, with the bias folded into the address), as compilers emit for a switch whose
  cases don't start at zero. The bound came only from a compare of the very register the
  load indexed with, so these dispatches got no targets.
* Exact schedules no longer refuse a return that lands while an instruction disabled at
  issue is still in flight (`[A1] LDW` issued after A1 was cleared). Such an instruction
  does nothing more, so it is not a pending effect, also for a store-tail return. Its
  predicate is sampled when it issues, so this holds for one issued in the return's own
  landing packet too.
* Exact schedules accept a predicated write inside a double-precision instruction's
  repeated source-read window when the two can't both run: the writer's predicate is
  known false, or the writer and the reader test opposite senses of one predicate value.
  Every write in the window was refused before. Two writers on the same sense still are.
* A store-tail schedule accepts a return taken while a software-pipelined loop drains,
  as in a word copy that issues its return in the first epilog cycle. The taken return
  idles the non-reloading buffer (SPRUFE8B 7.14), so nothing more issues from it in the
  caller's cycles; the stores it issued in the delay slots stay pending under the
  store-tail contract, and TSR.SPLX is cleared. It was refused as an unresolved control
  effect. The refusals now name the landing and the branch or store in the way.
* An instruction in flight whose predicate sampled a value that a later branch decides
  (`[!A0] LDW`, then `[!A0] B` on the same A0) is known to run or not on each path.
  Exact schedules refused a complementary writer landing in the same cycle
  (`[A0] MVK … ,B0` with the load's `B0`) as a potential simultaneous write.
* Exact schedules accept the time-stamp counter's reads (`MVC TSCL`/`TSCH`) and start
  (`MVC … ,TSCL`). They lift to the `c6000_tscl_read`, `c6000_tsch_read` and
  `c6000_tsc_start` userops, which the compiler refused as opaque semantics, so any
  function that reads the clock had no exact schedule.
* Exact schedules for functions whose entry packet issues a branch accept a native delay
  window of compact (16-bit) instructions or one that holds a fetch-packet header. The
  window was walked by Ghidra's delay-slot depth, which doesn't count such slots, so it
  was refused as "does not match its N delay bytes" or "is not straight-line code". It is
  now walked by its bytes.
* The decompiler no longer takes a callee-saved pair (`A11:A10` … `B15:B14`) as an
  input when a function saves it with `STDW` and calls another function before restoring
  it. The default calling convention listed only the single registers as unaffected, so
  across the call the pair's value was unknown and the save read `in_A11_A10`. The six
  pairs are now listed as well.
* Both arms of an if/else call pair (`[!A1] B f || [A1] B g`, one B3) become calls when
  both targets are function entries. Between two immediate arms the nearer target was
  always taken for the local else-block, so the call to the nearer function stayed a
  conditional jump. A known function entry or external entry point is never an
  else-block.

* Lost return points (issue #107). `C6000 Delayed Calls` now decodes a call's return
  point when it is still undefined. Where the call's delay window had been laid while its
  `B` was still read as a jump, the code from the return point on was never decoded: the
  function ended at the window, and its own `B B3` became an unrecovered jump table.
* Relifting past a sure landing (issue #111). `C6000DelaySlots.relift` now also decodes
  code in the stretch that follows an instruction with no fall-through, such as a sure
  landing, and that only another branch's landing reaches. It decoded by flow from the
  stretch's start only, so the relift failed, the lifting was taken back, and the nest kept
  a warning that gave no reason.
* A return beside a call to a local label (issue #116). A `B B3` in the delay window of a
  call on the other predicate is now a return when nothing from the function's entry to it
  writes B3, so it still holds the caller's link. Where the call went to a label in the
  same function, `C6000 Delayed Calls` made the return a call, and the latched nest called
  through the caller's return address.
* A landing in another branch's delay slot (issue #109). A nest whose branch lands behind
  an instruction outside it that is a native delay slot of another branch is now latched
  with that branch too, which lands where its window ends as it does natively, so the slot
  becomes plain code and carries the landing. The nest was refused with "a branch lands
  behind X, which cannot carry it". The other branch is not latched when it is already
  latched elsewhere, untimed, a `CALLP`, `BDEC` or `BPOS`, has a transfer in its window,
  or has no single direct or register target, or when no latch is free or the landing
  instruction would carry more than two landings.
* A call issued in another branch's delay window (issue #110). Comparing a nest, a call
  that lands now returns where B3 points on that path when the straight-line code before
  the stretch, or the stretch itself, sets it, instead of to its listed fall-through, which
  is only the next instruction of the stretch. Predicate facts are dropped only on paths
  where the call is taken, from the cycle it lands. The model returned into the middle of
  the stretch and ran paths the predicates exclude, so the nest was refused with a warning.
  A link half written before an earlier transfer that lands before the stretch is still not
  seen, and such a nest keeps its warning. A latch moves a call off its own instruction, so
  only a listed call issued in the window of transfers it excludes is latched; one issued
  with nothing in flight, or with a taken transfer in flight, keeps its CALL flow and its
  warning (the if/else pairs at 1908 and 1c4c in `delayed-call`).
* The call analyzer's look-back treats every register the ABI lets a callee change as
  unknown once an earlier call has returned (all but A10-A15 and B10-B15), and at code that
  nothing falls into, after a jump or return that always goes, it takes the registers from
  the jumps that enter it instead of from the code physically before. A register call
  after another call kept a target loaded into a scratch register before that call.
* A register branch's target is checked against what its register holds at E1 wherever the
  call analyzer's look-back proves that value, not only for an `MVK`/`MVKH` pair directly
  before the branch. A write in the branch's own execute packet, or one that only runs when
  the branch's predicate is false, no longer adds a second, wrong target.
* The loop-buffer analysis and the exact-schedule compiler's caller-entry check use the
  shared cycle count, and a predicated `BNOP` is no longer treated as buffered.
* The call analyzer's look-back no longer carries a register constant or a fall-through
  fact across code that a jump from elsewhere enters, unless every entering jump arrives
  with the same value or has not written the register since the label (a loop's back
  edge). A register call entered with two different target values was given the one the
  code physically before it set.
* A call's return address is what B3 holds when the branch lands, after the instructions
  the hardware issues until then, and the branch is a call only when that address is where
  this arm or the other arm of its if/else pair stops issuing. That replaces a walk that
  stopped at whatever address B3 held and a list of accepted distances (a compact slack, a
  header, the partner's window). A `B` whose B3 pointed into its own window, such as a tail
  call that reloads B3 in its slots, was made a call. A laid call falls through to that
  return address.
* The call analyzer's register constants come from each instruction's p-code, with the
  known registers as inputs, instead of a list of mnemonics (`MVK`/`MVKL`/`MVKH`/`ADDKPC`
  and copies, with 32-bit `MVK.L`/`MVK.D` dropped). A return address finished by other
  arithmetic, such as `ADDK`, in a call's window was lost and the call became a tail call.
* A jump preempted by a return in its window (#50) is continued whenever the proposed
  lifting, the jump run straight on and the return's window cut where the jump lands,
  runs what the hardware runs on every predicate outcome. That replaces a list of
  accepted shapes, so a `BNOP B3,n` return, compact code and NOP generators in the jump's
  packet are accepted where exact. `BNOP` returns kept their jump's target before.
* One cycle count serves the call analyzer, the delay-slot window layer and the low-half
  reference analyzer (C6000ExecutionPackets.cycles). The window layer did not count a
  `BNOP`'s NOP cycles in its packet, so a `BNOP` return's cut window overshot its cut by one
  instruction, and the call analyzer charged a predicated protected load the four NOP
  cycles SPRUFE8B specifies only for an unconditional one; both now treat that as untimed.
* A switch table's bound comes only from an unsigned compare of the register the table is
  indexed with, unchanged until the load, whose result keeps the dispatch from issuing
  past it: the dispatch is predicated on it, or a branch taken on it lands first. The last
  `CMPLTU`/`CMPGTU` before the dispatch was taken, whatever it compared, so an unrelated
  compare could add cases past the table.
* The two arms of an if/else call pair are matched by issue cycle, not by being within
  24 bytes: an arm still in flight when the other issues is its partner, however wide
  the execute packets between. A jump arm past wide packets was recovered as a call.
* Which arm of an if/else call pair is the call is decided by where the targets lie when
  the function bodies say: the arm targeting another function is the call, and the one
  targeting the caller's own code is the jump. Choosing the nearer target as the local
  block turned a call to a helper placed right after the caller into a jump.
* Returns that land together behind one instruction, one of them set on every run that passes
  it though none on every run, make that instruction return: it has no fall-through into the
  code behind, also where it lies past the latched stretch, and also where one of the returns
  is the return of a routine the stretch calls, falling in from that routine's window. The
  decompiler took the code behind into the function, often the next function, as dead code.
  This is decided while planning, where the runs show it; the settle pass above covers the rows
  it leaves (SPRUFE8B 3.4). New fixture `complementary-returns`, nested-window case `rettwo`.
* A latched return that no run issues on any way to its landing is dropped from the plan, so
  the C loses a dead `if (p == 0) return` (SPRUFE8B 3.6). Fixture `return-landing`.
* Where a lifting leaves a sure landing, the function's body is fitted again to the code its
  entry still reaches, by the plugin's own reach, which only takes code out: it follows a latched
  branch's fixed target, takes in a jump's delay window, steps over packet headers and small
  undecoded gaps, and stops at another routine's entry, which is queued as a function of its own.
  A stored switch whose branch leaves the body moves to the function that now holds it; the
  decompiler read every table in a function's override namespace and died on one it could not
  reach. The jump-table analyzer's own refit is narrowed the same way. Fixtures
  `return-landing-body`, `-switch`, `-owned`, `-narrow`, `return-window-entry`,
  `return-window-switch`, `return-window-hole`.
* A delay slot that a jump enters from outside its window falls through: the jump brings no
  branch in flight (SPRUFE8B 3.4). A switch's guard that jumps into the default's return window
  lost the dispatch and every case's first word.
* Latch targets are fixed at function entry, as the latches are, so a function does not read a
  latched target as an input. Fixtures `latch-pc-input`, `latched-call-loop`; `latched-routine`
  guards the link kept for a latched call into a routine that saves it (the callee-link rule
  above).
* An instruction outside a latched stretch may carry another stretch's landings beside the
  plan's, two at most, on a plain instruction and of the plan's own kind: a loop's latched call
  that lands where a call before the loop lands called only on its first pass (issues #139,
  #140). Mixed kinds stay refused, as Ghidra cannot type such a flow. Fixture
  `shared-landing-kinds`; nested-window case `adjsame` is now known-good.
* A nest left native keeps its delay window's code: each missing slot is decoded and added to
  the function's body, also for a branch with parallel slots (SPRUFE8B 4.2.6). Fixture
  `native-nested-window`; nested-window cases `kpreearly` and `entmany` warn at the nested
  branch now.
* A register branch with no known target names no callee at its listed flow (SPRUFE8B `B`,
  register form): a function was made behind the call's packet, inside its caller. Fixture
  `register-call-flow`.
* A latched landing that no run of the plan reaches, while its branch lands elsewhere on every
  run, is left out where it would sit beside a landing of another kind: a loop's latched call
  issued one packet after the unconditional loop-back has its address-order landing past the
  loop, and on a row that carries another stretch's return landing the mixed kinds left the flow
  INVALID and the decompiler dropped the block (SPRUFE8B 4.2.6). Such landings stay elsewhere:
  left out everywhere, they changed the decompiler's view of registers on ways that do pass the
  row. Fixture `unreached-call-landing`.
* Regression guards: `return-in-last-nop`, `guarded-switch`, `empty-table-walk`,
  `shared-landing-fallthrough`, and `unreached-call-target`: the settle pass above leaves the
  row at the end of `unreached-call-landing`'s function with no fall-through, so the latched
  call's target block is no longer pulled into the caller's graph as unreachable (it fails with
  the settle pass switched off).

## 1.3.1 - 2026-12-30

### Fixed

* Exact schedules decode a predicated full32 register return, `[B0] BNOP B3,N`. The
  schedule decodes returns as terminal branches, and only the unpredicated `BNOP` and
  the predicated `B` had a terminal form, so the predicated `BNOP` failed with "Unable
  to resolve constructor". Its terminal form takes the branch on the predicate and
  falls through otherwise, like the predicated `B.S2`.
* Auto-analysis no longer loops for ever on a jump preempted by a return when the
  return's cut window runs past a fetch-packet header. Once that window was laid, the
  header decoded as a delay-slot instruction (`_CPKT`) and counted as a cycle of the
  jump's window, so the cut no longer matched: each recovery pass restored the jump and
  released the window, and the next continued and laid them again (SPRUFE8B 3.10).
* A `BNOP` whose delay window sets B3 to its return address is a call, as the same
  shape written with `B` already was (SPRUFE8B 3.12 BNOP, 4.2.6). It was lifted as a tail
  call or a jump, leaving its window and return point undecoded. A `BNOP n` window is the
  5 - n delay cycles after its NOPs (issue #69).
* A predicated register `B` that is not a call now gets its delay window, so work in its
  slots runs on both paths, as on hardware (SPRUFE8B 4.2.6, B). A jump such as
  `[A1] B B4` and a return such as `[A1] B B3` were lifted with their slots on the
  not-taken path only. A predicated return whose cut window no cut supports any more is
  still released when its full window cannot be proven (issue #70).

## 1.3.0 - 2026-11-18

### Changed

* Little-endian languages are now version 2.0: their context register is 64 bits, as in
  big-endian, with every field at the same position in both byte orders. That leaves
  room for new decode and recovery fields (bits 24-31 and 48-63). Programs saved with
  version 1 upgrade on open, with every context field carried over by name. Review the
  exact schedules of an upgraded program again, because a review hashes the context
  register's value.

### Added

* Exact schedules for functions whose entry packet issues a branch. Enabling
  re-decodes the entry's native delay-slot window as ordinary instructions the schedule
  issues, and disabling restores the native window and its annotations exactly. A window
  another function owns or starts in, or that any other reference enters, is refused.
  Such entries were refused as "Entry must be a defined instruction without native delay
  slots" (SPRUFE8B 3.5, 4.2.6).
* Exact schedules for `SAT`: E1 read and result, `CSR.SAT` and the `SSR` unit bit one
  cycle later (SPRUFE8B p. 437, Table 2-9, 2.9.13). Functions using it were refused as
  "unimplemented phase contract". An MVC write to CSR in the cycle the flags land, and a
  `SAT` whose flags land after a return, are refused.

### Fixed

* A conditional jump with a native delay window falls through to the next execute packet
  after the window, and its function keeps the whole window. Ghidra measures delay slots
  with the jump's own context ([Ghidra #10242](https://github.com/NationalSecurityAgency/ghidra/issues/10242)),
  so where 32-bit and compact instructions mix, the default fall-through landed inside
  the window or past the next instruction. That affected the packet primer's
  parallel-peer windows and windows that recovery did not lay itself (SPRUFE8B 3.5, 3.10).
* Retain a known predicate truth across an unknown-predicated write only when both the
  prior and written values have that truth; different-truth and unknown writes still
  widen facts, and nonzero writes break old-value aliases (SPRUFE8B 3.5, 3.7, 4.2.5).
* Exact schedules keep a predicate register's known truth across a backward branch when
  every write to it in the loop is predicated on that register with a condition false
  under that truth (`[R]` while R is zero, `[!R]` while nonzero), and no write to it is
  in flight: a predicated instruction whose condition is false does not write its
  destination, so the truth holds on every later pass (SPRUFE8B 3.5). After a
  software-pipelined `[A1] SUB A1,1,A1` / `[A1] B loop` countdown fell through, the
  widened facts let the next loop branch be taken, so an epilogue write landing with the
  kernel's first write was refused as "potential simultaneous memory/register writes".
  Any other write to the register, a guard on another register, or the opposite sense
  still widens.
* A label in hand-written TI assembly no longer starts a function when code falls into
  it or a conditional branch reaches it and nothing calls it (`C6000 Local Code Labels`).
  `cl6x` gives such labels the local, size-0 `STT_FUNC` symbol of a C static function,
  so each loop head, join and return point was a function and an unconditional `B` to
  one was a tail call, although B only loads the PC (SPRUFE8B 3.12). Entries nothing
  reaches, and targets of only an unconditional `B`, stay functions.
* Exact schedules refuse `B IRP` and `B NRP` as "unresolved branch target" instead of
  failing with a NullPointerException: their target is IRP or NRP, neither a register
  operand nor a displacement (SPRUFE8B pp. 155, 157).
* An MVK no longer keeps a data reference to its sign-extended low half when an
  unpredicated MVKH completes the register to another value within five cycles, with no
  read of the register and no branch landing in between: nothing uses that value as an
  address (`C6000 Low-Half References`; SPRUFE8B pp. 380, 383, 4.2.6).
* Continue a jump whose target only idles until a return issued in its delay window
  lands (the compiler's jump into a shared epilogue's NOP tail). Natively the jump kept
  only its own packet: taken, it skipped the rest of its window and ran through the NOPs
  into the following code, which are often another return's delay slots
  (SPRUFE8B 3.5, 4.2.6, NOP). The jump is continued only after the return's shortened window is proven and laid,
  and an analysis override whose condition no longer holds, or whose return's window is
  released for the decompiler, is removed.
* Exact schedules accept two writers of one register that land in the same cycle from
  different execute packets when their predicates test one unchanged value with opposite
  senses: only one of them writes (SPRUFE8B 3.6, 3.8.8). Such functions were refused as
  "potential simultaneous memory/register writes"; only writers issued in one packet
  were exempt.
* When a function exceeds Ghidra 12.2's overlap limit (issue #52) and the window the
  decompiler names is entered only at NOP slots, the window now ends before those slots
  instead of being released, so its other slots keep their delay-slot lifting. A NOP only
  idles (SPRUFE8B p. 388). Released windows lifted every slot after the transfer, so a
  return dropped their writes and a branch skipped them on its taken path.
* A `B` call whose delay window holds more than 24 instructions is recognized as a call.
  The call analyzer gave up on such windows, so the call was lifted as a jump. A window
  can hold 47: the rest of an eight-instruction execute packet and five full ones
  (SPRUFE8B 3.5).
* `C6000 Compact Packet Tails` no longer rolls back all of auto-analysis when it is
  cancelled while completing an execute packet (SPRUFE8B 3.5): it ended its own nested
  transaction uncommitted, and Ghidra then aborts the enclosing analysis transaction. It
  now checks every peer before writing, commits, and on a mismatch clears only that
  packet's new peers and logs it.
* A returning `B` call with an instruction in its own execute packet (`B f || STW`)
  left its delay slots and everything after its return point undecoded: C6000
  Delayed Calls decoded only from the next instruction, which is the companion.
  Decoding now also starts after the branch's execute packet (SPRUFE8B 3.5, 4.2.6).
* Tail calls that Shared Return Calls marks `CALL_RETURN` kept their delay slots
  undecoded, so the epilogue and outgoing arguments were missing from the caller.
  Their windows are now recovered unless the packet or window writes B3 other than
  by a load, or B3 holds the window's return address: such a `B` is a call
  (SPRUFE8B 4.2.6, B, ADDKPC).
* Cancelling auto-analysis while `C6000 Register Branch Flow` recovers delay windows, or
  while `C6000 Entered Delay Windows` releases them, no longer rolls back all of
  auto-analysis: both ended their own nested transaction uncommitted on any exception,
  and Ghidra then aborts the enclosing analysis transaction. Both now always commit. A
  window's rewrite never polls the monitor, and a window whose rewrite fails part-way is
  put back as it was before the failure is reported (SPRUFE8B 3.5, 4.2.6).

## 1.2.1-hotfix - 2026-11-10

### Fixed

* P-code emulation now matches SPRU733A for these cases (issue #40):
  * `SPINT`/`DPINT` round negative ties with an odd truncation away from zero (−1.5 → −2).
  * `DPINT`/`DPTRUNC` overflow for sources between 2^31 − 1 and 2^31 instead of wrapping
    to 8000 0000h.
  * `RCPSP`/`RSQRSP` keep the correct exponent just above 1.0.
  * `MVC` writes to ICR/ISR clear/set IFR bits, ECR clears EFR bits, and CSR keeps its
    read-only fields.
* The SPINT and reciprocal emulator regressions now run in the release suite.

### Changed

* Floating-point overflow follows IEEE 754: it is judged after rounding with an unbounded
  exponent, not on the exact value. `ADDSP` of LFPN + 1.0 now gives LFPN with INEX in
  round-to-nearest instead of +infinity with OVER, and DPSP/MPYSP/ADDDP/MPYDP results just
  above LFPN overflow only when RMODE rounds them up. SPRU733A does not say which rule the
  hardware uses; this replaces an unsourced before-rounding model (issue #40).

## 1.2.1 - 2026-11-09

### Added

* Exact schedules for the remaining 16 x 16 multiplies (`MPYH`, `MPYHL`, `MPYLH` and
  their unsigned and mixed-sign forms, E2), `ADDU`/`SUBU` (40-bit), `SUBC`,
  `RCPSP`/`RSQRSP` (E1) and `INTSPU` (E4). Functions using them were refused as
  "unimplemented phase contract", so their same-packet and delay-slot reads kept the
  native per-instruction lifting (issue #16; SPRUFE8B pp.135-136, 278, 320-350,
  411-412, 420-421, 539-540, 546-547).

### Changed

* Release builds and CI cover Ghidra 12.1.4 and 12.2. Ghidra 12.1.3 is no longer built
  or tested; use the 12.1.4 build on 12.1.x.

### Fixed

* Choose circular addressing at decode time: loads and stores through a base other
  than A4-A7/B4-B7, including the stack pointer B15, no longer run the AMR check in
  p-code, whose branches the decompiler had to prove dead (issue #38; SPRUFE8B 2.8.3).
  Run the `circular-addressing` and `nonalign-circular` fixtures, with repaired
  encoders and every base register.
* Take a displacement `B` to another function's entry as a call when its delay slots set
  B3 to earlier code of the same function, as in an idle loop; it was a tail call whose
  delay slots were not lifted (issue #41; SPRUFE8B 4.2.6). The `B` must be unpredicated
  and B3 set after every earlier branch's window (CALLP leaves none, BNOP n leaves 5-n
  cycles) by a write that executes and sets its low half.
* Recover the delay window of a call through a register (`B reg` whose slots set B3),
  predicated or not. Its argument and B3 set-up were lifted after the call, so the
  callee got no arguments (SPRUFE8B 4.2.6, B). A window ending before a fetch-packet
  header returns to the next execute packet, and the constant propagator no longer adds
  its own computed reference to a register call whose target the call analyzer did not
  prove.
* Keep functions with entered delay windows decompilable on Ghidra 12.2 (issue #52). A
  jump into another branch's delay slots is legal (SPRUFE8B 3.5, 4.2.6); the decompiler
  re-reads such a native window with an "overlaps instruction" warning and correct C,
  but Ghidra 12.2 counts each overlap as bad data and abandons a function after four.
  The new `C6000 Entered Delay Windows` analyzer decompiles each function holding an
  entered window and, only while it fails on an overlap, releases the window the error
  names (bookmarked under `C6000 Released Delay Window`), keeping the branch's override,
  references and slot annotations. Released branches lift their slots after the transfer,
  as before #34 and #48; every other window is kept.
* Take a `B B3` as a call when its delay slots set B3 to the address past the window, as
  for any other register (issue #39; SPRUFE8B 4.2.6, B; SPRU187U 7.4.2). It was always a
  return by name, so `fp()` and `callee()` reached through B3 decompiled to `return;`.
  An existing `RETURN` override on such a branch is reclassified, delay-window recovery
  keeps the call, and an exact schedule refuses it without a closed-call contract instead
  of returning. A `B B3` whose B3 already held the address past the window stays a jump.
* Write analyzer result counts (primed packets, recovered calls and windows, matched
  loops) to the application log instead of the analysis message log, so a clean
  auto-analysis no longer opens the "warnings/errors" summary dialog. Real
  diagnostics such as uncorrectable branches and refused schedules still appear there.
* Pass and return 64-bit values in register pairs (A5:A4, B5:B4, ...) as the C6000
  ABI does. A declared `long long` or `double` argument or result had no storage, and
  the prototype now uses the `standard` strategy, which keeps an untouched
  pass-through argument. Undeclared functions keep a 4-byte A4 result. A result over
  8 bytes is returned through a buffer whose address is passed in A3, with arguments
  still from A4 (cl6x 8.3.15 EABI); 4- and 8-byte structs return in A4 and A5:A4.
* Review an exact schedule whose covered code includes adjacent unowned code, such as
  the delay slots of a nested window that native recovery refused. Review required every
  covered byte in the function's body, and those slots belong to no function, so such a
  function kept the native lifting (SPRUFE8B 4.2.6). The code must continue the body
  straight-line and no function may own it; enable absorbs it. Absorbing is refused when
  a recorded schedule, or another schedule in the same review batch, reads the same fetch
  packets, since it would change the source that schedule pins. A schedule's pinned
  entry-source windows count as packets it reads, as its source hash reads them.

## 1.2.0 - 2026-11-02

### Added

* Native CodeBrowser C6000 plugin: dockable processor/packet/schedule inspector,
  entry setup, source-bound schedule preview/activation, validation and explicit
  disable. Use native tasks, analysis workers, Undo/Redo, program lifecycle events
  and bundled JavaHelp without invoking scripts. Add isolated headed integration
  checks for real actions/dialogs, persistence, tool restore and disposal, plus native
  Decompiler integration. Run the headed checks under a virtual display in CI.
* Keep fixture-only test scripts out of release archives and Script Manager,
  preserving the public corpus audit and batch tools.

### Upgrade notes

* The big-endian languages are version 2.0: their context register holds each
  compact slot's halfword (issue #31). Ghidra migrates `C6000:BE:32:default` and
  `C6000:BE:32:analysis` programs on open. Keep a packed backup, then re-run
  auto-analysis so delay windows and calls follow the corrected order.
  Little-endian languages are unchanged.

### Fixed

* Decode big-endian compact packets in program order (issue #31). Each word's first
  instruction is its 16 LSBs (SPRUFE8B 3.10.2.3, Table 3-16); big-endian slots were
  decoded from their own address, which holds the other one. The primer now copies
  each slot's halfword into context. Delay recovery corrects the fallthrough of any
  windowed branch whose generic value is wrong.
* Retire every delayed-call register result at its own latency, not only `LD*` in E5:
  `MPY32`/`ADDSP` (three delay slots), `MPYI` (eight), and `LL`/`CMTL` (four) to B3
  no longer let a later ADDKPC make a B a call, and a result landing after the callee
  is entered refuses the link (issue #23; SPRUFE8B 4.2, SPRU733A). Count a `BNOP`'s
  NOP cycles even when it is not taken, so a load beside it lands before the next
  packet (issue #30; SPRUFE8B 3.12 BNOP). 33 more timing cases per language and byte
  order.
* Remove code past an unpredicated register `B`/`BNOP`'s delay window from the
  branch's function once the branch is re-decoded as terminal (issue #32; SPRUFE8B
  4.2.6). The decoded tail stays in the listing: in a raw image it is usually the
  next function, and clearing it lost about half the code of a stock DSP image.
* Recover native delay windows for displacement `B` calls and predicated `B`/`BNOP`
  (issue #34). Their slot work was lifted after the transfer: a call saw stale
  arguments and a taken predicated branch skipped its slots. A delayed call now
  returns after its window. Register-target forms keep the conservative treatment.
* Prime compact packet context in ELF imports with initialized overlay blocks such as
  `.TI.section.flags`; rounding a fetch packet out of the overlay threw and left all
  compact code undecoded (issue #33). Overlays over OTHER, which hold no code, are
  no longer primed.
* Correct delayed-call recovery for E5 load writes and E1 packet snapshots
  (issues #23 and #24). A pending load can invalidate B3 after ADDKPC; a
  parallel target-register writer cannot change the branch's captured target.
  Preserve E1 base updates, pair aliases, predicate sample timing and protected
  load idle cycles (SPRUFE8B 3.5, 3.6, 3.10.2.2, Tables 4-6/4-10/4-11).
  Add 202 independent cases per language and byte order with native reference,
  callee creation, data preservation, read-only recognition and repeat-analysis
  checks.

* Refuse exact schedules whose execute packets reuse a functional unit or a
  memory-transfer path, including complementary and known-false predicates.
  Keep legal predicated writes on separate units and T1/T2 transfers available
  (SPRUFE8B 3.6, 3.8.1, 3.8.5; SPRU733A 3.6, 3.7.1, 3.7.4). Add an
  independent 244-case matrix across all timing profiles and byte orders,
  including compact RS selections, plus native-dialog refusal checks. Correct the
  earlier read-before-store fixture to use independent T1/T2 paths.

* Hide internal decoder and scheduler registers using native processor-spec flags
  so Listing assumptions show architectural state. Honor changed-byte scopes in
  packet analysis, propagate cancellation, and prime ordinary instructions in
  truncated raw fetch packets. Handle compact headers split across memory blocks,
  avoid context writes into sparse holes, clear obsolete compact halfword context,
  and handle the top of the 32-bit address space. Make ordinary schedule compilation
  cancellable. Guard immutable program views, retain review inputs for renewal,
  and clear validation messages after navigation or program edits.
* Add LE/BE `c67x` and `c67x-analysis` language variants so opted-in exact
  schedules omit the C64x/C674x cross-path stall on C67x/C67x+ (SPRU198K
  6.3.2.2). Preserve existing default/analysis timing and language-bound review
  contracts. Cover both cross paths, predicates, incoming hazards, pending loads
  and late DP reads. Preserve the CPU family when switching a comparison copy to
  concise floating-point analysis, with native-decompiler and conversion checks.
  Decoder legality filtering remains a documented limitation;
  C66x-specific instruction support remains a known gap.
* Decode `ABSDP`, `RCPDP` and `RSQRDP` as TI `cl6x` and GNU `as` encode them:
  `src2` the pair's odd register and `src1` its low register. Only the opcode
  diagram's even-`src2`, `src1` = 0 form decoded before; it is kept for
  compatibility, but no longer with `x` = 1, which decoded as the other register
  file although both halves are read in E1 (SPRUFE8B 2.4, 3.12 ABSDP, RCPDP, RSQRDP).
* Decode `DPINT`, `DPTRUNC` and `DPSP` only as TI `cl6x` and GNU `as` encode them:
  `src2` the pair's odd register and `src1` its even/low register. Any `src1` was
  decoded as the `src2` pair although the low word is read through `src1`
  (SPRUFE8B 3.12 DPINT/DPSP/DPTRUNC).
* Decode `MVC` writes to `TSCL`, which start the time-stamp counter
  (SPRUFE8B 2.9.14.2, although Table 3-27 marks `TSCL` read-only); they were
  Bad Instructions. The write and the
  `TSCL`/`TSCH` reads lift to the `c6000_tsc_start`, `c6000_tscl_read` and
  `c6000_tsch_read` userops, so the decompiler no longer folds two reads to one
  value. `TSCH` writes and nonzero-crhi forms stay undefined. `tools/verify.py`
  now also runs the existing `mvc-control` fixture.
* Decode `SMPY32` and `RPACK2` with an even destination. Predicated constructors now
  also exclude the reserved `creg=0, z=1` encoding, which unconditional-only opcodes
  use for bits 31:28, so the predicated twins `MPY32US` and `DMV` no longer shadow
  them and fail inside `Cond` (SPRUFE8B 3.6 Table 3-9; 3.12 MPY32US, SMPY32, DMV,
  RPACK2).
* The TI assembler gives every code label a size-0 `STT_FUNC` symbol. Load the
  compiler's branch and return labels (`$C$L<n>`, `$C$RL<n>`) as code labels instead
  of functions, so jumps to them are no longer marked as tail calls (SPRUFE8B 3.12
  B/BNOP). Other local symbols, such as C `static` functions, stay functions. The
  release suite imports the new ELF fixture in both byte orders.
* Honor native parallel-follower predicate guards in all delayed-call path proofs,
  including B3 constant tracking. Refuse skipped or unproved guarded links, retain
  known links across skipped copies, and cover all six predicates in both senses
  and byte orders (SPRUFE8B 3.5, 3.6, 4.2.6).
* Keep a delayed call's predicate fact across a parallel follower's guard and
  across constant writes (`MVK`, `MVKL`, `SUB x,x,dst`) that cannot change it on
  the call path, so compiler predicate-nullify calls stay calls and a never-taken
  jump at another call's return is not one (SPRUFE8B 3.5, 3.6, 3.12 MVK/SUB/ZERO,
  4.2.6).

## 1.1.1 - 2026-10-29

### Upgrade notes

* All four language definitions are version 1.2 so Ghidra rebuilds persisted
  prototypes after the compact predicate and memory corrections. Keep a packed
  backup and annotation inventory before the native language upgrade.
* Native migration can clear existing Bad Instruction error bookmarks while rebuilding
  prototypes. Record them in the backup inventory and restore them when preservation
  is required; migration does not enable exact schedules automatically.

### Added

* Schedule `PACK2` (`.L`/`.S`) and `PACKL4` (`.L`) with E1 input capture and
  writeback (SPRUFE8B pp. 397-398, 407-408).
* Add an explicit, source-bound post-return store-tail observation contract.
  Capture individual byte/word/pair effects and mature only pending E3 stores
  during one or two declared idle advances. Keep ordinary pending-return
  refusals and real caller traces unchanged (SPRUFE8B 3.5, 4.2.3, 4.2.6).
* Support `ANDN` on `.L`, `.S` and `.D` in exact packet schedules, with
  E1 source capture and writeback, predication and register aliases
  (SPRUFE8B pp. 145-146).
* Integrate exact same-packet reads and delayed writeback into reviewed function
  analysis using the existing scheduling backend. Add read-only report/review/apply
  tooling, a contract-gated analyzer, and source-bound decompiler injection.
  Refuse stale bytes, context, ownership, entry assumptions and alternate entries
  instead of silently using sequential effects (SPRUFE8B 3.5, 3.8.3 and 4.2).
* Integrate explicitly reviewed, complete closed-call traces into normal decompilation
  through `enableClosedCalls`, persisted plans and the existing source-bound injection
  library. Preserve separate callee owners; reject stale plans, interior entries and
  bounded-only traces. Cover native decompilation and pending stores in both endians.
* Schedule sequential leaf calls, including repeated callees, with invocation-specific
  continuations and live pipeline effects. Accept proved early MVK/MVKH/ADDKPC links.
* Schedule full32/compact CALLP on both S units: E1 A3/B3 link, next execute-packet
  return address and five implicit NOP advances. Track saved return-link provenance
  for returns through registers such as A0, while rejecting unknown/clobbered links
  (SPRUFE8B 3.5, 3.7, 3.8.10, 4.2.6, CALLP p.172).
* Prove closed-call register destinations and MVK/MVKH return links from packet-old
  raw p-code; expose the captured call destination and ordered link writers. Permit
  validated direct branches and ordinary counter loops within the callee while
  retaining separate owners and pending effects across call/return boundaries.
  Cover target overwrites, cross-path/B3 calls, split-link refusals and internal
  branches in both endians (SPRUFE8B 3.5, 3.7, 3.12, 4.2.6).

### Fixed

* Capture both ADDDP/SUBDP upper source words in E2, preserving E1 lower
  words and issue predicates, including reversed operands and cross-path
  stalls (SPRUFE8B Table 4-16; SPRU733A Table 4-12; issue #20).
* Read the implicit five NOPs of compact `BNOP` Sbu8/Sbu8c from their
  encoding when no scalar operand exists (SPRUFE8B Figures F-18/F-21).
  Share the count reader across exact schedules, caller-entry evidence and
  loop-buffer timing; preserve variable-count and full-width forms.
* Apply AMR circular addressing to compact memory forms, including per-byte
  wrapping for nonaligned transfers, and preserve the incoming store source
  when predecrement updates an overlapping pointer (SPRUFE8B 3.9.2 and
  Figures C-8..C-15). Add native and exact-schedule regressions in both byte
  orders, including E1 pointer and E5 load observations.
* Correct the skip-condition polarity of compact predicated `MVK` for `[A0]`,
  `[!A0]`, `[B0]` and `[!B0]` (SPRUFE8B Figure G-3). Add raw and exact-schedule
  regression checks for enabled, disabled and predicate-aliasing writes in both
  byte orders.
* Refine delayed-call B3 ownership, restrict header adjustments to the actual
  window boundary, and require stable predicates and unique incoming paths
  before propagating return-address constants (SPRUFE8B 3.5, 3.12 B).
* Display compact cross-path functional units with `X`, including A-side
  `ADDAW` from B15 (SPRUFE8B 3.8.3 and Figures C-17/C-18, D-4/D-5/D-7,
  E-5, F-22/F-23/F-29, G-1/G-2).
* Route `SUBU` opfield `0111111` through cross-path src1, and decode
  unconditional `GMPY4` by treating compound-M bit 28 as predicate z
  (SPRUFE8B 3.12 SUBU and Figure E-1).
* Mask scalar `SHL`, `SHR` and `SHRU` register counts to six bits
  (SPRUFE8B 3.12 SHL/SHR/SHRU).
* Correct the `DPSP` fixture's INEX expectation when rounding, update compact
  unit expectations, and run the added accuracy regressions in both byte orders.
* Decode predicated full32 register `B.S2` in the exact scheduler's terminal
  context. Capture the predicate and target before delay work while retaining
  the existing discovery form and unresolved-target refusals. Cover both
  predicate polarities and all six predicate registers in both endian modes
  (SPRUFE8B pp. 153-154, section 4.2.6).

### Validation

* `bitstream_flush` recovered through stock `DecompInterface`, compiled with TI CGT
  C6000 8.3.15 and compression enabled, matches the original production schedule
  and independent oracle in all 1,056 boundary/random/AMR cases. No custom export
  payload is needed. Pre-activation C and an output mutant remain failing controls.
* Add CALLP, repeated-callee, saved-link and native decompiler execution regressions
  in both endians, including stale-contract and unsafe-entry refusals. Correct an
  older CALLP fixture's illegal NOP 2 peer.
* Release verification covers Ghidra 12.1.3, 12.1.4 and 12.2 in both byte orders,
  including TI-assisted checks and the additional parallel-peer recovery fixtures.
  See [release guidance](docs/release.md) for commands and coverage counts.

### Limitations

* Exact packet timing requires explicit reviewed entry assumptions and source-bound
  activation. Default instruction lifting still handles parallel instructions
  separately; installing or migrating does not make every function timing-correct.
* Closed-call schedules permit up to sixteen sequential nonrecursive leaf calls.
  Nested calls, arbitrary indirect targets, memory-restored return links and more
  general caller control flow remain unsupported. Recovered helper effects may be
  inlined rather than emitted as separate C calls.
* Round-trip results establish behavior on the tested corpus, not byte-identical
  recompilation, exhaustive correctness, portable-C overflow safety or silicon
  equivalence. Floating-point status, reciprocal estimates, interrupts and exceptional
  software-loop behavior retain the [documented limitations](docs/limitations.md).

## 1.1 - 2026-10-28

### Upgrade notes

* All four C6000 language definitions are now version 1.1. Ghidra's native
  migration rebuilds persisted instruction prototypes after the compact
  operand fixes. Back up existing programs and annotations before upgrading;
  see [migration notes](docs/internals.md#language-prototype-migration).
* Full32 scalar move aliases now display their actual ADD/OR-zero encoding;
  equal-source SUB and 40-bit MV retain their own identities. Identically
  spelled short/long memory forms are exposed by `C6000EncodingInfo` and
  `C6000ExportEncodingInfo.java` (SPRUFE8B 2.4, 3.9.3, 3.10.2).

### Added

* Complete proved full-width and compact execute-packet peers during ordinary
  analysis, sharing the reviewed recovery proof and preserving code/data, context
  and function bodies. Stop speculative compact fetch-tail decoding.
* Add opt-in physical parallel-peer reports and reviewed-hash recovery of undefined
  instructions while retaining existing code/data, context and annotations
  (SPRUFE8B 3.5, 3.10.2, 3.10.4).
* Add strict source-bound caller/store-tail traces with exact callee/caller byte
  ownership, native E3 store carry, and verified final caller E1 hazards
  (SPRUFE8B 3.5, 3.10, 4.2.3, 4.2.5, 4.2.6).
* Explicit per-function exact packet schedules preserve raw exact p-code,
  captured predicates and targets, old parallel reads, delayed sticky flags,
  X-path stalls and overlapping B/BNOP transfers. Supported phases extend
  through E10, including independent DP read ports and split writes.
  Enabling requires a documented drained entry and incoming E1 hazards,
  preserves annotations transactionally, and refuses unsupported contracts
  (SPRUFE8B 3.5, 3.8, 4.2). See [pipeline schedules](docs/pipeline-schedules.md).
* Normal SPLOOP/D/W loading, fetch and drain states in the exact compiler,
  including delayed ILC/RILC availability, SPMASK overlays, branch aborts and
  zero/one-iteration padding. Nested reload and interrupt/restart remain
  guarded there (SPRUFE8B 7.4, 7.7–7.10, 7.14).
* Read-only closed direct-call traces carry pending effects across explicit
  call/return windows, with byte hashes, ownership bounds and raw p-code link
  proof. Ordinary function schedules retain their call and pending-return
  guards (SPRUFE8B 3.5, 3.7, 3.10.2, 4.2).
* `tools/verify.py` builds and tests the packaged extension in an isolated
  Ghidra copy in both endian modes, retaining logs, completion markers and a
  JSON summary with the archive SHA-256. `--with-ti` requires the additional
  TI-assembled regressions. CI runs the core suite on all supported versions.
* Archive checks require all four compiled languages, loader opinion, extension
  JAR and compatibility metadata, and reject research, scratch and cache files.
  Builds record the exact Gradle output path for subsequent verification.

### Fixed

* Verification scripts use the PcodeExecutor constructor and PcodeProgram
  entry point shared by Ghidra 12.1.x and 12.2, so newer pipeline checks compile
  on the full support matrix.
* Recover proven unconditional B/BNOP delay windows, including IRP/NRP,
  parallel companions, multicycle NOPs, ADDKPC, PROT loads and compact
  headers. Targets and predicates are captured before delay work; tail stores
  and interrupt-enable restoration remain in the owning function. Unsafe
  windows are refused without changing annotations, references or explicit
  fallthrough overrides (SPRUFE8B 3.5, 3.10.2, 4.2.6).
* CALLP runs parallel companions before writing its A3/B3 link and links to
  the next execute packet. Mixed-width native instruction stepping retains
  a Ghidra delay-context limitation; listing p-code is tested directly.
* Correct compact stack offsets, signed five-bit MVK, narrow-store widths,
  operand display, absolute five-bit move registers, fixed low comparison
  destinations and unscaled NDW offset/indirect addresses
  (SPRUFE8B C-9/C-11/C-16, D-7/D-9/D-10, G-1/G-2/G-4, MVK/STB/STH).
* Updating loads capture addresses before base modification and preserve
  distinct E1 pointer and E5 data writes when registers alias
  (SPRUFE8B 4.2.5/Table 4-10). Constant-copy recovery follows the corrected
  full32 move primitives.
* Schedule ROTL result writes in E2 and MPYLI pair writes simultaneously in
  E4, with E1 operand capture, E1-only .M occupancy and conflicting write-port
  refusals (SPRUFE8B pp. 344–345, 414–415, 3.8.2).
* Schedule BDEC/BPOS from the raw predicate/counter decision through five
  delay cycles, with gated E1 decrement and cross-path hazards
  (SPRUFE8B pp. 159–160, 170–171).
* Prune only proved-impossible loading exits and predicate paths, retaining
  E1 snapshots, delayed counter visibility, unit checks and pending-return
  guards. Prove dominated constant suffixes across closed earlier control
  flow; reject invalid counted-loop ILC accesses (SPRUFE8B 3.5, 3.8.8,
  7.4.3, 7.9.7).
* Correct MVD E4 timing, SPLOOPW counter preservation and delayed predicate
  sampling, displacement-BNOP restart recognition and compact NOP counts
  (SPRUFE8B MVD pipeline, 7.7–7.10, 7.14, Appendix H).
* Resume normal post-loop dispatch at the SPKERNEL execution delay without
  an inferred six-cycle frontend refill. Refuse buffered missed X-path/AMR
  stalls while retaining program-memory stalls
  (SPRUFE8B p. 481, 7.9.4, 7.12, 7.15.2).
* Reject conflicting multicycle NOP generators before context priming or
  pipeline issue; preserve equal counts and whole execute-packet prefix timing
  (SPRUFE8B 3.5, 3.8.10, 3.8.11.5, 4.2.6).

## 1.0.4 - 2026-10-27

### Fixed
* Exact single-precision arithmetic and shared DP-to-SP rounding use equivalent
  mask selections instead of internal p-code branch trees. This preserves
  rounding modes, special values and sticky status flags while allowing large
  float-heavy functions to decompile within the same timeout. Add alias,
  predication and branch-count regressions, and repair affected fixture lookup
  for the predicated decoder constructors.
* Repair generated switch overrides left on a former function after body
  recovery. Code-verified cases are rehomed or retained outside function
  namespaces without deleting labels; detached duplicates no longer crash
  the decompiler. Correct override ownership checks also avoid rewriting
  unchanged tables on repeated analysis.
* Computed branch references no longer retain the intermediate signed `MVK`
  value when an adjacent, unconditional `MVKH` proves the final target.
  Predicated writes, same-execute-packet writes and alternate entries remain
  conservative. Synthetic reference tests cover both endian modes.
* Builds reject an explicitly configured JDK older than Ghidra's declared
  minimum, with a clear error before SLEIGH starts. JDK discovery reads
  `application.java.min` and handles missing JDKs without silently exiting.

### Added
* Read-only closed caller-continuation traces retain captured STW E3 effects
  through an immutable caller window and export the exit PC/E1 hazards.
  Ordinary function scheduling keeps its pending-return refusal.
* `C6000RepairSwitchOverrides.java` repairs legacy switch metadata on a copy.
  `C6000UseAnalysisLanguage.java` prepares a reading copy with concise float
  p-code, keeping the default language available for detailed semantic checks.

## 1.0.3 - 2026-10-27

### Added
* Ghidra 12.2 release and CI builds using JDK 25. The build script selects the
  JDK version required by the chosen Ghidra installation.

### Fixed
* Late branch analysis walks loaded, initialized memory instead of a min/max
  address range, avoiding exceptions when ELF metadata occupies another
  address space.
* A predicated register `B` (`src2`, `IRP`, `NRP`) or `BNOP`, and `SWE` /
  `SWENR`, no longer make the decompiler fail the whole function with "Bad
  relative branch" when it cannot resolve the indirect jump: they skip to
  `inst_next` instead of a label after `goto [x]`
  (`predicated-register-branch.py`, `C6000PredicatedBranchTest.java`).
* Predicated `B IRP` and `B NRP` decode; they decoded as `B` through `B6` / `B7`.
* `B IRP` restores GIE from PGIE and `B NRP` sets NMIE.

## 1.0.2 - 2026-10-13

### Added
* `C6000JumpTableAnalyzer` recovers the TI compiler's switch dispatch
  (guarded `LDW` from an `MVK`/`MVKH` table, then `B`/`BNOP` through the
  entry), recovering bounded case targets and their function ownership when
  Ghidra's decompiler cannot infer the table bounds.
* CI builds and smoke-tests the extension against Ghidra 12.1.4 as well as
  12.1.3, and uploads one zip per version.

### Fixed
* The CI artifact no longer contains the Ghidra release, JDK and scratch
  directories that the workflow unpacked into the workspace. It was about
  920 MB; the extension itself is about 1 MB.
* A 32-bit `BNOP` in a header-based (compact) fetch packet scaled its
  displacement by four instead of two, sending its CFG edge into the middle
  of an instruction.
* `B` calls whose delay slots set `B3` are modelled as returning calls: the
  register form (`B reg` after `MVKL`/`MVKH`), the `MVK`/`MVKH` return-address
  form, and unconditional immediate calls, which previously had no
  fall-through and left their delay slots and the code after the return
  point undecoded.
* Predicated `B` calls are recognised in the compiler's if/else call-pair
  form, with the other arm in the delay slots and `B3` set before the branch.
  Ambiguous overlapping-branch schedules remain conservative.
* In a "call Y if p, else jump to X" pair only the call arm is a call; the
  jump arm (a register arm is always the call; otherwise the nearer target)
  stays a conditional jump, so the local else-block is no longer made a
  function.
* Register calls get their `MVK`/`MVKH` target reference in far more cases:
  the look-back now decodes undecoded delay slots and pointer-typed code
  words, follows register moves, skips oppositely predicated writes, and is
  retried when preceding code is discovered. Targets loaded from memory or
  supplied by another routine may remain unresolved.
* Ghidra's heuristic non-returning-function discovery is disabled for the
  C6000 languages. It marked returning functions no-return because a call's
  delay slots and return point are not decoded until the call is
  recognised, then cleared code needed to establish their fall-through.

### Documentation
* The README is now a short overview (install, quick start, features and
  limitations, build, testing). Verification guidance and test fixtures moved to
  `docs/verification.md`, packet, delay-slot, branch and ABI internals to
  `docs/internals.md`, and the detailed limitations (including the
  software-loop model) to `docs/limitations.md`.
* Added `CONTRIBUTING.md` and a "wrong decode or semantics" issue template.
* The ELF loader opinion is documented as matching little-endian files only.

## 1.0.0 - 2026-09-25

First public release.

### Added
* `C6000:LE:32:default` and `C6000:BE:32:default` SLEIGH languages for the
  TMS320C674x DSP and, by subsetting, the C64x, C64x+, C67x and C67x+ parts.
* `C6000:LE:32:analysis` and `C6000:BE:32:analysis` variants with native
  single-precision p-code and an opaque status userop, for reading
  float-heavy code.
* Broad 32-bit instruction decode generated from the SPRUFE8B section 3.12
  opcode tables, with unresolved encodings left undefined for investigation.
* Compact 16-bit instruction decode driven by the fetch-packet header word,
  covering supported forms in SPRUFE8B appendices C.4, D.4, E.4, F.4,
  G.3 and H.4; unsupported halfwords remain undefined.
* The context fields are declared `noflow`. Without that attribute a compact
  slot reached by fall-through inherits the preceding instruction's decode
  parameters and is decoded as a 32-bit instruction.
* Modelled p-code semantics for the integer ALU, immediate construction,
  scalar loads and stores, single-precision floating point arithmetic and
  conversions, branches and calls; other decoded instructions lift to an
  explicit userop rather than to silently wrong data flow.
* `C6000PacketAnalyzer` and `C6000PacketContext`, which prime the decode
  context from compact fetch-packet headers before disassembly.
* ELF loader opinion mapping `EM_TI_C6000` (140) to the language.
* C6000 compiler spec implementing the TI C6000 calling convention.
* `C6000CorpusTest.java` corpus/regression script and a GNU-objdump oracle
  harness, plus GitHub Actions CI that builds against Ghidra 12.x and runs the
  tests.
* `tools/gen_fid.py`, which generates Function ID databases from a TI
  run-time library built with the TI C6000 code generation tools.

### Fixed
* `DPINT` and `DPTRUNC` now read a double-precision register pair and perform
  FADCR-aware integer conversion, including ties-to-even and warning bits.
* `SPINT` and `SPTRUNC` now use the `.L1`/`.L2` FADCR rounding mode and update
  conversion warning bits, including exceptional inputs. `SPINT` no longer
  lifts to an unimplemented-operation placeholder.
* `NORM` now distinguishes 32-bit and 40-bit sources, counts the 40-bit sign
  width correctly, and `SUBU` writes its signed 40-bit result to a register
  pair. Both have executable p-code instead of placeholders.
* Compact fetch-packet headers now decode as `CPKT` instead of selecting a
  conflicting 32-bit opcode before predicate validation.
* Signed immediates and `ADDKPC` operands use their documented fields; .L-unit
  five-bit constants use bits 22..18. Both directions of 32-bit `MVC` now move
  between general and named control registers, including `FADCR` and `FMCR`.
* Immediate exports carry a four-byte width, so Ghidra's constant-propagation
  analyzers no longer receive zero-width p-code operands.
* The register forms of `CLR`, `EXT`, `EXTU` and `SET` display their packed
  `src1` operand and lift the manual's bit-field operation; previously they
  showed two immediate fields from the sibling encoding.
* Packet-context priming is safe to repeat on a disassembled image, and the
  headless corpus test reports actual p-code placeholders and unknown slots,
  including Ghidra's one-byte `BAD-Instruction` rows.
* `.D` arithmetic units now use the `s` bit, while short load/store units use
  `y`; long load/store forms execute on `.D2`. Memory offsets are scaled by
  access size, and pre/post addressing modes update the base register after the
  transfer, preserving the old store source when it is also the base register.
* Scalar stores now read their data source from bits 27..23 instead of the
  base-register field at bits 22..18. Doubleword load/store operands display
  register pairs in 32-bit and compact formats; nonaligned doubleword address
  offsets follow their encoded scaled/nonscaled `sc` bit. Odd pair selectors
  in 32-bit aligned doubleword forms remain undefined.
* The TI manual's grouped `LDB(U)` and `LDH(U)` headings now produce separate
  signed and unsigned load encodings. The previous table parse attached their
  layouts to the preceding mnemonics and could display `LDW` words as `INTSPU`.
  Generation now rejects memory diagrams under nonmemory mnemonics and any
  unconstrained opcode-map field.
* CI's synthetic image test scans its actual 48-byte size and checks that all
  12 instructions decode.
* Doubleword loads and stores now lift 64-bit transfers through overlapping
  odd:even register pairs in both endian modes, including compact stack forms.
  The common 16-bit integer multiplies and 16-by-32 `MPYLI` also lift to
  p-code; immediate multiply operands are signed five-bit values.
* `BDEC` and `BPOS` now show their signed fetch-packet-relative target and
  lift conditional branch behavior. Compact register `BNOP` branches through
  its register; compact `MVC` to `ILC` and common `EXT`/`EXTU` forms lift to
  data-flow p-code.
* Selected double-precision conversions, addition, multiplication and
  comparisons now use pair operands and floating-point p-code. `MVD` lifts
  its register copy; pipeline timing and floating-point status side effects
  remain outside the p-code model.
* `SUBC`, `ROTL` and `LMBD` lift their documented integer operations.
  Nonaligned word loads and stores use word-scaled offsets; nonaligned
  doubleword transfers retain doubleword scaling.
* `MPYLHU` and `PACK2` now lift their unsigned halfword multiply and
  halfword packing operations.
* The reverse cross-path forms of `SUBDP` now display the architectural
  source order and lift 64-bit subtraction. `MPY32` and its mixed-sign and
  unsigned pair forms, `MPYHL`/`MPYLH` halfword forms, `MPYI`, and `PACKL4`
  now lift their documented integer operations.

### Notes
* `buildExtension` does not compile SLEIGH. `tools/build.sh` (and CI) run
  `support/sleigh` first and verify that the produced zip contains the `.sla`
  files; without them the zip installs cleanly and then fails at import with
  "Unsupported language".
* Ghidra 12.1.3 has a defect in `GhidraSourceBundle.tryBuild`: a `javac`
  diagnostic with a null source turns the whole script-directory build into a
  `NullPointerException`, which is reported as the misleading
  `Failed to get OSGi bundle containing script`. If every Java script in a
  script directory suddenly stops loading, look for a compile error in a
  sibling `.java` file.
