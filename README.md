# ghidra-c6000

A free, open-source **Ghidra 12.x processor extension for the Texas Instruments
TMS320C6000 DSP family** (C64x, C64x+, C67x, C67x+ and C674x). It adds full32 and
compact 16-bit decoding, p-code semantics for the decompiler, the C6000 C calling
convention and C6000-specific analyzers. The implementation is based on TI's public
documentation (principally [SPRUFE8B](https://www.ti.com/lit/ug/sprufe8b/sprufe8b.pdf));
no disassembler source was copied, which is what allows the Apache-2.0 licence. See
[`NOTICE.md`](NOTICE.md) for provenance.

## Install

1. Download `ghidra_<version>_PUBLIC_<date>_C6000.zip` from
   [Releases](https://github.com/geepot/ghidra-c6000/releases), or
   [build it](#build).
2. In Ghidra: *File → Install Extensions*, **+**, pick the zip, restart Ghidra.

Each zip is tied to the Ghidra version it was built against. Releases include builds for
12.1.4 and 12.2; select the matching zip, or rebuild for another 12.x release.

## Quick start

- **Little-endian ELF:** just import it. An ELF loader opinion maps
  `EM_TI_C6000` (e_machine 140) to `C6000:LE:32:default`.
- **TI COFF executable (`.out`, `.x64P`), either byte order:** just import it. The COFF
  target id 0x0099 and the header's byte-order flag select the language. Relocations in
  object files and libraries are not applied.
- **Raw image or big-endian ELF:** in the import dialog choose the language
  yourself and, for a raw image, set the base address.

| Language id | Use |
|---|---|
| `C6000:LE:32:default` | little-endian C674x / C64x+ / C64x timing, shared superset decoder |
| `C6000:BE:32:default` | big-endian variant |
| `C6000:LE:32:analysis` / `C6000:BE:32:analysis` | simplified floating-point p-code for *reading* float-heavy code; flag values are not suitable for emulation |
| `C6000:LE:32:c67x` / `C6000:BE:32:c67x` | C67x / C67x+ cross-path timing with exact floating-point p-code |
| `C6000:LE:32:c67x-analysis` / `C6000:BE:32:c67x-analysis` | C67x / C67x+ cross-path timing with simplified floating-point p-code |
| `C6000:LE:32:dm642` / `C6000:BE:32:dm642` | TMS320DM642 (C64x): the `default` decoder plus the DM642 peripheral memory map, see [below](#tms320dm642-peripherals) |

Select a `c67x` variant explicitly for C67x/C67x+ images, including ELF imports.
ELF auto-selection continues to use `default`. C67x variants omit the C64x/C674x
cross-path stall from opted-in exact schedules (SPRU198K 6.3.2.2). They share the
existing superset decoder; per-device instruction legality, including TSCL/TSCH
availability, is not filtered. See [processor timing](docs/pipeline-schedules.md#processor-timing-selection).

### TMS320DM642 peripherals

Choose a `dm642` variant for an image that runs on a TMS320DM642. It decodes and times code exactly
like `default` (the DM642 is a C64x) and adds what the chip maps around the core, from the data manual
(SPRS200N): its 25 on-chip register windows and 9 data ports (Table 2-3) as volatile memory blocks, and
the 642 registers of its register tables by name (`EMIFA_GBLCTL`, `CCFG`, `L2WBINV`, `MAR128`, the EDMA,
McBSP, McASP, video port, PCI and GPIO registers, ...). The names are the manual's acronyms; only
`EMIFA_`, `MCASP0_` and `MDIO_` registers and the video ports (`VP0_` to `VP2_`) carry a prefix.

A register is not RAM. Without the volatile blocks the decompiler sees a store to `L2WBINV` followed by
a read of it, assumes it reads back what was written, and turns the usual "write 1, wait until it clears"
poll into an endless loop. The *C6000 Peripheral Registers* analyzer also defines each named register as a
32-bit value, so the listing and the decompiler show `EMIFA_SDCTL = 0x57116000;` and not
`Ram01800018 = 0x57116000;`. Internal RAM (`0x0` to `0x3FFFF`) and the external memory spaces (from
`0x80000000`) are left to the loader because they belong to the image and the board.

A raw binary also needs an entry point before auto-analysis finds code. In the GUI,
navigate to the address and use the native **C6000 → Set Entry Point Here** action
(or `C6000SetEntry.java` from Script Manager); in headless
Ghidra, use `-preScript C6000SetEntry.java <hexaddr>`. The script rejects headless
imports without an address or an address outside loaded memory. Compact packets decode
only after the packet analyzer has primed the decode context, which auto-analysis does
before disassembly.

When upgrading an existing program, keep a packed backup first and re-run auto-analysis
afterwards. In v1.3.0 the little-endian languages become version 2.0: their context
register grows to 64 bits, as in big-endian, and Ghidra migrates saved little-endian
programs on open, carrying every context field over by name. Review the exact schedules
of an upgraded program again, because a review hashes the context register's value.
Ghidra's re-disassembly during the upgrade can drop an instruction after a delay window
that mixes 32-bit and compact instructions (Ghidra
[#10242](https://github.com/NationalSecurityAgency/ghidra/issues/10242)); re-import
when the listing must match a fresh analysis exactly. After v1.3.0 all languages become version 3.1 (a 256-bit context register for staged
packet writes, latched branches and software loops), with the same migration and the same caution.
In v1.2.0 the big-endian languages
became version 2.0 (issue #31). See the
[migration notes](docs/internals.md#language-prototype-migration), including annotation
and existing error-bookmark handling.

## Native CodeBrowser tools

Enable **C6000Plugin** through **File → Configure → Configure All Plugins**, then
open **Analysis → C6000 → Processor Tools**. The dockable panel shows the current
processor model, packet, function and schedule state. Native Listing/menu actions
set raw-image entry points and preview, enable, validate or disable exact schedules.
They use cancellable Ghidra tasks, source-bound reviews and Undo; no scripts or JSON
manifests are required. See the [native tools guide](docs/native-ui.md).

The processor languages, ABI, automatic analyzers and decompiler injection are
available independently of this optional GUI plugin.

## Features and limitations

| Area | State |
|---|---|
| 32-bit decode | broad SPRUFE8B §3.12 coverage, legacy `MVC`, C64x+ `LL`/`SL`/`CMTL`; unknown words stay undefined rather than guessed |
| Compact 16-bit fetch packets | supported forms decode using the fetch-packet header (appendices C.4, D.4, E.4, F.4, G.3, H.4) |
| Branches and calls | PCE1-relative targets; delayed `B` + `ADDKPC` calls and `B3` returns recovered by analyzers |
| P-code | integer ALU, multiplies, saturating and packed arithmetic, bit fields, linear and AMR circular addressing, loads/stores, single- and selected double-precision FP, compares, shifts, branches, `MVC`; no unimplemented-instruction placeholders remain |
| Software loops (`SPLOOP` family) | decoded, lifted as loops where the body can run in listed order and annotated with bookmarks; a separate cycle scheduler replays loop buffers (`C6000LoopReplay.java`) |
| Exact packet timing (explicit opt-in) | bounded per-function schedules for supported instruction phases, overlapping branches and normal software loops; complete reviewed traces with sequential leaf calls use normal decompiler injection; unsupported contracts are refused |
| Calling convention | TI C6000 C ABI (A4/B4/A6/B6… arguments, A4 return, B3 return address, B15 stack) |
| Function ID | `tools/gen_fid.py` generator only; no database shipped (TI licence) |

Main limitations:

- Default instruction lifting handles each instruction separately; packet
  parallelism and result latency require a supported, explicitly enabled
  [exact packet schedule](docs/pipeline-schedules.md) with a proved entry contract.
  Proven unconditional B/BNOP windows and CALLP packet companions use native
  delay p-code; see the documented mixed-width emulator limitation.
- Closed-call decompilation requires explicit plans and reviewed entry assumptions.
  It supports sequential leaf calls; nested calls and arbitrary indirect targets
  remain unsupported, and recovered C may inline helper effects.
- Constant propagation is bounded to 512-byte windows to avoid heap
  exhaustion on large images.
- Floating-point status flags are incomplete for some instructions, and
  reciprocal-estimate seeds are not proven bit-exact.
- Linked-word operations and `IDLE` lift to named events for an external
  monitor or scheduler.
- Instruction and timing coverage is bounded by the documented models and
  regression fixtures; it is not a complete hardware-emulation contract.
- C66x-specific instructions are a known gap. There is no C66x language variant
  or complete C66x ISA support; see [limitations](docs/limitations.md#processor-families).

More detail:

- [docs/limitations.md](docs/limitations.md): every known limitation, including the software-loop model.
- [docs/internals.md](docs/internals.md): compact packets, execute packets and delay slots, branch targets, analyzers, calling convention, source layout.
- [docs/verification.md](docs/verification.md): reproducible checks, retained results, and optional corpus/GNU-oracle comparisons.
- [docs/pipeline-schedules.md](docs/pipeline-schedules.md): exact timing contracts, supported phases and refusal boundaries.
- [docs/software-loop-conformance.md](docs/software-loop-conformance.md): the software-loop behaviour contract for an emulator.
- [docs/release.md](docs/release.md): release compatibility and publishing checklist.

## Build

Requirements: **Ghidra 12.x** and the JDK it declares in `Ghidra/application.properties`
(`application.java.min`): **JDK 21** for 12.0 and 12.1, **JDK 25** for 12.2. The build
script selects this version when `JAVA_HOME` is unset and rejects an explicitly
configured JDK that is too old.

```sh
tools/build.sh                             # compile SLEIGH, build dist/*_C6000.zip
tools/build.sh --install /path/to/ghidra   # ... and unzip it into <ghidra>/Ghidra/Extensions
```

Set `GHIDRA_INSTALL_DIR` and `JAVA_HOME` if Ghidra and that JDK are not in Homebrew's
default locations. Gradle's `buildExtension` compiles every `.slaspec` first (the
`compileSleigh` task), so even a plain `gradlew buildExtension` yields a zip with the
`.sla` files; a zip without them would install cleanly and then fail at import with
`Unsupported language`. `build.sh` adds the verification: archive integrity, all four
compiled language variants, the loader opinion, extension JAR and compatibility
version. It also rejects local research, scratch and cache files. The verified zip path is recorded in `$GHIDRA_WORK/archive-path.txt`
(`scratch/build/archive-path.txt` by default).

To try a build in Ghidra without touching its installation, use Gradle's development
tasks. They install into Ghidra's per-user extensions directory (for example
`~/.config/ghidra/ghidra_<version>_PUBLIC/Extensions`, `~/Library/ghidra/...` on macOS, or under `%APPDATA%` on Windows)
instead of unpacking into the installation as `build.sh --install` does. Run them with
the wrapper Ghidra ships, `$GHIDRA_INSTALL_DIR/support/gradle/gradlew`:

- `installExtension` builds the extension and replaces any earlier copy there;
- `uninstallExtension` removes it;
- `runInGhidra` installs it and starts Ghidra.

Set `GHIDRA_USER_EXTENSIONS_DIR` (or pass `-PGHIDRA_USER_EXTENSIONS_DIR=<dir>`) to use
another directory.

## Testing

```sh
python3 tools/verify.py --jobs 2            # build and run LE/BE release regressions
python3 tools/verify.py --with-ti --jobs 2  # also require TI-assembled fixtures
```

CI ([`build.yml`](.github/workflows/build.yml)) runs the same core suite on Ghidra
12.1.4 and 12.2. It checks the packaged extension in a fresh scratch
installation, including decode, native flow, exact packet scheduling and floating-point
execution. Logs and a JSON summary are retained. The additional TI-assembled checks
require a local C6000 compiler/assembler.

Beyond that, [docs/verification.md](docs/verification.md) describes:

- `C6000CorpusTest.java`, which linearly decodes any image you pass (path, base,
  offset, length) and reports instruction counts, placeholders and undecoded
  slots.
- `tools/oracle_compare.py` and the `audit_*_oracle.py` scripts, which compare
  listings against GNU `objdump -m tic6x` on supplied images and generated
  full32 and compact encoding samples.
- `tests/fixtures/*.py` generators plus matching `ghidra_scripts/C6000*Test.java`
  scripts, which execute p-code in Ghidra's emulator against expected results
  in both endian modes.

## Contributing

Bug reports and pull requests are welcome; see [CONTRIBUTING.md](CONTRIBUTING.md). For a
wrong decode or wrong semantics, please use the
[issue template](https://github.com/geepot/ghidra-c6000/issues/new?template=wrong-decode.md)
and include the address, the bytes, and what you expected.

## Licence

Apache License 2.0; see [`LICENSE`](LICENSE) and [`NOTICE.md`](NOTICE.md). Ghidra is a
separate Apache-2.0 project of the NSA; this extension is not part of it.
