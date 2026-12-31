#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Build and verify a release candidate in an isolated Ghidra copy (no firmware)."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from zipfile import ZipFile

from check_archive import check_archive

ROOT = Path(__file__).resolve().parents[1]
# fixture, generated manifests, [(script suffix, arguments, success marker)], analysis
def case(fixture, script, marker, manifest="tsv", args=None, analysis=False):
    manifests = [f"cases.{manifest}"] if manifest else []
    return (fixture, manifests, [(script, args if args is not None else manifests, marker)], analysis)


CORE = [
    case("smoke", "Corpus", "C6000_PCODE_OK", None,
         ["image", "input.bin", "0x1000", "0", "48"]),
    case("compact-header-collision", "CompactHeader", "C6000_COMPACT_HEADER_OK", None),
    case("landing-pairs", "LandingPairs", "C6000_LANDING_PAIRS_OK", None),
    case("irp-nrp", "IrpNrp", "C6000_IRP_NRP_OK"),
    case("address-immediate", "AddressImmediate", "C6000_ADDRESS_IMMEDIATE_OK"),
    case("arithmetic-forms", "ArithmeticForms", "C6000_ARITH_FORMS_OK"),
    case("compact-saturation", "CompactSaturation", "C6000_COMPACT_SAT_OK"),
    case("compare-forms", "CompareForms", "C6000_COMPARE_FORMS_OK"),
    case("float-compare", "FloatCompare", "C6000_FLOAT_COMPARE_OK"),
    case("interrupt-control", "InterruptControl", "C6000_INTERRUPT_CONTROL_OK"),
    case("linked-word", "LinkedWord", "C6000_LINKED_WORD_OK"),
    case("logical-immediate", "LogicalImmediate", "C6000_LOGICAL_IMMEDIATE_OK"),
    case("mpy2", "Mpy2", "C6000_PAIRED_MULTIPLY_OK"),
    case("mpyid", "Mpyid", "C6000_MPYID_OK"),
    case("mvkh", "Mvkh", "C6000_MVKH_OK"),
    case("pair-unary", "PairUnary", "C6000_PAIR_UNARY_OK"),
    case("software-exception", "SoftwareException", "C6000_SOFTWARE_EXCEPTION_OK"),
    case("compact-operands", "CompactOperands", "C6000_COMPACT_OPERANDS_OK"),
    case("compact-predicated-mvk", "CompactPredicatedMvk", "C6000_COMPACT_PREDICATED_MVK_OK", "json"),
    case("compact-move-memory", "CompactMoveMemory", "C6000_COMPACT_MOVE_MEMORY_OK"),
    case("compact-memory", "CompactMemory", "C6000_COMPACT_MEMORY_OK", "json"),
    case("compact-compare-destination", "CompactCompareDestination", "C6000_COMPACT_COMPARE_DESTINATION_OK"),
    case("full32-encoding-info", "Full32EncodingInfo", "C6000_FULL32_ENCODING_INFO_OK"),
    case("mnemonic-prototypes", "MnemonicPrototypes", "C6000_MNEMONIC_PROTOTYPES_OK", None),
    case("reserved-predicate", "ReservedPredicate", "C6000_RESERVED_PREDICATE_OK"),
    case("return-delay", "ReturnDelay", "C6000_RETURN_DELAY_OK"),
    case("preempted-jump", "PreemptedJump", "C6000_PREEMPTED_JUMP_OK", None, analysis=True),
    case("packet-call", "PacketCall", "C6000_PACKET_CALL_OK"),
    case("peer-cancel", "PeerCancel", "C6000_PEER_CANCEL_OK", "json"),
    # The refusal script constructs its own memory blocks outside this small image.
    case("branch-flow", "DelaySafety", "C6000_DELAY_SAFETY_OK", args=[]),
    case("branch-flow", "FlowTarget", "C6000_FLOW_TARGET_OK"),
    case("delayed-call", "DelayedCall", "C6000_DELAYED_CALL_OK", None, analysis=True),
    case("compact-entry-window", "CompactEntryWindow", "C6000_COMPACT_ENTRY_WINDOW_OK", None, analysis=True),
    case("far-call-pair", "FarCallPair", "C6000_FAR_CALL_PAIR_OK", None, analysis=True),
    case("batch-shared-target", "BatchSharedTarget", "C6000_BATCH_SHARED_TARGET_OK", None, analysis=True),
    case("delayed-call-timing", "DelayedCallTiming", "C6000_DELAYED_CALL_TIMING_OK", "json", ["check", "cases.json"], analysis=True),
    case("idle-call", "IdleCall", "C6000_IDLE_CALL_OK", None, analysis=True),
    case("named-case-fold", "NamedCaseFold", "C6000_NAMED_CASE_FOLD_OK", None, analysis=True),
    case("ldw-align-call", "LdwAlignCall", "C6000_LDW_ALIGN_CALL_OK", None, analysis=True),
    case("predicate-rewrite", "PredicateRewrite", "C6000_PREDICATE_REWRITE_OK", None, analysis=True),
    case("latched-call-link", "LatchedCallLink", "C6000_LATCHED_CALL_LINK_OK", None, analysis=True),
    case("landing-window", "LandingWindow", "C6000_LANDING_WINDOW_OK", None, analysis=True),
    case("named-landing-reach", "NamedLandingReach", "C6000_NAMED_LANDING_REACH_OK", None, analysis=True),
    case("entry-call", "EntryCall", "C6000_ENTRY_CALL_OK", None, analysis=True),
    case("interrupt-table", "InterruptTable", "C6000_INTERRUPT_TABLE_OK", None, analysis=True),
    case("auto-init", "AutoInit", "C6000_AUTO_INIT_OK", None, analysis=True),
    case("auto-init-coff", "AutoInitCoff", "C6000_AUTO_INIT_COFF_OK", None, analysis=True),
    case("auto-init-coff-decoded", "AutoInitCoff", "C6000_AUTO_INIT_COFF_OK", None, ["decoded"], analysis=True),
    case("device-map", "DeviceMap", "C6000_DEVICE_MAP_OK", None, ["on"], analysis=True),
    case("device-map-off", "DeviceMap", "C6000_DEVICE_MAP_OK", None, ["off"], analysis=True),
    case("device-map-family", "DeviceMap", "C6000_DEVICE_MAP_OK", None, ["family"], analysis=True),
    case("device-map-c6747", "DeviceMap", "C6000_DEVICE_MAP_OK", None, ["c6747"], analysis=True),
    case("device-map-weak", "DeviceMap", "C6000_DEVICE_MAP_OK", None, ["weak"], analysis=True),
    case("device-map-unlock", "DeviceMap", "C6000_DEVICE_MAP_OK", None, ["unlock"], analysis=True),
    case("device-map-stores", "DeviceMap", "C6000_DEVICE_MAP_OK", None, ["unlock"], analysis=True),
    case("device-map-refs", "DeviceMap", "C6000_DEVICE_MAP_OK", None, ["refs"], analysis=True),
    case("device-map-callback", "DeviceMap", "C6000_DEVICE_MAP_OK", None, ["callback"], analysis=True),
    case("device-map-pointer", "DeviceMap", "C6000_DEVICE_MAP_OK", None, ["pointer"], analysis=True),
    case("device-map-variable", "DeviceMapVariable", "C6000_DEVICE_MAP_VARIABLE_OK", None, analysis=True),
    case("device-map-option", "DeviceMap", "C6000_DEVICE_MAP_OK", None, ["option"], analysis=True),
    case("device-map-dm6446", "DeviceMap", "C6000_DEVICE_MAP_OK", None, ["dm6446"], analysis=True),
    case("device-map-dm6446-auto", "DeviceMap", "C6000_DEVICE_MAP_OK", None, ["dm6446-auto"], analysis=True),
    case("unreferenced", "Unreferenced", "C6000_UNREFERENCED_OFF_OK", None, ["off"], analysis=True),
    case("unreferenced-on", "Unreferenced", "C6000_UNREFERENCED_ON_OK", None, ["on"], analysis=True),
    case("wide-call-window", "WideCallWindow", "C6000_WIDE_CALL_WINDOW_OK", None, analysis=True),
    case("call-packet-slots", "CallPacketSlots", "C6000_CALL_PACKET_SLOTS_OK", None, analysis=True),
    case("tail-call-slots", "TailCallSlots", "C6000_TAIL_CALL_SLOTS_OK", None, analysis=True),
    case("packet-window-fallthrough", "PacketWindowFallthrough", "C6000_PACKET_WINDOW_FALLTHROUGH_OK", None, analysis=True),
    case("delayed-call-safety", "DelayedCallSafety", "C6000_DELAYED_CALL_SAFETY_OK", "json"),
    case("abi-pairs", "AbiPairs", "C6000_ABI_PAIRS_OK", None, analysis=True),
    case("circular-mask-switch", "CircularMaskSwitch", "C6000_CIRCULAR_MASK_SWITCH_OK", None, []),
    case("complementary-returns", "ComplementaryReturns", "C6000_COMPLEMENTARY_RETURNS_OK", None, analysis=True),
    case("control-writes", "ControlWrites", "C6000_CONTROL_WRITES_OK", None, analysis=True),
    case("saved-pairs", "SavedPairs", "C6000_SAVED_PAIRS_OK", None, analysis=True),
    case("abi-stack-ilc", "AbiStackIlc", "C6000_ABI_STACK_ILC_OK", None, analysis=True),
    case("return-window-entry", "ReturnWindowEntry", "C6000_RETURN_WINDOW_ENTRY_OK", None, analysis=True),
    case("return-window-switch", "ReturnWindowSwitch", "C6000_RETURN_WINDOW_SWITCH_OK", None, analysis=True),
    case("return-window-hole", "ReturnWindowSwitch", "C6000_RETURN_WINDOW_SWITCH_OK", None, ["hole"], analysis=True),
    case("latched-routine", "LatchedRoutine", "C6000_LATCHED_ROUTINE_OK", None, analysis=True),
    case("latch-pc-input", "LatchPcInput", "C6000_LATCH_PC_INPUT_OK", None, analysis=True),
    case("latched-call-loop", "LatchedCallLoop", "C6000_LATCHED_CALL_LOOP_OK", None, analysis=True),
    case("shared-landing-kinds", "SharedLandingKinds", "C6000_SHARED_LANDING_KINDS_OK", None, analysis=True),
    case("nest-window-sure", "NestWindowSure", "C6000_NEST_WINDOW_SURE_OK", None, analysis=True),
    case("native-nested-window", "NativeNestedWindow", "C6000_NATIVE_NESTED_WINDOW_OK", None, analysis=True),
    case("register-call-flow", "RegisterCallFlow", "C6000_REGISTER_CALL_FLOW_OK", None, analysis=True),
    case("return-in-last-nop", "ReturnInLastNop", "C6000_RETURN_IN_LAST_NOP_OK", None, analysis=True),
    case("switch-order", "SwitchOrder", "C6000_SWITCH_ORDER_OK", None, analysis=True),
    case("guarded-switch", "GuardedSwitch", "C6000_GUARDED_SWITCH_OK", None, analysis=True),
    case("early-guard-switch", "EarlyGuardSwitch", "C6000_EARLY_GUARD_SWITCH_OK", None, analysis=True),
    case("latched-switch", "LatchedSwitch", "C6000_LATCHED_SWITCH_OK", None, analysis=True),
    case("copied-flag-switch", "CopiedFlagSwitch", "C6000_COPIED_FLAG_SWITCH_OK", None, analysis=True),
    case("signed-range-switch", "SignedRangeSwitch", "C6000_SIGNED_RANGE_SWITCH_OK", None, analysis=True),
    case("signed-range-switch-protected", "SignedRangeSwitch", "C6000_SIGNED_RANGE_SWITCH_OK", None, ["protected"], analysis=True),
    case("latched-switch-flows", "LatchedSwitchFlows", "C6000_LATCHED_SWITCH_FLOWS_OK", None, analysis=True),
    case("switch-path-flags", "SwitchPathFlags", "C6000_SWITCH_PATH_FLAGS_OK", None, analysis=True),
    case("switch-far-limit", "SwitchFarLimit", "C6000_SWITCH_FAR_LIMIT_OK", None, analysis=True),
    case("empty-table-walk", "EmptyTableWalk", "C6000_EMPTY_TABLE_WALK_OK", None, analysis=True),
    case("shared-landing-fallthrough", "SharedLandingFallthrough", "C6000_SHARED_LANDING_FALLTHROUGH_OK", None, analysis=True),
    case("unreached-call-landing", "UnreachedCallLanding", "C6000_UNREACHED_CALL_LANDING_OK", None, analysis=True),
    case("unreached-call-target", "UnreachedCallLanding", "C6000_UNREACHED_CALL_TARGET_OK", None, ["target"], analysis=True),
    case("settled-switch-cases", "SettledSwitch", "C6000_SETTLED_SWITCH_OK", None, analysis=True),
    case("case-function-switch", "CaseFunctionSwitch", "C6000_CASE_FUNCTION_SWITCH_OK", None, analysis=True),
    case("protected-load-branch", "ProtectedLoadBranch", "C6000_PROTECTED_LOAD_BRANCH_OK", None, analysis=True),
    case("protected-load-window", "ProtectedLoadWindow", "C6000_PROTECTED_LOAD_WINDOW_OK", None, analysis=True),
    case("switch-head", "SwitchHead", "C6000_SWITCH_HEAD_OK", None, analysis=True),
    case("interrupt-table-word", "InterruptTableWord", "C6000_INTERRUPT_TABLE_WORD_OK", None, analysis=True),
    case("code-pointer-header", "CodePointerHeader", "C6000_CODE_POINTER_HEADER_OK", None, analysis=True),
    case("code-pointer-stray", "CodePointerStray", "C6000_CODE_POINTER_STRAY_OK", None, analysis=True),
    case("code-pointer-slots", "CodePointerHeader", "C6000_CODE_POINTER_HEADER_OK", None, ["slots"], analysis=True),
    case("link-copy-return", "LinkCopyReturn", "C6000_LINK_COPY_RETURN_OK", None, analysis=True),
    case("stub-call-link", "StubCallLink", "C6000_STUB_CALL_LINK_OK", None, analysis=True),
    case("latch-sure-reach", "LatchSureReach", "C6000_LATCH_SURE_REACH_OK", None, analysis=True),
    case("call-return-push", "CallReturn", "C6000_CALL_RETURN_OK", None, analysis=True),
    case("call-return-relift", "CallReturn", "C6000_CALL_RETURN_OK", None, ["relift"], analysis=True),
    case("call-return-relift-shared", "CallReturn", "C6000_CALL_RETURN_OK", None, ["shared"], analysis=True),
    case("latch-way-in", "LatchWayIn", "C6000_LATCH_WAY_IN_OK", None, analysis=True),
    case("latch-gone-call", "LatchGoneCall", "C6000_LATCH_GONE_CALL_OK", None, analysis=True),
    case("latch-overtaken-jump", "LatchOvertakenJump", "C6000_LATCH_OVERTAKEN_JUMP_OK", None, analysis=True),
    case("chained-calls", "ChainedCalls", "C6000_CHAINED_CALLS_OK", None, analysis=True),
    case("latch-look-back", "LatchLookBack", "C6000_LATCH_LOOK_BACK_OK", None, analysis=True),
    case("split-link-own", "SplitLinkOwn", "C6000_SPLIT_LINK_OWN_OK", None, analysis=True),
    case("jumped-over-write", "JumpedOverWrite", "C6000_JUMPED_OVER_WRITE_OK", None, analysis=True),
    case("latch-late-landing", "LatchLateLanding", "C6000_LATCH_LATE_LANDING_OK", None, analysis=True),
    case("compact-bnop-five", "CompactBnopFive", "C6000_COMPACT_BNOP_FIVE_OK", None, analysis=True),
    case("latch-untaken-call", "LatchUntakenCall", "C6000_LATCH_UNTAKEN_CALL_OK", None, analysis=True),
    case("latch-next-nest", "LatchNextNest", "C6000_LATCH_NEXT_NEST_OK", None, analysis=True),
    case("latch-real-ways", "LatchRealWays", "C6000_LATCH_REAL_WAYS_OK", None, analysis=True),
    case("latch-way-facts", "LatchWayFacts", "C6000_LATCH_WAY_FACTS_OK", None, analysis=True),
    case("latch-not-a-call", "LatchNotACall", "C6000_LATCH_NOT_A_CALL_OK", None, analysis=True),
    case("latch-before-entry", "LatchBeforeEntry", "C6000_LATCH_BEFORE_ENTRY_OK", None, analysis=True),
    case("latch-next-nest-late", "LatchNextNest", "C6000_LATCH_NEXT_NEST_OK", None, analysis=True),
    case("latch-after-nest", "LatchAfterNest", "C6000_LATCH_AFTER_NEST_OK", None, analysis=True),
    case("latch-front-code", "LatchFrontCode", "C6000_LATCH_FRONT_CODE_OK", None, analysis=True),
    case("latch-known-way", "LatchKnownWay", "C6000_LATCH_KNOWN_WAY_OK", None, analysis=True),
    case("slot-without-branch", "SlotWithoutBranch", "C6000_SLOT_WITHOUT_BRANCH_OK", None, analysis=True),
    case("prototypes", "Prototypes", "C6000_PROTOTYPES_OK", None, analysis=True),
    case("parallel-inputs", "ParallelInputs", "C6000_PARALLEL_INPUTS_OK", analysis=True),
    case("wrapper-return", "WrapperReturn", "C6000_WRAPPER_RETURN_OK", None, analysis=True),
    case("return-landing", "ReturnLanding", "C6000_RETURN_LANDING_OK", None, analysis=True),
    case("return-landing-body", "ReturnLanding", "C6000_RETURN_LANDING_OK", None, ["body"], analysis=True),
    case("return-landing-switch", "ReturnLanding", "C6000_RETURN_LANDING_OK", None, ["switch"], analysis=True),
    case("return-landing-owned", "ReturnLanding", "C6000_RETURN_LANDING_OK", None, ["owned"], analysis=True),
    case("return-landing-narrow", "ReturnLanding", "C6000_RETURN_LANDING_OK", None, ["narrow"], analysis=True),
    ("jump-table", [], [("JumpTable", [], "C6000_JUMP_TABLE_OK"),
                        ("SwitchOwnership", [], "C6000_SWITCH_OWNERSHIP_OK")], True),
    case("constant-branch-target", "ConstantBranchTarget", "C6000_CONSTANT_BRANCH_TARGET_OK",
         args=["check", "cases.tsv"], analysis=True),
    case("predicated-register-branch", "PredicatedBranch", "C6000_PREDICATED_BRANCH_OK", analysis=True),
    case("register-call", "RegisterCall", "C6000_REGISTER_CALL_OK", None, analysis=True),
    case("b3-call", "B3Call", "C6000_B3_CALL_OK", None, analysis=True),
    case("low-half-reference", "LowHalfReference", "C6000_LOW_HALF_REFERENCE_OK", None, analysis=True),
    case("min-absolute-reference", "MinAbsoluteReference", "C6000_MIN_ABSOLUTE_REFERENCE_OK", None, analysis=True),
    case("branch-target-pointer", "BranchTargetPointer", "C6000_BRANCH_TARGET_POINTER_OK", None, analysis=True),
    case("table-fall", "TableFall", "C6000_TABLE_FALL_OK", None, analysis=True),
    case("entered-window", "EnteredWindow", "C6000_ENTERED_WINDOW_OK", None, analysis=True),
    case("callback-past-header", "CallbackPastHeader", "C6000_CALLBACK_PAST_HEADER_OK", None, analysis=True),
    case("entered-idle-tail", "EnteredIdleTail", "C6000_ENTERED_IDLE_TAIL_OK", None, analysis=True),
    case("delay-cancel", "DelayCancel", "C6000_DELAY_CANCEL_OK", "json"),
    case("far-entry", "FarEntry", "C6000_FAR_ENTRY_OK", "json"),
    case("register-branch-tail", "RegisterBranchTail", "C6000_REGISTER_BRANCH_TAIL_OK", None, ["check"], analysis=True),
    case("upgrade-v1", "ElfCompact", "C6000_ELF_COMPACT_OK", None, ["upgraded"]),
    case("upgrade-v3", "UpgradeV3", "C6000_UPGRADE_V3_OK", None),
    case("delay-window-forms", "DelayWindowForms", "C6000_DELAY_WINDOW_FORMS_OK", None, ["check"], analysis=True),
    case("switch-case-past-end", "SwitchCasePastEnd", "C6000_SWITCH_CASE_PAST_END_OK", None, analysis=True),
    case("pipeline-schedule", "PipelineSemantics", "C6000_PIPELINE_SEMANTICS_OK", None, ["decompiler.xml"]),
    case("pipeline-c67x", "PipelineCpu", "C6000_PIPELINE_CPU_OK", "json"),
    case("pipeline-resources", "PipelineResources", "C6000_PIPELINE_RESOURCES_OK", "json"),
    case("pipeline-call-contracts", "PipelineCallContract", "C6000_PIPELINE_CALL_CONTRACT_OK", "json", ["cases.json", "results.json"]),
    case("pipeline-contracts", "PipelineContract", "C6000_PIPELINE_CONTRACT_OK", "json"),
    case("pipeline-float", "PipelineFloat", "C6000_PIPELINE_FLOAT_OK"),
    case("pipeline-dp", "PipelineDp", "C6000_PIPELINE_DP_OK", "json", ["cases.json", "decompile"]),
    case("pipeline-dp-arithmetic", "PipelineDp", "C6000_PIPELINE_DP_OK", "json"),
    case("pipeline-dp-read-timing", "PipelineDp", "C6000_PIPELINE_DP_OK", "json", ["cases.json", "decompile"]),
    case("pipeline-loop", "PipelineDp", "C6000_PIPELINE_DP_OK", "json", ["cases.json", "decompile"]),
    case("loop-counter-proof", "LoopCounterProof", "C6000_LOOP_COUNTER_PROOF_OK", "json"),
    case("pipeline-counter-branch", "PipelineCounterBranch", "C6000_PIPELINE_COUNTER_BRANCH_OK", "json"),
    case("pipeline-bnop", "PipelineBnop", "C6000_PIPELINE_BNOP_OK", "json"),
    case("pipeline-pointer-branch", "PipelinePointerBranch", "C6000_PIPELINE_POINTER_BRANCH_OK", "json"),
    case("pipeline-predicated-return", "PipelinePredicatedReturn", "C6000_PIPELINE_PREDICATED_RETURN_OK", "json"),
    case("pipeline-sat", "PipelineSat", "C6000_PIPELINE_SAT_OK", "json"),
    ("nested-window-schedule", [], [("NestedWindowSchedule", [], "C6000_NESTED_WINDOW_SCHEDULE_OK"),
                                    ("WindowNeighbour", [], "C6000_WINDOW_NEIGHBOUR_OK")], True),
    case("pipeline-andn", "PipelineAndn", "C6000_PIPELINE_ANDN_OK", "json"),
    case("pipeline-pack", "PipelinePack", "C6000_PIPELINE_PACK_OK", "json"),
    case("pipeline-scalar-ops", "PipelineScalarOps", "C6000_PIPELINE_SCALAR_OPS_OK", "json"),
    case("pipeline-rotl", "PipelineRotl", "C6000_PIPELINE_ROTL_OK", "json"),
    case("pipeline-mpyli", "PipelineMpyli", "C6000_PIPELINE_MPYLI_OK", "json"),
    case("pipeline-load-alias", "PipelineLoadAlias", "C6000_PIPELINE_LOAD_ALIAS_OK", "json"),
    case("pipeline-predicated-collision", "PipelinePredicatedCollision", "C6000_PIPELINE_PREDICATED_COLLISION_OK", "json"),
    case("pipeline-calls", "PipelineCalls", "C6000_PIPELINE_CALLS_OK", "json", ["cases.json", "results.json"]),
    case("closed-call", "ClosedCallTrace", "CLOSED_CALL_TRACE_TEST_OK", "json",
         ["cases.json", "results.json"]),
    case("exact-fp-selection", "ExactFloatSelection", "C6000_EXACT_FLOAT_SELECTION_OK"),
    case("float-addsub-sp", "FloatAdd", "C6000_FLOAT_ADD_OK"),
    case("mpysp", "FloatMultiply", "C6000_FLOAT_MULTIPLY_OK"),
    case("mpysp2dp", "FloatMultiply", "C6000_FLOAT_MULTIPLY_OK"),
    case("dpsp", "ConvertStatus", "C6000_CONVERT_STATUS_OK"),
    case("int-to-sp", "ConvertStatus", "C6000_CONVERT_STATUS_OK"),
    ("float-dp-arithmetic", ["add.tsv", "mul.tsv"],
     [("FloatAdd", ["add.tsv"], "C6000_FLOAT_ADD_OK"),
      ("FloatMultiply", ["mul.tsv"], "C6000_FLOAT_MULTIPLY_OK")], False),

    case("compact-dstk", "CompactDstk", "C6000_COMPACT_DSTK_OK"),
    case("compact-dstk", "PacketScope", "C6000_PACKET_SCOPE_OK"),
    case("compact-ndw", "CompactNdw", "C6000_COMPACT_NDW_OK"),
    case("long-arith", "LongArithmetic", "C6000_LONG_ARITH_OK", None),
    case("nop-count", "NopCount", "C6000_NOP_COUNT_OK"),
    case("compact-cross", "CompactCross", "C6000_COMPACT_CROSS_OK"),
    case("compact-cmpdst", "CompactCmpDst", "C6000_COMPACT_CMPDST_OK"),
    case("gmpy4", "Gmpy4", "C6000_GMPY4_OK"),
    case("word-shifts", "WordShifts", "C6000_WORD_SHIFTS_OK"),
    case("fp-int", "FpConvert", "C6000_FP_INT_OK"),
    case("dp-int", "DpConvert", "C6000_DP_INT_OK"),
    case("reciprocal", "UnaryStatus", "C6000_UNARY_STATUS_OK"),
    case("dp-convert-src1", "DpConvertSource", "C6000_DP_CONVERT_SOURCE_OK"),
    case("unary-dp-src1", "UnaryDpSource", "C6000_UNARY_DP_SOURCE_OK"),
    case("mvc-control", "MvcControl", "C6000_MVC_CONTROL_OK"),
    case("mvc-tscl", "MvcControl", "C6000_MVC_CONTROL_OK"),
    case("pipeline-tsc", "PipelineTsc", "C6000_PIPELINE_TSC_OK", None),
    case("circular-addressing", "CircularAddress", "C6000_CIRCULAR_ADDRESS_OK"),
    case("nonalign-circular", "NonalignedCircular", "C6000_NONALIGNED_CIRCULAR_OK"),
    case("analysis-float", "AnalysisFloat", "C6000_ANALYSIS_FLOAT_OK", "json"),
    case("fp-status-parity", "FpStatusParity", "C6000_FP_STATUS_PARITY_OK"),
    case("analysis-nonaligned", "AnalysisNonaligned", "C6000_ANALYSIS_NONALIGNED_OK"),
    case("elf-local-label", "ElfLocalLabel", "C6000_ELF_LOCAL_LABEL_OK", None, analysis=True),
    case("elf-asm-label", "ElfAsmLabel", "C6000_ELF_ASM_LABEL_OK", None, analysis=True),
    case("elf-compact", "ElfCompact", "C6000_ELF_COMPACT_OK", None, analysis=True),
    case("elf-code-pointer", "ElfCodePointer", "C6000_ELF_CODE_POINTER_OK", None, analysis=True),
    case("elf-code-pointer-callp", "ElfCodePointer", "C6000_ELF_CODE_POINTER_OK", None, ["80008080"], analysis=True),
    case("data-page", "DataPage", "C6000_DATA_PAGE_OK", None, ["one"], analysis=True),
    case("data-page-two", "DataPage", "C6000_DATA_PAGE_OK", None, ["none"], analysis=True),
    case("data-page-other", "DataPage", "C6000_DATA_PAGE_OK", None, ["none"], analysis=True),
    case("data-page-borrow", "DataPage", "C6000_DATA_PAGE_OK", None, ["one"], analysis=True),
    case("data-page-borrow-call", "DataPage", "C6000_DATA_PAGE_OK", None, ["none"], analysis=True),
    case("data-page-blocks", "DataPage", "C6000_DATA_PAGE_OK", None, ["blocks"], analysis=True),
    case("data-page-late", "DataPage", "C6000_DATA_PAGE_OK", None, ["late"], analysis=True),
    case("switch-cases-past-function", "SwitchCasesPastFunction", "C6000_SWITCH_CASES_PAST_FUNCTION_OK", None, analysis=True),
    case("tail-jump-stub", "TailJumpStub", "C6000_TAIL_JUMP_STUB_OK", None, analysis=True),
    case("compact-window-follow", "CompactWindowFollow", "C6000_COMPACT_WINDOW_FOLLOW_OK", None, analysis=True),
    case("implied-guard", "ImpliedGuard", "C6000_IMPLIED_GUARD_OK", None, analysis=True),
    case("implied-guard-loop", "ImpliedGuard", "C6000_IMPLIED_GUARD_OK", None, ["loop"], analysis=True),
    case("predicate-region", "PredicateRegion", "C6000_PREDICATE_REGION_OK", None, analysis=True),
    case("sploop-ilc", "SploopIlc", "C6000_SPLOOP_ILC_OK", None, analysis=True),
    case("sploop-count", "SploopCount", "C6000_SPLOOP_COUNT_OK", None, analysis=True),
    case("sploop-wcond", "SploopWcond", "C6000_SPLOOP_WCOND_OK", None, analysis=True),
    case("sploop-mate", "SploopMate", "C6000_SPLOOP_MATE_OK", None, analysis=True),
    case("sploop-b2b", "SploopB2b", "C6000_SPLOOP_B2B_OK", None, analysis=True),
    case("sploop-land", "SploopLand", "C6000_SPLOOP_LAND_OK", None, analysis=True),
    case("sploop-call", "SploopCall", "C6000_SPLOOP_CALL_OK", None, analysis=True),
    case("sploop-save", "SploopSave", "C6000_SPLOOP_SAVE_OK", None, analysis=True),
    case("sploop-save-mate", "SploopSave", "C6000_SPLOOP_SAVE_OK", None, ["mate"], analysis=True),
    case("staged-pair-commit", "StagedPairCommit", "C6000_STAGED_PAIR_COMMIT_OK", None, analysis=True),
    case("late-carried", "LateCarried", "C6000_LATE_CARRIED_OK", None, analysis=True),
    case("late-queue", "LateQueue", "C6000_LATE_QUEUE_OK", None, analysis=True),
    case("late-words", "LateWords", "C6000_LATE_WORDS_OK", None, analysis=True),
    case("latched-pair", "LatchedPair", "C6000_LATCHED_PAIR_OK", None, analysis=True),
    case("latched-pair-late", "LatchedPairLate", "C6000_LATCHED_PAIR_LATE_OK", None, analysis=True),
    case("call-packet-args", "CallPacketArgs", "C6000_CALL_PACKET_ARGS_OK", None, analysis=True),
    case("result-use-may", "ResultUse", "C6000_RESULT_USE_OK", None, analysis=True),
    case("result-use-compact", "ResultUse", "C6000_RESULT_USE_OK", None, ["compact"], analysis=True),
    case("walk-clock", "WalkClock", "C6000_WALK_CLOCK_OK", None, analysis=True),
    case("predicate-drop", "PredicateDrop", "C6000_PREDICATE_DROP_OK", None, analysis=True),
    case("predicate-drop-latched", "PredicateDrop", "C6000_PREDICATE_DROP_OK", None, ["latched"], analysis=True),
    case("predicate-drop-late", "PredicateDrop", "C6000_PREDICATE_DROP_OK", None, ["late"], analysis=True),
    case("predicate-drop-amr", "PredicateDrop", "C6000_PREDICATE_DROP_OK", None, ["amr"], analysis=True),
    case("predicate-drop-window", "PredicateDrop", "C6000_PREDICATE_DROP_OK", None, ["window"], analysis=True),
    case("predicate-drop-compact", "PredicateDrop", "C6000_PREDICATE_DROP_OK", None, ["compact"], analysis=True),
    case("predicate-drop-self", "PredicateDrop", "C6000_PREDICATE_DROP_OK", None, ["self"], analysis=True),
    case("predicate-drop-mate", "PredicateDrop", "C6000_PREDICATE_DROP_OK", None, ["mate"], analysis=True),
    case("predicate-drop-sploop", "PredicateDrop", "C6000_PREDICATE_DROP_OK", None, ["sploop"], analysis=True),
    case("coff-exec", "CoffExec", "C6000_COFF_EXEC_OK", None, analysis=True),
]
# Imported with Ghidra's ELF loader at the file's own addresses.
ELF = {"elf-local-label", "elf-asm-label", "elf-compact", "elf-code-pointer", "elf-code-pointer-callp"}
# Imported with Ghidra's COFF loader and no language, so the loader opinion must pick it.
COFF = {"coff-exec"}
GZF = {"upgrade-v1", "upgrade-v3"}
# Raw images loaded elsewhere than 0x1000.
LOAD_BASE = {"device-map-c6747": "0x11800000", "code-pointer-header": "0x80001000",
             "code-pointer-slots": "0x80001000", "code-pointer-stray": "0x80001000"}
TI = [
    case("pipeline-store-tail", "PipelineStoreTail", "C6000_PIPELINE_STORE_TAIL_OK", "json", ["cases.json", "results.json"]),
    case("caller-tail", "CallerTail", "C6000_CALLER_TAIL_OK", "json", ["cases.json", "results.json"]),
    case("pipeline-predicate-facts", "PredicateFacts", "PREDICATE_FACTS_TEST_OK", "json"),
    case("pipeline-entry-delay", "PipelineEntryDelay", "C6000_PIPELINE_ENTRY_DELAY_OK", "json",
         ["cases.json"], analysis=True),
    case("pipeline-caller-continuation", "CallerContinuation", "CONTINUATION_CONTRACT_TEST_OK",
         "json", ["cases.json", "results.json"]),
    case("pipeline-postloop", "PostLoopDispatch", "C6000_POSTLOOP_OK", "json"),
    case("pipeline-selfguard-loop", "SelfGuardLoop", "C6000_SELFGUARD_LOOP_OK", "json"),
    case("nested-window", "NestedWindow", "C6000_NESTED_WINDOW_OK", "json", analysis=True),
    case("bnop-call", "BnopCall", "C6000_BNOP_CALL_OK", "json", analysis=True),
    case("predicated-register-jump", "PredicatedRegisterJump", "C6000_PREDICATED_REGISTER_JUMP_OK", "json", analysis=True),
    case("same-packet-hazard", "SamePacketHazard", "C6000_SAME_PACKET_HAZARD_OK", "json", analysis=True),
    case("lost-fallthrough", "LostFallthrough", "C6000_LOST_FALLTHROUGH_OK", "json", analysis=True),
    case("absorbed-callee", "AbsorbedCallee", "C6000_ABSORBED_CALLEE_OK", "json", analysis=True),
]


def properties(path):
    return dict(line.split("=", 1) for line in path.read_text().splitlines()
                if "=" in line and not line.startswith("#"))


def run(command, log, env, timeout):
    with log.open("w") as output:
        process = subprocess.Popen(list(map(str, command)), cwd=ROOT, env=env,
                                   stdout=output, stderr=subprocess.STDOUT,
                                   start_new_session=True)
        try:
            code = process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait()
            raise RuntimeError(f"Timed out after {timeout}s; see {log}")
    if code:
        raise RuntimeError(f"Exit status {code}; see {log}")
    return log.read_text(errors="replace")


def success_lines(output, marker):
    # A logged script command or stack trace is not evidence of completion.
    pattern = rf"^(?:.*?\bC6000\w+Test\.java> )?({re.escape(marker)}(?: [^\n]*)?)$"
    lines = re.findall(pattern, output, re.MULTILINE)
    if len(lines) != 1:
        raise RuntimeError(f"Expected one completion line for {marker}, found {len(lines)}")
    if re.search(r"\b(?:cases|checks|accepted|executions)=0\b", lines[0]):
        raise RuntimeError(f"Empty verification: {lines[0]}")
    return lines[0]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ghidra", type=Path, default=os.environ.get(
        "GHIDRA_INSTALL_DIR", "/opt/homebrew/opt/ghidra/libexec"))
    parser.add_argument("--with-ti", action="store_true", help="require the three TI-assembled regressions")
    parser.add_argument("--endian", choices=["both", "le", "be"], default="both")
    parser.add_argument("--jobs", type=int, choices=[1, 2], default=1, help="parallel endian runs (separate homes)")
    parser.add_argument("--only", action="append", help="select a fixture name; repeat to select more")
    parser.add_argument("--list", action="store_true", help="list fixtures without building")
    parser.add_argument("--timeout", type=int, default=600, help="seconds per build/generator/headless invocation")
    parser.add_argument("--keep-install", action="store_true",
                        help="keep the run's copy of Ghidra (scratch/verify-*/ghidra) after a passing run")
    args = parser.parse_args()
    cases = CORE + (TI if args.with_ti else [])
    if args.only:
        unknown = set(args.only) - {c[0] for c in cases}
        if unknown:
            parser.error("unknown fixture (TI fixtures require --with-ti): " + ", ".join(sorted(unknown)))
        cases = [c for c in cases if c[0] in args.only]
    if args.list:
        for fixture, _, scripts, analysis in cases:
            print(f"{fixture}: " + ", ".join(f"C6000{s[0]}Test.java" for s in scripts) +
                  (" (auto-analysis)" if analysis else ""))
        return 0
    if args.timeout <= 0:
        parser.error("--timeout must be positive")
    ghidra = args.ghidra.resolve()
    props = properties(ghidra / "Ghidra/application.properties")
    native_platform = {
        ("Darwin", "arm64"): "mac_arm_64",
        ("Darwin", "x86_64"): "mac_x86_64",
        ("Linux", "aarch64"): "linux_arm_64",
        ("Linux", "x86_64"): "linux_x86_64",
    }.get((platform.system(), platform.machine()))
    if native_platform:
        decompiler = ghidra / "Ghidra/Features/Decompiler"
        if not any(os.access(decompiler / directory / native_platform / "decompile", os.X_OK)
                   for directory in ("os", "build/os")):
            parser.error(f"missing Ghidra native decompiler for {native_platform}; "
                         f"see Building Native Components in {ghidra / 'GettingStarted.md'}")
    java_min = props["application.java.min"]
    env = os.environ.copy()
    if not env.get("JAVA_HOME"):
        candidates = [Path(f"/opt/homebrew/opt/openjdk@{java_min}/libexec/openjdk.jdk/Contents/Home"),
                      Path(f"/usr/lib/jvm/temurin-{java_min}-jdk-amd64"),
                      Path(f"/Library/Java/JavaVirtualMachines/temurin-{java_min}.jdk/Contents/Home")]
        env["JAVA_HOME"] = str(next((p for p in candidates if (p / "bin/java").is_file()), ""))
    if not (Path(env["JAVA_HOME"]) / "bin/java").is_file():
        parser.error(f"set JAVA_HOME to a JDK {java_min} or newer")
    if args.with_ti:
        compiler = Path(env.get("TI_C6000_BIN", "/Applications/ti/ti-cgt-c6000_8.3.15/bin"))
        if compiler.is_dir():
            compiler /= "cl6x"
        if not os.access(compiler, os.X_OK):
            parser.error("--with-ti requires cl6x; set TI_C6000_BIN")
    env["PATH"] = env["JAVA_HOME"] + "/bin:" + env["PATH"]
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    (ROOT / "scratch").mkdir(exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="verify-", dir=ROOT / "scratch"))
    env["GHIDRA_INSTALL_DIR"] = str(ghidra)
    env["GHIDRA_WORK"] = str(work / "build")
    env.setdefault("GRADLE_USER_HOME", str(ROOT / "scratch/build/gradle"))
    print(f"Verification artifacts: {work}", flush=True)
    run([ROOT / "tools/build.sh"], work / "build.log", env, args.timeout)
    built_archive = Path((work / "build/archive-path.txt").read_text().strip())
    check_archive(built_archive, props["application.version"])
    archive = work / built_archive.name
    shutil.copy2(built_archive, archive)
    install = work / "ghidra"
    extensions = ghidra / "Ghidra/Extensions"
    shutil.copytree(ghidra, install, symlinks=True,
                    ignore=lambda directory, names: names if Path(directory) == extensions else [])
    with ZipFile(archive) as source:
        source.extractall(install / "Ghidra/Extensions")
    report = {"started_utc": datetime.now(timezone.utc).isoformat(),
              "commit": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
              "worktree_status": subprocess.check_output(["git", "status", "--short"], cwd=ROOT, text=True),
              "ghidra": props["application.version"], "java_home": env["JAVA_HOME"],
              "build_archive": str(built_archive), "archive": str(archive),
              "archive_sha256": hashlib.sha256(archive.read_bytes()).hexdigest(),
              "ti_requested": args.with_ti,
              "scope": "selected fixtures" if args.only else "release regressions",
              "results": []}

    def verify_endian(endian):
        results = []
        local_env = env.copy()
        home = work / endian / "home"
        home.mkdir(parents=True)
        # Each Ghidra launch resets its temp directory to owner-only in steps that briefly deny the
        # owner too, so a parallel run sharing it can fail to create a temp file.
        temp = work / endian / "tmp"
        temp.mkdir()
        local_env["_JAVA_OPTIONS"] = f"-Duser.home={home} -Djava.io.tmpdir={temp}"
        project = work / endian / "projects"
        project.mkdir()
        runs = [(item, variant) for item in cases for variant in
                (("default", "analysis", "c67x", "c67x-analysis")
                 if item[0] in {"pipeline-c67x", "pipeline-resources", "delayed-call-timing",
                                "analysis-float", "analysis-nonaligned", "circular-mask-switch"}
                 else ("default", "analysis") if item[0] == "mnemonic-prototypes" or item[0].startswith("sploop-")
                 else ("analysis", "c67x-analysis") if item[0] == "fp-status-parity" else ("default",))]
        for index, ((fixture, manifests, scripts, analysis), variant) in enumerate(runs):
            directory = work / endian / f"{index:02d}-{fixture}-{variant}"
            directory.mkdir()
            # Ghidra's GZF loader matches by file extension.
            image = directory / ("input.gzf" if fixture in GZF else "input.bin")
            record = {"fixture": fixture, "endian": endian, "variant": variant, "log": str(directory / "headless.log")}
            start = time.monotonic()
            try:
                run([sys.executable, ROOT / "tests/fixtures" / f"{fixture}.py", image,
                     *(directory / m for m in manifests), *(["be"] if endian == "be" else [])],
                    directory / "generate.log", local_env, args.timeout)
                loader = (["ElfLoader"] if fixture in ELF else ["GzfLoader"] if fixture in GZF
                          else ["CoffLoader"] if fixture in COFF
                          else ["BinaryLoader", "-loader-baseAddr", LOAD_BASE.get(fixture, "0x1000")])
                command = [install / "support/analyzeHeadless", project, f"case-{index}",
                           "-import", image, "-loader", *loader,
                           # A packed program carries its own language; the COFF header selects one.
                           *([] if fixture in GZF | COFF else ["-processor", f"C6000:{endian.upper()}:32:{variant}", "-cspec", "default"]),
                           "-scriptPath", ROOT / "ghidra_scripts", "-deleteProject"]
                if not analysis:
                    command += ["-noanalysis"]
                elif fixture == "delayed-call-timing":
                    command += ["-preScript", "C6000DelayedCallTimingTest.java", "prepare", directory / "cases.json"]
                elif fixture == "preempted-jump":
                    command += ["-preScript", "C6000PreemptedJumpTest.java", "prepare"]
                elif fixture in ("unreferenced", "unreferenced-on"):
                    command += ["-preScript", "C6000UnreferencedTest.java", "prepare", "on" if fixture.endswith("-on") else "off"]
                elif fixture in ("auto-init", "auto-init-coff", "interrupt-table", "device-map", "device-map-off",
                                 "device-map-family", "device-map-weak", "device-map-unlock", "device-map-stores",
                                 "device-map-refs", "device-map-callback", "device-map-pointer"):
                    command += ["-preScript", "C6000SetEntry.java", "1000"]
                    if fixture == "device-map-family":
                        command += ["-preScript", "C6000DeviceMapTest.java", "board"]
                elif fixture == "device-map-variable":
                    command += ["-preScript", "C6000DeviceMapVariableTest.java", "prepare"]
                elif fixture == "device-map-c6747":
                    command += ["-preScript", "C6000SetEntry.java", "11800000"]
                elif fixture == "device-map-option":
                    command += ["-preScript", "C6000DeviceMapTest.java", "prepare"]
                elif fixture in ("device-map-dm6446", "device-map-dm6446-auto"):
                    command += ["-preScript", "C6000DeviceMapTest.java", fixture.replace("device-map-", "prepare-")]
                elif fixture == "auto-init-coff-decoded":
                    command += ["-preScript", "C6000AutoInitCoffTest.java", "prepare"]
                elif fixture == "entry-call":
                    command += ["-preScript", "C6000EntryCallTest.java", "prepare"]
                elif fixture in ("data-page", "data-page-two", "data-page-other", "data-page-borrow", "data-page-borrow-call"):
                    command += ["-preScript", "C6000SetEntry.java", "1000"]
                elif fixture == "data-page-blocks":
                    command += ["-preScript", "C6000DataPageTest.java", "prepare"]
                elif fixture == "data-page-late":
                    command += ["-preScript", "C6000DataPageTest.java", "prepare-late"]
                elif fixture == "register-branch-tail":
                    command += ["-preScript", "C6000RegisterBranchTailTest.java", "prepare"]
                elif fixture == "register-call":
                    command += ["-preScript", "C6000RegisterCallTest.java", "prepare"]
                elif fixture == "elf-code-pointer-callp":
                    command += ["-preScript", "C6000ElfCodePointerTest.java", "prepare"]
                elif fixture == "b3-call":
                    command += ["-preScript", "C6000B3CallTest.java", "prepare"]
                elif fixture == "low-half-reference":
                    command += ["-preScript", "C6000LowHalfReferenceTest.java", "prepare"]
                elif fixture == "min-absolute-reference":
                    command += ["-preScript", "C6000MinAbsoluteReferenceTest.java", "prepare"]
                elif fixture == "branch-target-pointer":
                    command += ["-preScript", "C6000BranchTargetPointerTest.java", "prepare"]
                elif fixture == "table-fall":
                    command += ["-preScript", "C6000TableFallTest.java", "prepare"]
                elif fixture == "entered-window":
                    command += ["-preScript", "C6000EnteredWindowTest.java", "prepare"]
                elif fixture == "entered-idle-tail":
                    command += ["-preScript", "C6000EnteredIdleTailTest.java", "prepare"]
                elif fixture == "callback-past-header":
                    command += ["-preScript", "C6000SetEntry.java", "1080"]
                elif fixture == "delay-window-forms":
                    command += ["-preScript", "C6000DelayWindowFormsTest.java", "prepare"]
                elif fixture == "nested-window-schedule":
                    command += ["-preScript", "C6000NestedWindowScheduleTest.java", "prepare"]
                elif fixture == "constant-branch-target":
                    command += ["-preScript", "C6000ConstantBranchTargetTest.java", "prepare", directory / "cases.tsv"]
                elif fixture == "idle-call":
                    command += ["-preScript", "C6000IdleCallTest.java", "prepare"]
                elif fixture == "named-case-fold":
                    command += ["-preScript", "C6000NamedCaseFoldTest.java", "prepare"]
                elif fixture == "ldw-align-call":
                    command += ["-preScript", "C6000SetEntry.java", "1000"]
                elif fixture == "predicate-rewrite":
                    command += ["-preScript", "C6000SetEntry.java", "1000"]
                elif fixture == "latched-call-link":
                    command += ["-preScript", "C6000LatchedCallLinkTest.java", "prepare"]
                elif fixture == "landing-window":
                    command += ["-preScript", "C6000LandingWindowTest.java", "prepare"]
                elif fixture == "named-landing-reach":
                    command += ["-preScript", "C6000NamedLandingReachTest.java", "prepare"]
                elif fixture == "wide-call-window":
                    command += ["-preScript", "C6000WideCallWindowTest.java", "prepare"]
                elif fixture == "far-call-pair":
                    command += ["-preScript", "C6000FarCallPairTest.java", "prepare"]
                elif fixture == "batch-shared-target":
                    command += ["-preScript", "C6000BatchSharedTargetTest.java", "prepare"]
                elif fixture == "abi-pairs":
                    command += ["-preScript", "C6000AbiPairsTest.java", "prepare"]
                elif fixture == "compact-window-follow":
                    command += ["-preScript", "C6000SetEntry.java", "1000"]
                elif fixture in ("implied-guard", "implied-guard-loop"):
                    command += ["-preScript", "C6000SetEntry.java", "1000"]
                elif fixture == "predicate-region":
                    command += ["-preScript", "C6000PredicateRegionTest.java", "prepare"]
                elif fixture == "sploop-ilc":
                    command += ["-preScript", "C6000SploopIlcTest.java", "prepare"]
                elif fixture == "sploop-count":
                    command += ["-preScript", "C6000SploopCountTest.java", "prepare"]
                elif fixture == "sploop-wcond":
                    command += ["-preScript", "C6000SploopWcondTest.java", "prepare"]
                elif fixture == "sploop-mate":
                    command += ["-preScript", "C6000SploopMateTest.java", "prepare"]
                elif fixture == "sploop-b2b":
                    command += ["-preScript", "C6000SploopB2bTest.java", "prepare"]
                elif fixture == "sploop-land":
                    command += ["-preScript", "C6000SploopLandTest.java", "prepare"]
                elif fixture == "sploop-call":
                    command += ["-preScript", "C6000SploopCallTest.java", "prepare"]
                elif fixture == "sploop-save":
                    command += ["-preScript", "C6000SploopSaveTest.java", "prepare"]
                elif fixture == "sploop-save-mate":
                    command += ["-preScript", "C6000SploopSaveTest.java", "prepare", "mate"]
                elif fixture == "staged-pair-commit":
                    command += ["-preScript", "C6000StagedPairCommitTest.java", "prepare"]
                elif fixture == "late-carried":
                    command += ["-preScript", "C6000LateCarriedTest.java", "prepare"]
                elif fixture == "late-queue":
                    command += ["-preScript", "C6000LateQueueTest.java", "prepare"]
                elif fixture == "late-words":
                    command += ["-preScript", "C6000LateWordsTest.java", "prepare"]
                elif fixture == "latched-pair":
                    command += ["-preScript", "C6000LatchedPairTest.java", "prepare"]
                elif fixture == "latched-pair-late":
                    command += ["-preScript", "C6000LatchedPairLateTest.java", "prepare"]
                elif fixture == "call-packet-args":
                    command += ["-preScript", "C6000CallPacketArgsTest.java", "prepare"]
                elif fixture == "result-use-may":
                    command += ["-preScript", "C6000ResultUseTest.java", "prepare"]
                elif fixture == "result-use-compact":
                    command += ["-preScript", "C6000ResultUseTest.java", "prepare-compact"]
                elif fixture == "walk-clock":
                    command += ["-preScript", "C6000WalkClockTest.java", "prepare"]
                elif fixture == "predicate-drop":
                    command += ["-preScript", "C6000PredicateDropTest.java", "prepare"]
                elif fixture == "predicate-drop-latched":
                    command += ["-preScript", "C6000PredicateDropTest.java", "prepare-latched"]
                elif fixture == "predicate-drop-late":
                    command += ["-preScript", "C6000PredicateDropTest.java", "prepare-late"]
                elif fixture == "predicate-drop-amr":
                    command += ["-preScript", "C6000PredicateDropTest.java", "prepare-amr"]
                elif fixture == "predicate-drop-window":
                    command += ["-preScript", "C6000PredicateDropTest.java", "prepare-window"]
                elif fixture == "predicate-drop-compact":
                    command += ["-preScript", "C6000PredicateDropTest.java", "prepare-compact"]
                elif fixture == "predicate-drop-self":
                    command += ["-preScript", "C6000PredicateDropTest.java", "prepare-self"]
                elif fixture == "predicate-drop-mate":
                    command += ["-preScript", "C6000PredicateDropTest.java", "prepare-mate"]
                elif fixture == "predicate-drop-sploop":
                    command += ["-preScript", "C6000PredicateDropTest.java", "prepare-sploop"]
                elif fixture == "switch-case-past-end":
                    # Known-bad analysis never ends: let Ghidra stop it, and fail below.
                    command += ["-preScript", "C6000SetEntry.java", "1040", "-analysisTimeoutPerFile", "120"]
                elif fixture == "complementary-returns":
                    command += ["-preScript", "C6000ComplementaryReturnsTest.java", "prepare"]
                elif fixture == "control-writes":
                    command += ["-preScript", "C6000ControlWritesTest.java", "prepare"]
                elif fixture == "saved-pairs":
                    command += ["-preScript", "C6000SavedPairsTest.java", "prepare"]
                elif fixture == "abi-stack-ilc":
                    command += ["-preScript", "C6000AbiStackIlcTest.java", "prepare"]
                elif fixture in ("return-landing", "return-landing-body", "return-landing-switch", "return-landing-owned", "return-landing-narrow"):
                    command += ["-preScript", "C6000ReturnLandingTest.java", "prepare", *([fixture.split("-")[-1]] if fixture != "return-landing" else [])]
                elif fixture == "tail-call-slots":
                    command += ["-preScript", "C6000TailCallSlotsTest.java", "prepare"]
                elif fixture == "packet-window-fallthrough":
                    command += ["-preScript", "C6000PacketWindowFallthroughTest.java", "prepare"]
                elif fixture == "pipeline-entry-delay":
                    command += ["-preScript", "C6000PipelineEntryDelayTest.java", "prepare", directory / "cases.json"]
                elif fixture == "nested-window":
                    command += ["-preScript", "C6000NestedWindowTest.java", "prepare", directory / "cases.json"]
                elif fixture == "bnop-call":
                    command += ["-preScript", "C6000BnopCallTest.java", "prepare", directory / "cases.json"]
                elif fixture == "predicated-register-jump":
                    command += ["-preScript", "C6000PredicatedRegisterJumpTest.java", "prepare", directory / "cases.json"]
                elif fixture == "same-packet-hazard":
                    command += ["-preScript", "C6000SamePacketHazardTest.java", "prepare", directory / "cases.json"]
                elif fixture == "lost-fallthrough":
                    command += ["-preScript", "C6000LostFallthroughTest.java", "prepare", directory / "cases.json"]
                elif fixture == "absorbed-callee":
                    command += ["-preScript", "C6000AbsorbedCalleeTest.java", "prepare", directory / "cases.json"]
                elif fixture == "switch-cases-past-function":
                    command += ["-preScript", "C6000SwitchCasesPastFunctionTest.java", "prepare"]
                elif fixture == "tail-jump-stub":
                    command += ["-preScript", "C6000TailJumpStubTest.java", "prepare"]
                elif fixture == "return-window-entry":
                    command += ["-preScript", "C6000ReturnWindowEntryTest.java", "prepare"]
                elif fixture == "latched-routine":
                    command += ["-preScript", "C6000LatchedRoutineTest.java", "prepare"]
                elif fixture == "latch-pc-input":
                    command += ["-preScript", "C6000LatchPcInputTest.java", "prepare"]
                elif fixture == "latched-call-loop":
                    command += ["-preScript", "C6000LatchedCallLoopTest.java", "prepare"]
                elif fixture == "shared-landing-kinds":
                    command += ["-preScript", "C6000SharedLandingKindsTest.java", "prepare"]
                elif fixture == "nest-window-sure":
                    command += ["-preScript", "C6000NestWindowSureTest.java", "prepare"]
                elif fixture == "native-nested-window":
                    command += ["-preScript", "C6000NativeNestedWindowTest.java", "prepare"]
                elif fixture == "register-call-flow":
                    command += ["-preScript", "C6000RegisterCallFlowTest.java", "prepare"]
                elif fixture == "return-in-last-nop":
                    command += ["-preScript", "C6000ReturnInLastNopTest.java", "prepare"]
                elif fixture == "switch-order":
                    command += ["-preScript", "C6000SwitchOrderTest.java", "prepare"]
                elif fixture == "guarded-switch":
                    command += ["-preScript", "C6000GuardedSwitchTest.java", "prepare"]
                elif fixture == "early-guard-switch":
                    command += ["-preScript", "C6000EarlyGuardSwitchTest.java", "prepare"]
                elif fixture == "latched-switch":
                    command += ["-preScript", "C6000LatchedSwitchTest.java", "prepare"]
                elif fixture == "copied-flag-switch":
                    command += ["-preScript", "C6000CopiedFlagSwitchTest.java", "prepare"]
                elif fixture == "signed-range-switch":
                    command += ["-preScript", "C6000SignedRangeSwitchTest.java", "prepare"]
                elif fixture == "signed-range-switch-protected":
                    command += ["-preScript", "C6000SignedRangeSwitchTest.java", "prepare", "protected"]
                elif fixture == "latched-switch-flows":
                    command += ["-preScript", "C6000LatchedSwitchFlowsTest.java", "prepare"]
                elif fixture == "switch-path-flags":
                    command += ["-preScript", "C6000SwitchPathFlagsTest.java", "prepare"]
                elif fixture == "switch-far-limit":
                    command += ["-preScript", "C6000SwitchFarLimitTest.java", "prepare"]
                elif fixture == "empty-table-walk":
                    command += ["-preScript", "C6000EmptyTableWalkTest.java", "prepare"]
                elif fixture == "shared-landing-fallthrough":
                    command += ["-preScript", "C6000SharedLandingFallthroughTest.java", "prepare"]
                elif fixture in ("unreached-call-landing", "unreached-call-target"):
                    command += ["-preScript", "C6000UnreachedCallLandingTest.java", "prepare"]
                elif fixture == "settled-switch-cases":
                    command += ["-preScript", "C6000SettledSwitchTest.java", "prepare"]
                elif fixture == "case-function-switch":
                    command += ["-preScript", "C6000CaseFunctionSwitchTest.java", "prepare"]
                elif fixture == "protected-load-branch":
                    command += ["-preScript", "C6000ProtectedLoadBranchTest.java", "prepare"]
                elif fixture == "protected-load-window":
                    command += ["-preScript", "C6000ProtectedLoadWindowTest.java", "prepare"]
                elif fixture == "switch-head":
                    command += ["-preScript", "C6000SwitchHeadTest.java", "prepare"]
                elif fixture == "interrupt-table-word":
                    command += ["-preScript", "C6000InterruptTableWordTest.java", "prepare"]
                elif fixture == "code-pointer-header":
                    command += ["-preScript", "C6000CodePointerHeaderTest.java", "prepare"]
                elif fixture == "code-pointer-stray":
                    command += ["-preScript", "C6000CodePointerStrayTest.java", "prepare"]
                elif fixture == "code-pointer-slots":
                    command += ["-preScript", "C6000CodePointerHeaderTest.java", "prepare", "slots"]
                elif fixture == "link-copy-return":
                    command += ["-preScript", "C6000LinkCopyReturnTest.java", "prepare"]
                elif fixture == "stub-call-link":
                    command += ["-preScript", "C6000StubCallLinkTest.java", "prepare"]
                elif fixture == "latch-sure-reach":
                    command += ["-preScript", "C6000LatchSureReachTest.java", "prepare"]
                elif fixture == "call-return-push":
                    command += ["-preScript", "C6000CallReturnTest.java", "prepare"]
                elif fixture == "call-return-relift":
                    command += ["-preScript", "C6000CallReturnTest.java", "prepare-relift"]
                elif fixture == "call-return-relift-shared":
                    command += ["-preScript", "C6000CallReturnTest.java", "prepare-shared"]
                elif fixture == "latch-way-in":
                    command += ["-preScript", "C6000LatchWayInTest.java", "prepare"]
                elif fixture == "latch-gone-call":
                    command += ["-preScript", "C6000LatchGoneCallTest.java", "prepare"]
                elif fixture == "latch-overtaken-jump":
                    command += ["-preScript", "C6000LatchOvertakenJumpTest.java", "prepare"]
                elif fixture == "chained-calls":
                    command += ["-preScript", "C6000ChainedCallsTest.java", "prepare"]
                elif fixture == "latch-look-back":
                    command += ["-preScript", "C6000LatchLookBackTest.java", "prepare"]
                elif fixture == "split-link-own":
                    command += ["-preScript", "C6000SplitLinkOwnTest.java", "prepare"]
                elif fixture == "jumped-over-write":
                    command += ["-preScript", "C6000JumpedOverWriteTest.java", "prepare"]
                elif fixture == "latch-late-landing":
                    command += ["-preScript", "C6000LatchLateLandingTest.java", "prepare"]
                elif fixture == "compact-bnop-five":
                    command += ["-preScript", "C6000CompactBnopFiveTest.java", "prepare"]
                elif fixture == "latch-untaken-call":
                    command += ["-preScript", "C6000LatchUntakenCallTest.java", "prepare"]
                elif fixture == "latch-next-nest":
                    command += ["-preScript", "C6000LatchNextNestTest.java", "prepare"]
                elif fixture == "latch-real-ways":
                    command += ["-preScript", "C6000LatchRealWaysTest.java", "prepare"]
                elif fixture == "latch-way-facts":
                    command += ["-preScript", "C6000LatchWayFactsTest.java", "prepare"]
                elif fixture == "latch-not-a-call":
                    command += ["-preScript", "C6000LatchNotACallTest.java", "prepare"]
                elif fixture == "latch-before-entry":
                    command += ["-preScript", "C6000LatchBeforeEntryTest.java", "prepare"]
                elif fixture == "latch-known-way":
                    command += ["-preScript", "C6000LatchKnownWayTest.java", "prepare"]
                elif fixture == "latch-next-nest-late":
                    command += ["-preScript", "C6000LatchNextNestTest.java", "prepare-late"]
                elif fixture == "latch-after-nest":
                    command += ["-preScript", "C6000LatchAfterNestTest.java", "prepare"]
                elif fixture == "latch-front-code":
                    command += ["-preScript", "C6000LatchFrontCodeTest.java", "prepare"]
                elif fixture == "slot-without-branch":
                    command += ["-preScript", "C6000SlotWithoutBranchTest.java", "prepare"]
                elif fixture == "prototypes":
                    command += ["-preScript", "C6000PrototypesTest.java", "prepare"]
                elif fixture == "wrapper-return":
                    command += ["-preScript", "C6000WrapperReturnTest.java", "prepare"]
                elif fixture in ("return-window-switch", "return-window-hole"):
                    command += ["-preScript", "C6000ReturnWindowSwitchTest.java", "prepare", *(["hole"] if fixture == "return-window-hole" else [])]
                elif fixture not in ELF:
                    command += ["-preScript", "C6000SetEntry.java", "1000"]
                for script, script_args, _ in scripts:
                    command += ["-postScript", f"C6000{script}Test.java",
                                *(directory / a if "." in a else a for a in script_args)]
                record["command"] = list(map(str, command))
                output = run(command, directory / "headless.log", local_env, args.timeout)
                if "Analysis timed out" in output:
                    raise RuntimeError("Analysis did not end; see " + str(directory / "headless.log"))
                record["checks"] = [success_lines(output, marker) for _, _, marker in scripts]
                if fixture == "smoke":
                    coverage = success_lines(output, "C6000_COVERAGE")
                    if not re.search(r"\bundecoded=0\b", coverage):
                        raise RuntimeError("Smoke image has undecoded slots: " + coverage)
                    record["checks"].append(coverage)
                record["passed"] = True
            except (RuntimeError, OSError, ValueError) as error:
                record.update(passed=False, error=str(error))
            record["seconds"] = round(time.monotonic() - start, 2)
            results.append(record)
            print(f"{'PASS' if record['passed'] else 'FAIL'} {endian} {fixture} {variant} ({record['seconds']}s)", flush=True)
        return results

    endians = ["le", "be"] if args.endian == "both" else [args.endian]
    with ThreadPoolExecutor(max_workers=args.jobs) as pool:
        for results in pool.map(verify_endian, endians):
            report["results"].extend(results)
    report["passed"] = all(r["passed"] for r in report["results"])
    (work / "summary.json").write_text(json.dumps(report, indent=2) + "\n")
    print(f"{'VERIFIED' if report['passed'] else 'FAILED'}: {work / 'summary.json'}")
    # The copy is about the size of Ghidra itself; a failed run keeps it to rerun a fixture by hand.
    if report["passed"] and not args.keep_install:
        shutil.rmtree(install)
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, RuntimeError, ValueError) as error:
        sys.exit(f"error: {error}")
