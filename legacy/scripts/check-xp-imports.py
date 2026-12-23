#!/usr/bin/env python3
"""Verify that a compiled CoreVetoClassic.exe is statically compatible with Windows XP SP3 (x86)
or Windows XP x64 / Server 2003 SP1 (x64), with zero Vista+/Win7+/Win10+ static imports.
"""
import re
import subprocess
import sys

FORBIDDEN_DLL_PATTERNS = [
    r"^bcrypt\.dll$",
    r"^bcryptprimitives\.dll$",
    r"^fwpuclnt\.dll$",
    r"^uiautomationcore\.dll$",
    r"^libwinpthread-1\.dll$",
    r"^libgcc_s_.*\.dll$",
    r"^libstdc\+\+-6\.dll$",
    r"^api-ms-win-.*",
    r"^ucrtbase\.dll$",
    r"^vcruntime\d+.*\.dll$",
    r"^msvcp\d+.*\.dll$",
]

FORBIDDEN_IMPORTS = {
    "GetTickCount64",
    "InitializeSRWLock",
    "AcquireSRWLockExclusive",
    "AcquireSRWLockShared",
    "ReleaseSRWLockExclusive",
    "ReleaseSRWLockShared",
    "SleepConditionVariableSRW",
    "SleepConditionVariableCS",
    "WakeAllConditionVariable",
    "WakeConditionVariable",
    "WaitOnAddress",
    "CancelIoEx",
    "InetPtonW",
    "InetPtonA",
    "InetNtopW",
    "InetNtopA",
    "RegDeleteTreeW",
    "RegDeleteTreeA",
    "QueryFullProcessImageNameW",
    "QueryFullProcessImageNameA",
    "GetNamedPipeClientProcessId",
    "EnableTraceEx2",
    "BCryptGenRandom",
    "SetThreadErrorMode",
    "GetFileInformationByHandleEx",
    "CompareStringOrdinal",
    "LCMapStringEx",
    "GetSystemTimePreciseAsFileTime",
    "AddDllDirectory",
    "SetDefaultDllDirectories",
    "GetFinalPathNameByHandleW",
    "CreateSymbolicLinkW",
    "InitOnceExecuteOnce",
}

def main() -> int:
    if len(sys.argv) != 4:
        print(f"Usage: {sys.argv[0]} <objdump-bin> <exe-path> <expected-subsys: 5.1|5.2>", file=sys.stderr)
        return 2

    objdump, exe_path, expected_subsys = sys.argv[1], sys.argv[2], sys.argv[3]
    out = subprocess.check_output([objdump, "-p", exe_path], text=True, errors="replace")

    # Check PE subsystem version
    maj_m = re.search(r"MajorSubsystemVersion\s+(\d+)", out)
    min_m = re.search(r"MinorSubsystemVersion\s+(\d+)", out)
    if not maj_m or not min_m:
        print(f"ERROR: Could not parse PE subsystem version in {exe_path}", file=sys.stderr)
        return 1
    actual_subsys = f"{int(maj_m.group(1))}.{int(min_m.group(1))}"
    if actual_subsys != expected_subsys:
        print(f"ERROR: {exe_path}: expected PE subsystem {expected_subsys}, got {actual_subsys}", file=sys.stderr)
        return 1

    # Parse imported DLLs and symbols
    dlls: list[str] = []
    bad_dlls: list[str] = []
    bad_syms: list[tuple[str, str]] = []
    cur_dll = None

    for line in out.splitlines():
        dm = re.search(r"DLL Name:\s+(\S+)", line)
        if dm:
            cur_dll = dm.group(1)
            dlls.append(cur_dll)
            low = cur_dll.lower()
            for pat in FORBIDDEN_DLL_PATTERNS:
                if re.match(pat, low):
                    bad_dlls.append(cur_dll)
                    break
            continue
        if cur_dll:
            sm = re.match(r"\s+[0-9a-fA-F]+\s+[0-9a-fA-F]+\s+(\S+)\s*$", line)
            if sm:
                sym = sm.group(1)
                if sym in FORBIDDEN_IMPORTS:
                    bad_syms.append((cur_dll, sym))

    print(f"Checked {exe_path} (PE subsystem {actual_subsys}): DLLs = {', '.join(dlls)}")
    if bad_dlls or bad_syms:
        for d in bad_dlls:
            print(f"ERROR: Forbidden non-XP DLL import: {d}", file=sys.stderr)
        for d, s in bad_syms:
            print(f"ERROR: Forbidden Vista+/Win7+/Win10+ import: {d}!{s}", file=sys.stderr)
        return 1

    print(f"XP COMPATIBILITY CHECK PASSED: {exe_path} (0 forbidden DLLs, 0 forbidden symbols)")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
