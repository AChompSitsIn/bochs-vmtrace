# bochs-vmtrace

Opt-in, O(1)-filterable structured **AMD SVM** and **Intel VMX** VM-exit instrumentation modules for upstream [Bochs](https://github.com/bochs-emu/Bochs).

Works out-of-the-box on unmodified upstream `bochs-emu/Bochs` (`master` >= `157c161d8`, which includes `BX_INSTR_SVM_VMEXIT` from [PR #1043](https://github.com/bochs-emu/Bochs/pull/1043) alongside `BX_INSTR_VMEXIT`). All hot-loop instruction and memory instrumentation macros are compiled out as empty, so normal guest execution incurs **zero per-instruction overhead**.

## Included Self-Contained Modules

Each folder under `instrument/` is 100% self-contained (`Makefile.in`, `instrument.h`, `instrument.cc`) and can be copied directly into `<bochs>/bochs/instrument/`:

| Module | Use Case | Bochs Callbacks | `.bochsrc` Directives |
|---|---|---|---|
| `instrument/vmtrace` *(recommended)* | Unified AMD SVM + Intel VMX in one binary | `BX_INSTR_SVM_VMEXIT` + `BX_INSTR_VMEXIT` | `svm_trace:` and `vmx_trace:` |
| `instrument/svm_trace` | Standalone AMD SVM-only | `BX_INSTR_SVM_VMEXIT` | `svm_trace:` |
| `instrument/vmx_trace` | Standalone Intel VMX-only | `BX_INSTR_VMEXIT` | `vmx_trace:` |

## Key Features

- **Off by default** — zero log output unless enabled via `.bochsrc`, environment variables, or the Bochs internal debugger.
- **Zero memory-access side effects** — reads live CPU state (`prev_rip`, `vmcbptr`, `vmcsptr`, `ECX`) and uses `BX_MEM(0)->dbg_fetch_mem(...)` for VMCS metadata so `BX_NOTIFY_PHY_MEMORY_ACCESS` is never perturbed.
- **Safe invalid-entry handling** — emits `guest_rip=invalid` on AMD `SVM_VMEXIT_INVALID` (`-1`) and `guest_rip=invalid entry_fail=1` on Intel VM-entry failures (`reason & 0x80000000`), never leaking host or unentered poison RIPs.
- **Reason-specific decoding** appended only for applicable exits:
  - **AMD SVM**: `NPF` (`gpa`, `npf_flags`), `IO` (`io_port`, `io_dir`, `io_sz`, `io_str`, `io_rep`), `MSR` (`msr_op`, `msr`), `EXCP_PF` (`laddr`, `pf_err`).
  - **Intel VMX**: `EPT_VIOLATION` (`gpa`, `ept_access`, `ept_perm`, `gla`, `ept_loc`), `EPT_MISCONFIGURATION` (`gpa`), `IO_INSTRUCTION` (`io_port`, `io_dir`, `io_sz`, `io_str`, `io_rep`), `RDMSR`/`WRMSR` (`msr_op`, `msr`), `CR_ACCESS` (`cr`, `cr_op`), `EXCEPTION_NMI` (`vector`, `int_type`, `errcode`, `laddr`).
- **O(1) bitmap filtering** with categories, symbolic names, numeric codes, and `-`/`!` exclusions (e.g., `all,-io` to skip routine port I/O storms).
- **Per-reason exit counters & live debugger control** via `summary=1` or Bochs's `instrument` debugger command.

## Build & Install

1. Copy the module you want into your Bochs source tree (`bochs/instrument/`):
   ```sh
   # Recommended unified AMD SVM + Intel VMX module:
   cp -r instrument/vmtrace /path/to/Bochs/bochs/instrument/vmtrace

   # Or standalone single-vendor modules:
   # cp -r instrument/svm_trace /path/to/Bochs/bochs/instrument/svm_trace
   # cp -r instrument/vmx_trace /path/to/Bochs/bochs/instrument/vmx_trace
   ```
2. Configure and build Bochs:
   ```sh
   cd /path/to/Bochs/bochs
   ./configure --enable-x86-64 --enable-cpu-level=6 --enable-vmx=2 --enable-svm \
       --enable-avx --enable-evex \
       --enable-instrumentation=instrument/vmtrace \
       --with-nogui
   make -j$(nproc)
   ```
   *(The unified `instrument/vmtrace` module also compiles cleanly with `--disable-vmx` or `--disable-svm`.)*

## Usage

### 1. Via `.bochsrc`

```ini
# AMD SVM: trace all #VMEXITs except routine port I/O
svm_trace: filter="all,-io"

# Intel VMX: trace all VM-exits except routine port I/O
vmx_trace: filter="all,-io"

# Redirect to a dedicated file and print an exit summary table on shutdown
svm_trace: filter="npf,msr", file="svm_trace.log", summary=1
vmx_trace: filter="ept,msr", file="vmx_trace.log", summary=1

# Shorthand bare filter tokens are also supported
svm_trace: npf
vmx_trace: ept
```

### 2. Via Environment Variables

If `.bochsrc` does not specify `svm_trace:` / `vmx_trace:`, you can enable tracing from the shell:

```sh
# AMD SVM
BOCHS_SVM_TRACE="all,-io" ./bochs -q -f bochsrc.txt
BOCHS_SVM_TRACE="npf" BOCHS_SVM_TRACE_FILE="npf.log" BOCHS_SVM_TRACE_SUMMARY=1 ./bochs -q -f bochsrc.txt

# Intel VMX
BOCHS_VMX_TRACE="all,-io" ./bochs -q -f bochsrc.txt
BOCHS_VMX_TRACE="ept" BOCHS_VMX_TRACE_FILE="ept.log" BOCHS_VMX_TRACE_SUMMARY=1 ./bochs -q -f bochsrc.txt
```

### 3. Live in the Bochs Debugger (`--enable-debugger`)

For `instrument/vmtrace` (unified):
```text
<bochs:1> instrument "svm filter all,-io"
<bochs:2> instrument "vmx filter ept,msr"
<bochs:3> c
<bochs:4> instrument stats
<bochs:5> instrument off
```

For standalone `instrument/svm_trace` or `instrument/vmx_trace`:
```text
<bochs:1> instrument "filter all,-io"
<bochs:2> c
<bochs:3> instrument stats
<bochs:4> instrument off
```

## Filter Syntax

Comma- or space-separated tokens, evaluated left-to-right. Prefix a token with `-` or `!` to exclude it (starting with an exclusion implies `all` first):

### AMD SVM Tokens (`svm_trace`)

| Token | Matches |
|---|---|
| `all`, `exit`, `exits` | All `#VMEXIT` reasons including `INVALID` (`-1`) |
| `none`, `off`, `0` | Disable tracing |
| `invalid` or `-1` | `SVM_VMEXIT_INVALID` (`-1`) |
| `cr` | `CR0..CR15` read/write/trap + `CR0_SEL_WRITE` |
| `dr` | `DR0..DR15` read/write |
| `excp`, `exception`, `exceptions` | Exception intercepts `0x40..0x5f` |
| `intr`, `interrupt` | `INTR`, `NMI`, `SMI`, `INIT`, `VINTR` |
| `io` | Port I/O intercept (`0x7b`) |
| `msr` | MSR intercept (`0x7c`) |
| `npf` | Nested page fault (`0x400`) |
| `avic` | `AVIC_INCOMPLETE_IPI`, `AVIC_NOACCEL` |
| `svm` | `VMRUN`, `VMMCALL`, `VMLOAD`, `VMSAVE`, `STGI`, `CLGI`, `SKINIT`, `INVLPGA`, `VMGEXIT` |
| `<NAME>` / `<NUM>` | Any symbolic exit name (`VMMCALL`, `CR4_READ`, `EXCP_PF`, ...) or code (`0x81`, `0x400`, `-1`) |

### Intel VMX Tokens (`vmx_trace`)

| Token | Matches |
|---|---|
| `all`, `exit`, `exits`, `vmexit` | All VM-exit reasons including VM-entry failure exits |
| `none`, `off`, `0` | Disable tracing |
| `fail`, `vmfail`, `invalid` | VM-entry failures (`33`, `34`, `41`) |
| `cr` | `CR_ACCESS` (`28`) |
| `dr` | `DR_ACCESS` (`29`) |
| `excp`, `exception`, `exceptions` | `EXCEPTION_NMI` (`0`), `TRIPLE_FAULT` (`2`) |
| `intr`, `interrupt`, `interrupts` | `EXTERNAL_INTERRUPT` (`1`), `INIT..NMI_WINDOW` (`3..8`) |
| `io`, `ioio` | `IO_INSTRUCTION` (`30`) |
| `msr` | `RDMSR` (`31`), `WRMSR` (`32`), `RDMSRLIST..UWRMSR` (`78..81`), `RDMSR_IMM` (`84`), `WRMSRNS_IMM` (`85`) |
| `ept` | `EPT_VIOLATION` (`48`), `EPT_MISCONFIGURATION` (`49`), `INVEPT` (`50`), `PML_LOGFULL` (`62`), `SPP` (`66`) |
| `apic` | `TPR_THRESHOLD` (`43`), `APIC_ACCESS` (`44`), `VIRTUALIZED_EOI` (`45`), `APIC_WRITE` (`56`) |
| `vmx` | `VMCALL..VMXON` (`18..27`), `INVEPT` (`50`), `INVVPID` (`53`), `VMFUNC` (`59`) |
| `<NAME>` / `<NUM>` | Any symbolic exit name (`VMCALL`, `EPT_VIOLATION`, `EXTERNAL_INTERRUPT`, ...) or code (`0x12`, `0x30`, `0x80000021`) |

## Sample Output

**AMD SVM:**
```text
SVM TRACE event=vmexit cpu=0 vmcb=0x0000000000030000 guest_rip=0x00000000000084e0 exitcode=0x81 reason=VMMCALL exitinfo1=0x0000000000000000 exitinfo2=0x0000000000000000
SVM TRACE event=vmexit cpu=0 vmcb=0x0000000000031000 guest_rip=invalid exitcode=0xffffffffffffffff reason=INVALID exitinfo1=0x0000000000000000 exitinfo2=0x0000000000000000
SVM TRACE event=vmexit cpu=0 vmcb=0x0000000000030000 guest_rip=0x00000000000084f2 exitcode=0x7b reason=IO exitinfo1=0x0000000000800210 exitinfo2=0x00000000000084f4 io_port=0x0080 io_dir=out io_sz=1
SVM TRACE event=vmexit cpu=0 vmcb=0x0000000000030000 guest_rip=0x00000000000084f9 exitcode=0x400 reason=NPF exitinfo1=0x0000000100000006 exitinfo2=0x0000000000205128 gpa=0x0000000000205128 npf_flags=NP,W,U,FINAL
```

**Intel VMX:**
```text
VMX TRACE event=vmexit cpu=0 vmcs=0x0000000000021000 guest_rip=0x0000000000008600 exitcode=0x12 reason=VMCALL qualification=0x0000000000000000
VMX TRACE event=vmexit cpu=0 vmcs=0x0000000000021000 guest_rip=invalid exitcode=0x80000021 reason=VMENTRY_FAILURE_GUEST_STATE qualification=0x0000000000000000 entry_fail=1
VMX TRACE event=vmexit cpu=0 vmcs=0x0000000000021000 guest_rip=0x0000000000008603 exitcode=0x1e reason=IO_INSTRUCTION qualification=0x0000000000e90000 io_port=0x00e9 io_dir=out io_sz=1
VMX TRACE event=vmexit cpu=0 vmcs=0x0000000000021000 guest_rip=0x000000000000860a exitcode=0x30 reason=EPT_VIOLATION qualification=0x0000000000000182 gpa=0x0000000000205128 ept_access=W ept_perm=--- gla=0x0000000000205128 ept_loc=final
```

## License

GNU Lesser General Public License v2.1 or later (matching Bochs). See [LICENSE](LICENSE).
