/////////////////////////////////////////////////////////////////////////
//
//  bochs-vmtrace (vmtrace): Unified opt-in, filterable AMD SVM & Intel VMX
//  VM-exit instrumentation module for Bochs.
//  Hooks BX_INSTR_SVM_VMEXIT and BX_INSTR_VMEXIT with zero hot-loop overhead.
//
//  Copyright (c) 2026 AChompSitsIn
//
//  This library is free software; you can redistribute it and/or
//  modify it under the terms of the GNU Lesser General Public
//  License as published by the Free Software Foundation; either
//  version 2.1 of the License, or (at your option) any later version.
//
//  This library is distributed in the hope that it will be useful,
//  but WITHOUT ANY WARRANTY; without even the implied warranty of
//  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
//  Lesser General Public License for more details.
//
//  You should have received a copy of the GNU Lesser General Public
//  License along with this library; if not, write to the Free Software
//  Foundation, Inc., 51 Franklin St, Fifth Floor, Boston, MA  02110-1301 USA
//
/////////////////////////////////////////////////////////////////////////

#if BX_INSTRUMENTATION

class bxInstruction_c;

void bx_instr_init_env(void);
void bx_instr_exit_env(void);

void bx_instr_initialize(unsigned cpu);
void bx_instr_reset(unsigned cpu, unsigned type);

void bx_instr_debug_cmd(const char *cmd);

void bx_instr_vmexit(unsigned cpu, Bit32u reason, Bit64u qualification);
void bx_instr_svm_vmexit(unsigned cpu, Bit64s reason, Bit64u exitinfo1, Bit64u exitinfo2);

/* initialization/deinitialization of instrumentation */
#define BX_INSTR_INIT_ENV() bx_instr_init_env()
#define BX_INSTR_EXIT_ENV() bx_instr_exit_env()

/* simulation init, shutdown, reset */
#define BX_INSTR_INITIALIZE(cpu_id)      bx_instr_initialize(cpu_id)
#define BX_INSTR_EXIT(cpu_id)
#define BX_INSTR_RESET(cpu_id, type)     bx_instr_reset(cpu_id, type)
#define BX_INSTR_HLT(cpu_id)
#define BX_INSTR_MWAIT(cpu_id, addr, len, flags)

/* called from command line debugger */
#define BX_INSTR_DEBUG_PROMPT()
#define BX_INSTR_DEBUG_CMD(cmd)          bx_instr_debug_cmd(cmd)

/* hot-loop callbacks intentionally left empty for zero emulation overhead */
#define BX_INSTR_NEAR_BRANCH_TAKEN(cpu_id, what, branch_eip, new_eip)
#define BX_INSTR_NEAR_BRANCH_NOT_TAKEN(cpu_id, branch_eip)
#define BX_INSTR_FAR_BRANCH(cpu_id, what, prev_cs, prev_eip, new_cs, new_eip)

#define BX_INSTR_OPCODE(cpu_id, i, opcode, len, is32, is64)

#define BX_INSTR_EXCEPTION(cpu_id, vector, error_code)
#define BX_INSTR_INTERRUPT(cpu_id, vector)
#define BX_INSTR_HWINTERRUPT(cpu_id, vector, cs, eip)

#define BX_INSTR_CLFLUSH(cpu_id, laddr, paddr)
#define BX_INSTR_CACHE_CNTRL(cpu_id, what)
#define BX_INSTR_TLB_CNTRL(cpu_id, what, new_cr3)
#define BX_INSTR_PREFETCH_HINT(cpu_id, what, seg, offset)

#define BX_INSTR_BEFORE_EXECUTION(cpu_id, i)
#define BX_INSTR_AFTER_EXECUTION(cpu_id, i)
#define BX_INSTR_REPEAT_ITERATION(cpu_id, i)

#define BX_INSTR_LIN_ACCESS(cpu_id, lin, phy, len, memtype, rw, data)
#define BX_INSTR_PHY_ACCESS(cpu_id, phy, len, memtype, rw, data)

#define BX_INSTR_INP(addr, len)
#define BX_INSTR_INP2(addr, len, val)
#define BX_INSTR_OUTP(addr, len, val)
#define BX_INSTR_DEV_ACCESS(phy, len, rw, data)

#define BX_INSTR_CPUID(cpu_id)
#define BX_INSTR_WRMSR(cpu_id, addr, value)

/* vmexit callbacks */
#define BX_INSTR_VMEXIT(cpu_id, reason, qualification) \
        bx_instr_vmexit(cpu_id, reason, qualification)
#define BX_INSTR_SVM_VMEXIT(cpu_id, reason, exitinfo1, exitinfo2) \
        bx_instr_svm_vmexit(cpu_id, reason, exitinfo1, exitinfo2)

#else // BX_INSTRUMENTATION

#define BX_INSTR_INIT_ENV()
#define BX_INSTR_EXIT_ENV()

#define BX_INSTR_INITIALIZE(cpu_id)
#define BX_INSTR_EXIT(cpu_id)
#define BX_INSTR_RESET(cpu_id, type)
#define BX_INSTR_HLT(cpu_id)
#define BX_INSTR_MWAIT(cpu_id, addr, len, flags)

#define BX_INSTR_DEBUG_PROMPT()
#define BX_INSTR_DEBUG_CMD(cmd)

#define BX_INSTR_NEAR_BRANCH_TAKEN(cpu_id, what, branch_eip, new_eip)
#define BX_INSTR_NEAR_BRANCH_NOT_TAKEN(cpu_id, branch_eip)
#define BX_INSTR_FAR_BRANCH(cpu_id, what, prev_cs, prev_eip, new_cs, new_eip)

#define BX_INSTR_OPCODE(cpu_id, i, opcode, len, is32, is64)

#define BX_INSTR_EXCEPTION(cpu_id, vector, error_code)
#define BX_INSTR_INTERRUPT(cpu_id, vector)
#define BX_INSTR_HWINTERRUPT(cpu_id, vector, cs, eip)

#define BX_INSTR_CLFLUSH(cpu_id, laddr, paddr)
#define BX_INSTR_CACHE_CNTRL(cpu_id, what)
#define BX_INSTR_TLB_CNTRL(cpu_id, what, new_cr3)
#define BX_INSTR_PREFETCH_HINT(cpu_id, what, seg, offset)

#define BX_INSTR_BEFORE_EXECUTION(cpu_id, i)
#define BX_INSTR_AFTER_EXECUTION(cpu_id, i)
#define BX_INSTR_REPEAT_ITERATION(cpu_id, i)

#define BX_INSTR_LIN_ACCESS(cpu_id, lin, phy, len, memtype, rw, data)
#define BX_INSTR_PHY_ACCESS(cpu_id, phy, len, memtype, rw, data)

#define BX_INSTR_INP(addr, len)
#define BX_INSTR_INP2(addr, len, val)
#define BX_INSTR_OUTP(addr, len, val)
#define BX_INSTR_DEV_ACCESS(phy, len, rw, data)

#define BX_INSTR_CPUID(cpu_id)
#define BX_INSTR_WRMSR(cpu_id, addr, value)

#define BX_INSTR_VMEXIT(cpu_id, reason, qualification)
#define BX_INSTR_SVM_VMEXIT(cpu_id, reason, exitinfo1, exitinfo2)

#endif // BX_INSTRUMENTATION
