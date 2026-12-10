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

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bochs.h"
#include "cpu/cpu.h"
#include "memory/memory-bochs.h"
#include "gui/siminterface.h"
#if BX_SUPPORT_SVM
#include "cpu/svm.h"
#endif

#define LOG_THIS genlog->

#if BX_INSTRUMENTATION

namespace svm_mod {
#if BX_SUPPORT_SVM

#define BX_SVM_TRACE_MAX_EXITCODE  0x403
#define BX_SVM_TRACE_BITMAP_WORDS  ((BX_SVM_TRACE_MAX_EXITCODE + 64) / 64)

// AMD APM Vol. 2 Table 15-10: IOIO_PROT EXITINFO1 bits
#define SVM_IO_INFO_TYPE_IN        (1U << 0)
#define SVM_IO_INFO_STR            (1U << 2)
#define SVM_IO_INFO_REP            (1U << 3)
#define SVM_IO_INFO_SZ8            (1U << 4)
#define SVM_IO_INFO_SZ16           (1U << 5)
#define SVM_IO_INFO_SZ32           (1U << 6)

struct bx_svm_trace_filter_t {
  bool enabled;
  bool trace_invalid;
  bool trace_other;
  Bit64u exit_bitmap[BX_SVM_TRACE_BITMAP_WORDS];
};

static bx_svm_trace_filter_t svm_trace;
static bool svm_trace_configured_by_bochsrc = false;
static bool svm_trace_env_checked = false;
static bool svm_trace_summary = false;
static FILE *svm_trace_fp = NULL;
static char svm_trace_filter_spec[256] = "";
static char svm_trace_file_path[BX_PATHNAME_LEN] = "";

// Per-reason exit statistics
static Bit64u svm_exit_counts[BX_SVM_TRACE_MAX_EXITCODE + 1];
static Bit64u svm_exit_count_invalid = 0;
static Bit64u svm_exit_count_other = 0;
static Bit64u svm_exit_count_total = 0;

static char svm_ascii_tolower(char c)
{
  return (c >= 'A' && c <= 'Z') ? (char)(c - 'A' + 'a') : c;
}

static bool svm_streq_nocase(const char *a, const char *b)
{
  while (*a && *b) {
    if (svm_ascii_tolower(*a) != svm_ascii_tolower(*b))
      return false;
    a++;
    b++;
  }
  return (*a == '\0' && *b == '\0');
}

static bool svm_strprefix_nocase(const char *s, const char *prefix)
{
  while (*prefix) {
    if (svm_ascii_tolower(*s) != svm_ascii_tolower(*prefix))
      return false;
    s++;
    prefix++;
  }
  return true;
}

static const char *svm_vmexit_reason_name(int reason)
{
  static const char *cr_read_names[16] = {
    "CR0_READ",  "CR1_READ",  "CR2_READ",  "CR3_READ",
    "CR4_READ",  "CR5_READ",  "CR6_READ",  "CR7_READ",
    "CR8_READ",  "CR9_READ",  "CR10_READ", "CR11_READ",
    "CR12_READ", "CR13_READ", "CR14_READ", "CR15_READ"
  };
  static const char *cr_write_names[16] = {
    "CR0_WRITE",  "CR1_WRITE",  "CR2_WRITE",  "CR3_WRITE",
    "CR4_WRITE",  "CR5_WRITE",  "CR6_WRITE",  "CR7_WRITE",
    "CR8_WRITE",  "CR9_WRITE",  "CR10_WRITE", "CR11_WRITE",
    "CR12_WRITE", "CR13_WRITE", "CR14_WRITE", "CR15_WRITE"
  };
  static const char *dr_read_names[16] = {
    "DR0_READ",  "DR1_READ",  "DR2_READ",  "DR3_READ",
    "DR4_READ",  "DR5_READ",  "DR6_READ",  "DR7_READ",
    "DR8_READ",  "DR9_READ",  "DR10_READ", "DR11_READ",
    "DR12_READ", "DR13_READ", "DR14_READ", "DR15_READ"
  };
  static const char *dr_write_names[16] = {
    "DR0_WRITE",  "DR1_WRITE",  "DR2_WRITE",  "DR3_WRITE",
    "DR4_WRITE",  "DR5_WRITE",  "DR6_WRITE",  "DR7_WRITE",
    "DR8_WRITE",  "DR9_WRITE",  "DR10_WRITE", "DR11_WRITE",
    "DR12_WRITE", "DR13_WRITE", "DR14_WRITE", "DR15_WRITE"
  };
  static const char *excp_names[32] = {
    "EXCP_DE", "EXCP_DB", "EXCP_NMI", "EXCP_BP", "EXCP_OF", "EXCP_BR", "EXCP_UD", "EXCP_NM",
    "EXCP_DF", "EXCP_09", "EXCP_TS",  "EXCP_NP", "EXCP_SS", "EXCP_GP", "EXCP_PF", "EXCP_0F",
    "EXCP_MF", "EXCP_AC", "EXCP_MC",  "EXCP_XF", "EXCP_VE", "EXCP_CP", "EXCP_16", "EXCP_17",
    "EXCP_18", "EXCP_19", "EXCP_1A",  "EXCP_1B", "EXCP_HV", "EXCP_VC", "EXCP_SX", "EXCP_1F"
  };
  static const char *cr_write_trap_names[16] = {
    "CR0_WRITE_TRAP",  "CR1_WRITE_TRAP",  "CR2_WRITE_TRAP",  "CR3_WRITE_TRAP",
    "CR4_WRITE_TRAP",  "CR5_WRITE_TRAP",  "CR6_WRITE_TRAP",  "CR7_WRITE_TRAP",
    "CR8_WRITE_TRAP",  "CR9_WRITE_TRAP",  "CR10_WRITE_TRAP", "CR11_WRITE_TRAP",
    "CR12_WRITE_TRAP", "CR13_WRITE_TRAP", "CR14_WRITE_TRAP", "CR15_WRITE_TRAP"
  };

  if (reason == SVM_VMEXIT_INVALID) return "INVALID";
  if (reason >= 0x00 && reason <= 0x0f) return cr_read_names[reason];
  if (reason >= 0x10 && reason <= 0x1f) return cr_write_names[reason - 0x10];
  if (reason >= 0x20 && reason <= 0x2f) return dr_read_names[reason - 0x20];
  if (reason >= 0x30 && reason <= 0x3f) return dr_write_names[reason - 0x30];
  if (reason >= 0x40 && reason <= 0x5f) return excp_names[reason - 0x40];
  if (reason >= 0x90 && reason <= 0x9f) return cr_write_trap_names[reason - 0x90];

  switch (reason) {
    case SVM_VMEXIT_INTR:                 return "INTR";
    case SVM_VMEXIT_NMI:                  return "NMI";
    case SVM_VMEXIT_SMI:                  return "SMI";
    case SVM_VMEXIT_INIT:                 return "INIT";
    case SVM_VMEXIT_VINTR:                return "VINTR";
    case SVM_VMEXIT_CR0_SEL_WRITE:        return "CR0_SEL_WRITE";
    case SVM_VMEXIT_IDTR_READ:            return "IDTR_READ";
    case SVM_VMEXIT_GDTR_READ:            return "GDTR_READ";
    case SVM_VMEXIT_LDTR_READ:            return "LDTR_READ";
    case SVM_VMEXIT_TR_READ:              return "TR_READ";
    case SVM_VMEXIT_IDTR_WRITE:           return "IDTR_WRITE";
    case SVM_VMEXIT_GDTR_WRITE:           return "GDTR_WRITE";
    case SVM_VMEXIT_LDTR_WRITE:           return "LDTR_WRITE";
    case SVM_VMEXIT_TR_WRITE:             return "TR_WRITE";
    case SVM_VMEXIT_RDTSC:                return "RDTSC";
    case SVM_VMEXIT_RDPMC:                return "RDPMC";
    case SVM_VMEXIT_PUSHF:                return "PUSHF";
    case SVM_VMEXIT_POPF:                 return "POPF";
    case SVM_VMEXIT_CPUID:                return "CPUID";
    case SVM_VMEXIT_RSM:                  return "RSM";
    case SVM_VMEXIT_IRET:                 return "IRET";
    case SVM_VMEXIT_SOFTWARE_INTERRUPT:   return "SWINT";
    case SVM_VMEXIT_INVD:                 return "INVD";
    case SVM_VMEXIT_PAUSE:                return "PAUSE";
    case SVM_VMEXIT_HLT:                  return "HLT";
    case SVM_VMEXIT_INVLPG:               return "INVLPG";
    case SVM_VMEXIT_INVLPGA:              return "INVLPGA";
    case SVM_VMEXIT_IO:                   return "IO";
    case SVM_VMEXIT_MSR:                  return "MSR";
    case SVM_VMEXIT_TASK_SWITCH:          return "TASK_SWITCH";
    case SVM_VMEXIT_FERR_FREEZE:          return "FERR_FREEZE";
    case SVM_VMEXIT_SHUTDOWN:             return "SHUTDOWN";
    case SVM_VMEXIT_VMRUN:                return "VMRUN";
    case SVM_VMEXIT_VMMCALL:              return "VMMCALL";
    case SVM_VMEXIT_VMLOAD:               return "VMLOAD";
    case SVM_VMEXIT_VMSAVE:               return "VMSAVE";
    case SVM_VMEXIT_STGI:                 return "STGI";
    case SVM_VMEXIT_CLGI:                 return "CLGI";
    case SVM_VMEXIT_SKINIT:               return "SKINIT";
    case SVM_VMEXIT_RDTSCP:               return "RDTSCP";
    case SVM_VMEXIT_ICEBP:                return "ICEBP";
    case SVM_VMEXIT_WBINVD:               return "WBINVD";
    case SVM_VMEXIT_MONITOR:              return "MONITOR";
    case SVM_VMEXIT_MWAIT:                return "MWAIT";
    case SVM_VMEXIT_MWAIT_CONDITIONAL:    return "MWAIT_CONDITIONAL";
    case SVM_VMEXIT_XSETBV:               return "XSETBV";
    case SVM_VMEXIT_RDPRU:                return "RDPRU";
    case SVM_VMEXIT_EFER_WRITE_TRAP:      return "EFER_WRITE_TRAP";
    case SVM_VMEXIT_INVLPGB:              return "INVLPGB";
    case SVM_VMEXIT_INVLPGB_ILLEGAL:      return "INVLPGB_ILLEGAL";
    case SVM_VMEXIT_INVPCID:              return "INVPCID";
    case SVM_VMEXIT_MCOMMIT:              return "MCOMMIT";
    case SVM_VMEXIT_TLBSYNC:              return "TLBSYNC";
    case SVM_VMEXIT_BUSLOCK:              return "BUSLOCK";
    case SVM_VMEXIT_IDLE_HLT:             return "IDLE_HLT";
    case SVM_VMEXIT_NPF:                  return "NPF";
    case SVM_VMEXIT_AVIC_INCOMPLETE_IPI:  return "AVIC_INCOMPLETE_IPI";
    case SVM_VMEXIT_AVIC_NOACCEL:         return "AVIC_NOACCEL";
    case SVM_VMEXIT_VMGEXIT:              return "VMGEXIT";
    default:                              return "UNKNOWN";
  }
}

static void svm_filter_set_code(bx_svm_trace_filter_t *flt, int code, bool enable)
{
  if (code < 0 || code > BX_SVM_TRACE_MAX_EXITCODE)
    return;
  Bit64u bit = BX_CONST64(1) << (code & 63);
  if (enable)
    flt->exit_bitmap[code >> 6] |= bit;
  else
    flt->exit_bitmap[code >> 6] &= ~bit;
}

static void svm_filter_set_range(bx_svm_trace_filter_t *flt, int first, int last, bool enable)
{
  for (int code = first; code <= last; code++)
    svm_filter_set_code(flt, code, enable);
}

static void svm_filter_set_all(bx_svm_trace_filter_t *flt, bool enable)
{
  memset(flt->exit_bitmap, enable ? 0xff : 0x00, sizeof(flt->exit_bitmap));
  flt->trace_invalid = enable;
  flt->trace_other = enable;
}

static bool svm_filter_parse_number(const char *tok, int *out_code)
{
  if (!tok || !*tok)
    return false;
  char *endp = NULL;
  long long v = strtoll(tok, &endp, 0);
  if (endp == tok || *endp != '\0')
    return false;
  if (v == -1) {
    *out_code = SVM_VMEXIT_INVALID;
    return true;
  }
  if (v < 0 || v > BX_SVM_TRACE_MAX_EXITCODE)
    return false;
  *out_code = (int) v;
  return true;
}

static bool svm_filter_apply_token(bx_svm_trace_filter_t *flt, const char *tok, bool include)
{
  if (svm_streq_nocase(tok, "all") || svm_streq_nocase(tok, "exit") || svm_streq_nocase(tok, "exits")) {
    svm_filter_set_all(flt, include);
    return true;
  }
  if (svm_streq_nocase(tok, "invalid")) {
    flt->trace_invalid = include;
    return true;
  }
  if (svm_streq_nocase(tok, "cr")) {
    svm_filter_set_range(flt, 0x00, 0x1f, include);
    svm_filter_set_code(flt, SVM_VMEXIT_CR0_SEL_WRITE, include);
    svm_filter_set_range(flt, 0x90, 0x9f, include);
    return true;
  }
  if (svm_streq_nocase(tok, "dr")) {
    svm_filter_set_range(flt, 0x20, 0x3f, include);
    return true;
  }
  if (svm_streq_nocase(tok, "excp") || svm_streq_nocase(tok, "exception") || svm_streq_nocase(tok, "exceptions")) {
    svm_filter_set_range(flt, 0x40, 0x5f, include);
    return true;
  }
  if (svm_streq_nocase(tok, "intr") || svm_streq_nocase(tok, "interrupt")) {
    svm_filter_set_range(flt, SVM_VMEXIT_INTR, SVM_VMEXIT_VINTR, include);
    return true;
  }
  if (svm_streq_nocase(tok, "io")) {
    svm_filter_set_code(flt, SVM_VMEXIT_IO, include);
    return true;
  }
  if (svm_streq_nocase(tok, "msr")) {
    svm_filter_set_code(flt, SVM_VMEXIT_MSR, include);
    return true;
  }
  if (svm_streq_nocase(tok, "npf")) {
    svm_filter_set_code(flt, SVM_VMEXIT_NPF, include);
    return true;
  }
  if (svm_streq_nocase(tok, "avic")) {
    svm_filter_set_code(flt, SVM_VMEXIT_AVIC_INCOMPLETE_IPI, include);
    svm_filter_set_code(flt, SVM_VMEXIT_AVIC_NOACCEL, include);
    return true;
  }
  if (svm_streq_nocase(tok, "svm")) {
    svm_filter_set_range(flt, SVM_VMEXIT_VMRUN, SVM_VMEXIT_SKINIT, include);
    svm_filter_set_code(flt, SVM_VMEXIT_INVLPGA, include);
    svm_filter_set_code(flt, SVM_VMEXIT_VMGEXIT, include);
    return true;
  }

  int numeric_code = 0;
  if (svm_filter_parse_number(tok, &numeric_code)) {
    if (numeric_code == SVM_VMEXIT_INVALID)
      flt->trace_invalid = include;
    else
      svm_filter_set_code(flt, numeric_code, include);
    return true;
  }

  const char *lookup = tok;
  if (svm_strprefix_nocase(lookup, "svm_vmexit_"))
    lookup += 11;
  else if (svm_strprefix_nocase(lookup, "vmexit_"))
    lookup += 7;

  for (int code = 0; code <= BX_SVM_TRACE_MAX_EXITCODE; code++) {
    const char *rname = svm_vmexit_reason_name(code);
    if (strcmp(rname, "UNKNOWN") != 0 && svm_streq_nocase(lookup, rname)) {
      svm_filter_set_code(flt, code, include);
      return true;
    }
  }

  return false;
}

static bool svm_parse_filter_spec(const char *spec, bx_svm_trace_filter_t *out, char *errbuf, size_t errlen)
{
  memset(out, 0, sizeof(*out));
  if (errbuf && errlen) errbuf[0] = '\0';

  if (spec == NULL || spec[0] == '\0')
    return true;

  const char *p = spec;
  while (*p == ' ' || *p == '\t' || *p == ',')
    p++;
  if (*p == '\0')
    return true;

  if (svm_streq_nocase(p, "none") || svm_streq_nocase(p, "off") || svm_streq_nocase(p, "0"))
    return true;

  bool first_token = true;
  while (*p != '\0') {
    while (*p == ' ' || *p == '\t' || *p == ',')
      p++;
    if (*p == '\0')
      break;

    const char *start = p;
    while (*p != '\0' && *p != ',' && *p != ' ' && *p != '\t')
      p++;
    size_t len = (size_t)(p - start);
    if (len == 0)
      continue;

    char tok_buf[64];
    if (len >= sizeof(tok_buf)) {
      if (errbuf && errlen)
        snprintf(errbuf, errlen, "SVM trace: filter token too long in \"%s\"", spec);
      return false;
    }
    memcpy(tok_buf, start, len);
    tok_buf[len] = '\0';

    bool include = true;
    const char *tok = tok_buf;
    if (tok[0] == '+' && tok[1] != '\0') {
      tok++;
    } else if (tok[0] == '!') {
      include = false;
      tok++;
      if (*tok == '\0') {
        if (errbuf && errlen)
          snprintf(errbuf, errlen, "SVM trace: empty exclusion token in \"%s\"", spec);
        return false;
      }
      if (first_token)
        svm_filter_set_all(out, true);
    } else if (tok[0] == '-' && !(tok[1] == '1' && tok[2] == '\0')) {
      include = false;
      tok++;
      if (*tok == '\0') {
        if (errbuf && errlen)
          snprintf(errbuf, errlen, "SVM trace: empty exclusion token in \"%s\"", spec);
        return false;
      }
      if (first_token)
        svm_filter_set_all(out, true);
    }

    first_token = false;

    if (!svm_filter_apply_token(out, tok, include)) {
      if (errbuf && errlen)
        snprintf(errbuf, errlen, "SVM trace: unknown filter token \"%s\"", tok_buf);
      return false;
    }
  }

  bool any = out->trace_invalid || out->trace_other;
  for (unsigned w = 0; !any && w < BX_SVM_TRACE_BITMAP_WORDS; w++) {
    if (out->exit_bitmap[w] != 0)
      any = true;
  }

  out->enabled = any;
  return true;
}

static BX_CPP_INLINE bool svm_trace_exit_match(Bit64s reason)
{
  if (!svm_trace.enabled)
    return false;
  if (reason == SVM_VMEXIT_INVALID)
    return svm_trace.trace_invalid;
  if (reason >= 0 && reason <= BX_SVM_TRACE_MAX_EXITCODE)
    return (svm_trace.exit_bitmap[reason >> 6] & (BX_CONST64(1) << (reason & 63))) != 0;
  return svm_trace.trace_other;
}

static void svm_trace_reset_stats(void)
{
  memset(svm_exit_counts, 0, sizeof(svm_exit_counts));
  svm_exit_count_invalid = 0;
  svm_exit_count_other = 0;
  svm_exit_count_total = 0;
}

static void svm_trace_print_stats(FILE *fp)
{
  fprintf(fp, "=== AMD SVM #VMEXIT Summary (total=%llu) ===\n",
    (unsigned long long) svm_exit_count_total);
  if (svm_exit_count_invalid) {
    fprintf(fp, "  0xffffffffffffffff %-24s %llu\n",
      "INVALID", (unsigned long long) svm_exit_count_invalid);
  }
  for (int code = 0; code <= BX_SVM_TRACE_MAX_EXITCODE; code++) {
    if (svm_exit_counts[code]) {
      fprintf(fp, "  0x%04x             %-24s %llu\n",
        (unsigned) code, svm_vmexit_reason_name(code),
        (unsigned long long) svm_exit_counts[code]);
    }
  }
  if (svm_exit_count_other) {
    fprintf(fp, "  (other)            %-24s %llu\n",
      "UNKNOWN", (unsigned long long) svm_exit_count_other);
  }
  fflush(fp);
}

static void svm_trace_apply_filter_or_panic(const char *spec)
{
  char errbuf[160];
  bx_svm_trace_filter_t parsed;
  if (!svm_parse_filter_spec(spec, &parsed, errbuf, sizeof(errbuf)))
    BX_PANIC(("%s", errbuf));

  svm_trace = parsed;
  snprintf(svm_trace_filter_spec, sizeof(svm_trace_filter_spec), "%s", spec ? spec : "");
}

static void svm_trace_open_output_file(const char *path)
{
  if (svm_trace_fp != NULL) {
    fclose(svm_trace_fp);
    svm_trace_fp = NULL;
  }
  svm_trace_file_path[0] = '\0';
  if (path == NULL || path[0] == '\0' || strcmp(path, "-") == 0)
    return;

  svm_trace_fp = fopen(path, "w");
  if (svm_trace_fp == NULL)
    BX_PANIC(("SVM trace: failed to open output file \"%s\"", path));
  snprintf(svm_trace_file_path, sizeof(svm_trace_file_path), "%s", path);
}

static Bit32s svm_trace_options_parser(const char *context, int num_params, char *params[])
{
  if (num_params < 1 || strcmp(params[0], "svm_trace") != 0)
    BX_PANIC(("%s: unknown directive '%s'", context, num_params > 0 ? params[0] : ""));

  char bare_filter[256];
  bare_filter[0] = '\0';
  bool has_explicit_filter = false;
  char explicit_filter[256];
  explicit_filter[0] = '\0';

  for (int i = 1; i < num_params; i++) {
    const char *p = params[i];
    if (!strncmp(p, "filter=", 7)) {
      snprintf(explicit_filter, sizeof(explicit_filter), "%s", p + 7);
      has_explicit_filter = true;
    } else if (!strncmp(p, "file=", 5)) {
      svm_trace_open_output_file(p + 5);
    } else if (!strncmp(p, "summary=", 8)) {
      const char *v = p + 8;
      svm_trace_summary = (strcmp(v, "1") == 0 || svm_streq_nocase(v, "true") || svm_streq_nocase(v, "yes") || svm_streq_nocase(v, "on"));
    } else if (strchr(p, '=') != NULL) {
      BX_PANIC(("%s: svm_trace: unknown option '%s' (expected filter=, file=, summary=)", context, p));
    } else {
      size_t cur = strlen(bare_filter);
      snprintf(bare_filter + cur, sizeof(bare_filter) - cur, "%s%s", cur ? "," : "", p);
    }
  }

  const char *final_spec = has_explicit_filter ? explicit_filter : bare_filter;
  svm_trace_apply_filter_or_panic(final_spec);
  svm_trace_configured_by_bochsrc = true;
  return 0;
}

#endif // BX_SUPPORT_SVM

void bx_instr_init_env(void)
{
#if BX_SUPPORT_SVM
  memset(&svm_trace, 0, sizeof(svm_trace));
  svm_trace_reset_stats();
  svm_trace_configured_by_bochsrc = false;
  svm_trace_env_checked = false;
  svm_trace_summary = false;
  svm_trace_filter_spec[0] = '\0';
  svm_trace_file_path[0] = '\0';
  SIM->register_addon_option("svm_trace", svm_trace_options_parser, NULL);
#endif
}

void bx_instr_exit_env(void)
{
#if BX_SUPPORT_SVM
  if (svm_trace_summary && svm_exit_count_total > 0)
    svm_trace_print_stats(svm_trace_fp ? svm_trace_fp : stderr);
  if (svm_trace_fp != NULL) {
    fclose(svm_trace_fp);
    svm_trace_fp = NULL;
  }
  SIM->unregister_addon_option("svm_trace");
#endif
}

void bx_instr_initialize(unsigned cpu)
{
#if BX_SUPPORT_SVM
  if (!svm_trace_env_checked) {
    svm_trace_env_checked = true;
    if (!svm_trace_configured_by_bochsrc) {
      const char *env_filter = getenv("BOCHS_SVM_TRACE");
      if (env_filter && env_filter[0] != '\0')
        svm_trace_apply_filter_or_panic(env_filter);
    }
    const char *env_file = getenv("BOCHS_SVM_TRACE_FILE");
    if (env_file && env_file[0] != '\0' && svm_trace_fp == NULL)
      svm_trace_open_output_file(env_file);
    const char *env_sum = getenv("BOCHS_SVM_TRACE_SUMMARY");
    if (env_sum && (strcmp(env_sum, "1") == 0 || svm_streq_nocase(env_sum, "true")))
      svm_trace_summary = true;

    if (svm_trace.enabled)
      BX_CPU(cpu)->info("SVM trace instrumentation enabled (filter=\"%s\")", svm_trace_filter_spec);
  }
#else
  UNUSED(cpu);
#endif
}

void bx_instr_reset(unsigned cpu, unsigned type)
{
  UNUSED(cpu);
  UNUSED(type);
}

void bx_instr_debug_cmd(const char *cmd)
{
#if BX_SUPPORT_SVM
  if (cmd == NULL)
    cmd = "";
  while (*cmd == ' ' || *cmd == '\t')
    cmd++;

  if (cmd[0] == '\0' || svm_streq_nocase(cmd, "help")) {
    fprintf(stderr, "svm_trace debugger commands:\n");
    fprintf(stderr, "  instrument \"filter <spec>\"  - set filter (e.g. all, all,-io, npf, 0x81)\n");
    fprintf(stderr, "  instrument off              - disable tracing\n");
    fprintf(stderr, "  instrument stats            - print per-reason #VMEXIT counts\n");
    fprintf(stderr, "  instrument reset            - clear #VMEXIT counters\n");
    return;
  }

  if (svm_streq_nocase(cmd, "off") || svm_streq_nocase(cmd, "none")) {
    memset(&svm_trace, 0, sizeof(svm_trace));
    svm_trace_filter_spec[0] = '\0';
    fprintf(stderr, "svm_trace: disabled\n");
    return;
  }

  if (svm_streq_nocase(cmd, "stats")) {
    svm_trace_print_stats(stderr);
    return;
  }

  if (svm_streq_nocase(cmd, "reset")) {
    svm_trace_reset_stats();
    fprintf(stderr, "svm_trace: counters reset\n");
    return;
  }

  if (svm_strprefix_nocase(cmd, "filter ")) {
    const char *spec = cmd + 7;
    while (*spec == ' ' || *spec == '\t')
      spec++;
    char errbuf[160];
    bx_svm_trace_filter_t parsed;
    if (!svm_parse_filter_spec(spec, &parsed, errbuf, sizeof(errbuf))) {
      fprintf(stderr, "%s\n", errbuf);
      return;
    }
    svm_trace = parsed;
    snprintf(svm_trace_filter_spec, sizeof(svm_trace_filter_spec), "%s", spec);
    fprintf(stderr, "svm_trace: %s (filter=\"%s\")\n",
      svm_trace.enabled ? "enabled" : "disabled", svm_trace_filter_spec);
    return;
  }

  fprintf(stderr, "svm_trace: unknown command '%s' (try: instrument help)\n", cmd);
#else
  UNUSED(cmd);
  fprintf(stderr, "svm_trace: SVM is not compiled into this Bochs build\n");
#endif
}

void bx_instr_svm_vmexit(unsigned cpu, Bit64s reason, Bit64u exitinfo1, Bit64u exitinfo2)
{
#if BX_SUPPORT_SVM
  svm_exit_count_total++;
  if (reason == SVM_VMEXIT_INVALID)
    svm_exit_count_invalid++;
  else if (reason >= 0 && reason <= BX_SVM_TRACE_MAX_EXITCODE)
    svm_exit_counts[reason]++;
  else
    svm_exit_count_other++;

  if (!svm_trace_exit_match(reason))
    return;

  BX_CPU_C *pcpu = BX_CPU(cpu);
  Bit64u vmcb_pa = (Bit64u) pcpu->vmcbptr;
  const char *reason_name = (reason == SVM_VMEXIT_INVALID || (reason >= 0 && reason <= BX_SVM_TRACE_MAX_EXITCODE))
    ? svm_vmexit_reason_name((int) reason) : "UNKNOWN";

  char rip_buf[24];
  char code_buf[24];
  if (reason == SVM_VMEXIT_INVALID) {
    strcpy(rip_buf, "invalid");
    strcpy(code_buf, "0xffffffffffffffff");
  } else {
    Bit64u guest_rip = (Bit64u) pcpu->prev_rip;
    snprintf(rip_buf, sizeof(rip_buf), "0x%08x%08x", GET32H(guest_rip), GET32L(guest_rip));
    snprintf(code_buf, sizeof(code_buf), "0x%x", (unsigned) reason);
  }

  char extra_buf[160];
  extra_buf[0] = '\0';

  switch ((int) reason) {
    case SVM_VMEXIT_NPF: {
      char flags_buf[64];
      size_t pos = 0;
      pos += (size_t) snprintf(flags_buf + pos, sizeof(flags_buf) - pos, "%s,%s,%s",
        (exitinfo1 & 0x1) ? "P" : "NP",
        (exitinfo1 & 0x2) ? "W" : "R",
        (exitinfo1 & 0x4) ? "U" : "S");
      if (exitinfo1 & 0x8)
        pos += (size_t) snprintf(flags_buf + pos, sizeof(flags_buf) - pos, ",RSV");
      if (exitinfo1 & 0x10)
        pos += (size_t) snprintf(flags_buf + pos, sizeof(flags_buf) - pos, ",I");
      if (exitinfo1 & (BX_CONST64(1) << 32))
        pos += (size_t) snprintf(flags_buf + pos, sizeof(flags_buf) - pos, ",FINAL");
      if (exitinfo1 & (BX_CONST64(1) << 33))
        pos += (size_t) snprintf(flags_buf + pos, sizeof(flags_buf) - pos, ",GPT");
      snprintf(extra_buf, sizeof(extra_buf),
        " gpa=0x%08x%08x npf_flags=%s",
        GET32H(exitinfo2), GET32L(exitinfo2), flags_buf);
      break;
    }

    case SVM_VMEXIT_IO: {
      unsigned port = (unsigned)((exitinfo1 >> 16) & 0xffff);
      const char *dir = (exitinfo1 & SVM_IO_INFO_TYPE_IN) ? "in" : "out";
      unsigned sz = (exitinfo1 & SVM_IO_INFO_SZ32) ? 4 :
                    ((exitinfo1 & SVM_IO_INFO_SZ16) ? 2 :
                    ((exitinfo1 & SVM_IO_INFO_SZ8) ? 1 : 0));
      snprintf(extra_buf, sizeof(extra_buf),
        " io_port=0x%04x io_dir=%s io_sz=%u%s%s",
        port, dir, sz,
        (exitinfo1 & SVM_IO_INFO_STR) ? " io_str=1" : "",
        (exitinfo1 & SVM_IO_INFO_REP) ? " io_rep=1" : "");
      break;
    }

    case SVM_VMEXIT_MSR: {
      Bit32u msr = pcpu->get_reg32(BX_32BIT_REG_ECX);
      snprintf(extra_buf, sizeof(extra_buf),
        " msr_op=%s msr=0x%08x",
        (exitinfo1 & 1) ? "write" : "read",
        (unsigned) msr);
      break;
    }

    case SVM_VMEXIT_PF_EXCEPTION:
      snprintf(extra_buf, sizeof(extra_buf),
        " laddr=0x%08x%08x pf_err=0x%04x",
        GET32H(exitinfo2), GET32L(exitinfo2),
        (unsigned)(exitinfo1 & 0xffff));
      break;

    default:
      break;
  }

  if (svm_trace_fp != NULL) {
    fprintf(svm_trace_fp,
      "SVM TRACE event=vmexit cpu=%u vmcb=0x%08x%08x guest_rip=%s exitcode=%s reason=%s exitinfo1=0x%08x%08x exitinfo2=0x%08x%08x%s\n",
      cpu, GET32H(vmcb_pa), GET32L(vmcb_pa),
      rip_buf, code_buf, reason_name,
      GET32H(exitinfo1), GET32L(exitinfo1),
      GET32H(exitinfo2), GET32L(exitinfo2),
      extra_buf);
  } else {
    pcpu->info(
      "SVM TRACE event=vmexit cpu=%u vmcb=0x%08x%08x guest_rip=%s exitcode=%s reason=%s exitinfo1=0x%08x%08x exitinfo2=0x%08x%08x%s",
      cpu, GET32H(vmcb_pa), GET32L(vmcb_pa),
      rip_buf, code_buf, reason_name,
      GET32H(exitinfo1), GET32L(exitinfo1),
      GET32H(exitinfo2), GET32L(exitinfo2),
      extra_buf);
  }
#else
  UNUSED(cpu);
  UNUSED(reason);
  UNUSED(exitinfo1);
  UNUSED(exitinfo2);
#endif
}
} // namespace svm_mod

namespace vmx_mod {
#if BX_SUPPORT_VMX

#define BX_VMX_TRACE_MAX_REASON    127
#define BX_VMX_TRACE_BITMAP_WORDS  ((BX_VMX_TRACE_MAX_REASON + 64) / 64)

struct bx_vmx_trace_filter_t {
  bool enabled;
  bool trace_other;
  Bit64u exit_bitmap[BX_VMX_TRACE_BITMAP_WORDS];
};

static bx_vmx_trace_filter_t vmx_trace;
static bool vmx_trace_configured_by_bochsrc = false;
static bool vmx_trace_env_checked = false;
static bool vmx_trace_summary = false;
static FILE *vmx_trace_fp = NULL;
static char vmx_trace_filter_spec[256] = "";
static char vmx_trace_file_path[BX_PATHNAME_LEN] = "";

static Bit64u vmx_exit_counts[BX_VMX_TRACE_MAX_REASON + 1];
static Bit64u vmx_exit_count_other = 0;
static Bit64u vmx_exit_count_total = 0;

static char vmx_ascii_tolower(char c)
{
  return (c >= 'A' && c <= 'Z') ? (char)(c - 'A' + 'a') : c;
}

static bool vmx_streq_nocase(const char *a, const char *b)
{
  while (*a && *b) {
    if (vmx_ascii_tolower(*a) != vmx_ascii_tolower(*b))
      return false;
    a++;
    b++;
  }
  return (*a == '\0' && *b == '\0');
}

static bool vmx_strprefix_nocase(const char *s, const char *prefix)
{
  while (*prefix) {
    if (vmx_ascii_tolower(*s) != vmx_ascii_tolower(*prefix))
      return false;
    s++;
    prefix++;
  }
  return true;
}

static bool vmx_peek_vmcs32(BX_CPU_C *cpu, bx_phy_address vmcs_pa, unsigned encoding, Bit32u *val)
{
  if (vmcs_pa == BX_INVALID_VMCSPTR || cpu->vmcs_map == NULL)
    return false;
  unsigned offset = cpu->vmcs_map->vmcs_field_offset(encoding);
  if (offset >= VMX_VMCS_AREA_SIZE)
    return false;
  Bit8u buf[4];
  if (! BX_MEM(0)->dbg_fetch_mem(cpu, vmcs_pa + offset, 4, buf))
    return false;
  *val = ReadHostDWordFromLittleEndian((Bit32u*) buf);
  return true;
}

static bool vmx_peek_vmcs64(BX_CPU_C *cpu, bx_phy_address vmcs_pa, unsigned encoding, Bit64u *val)
{
  if (vmcs_pa == BX_INVALID_VMCSPTR || cpu->vmcs_map == NULL)
    return false;
  unsigned offset = cpu->vmcs_map->vmcs_field_offset(encoding);
  if (offset >= VMX_VMCS_AREA_SIZE)
    return false;
  Bit8u buf[8];
  if (! BX_MEM(0)->dbg_fetch_mem(cpu, vmcs_pa + offset, 8, buf))
    return false;
  *val = ReadHostQWordFromLittleEndian((Bit64u*) buf);
  return true;
}

static bool vmx_peek_vmcs_natural(BX_CPU_C *cpu, bx_phy_address vmcs_pa, unsigned encoding, Bit64u *val)
{
#if BX_SUPPORT_X86_64
  return vmx_peek_vmcs64(cpu, vmcs_pa, encoding, val);
#else
  Bit32u v32 = 0;
  if (! vmx_peek_vmcs32(cpu, vmcs_pa, encoding, &v32))
    return false;
  *val = (Bit64u) v32;
  return true;
#endif
}

static const char *vmx_vmexit_reason_token(Bit32u basic_reason)
{
  static const char *const tokens[] = {
    /*  0 */ "EXCEPTION_NMI",
    /*  1 */ "EXTERNAL_INTERRUPT",
    /*  2 */ "TRIPLE_FAULT",
    /*  3 */ "INIT",
    /*  4 */ "SIPI",
    /*  5 */ "IO_SMI",
    /*  6 */ "OTHER_SMI",
    /*  7 */ "INTERRUPT_WINDOW",
    /*  8 */ "NMI_WINDOW",
    /*  9 */ "TASK_SWITCH",
    /* 10 */ "CPUID",
    /* 11 */ "GETSEC",
    /* 12 */ "HLT",
    /* 13 */ "INVD",
    /* 14 */ "INVLPG",
    /* 15 */ "RDPMC",
    /* 16 */ "RDTSC",
    /* 17 */ "RSM",
    /* 18 */ "VMCALL",
    /* 19 */ "VMCLEAR",
    /* 20 */ "VMLAUNCH",
    /* 21 */ "VMPTRLD",
    /* 22 */ "VMPTRST",
    /* 23 */ "VMREAD",
    /* 24 */ "VMRESUME",
    /* 25 */ "VMWRITE",
    /* 26 */ "VMXOFF",
    /* 27 */ "VMXON",
    /* 28 */ "CR_ACCESS",
    /* 29 */ "DR_ACCESS",
    /* 30 */ "IO_INSTRUCTION",
    /* 31 */ "RDMSR",
    /* 32 */ "WRMSR",
    /* 33 */ "VMENTRY_FAILURE_GUEST_STATE",
    /* 34 */ "VMENTRY_FAILURE_MSR",
    /* 35 */ "RESERVED35",
    /* 36 */ "MWAIT",
    /* 37 */ "MONITOR_TRAP_FLAG",
    /* 38 */ "RESERVED38",
    /* 39 */ "MONITOR",
    /* 40 */ "PAUSE",
    /* 41 */ "VMENTRY_FAILURE_MCA",
    /* 42 */ "RESERVED42",
    /* 43 */ "TPR_THRESHOLD",
    /* 44 */ "APIC_ACCESS",
    /* 45 */ "VIRTUALIZED_EOI",
    /* 46 */ "GDTR_IDTR_ACCESS",
    /* 47 */ "LDTR_TR_ACCESS",
    /* 48 */ "EPT_VIOLATION",
    /* 49 */ "EPT_MISCONFIGURATION",
    /* 50 */ "INVEPT",
    /* 51 */ "RDTSCP",
    /* 52 */ "VMX_PREEMPTION_TIMER",
    /* 53 */ "INVVPID",
    /* 54 */ "WBINVD",
    /* 55 */ "XSETBV",
    /* 56 */ "APIC_WRITE",
    /* 57 */ "RDRAND",
    /* 58 */ "INVPCID",
    /* 59 */ "VMFUNC",
    /* 60 */ "ENCLS",
    /* 61 */ "RDSEED",
    /* 62 */ "PML_LOGFULL",
    /* 63 */ "XSAVES",
    /* 64 */ "XRSTORS",
    /* 65 */ "PCONFIG",
    /* 66 */ "SPP",
    /* 67 */ "UMWAIT",
    /* 68 */ "TPAUSE",
    /* 69 */ "LOADIWKEY",
    /* 70 */ "ENCLV",
    /* 71 */ "RESERVED71",
    /* 72 */ "ENQCMD_PASID",
    /* 73 */ "ENQCMDS_PASID",
    /* 74 */ "BUS_LOCK",
    /* 75 */ "NOTIFY_WINDOW",
    /* 76 */ "SEAMCALL",
    /* 77 */ "TDCALL",
    /* 78 */ "RDMSRLIST",
    /* 79 */ "WRMSRLIST",
    /* 80 */ "URDMSR",
    /* 81 */ "UWRMSR",
    /* 82 */ "RESERVED82",
    /* 83 */ "RESERVED83",
    /* 84 */ "RDMSR_IMM",
    /* 85 */ "WRMSRNS_IMM"
  };

  if (basic_reason < (sizeof(tokens) / sizeof(tokens[0])))
    return tokens[basic_reason];
  return "UNKNOWN";
}

static void vmx_filter_set_code(bx_vmx_trace_filter_t *flt, unsigned code, bool enable)
{
  if (code > BX_VMX_TRACE_MAX_REASON)
    return;
  Bit64u bit = BX_CONST64(1) << (code & 63);
  if (enable)
    flt->exit_bitmap[code >> 6] |= bit;
  else
    flt->exit_bitmap[code >> 6] &= ~bit;
}

static void vmx_filter_set_range(bx_vmx_trace_filter_t *flt, unsigned first, unsigned last, bool enable)
{
  for (unsigned code = first; code <= last; code++)
    vmx_filter_set_code(flt, code, enable);
}

static void vmx_filter_set_all(bx_vmx_trace_filter_t *flt, bool enable)
{
  memset(flt->exit_bitmap, enable ? 0xff : 0x00, sizeof(flt->exit_bitmap));
  flt->trace_other = enable;
}

static bool vmx_filter_parse_number(const char *tok, unsigned *out_code)
{
  if (!tok || !*tok)
    return false;
  char *endp = NULL;
  unsigned long long v = strtoull(tok, &endp, 0);
  if (endp == tok || *endp != '\0')
    return false;
  unsigned basic = (unsigned)(v & 0xffffU);
  if ((v & ~BX_CONST64(0x8000ffff)) != 0 || basic > BX_VMX_TRACE_MAX_REASON)
    return false;
  *out_code = basic;
  return true;
}

static bool vmx_filter_apply_token(bx_vmx_trace_filter_t *flt, const char *tok, bool include)
{
  if (vmx_streq_nocase(tok, "all") || vmx_streq_nocase(tok, "exit") ||
      vmx_streq_nocase(tok, "exits") || vmx_streq_nocase(tok, "vmexit")) {
    vmx_filter_set_all(flt, include);
    return true;
  }
  if (vmx_streq_nocase(tok, "fail") || vmx_streq_nocase(tok, "vmfail") || vmx_streq_nocase(tok, "invalid")) {
    vmx_filter_set_code(flt, VMX_VMEXIT_VMENTRY_FAILURE_GUEST_STATE, include);
    vmx_filter_set_code(flt, VMX_VMEXIT_VMENTRY_FAILURE_MSR, include);
    vmx_filter_set_code(flt, VMX_VMEXIT_VMENTRY_FAILURE_MCA, include);
    return true;
  }
  if (vmx_streq_nocase(tok, "cr")) {
    vmx_filter_set_code(flt, VMX_VMEXIT_CR_ACCESS, include);
    return true;
  }
  if (vmx_streq_nocase(tok, "dr")) {
    vmx_filter_set_code(flt, VMX_VMEXIT_DR_ACCESS, include);
    return true;
  }
  if (vmx_streq_nocase(tok, "excp") || vmx_streq_nocase(tok, "exception") || vmx_streq_nocase(tok, "exceptions")) {
    vmx_filter_set_code(flt, VMX_VMEXIT_EXCEPTION_NMI, include);
    vmx_filter_set_code(flt, VMX_VMEXIT_TRIPLE_FAULT, include);
    return true;
  }
  if (vmx_streq_nocase(tok, "intr") || vmx_streq_nocase(tok, "interrupt") || vmx_streq_nocase(tok, "interrupts")) {
    vmx_filter_set_code(flt, VMX_VMEXIT_EXTERNAL_INTERRUPT, include);
    vmx_filter_set_range(flt, VMX_VMEXIT_INIT, VMX_VMEXIT_NMI_WINDOW, include);
    return true;
  }
  if (vmx_streq_nocase(tok, "io") || vmx_streq_nocase(tok, "ioio")) {
    vmx_filter_set_code(flt, VMX_VMEXIT_IO_INSTRUCTION, include);
    return true;
  }
  if (vmx_streq_nocase(tok, "msr")) {
    vmx_filter_set_code(flt, VMX_VMEXIT_RDMSR, include);
    vmx_filter_set_code(flt, VMX_VMEXIT_WRMSR, include);
    vmx_filter_set_range(flt, VMX_VMEXIT_RDMSRLIST, VMX_VMEXIT_UWRMSR, include);
    vmx_filter_set_code(flt, VMX_VMEXIT_RDMSR_IMM, include);
    vmx_filter_set_code(flt, VMX_VMEXIT_WRMSRNS_IMM, include);
    return true;
  }
  if (vmx_streq_nocase(tok, "ept")) {
    vmx_filter_set_code(flt, VMX_VMEXIT_EPT_VIOLATION, include);
    vmx_filter_set_code(flt, VMX_VMEXIT_EPT_MISCONFIGURATION, include);
    vmx_filter_set_code(flt, VMX_VMEXIT_INVEPT, include);
    vmx_filter_set_code(flt, VMX_VMEXIT_PML_LOGFULL, include);
    vmx_filter_set_code(flt, VMX_VMEXIT_SPP, include);
    return true;
  }
  if (vmx_streq_nocase(tok, "apic")) {
    vmx_filter_set_code(flt, VMX_VMEXIT_TPR_THRESHOLD, include);
    vmx_filter_set_code(flt, VMX_VMEXIT_APIC_ACCESS, include);
    vmx_filter_set_code(flt, VMX_VMEXIT_VIRTUALIZED_EOI, include);
    vmx_filter_set_code(flt, VMX_VMEXIT_APIC_WRITE, include);
    return true;
  }
  if (vmx_streq_nocase(tok, "vmx")) {
    vmx_filter_set_range(flt, VMX_VMEXIT_VMCALL, VMX_VMEXIT_VMXON, include);
    vmx_filter_set_code(flt, VMX_VMEXIT_INVEPT, include);
    vmx_filter_set_code(flt, VMX_VMEXIT_INVVPID, include);
    vmx_filter_set_code(flt, VMX_VMEXIT_VMFUNC, include);
    return true;
  }

  unsigned numeric_code = 0;
  if (vmx_filter_parse_number(tok, &numeric_code)) {
    vmx_filter_set_code(flt, numeric_code, include);
    return true;
  }

  const char *lookup = tok;
  if (vmx_strprefix_nocase(lookup, "vmx_vmexit_"))
    lookup += 11;
  else if (vmx_strprefix_nocase(lookup, "vmexit_"))
    lookup += 7;

  if (vmx_streq_nocase(lookup, "excp_nmi")) {
    vmx_filter_set_code(flt, VMX_VMEXIT_EXCEPTION_NMI, include);
    return true;
  }
  if (vmx_streq_nocase(lookup, "ext_intr")) {
    vmx_filter_set_code(flt, VMX_VMEXIT_EXTERNAL_INTERRUPT, include);
    return true;
  }

  for (unsigned code = 0; code <= BX_VMX_TRACE_MAX_REASON; code++) {
    const char *rname = vmx_vmexit_reason_token(code);
    if (strcmp(rname, "UNKNOWN") != 0 && vmx_streq_nocase(lookup, rname)) {
      vmx_filter_set_code(flt, code, include);
      return true;
    }
  }

  return false;
}

static bool vmx_parse_filter_spec(const char *spec, bx_vmx_trace_filter_t *out, char *errbuf, size_t errlen)
{
  memset(out, 0, sizeof(*out));
  if (errbuf && errlen) errbuf[0] = '\0';

  if (spec == NULL || spec[0] == '\0')
    return true;

  const char *p = spec;
  while (*p == ' ' || *p == '\t' || *p == ',')
    p++;
  if (*p == '\0')
    return true;

  if (vmx_streq_nocase(p, "none") || vmx_streq_nocase(p, "off") || vmx_streq_nocase(p, "0"))
    return true;

  bool first_token = true;
  while (*p != '\0') {
    while (*p == ' ' || *p == '\t' || *p == ',')
      p++;
    if (*p == '\0')
      break;

    const char *start = p;
    while (*p != '\0' && *p != ',' && *p != ' ' && *p != '\t')
      p++;
    size_t len = (size_t)(p - start);
    if (len == 0)
      continue;

    char tok_buf[64];
    if (len >= sizeof(tok_buf)) {
      if (errbuf && errlen)
        snprintf(errbuf, errlen, "VMX trace: filter token too long in \"%s\"", spec);
      return false;
    }
    memcpy(tok_buf, start, len);
    tok_buf[len] = '\0';

    bool include = true;
    const char *tok = tok_buf;
    if (tok[0] == '+' && tok[1] != '\0') {
      tok++;
    } else if (tok[0] == '!' || tok[0] == '-') {
      include = false;
      tok++;
      if (*tok == '\0') {
        if (errbuf && errlen)
          snprintf(errbuf, errlen, "VMX trace: empty exclusion token in \"%s\"", spec);
        return false;
      }
      if (first_token)
        vmx_filter_set_all(out, true);
    }

    first_token = false;

    if (!vmx_filter_apply_token(out, tok, include)) {
      if (errbuf && errlen)
        snprintf(errbuf, errlen, "VMX trace: unknown filter token \"%s\"", tok_buf);
      return false;
    }
  }

  bool any = out->trace_other;
  for (unsigned w = 0; !any && w < BX_VMX_TRACE_BITMAP_WORDS; w++) {
    if (out->exit_bitmap[w] != 0)
      any = true;
  }

  out->enabled = any;
  return true;
}

static BX_CPP_INLINE bool vmx_trace_exit_match(Bit32u raw_reason)
{
  if (!vmx_trace.enabled)
    return false;
  Bit32u basic = raw_reason & 0xffffU;
  if (basic <= BX_VMX_TRACE_MAX_REASON)
    return (vmx_trace.exit_bitmap[basic >> 6] & (BX_CONST64(1) << (basic & 63))) != 0;
  return vmx_trace.trace_other;
}

static void vmx_trace_reset_stats(void)
{
  memset(vmx_exit_counts, 0, sizeof(vmx_exit_counts));
  vmx_exit_count_other = 0;
  vmx_exit_count_total = 0;
}

static void vmx_trace_print_stats(FILE *fp)
{
  fprintf(fp, "=== Intel VMX VM-Exit Summary (total=%llu) ===\n",
    (unsigned long long) vmx_exit_count_total);
  for (unsigned code = 0; code <= BX_VMX_TRACE_MAX_REASON; code++) {
    if (vmx_exit_counts[code]) {
      fprintf(fp, "  0x%04x  %-30s %llu\n",
        code, vmx_vmexit_reason_token(code),
        (unsigned long long) vmx_exit_counts[code]);
    }
  }
  if (vmx_exit_count_other) {
    fprintf(fp, "  (other) %-30s %llu\n",
      "UNKNOWN", (unsigned long long) vmx_exit_count_other);
  }
  fflush(fp);
}

static void vmx_trace_apply_filter_or_panic(const char *spec)
{
  char errbuf[160];
  bx_vmx_trace_filter_t parsed;
  if (!vmx_parse_filter_spec(spec, &parsed, errbuf, sizeof(errbuf)))
    BX_PANIC(("%s", errbuf));

  vmx_trace = parsed;
  snprintf(vmx_trace_filter_spec, sizeof(vmx_trace_filter_spec), "%s", spec ? spec : "");
}

static void vmx_trace_open_output_file(const char *path)
{
  if (vmx_trace_fp != NULL) {
    fclose(vmx_trace_fp);
    vmx_trace_fp = NULL;
  }
  vmx_trace_file_path[0] = '\0';
  if (path == NULL || path[0] == '\0' || strcmp(path, "-") == 0)
    return;

  vmx_trace_fp = fopen(path, "w");
  if (vmx_trace_fp == NULL)
    BX_PANIC(("VMX trace: failed to open output file \"%s\"", path));
  snprintf(vmx_trace_file_path, sizeof(vmx_trace_file_path), "%s", path);
}

static Bit32s vmx_trace_options_parser(const char *context, int num_params, char *params[])
{
  if (num_params < 1 || strcmp(params[0], "vmx_trace") != 0)
    BX_PANIC(("%s: unknown directive '%s'", context, num_params > 0 ? params[0] : ""));

  char bare_filter[256];
  bare_filter[0] = '\0';
  bool has_explicit_filter = false;
  char explicit_filter[256];
  explicit_filter[0] = '\0';

  for (int i = 1; i < num_params; i++) {
    const char *p = params[i];
    if (!strncmp(p, "filter=", 7)) {
      snprintf(explicit_filter, sizeof(explicit_filter), "%s", p + 7);
      has_explicit_filter = true;
    } else if (!strncmp(p, "file=", 5)) {
      vmx_trace_open_output_file(p + 5);
    } else if (!strncmp(p, "summary=", 8)) {
      const char *v = p + 8;
      vmx_trace_summary = (strcmp(v, "1") == 0 || vmx_streq_nocase(v, "true") || vmx_streq_nocase(v, "yes") || vmx_streq_nocase(v, "on"));
    } else if (strchr(p, '=') != NULL) {
      BX_PANIC(("%s: vmx_trace: unknown option '%s' (expected filter=, file=, summary=)", context, p));
    } else {
      size_t cur = strlen(bare_filter);
      snprintf(bare_filter + cur, sizeof(bare_filter) - cur, "%s%s", cur ? "," : "", p);
    }
  }

  const char *final_spec = has_explicit_filter ? explicit_filter : bare_filter;
  vmx_trace_apply_filter_or_panic(final_spec);
  vmx_trace_configured_by_bochsrc = true;
  return 0;
}

#endif // BX_SUPPORT_VMX

void bx_instr_init_env(void)
{
#if BX_SUPPORT_VMX
  memset(&vmx_trace, 0, sizeof(vmx_trace));
  vmx_trace_reset_stats();
  vmx_trace_configured_by_bochsrc = false;
  vmx_trace_env_checked = false;
  vmx_trace_summary = false;
  vmx_trace_filter_spec[0] = '\0';
  vmx_trace_file_path[0] = '\0';
  SIM->register_addon_option("vmx_trace", vmx_trace_options_parser, NULL);
#endif
}

void bx_instr_exit_env(void)
{
#if BX_SUPPORT_VMX
  if (vmx_trace_summary && vmx_exit_count_total > 0)
    vmx_trace_print_stats(vmx_trace_fp ? vmx_trace_fp : stderr);
  if (vmx_trace_fp != NULL) {
    fclose(vmx_trace_fp);
    vmx_trace_fp = NULL;
  }
  SIM->unregister_addon_option("vmx_trace");
#endif
}

void bx_instr_initialize(unsigned cpu)
{
#if BX_SUPPORT_VMX
  if (!vmx_trace_env_checked) {
    vmx_trace_env_checked = true;
    if (!vmx_trace_configured_by_bochsrc) {
      const char *env_filter = getenv("BOCHS_VMX_TRACE");
      if (env_filter && env_filter[0] != '\0')
        vmx_trace_apply_filter_or_panic(env_filter);
    }
    const char *env_file = getenv("BOCHS_VMX_TRACE_FILE");
    if (env_file && env_file[0] != '\0' && vmx_trace_fp == NULL)
      vmx_trace_open_output_file(env_file);
    const char *env_sum = getenv("BOCHS_VMX_TRACE_SUMMARY");
    if (env_sum && (strcmp(env_sum, "1") == 0 || vmx_streq_nocase(env_sum, "true")))
      vmx_trace_summary = true;

    if (vmx_trace.enabled)
      BX_CPU(cpu)->info("VMX trace instrumentation enabled (filter=\"%s\")", vmx_trace_filter_spec);
  }
#else
  UNUSED(cpu);
#endif
}

void bx_instr_reset(unsigned cpu, unsigned type)
{
  UNUSED(cpu);
  UNUSED(type);
}

void bx_instr_debug_cmd(const char *cmd)
{
#if BX_SUPPORT_VMX
  if (cmd == NULL)
    cmd = "";
  while (*cmd == ' ' || *cmd == '\t')
    cmd++;

  if (cmd[0] == '\0' || vmx_streq_nocase(cmd, "help")) {
    fprintf(stderr, "vmx_trace debugger commands:\n");
    fprintf(stderr, "  instrument \"filter <spec>\"  - set filter (e.g. all, all,-io, ept, 0x12)\n");
    fprintf(stderr, "  instrument off              - disable tracing\n");
    fprintf(stderr, "  instrument stats            - print per-reason VM-exit counts\n");
    fprintf(stderr, "  instrument reset            - clear VM-exit counters\n");
    return;
  }

  if (vmx_streq_nocase(cmd, "off") || vmx_streq_nocase(cmd, "none")) {
    memset(&vmx_trace, 0, sizeof(vmx_trace));
    vmx_trace_filter_spec[0] = '\0';
    fprintf(stderr, "vmx_trace: disabled\n");
    return;
  }

  if (vmx_streq_nocase(cmd, "stats")) {
    vmx_trace_print_stats(stderr);
    return;
  }

  if (vmx_streq_nocase(cmd, "reset")) {
    vmx_trace_reset_stats();
    fprintf(stderr, "vmx_trace: counters reset\n");
    return;
  }

  if (vmx_strprefix_nocase(cmd, "filter ")) {
    const char *spec = cmd + 7;
    while (*spec == ' ' || *spec == '\t')
      spec++;
    char errbuf[160];
    bx_vmx_trace_filter_t parsed;
    if (!vmx_parse_filter_spec(spec, &parsed, errbuf, sizeof(errbuf))) {
      fprintf(stderr, "%s\n", errbuf);
      return;
    }
    vmx_trace = parsed;
    snprintf(vmx_trace_filter_spec, sizeof(vmx_trace_filter_spec), "%s", spec);
    fprintf(stderr, "vmx_trace: %s (filter=\"%s\")\n",
      vmx_trace.enabled ? "enabled" : "disabled", vmx_trace_filter_spec);
    return;
  }

  fprintf(stderr, "vmx_trace: unknown command '%s' (try: instrument help)\n", cmd);
#else
  UNUSED(cmd);
  fprintf(stderr, "vmx_trace: VMX is not compiled into this Bochs build\n");
#endif
}

void bx_instr_vmexit(unsigned cpu, Bit32u reason, Bit64u qualification)
{
#if BX_SUPPORT_VMX
  Bit32u basic_reason = reason & 0xffffU;
  vmx_exit_count_total++;
  if (basic_reason <= BX_VMX_TRACE_MAX_REASON)
    vmx_exit_counts[basic_reason]++;
  else
    vmx_exit_count_other++;

  if (!vmx_trace_exit_match(reason))
    return;

  BX_CPU_C *pcpu = BX_CPU(cpu);
  Bit64u vmcs_pa = (Bit64u) pcpu->vmcsptr;
  bool entry_failure = (reason & 0x80000000U) != 0;
  const char *reason_name = vmx_vmexit_reason_token(basic_reason);

  char vmcs_buf[24];
  if (vmcs_pa == BX_INVALID_VMCSPTR)
    strcpy(vmcs_buf, "invalid");
  else
    snprintf(vmcs_buf, sizeof(vmcs_buf), "0x%08x%08x", GET32H(vmcs_pa), GET32L(vmcs_pa));

  char rip_buf[24];
  if (entry_failure) {
    strcpy(rip_buf, "invalid");
  } else {
    Bit64u guest_rip = (Bit64u) pcpu->prev_rip;
    snprintf(rip_buf, sizeof(rip_buf), "0x%08x%08x", GET32H(guest_rip), GET32L(guest_rip));
  }

  char extra_buf[256];
  size_t extra_pos = 0;
  extra_buf[0] = '\0';

  if (entry_failure) {
    extra_pos += (size_t) snprintf(extra_buf + extra_pos, sizeof(extra_buf) - extra_pos,
      " entry_fail=1");
  } else {
    switch (basic_reason) {
#if BX_SUPPORT_VMX >= 2
      case VMX_VMEXIT_EPT_VIOLATION: {
        Bit64u gpa = 0;
        if (vmx_peek_vmcs64(pcpu, (bx_phy_address) vmcs_pa, VMCS_64BIT_GUEST_PHYSICAL_ADDR, &gpa)) {
          extra_pos += (size_t) snprintf(extra_buf + extra_pos, sizeof(extra_buf) - extra_pos,
            " gpa=0x%08x%08x", GET32H(gpa), GET32L(gpa));
        }
        char access_buf[8];
        unsigned ai = 0;
        if (qualification & 0x1) access_buf[ai++] = 'R';
        if (qualification & 0x2) access_buf[ai++] = 'W';
        if (qualification & 0x4) access_buf[ai++] = 'X';
        if (ai == 0)
          strcpy(access_buf, "NONE");
        else
          access_buf[ai] = '\0';
        extra_pos += (size_t) snprintf(extra_buf + extra_pos, sizeof(extra_buf) - extra_pos,
          " ept_access=%s ept_perm=%c%c%c",
          access_buf,
          (qualification & 0x08) ? 'r' : '-',
          (qualification & 0x10) ? 'w' : '-',
          (qualification & 0x20) ? 'x' : '-');
        if (qualification & (1 << 7)) {
          Bit64u gla = 0;
          if (vmx_peek_vmcs_natural(pcpu, (bx_phy_address) vmcs_pa, VMCS_GUEST_LINEAR_ADDR, &gla)) {
            extra_pos += (size_t) snprintf(extra_buf + extra_pos, sizeof(extra_buf) - extra_pos,
              " gla=0x%08x%08x", GET32H(gla), GET32L(gla));
          }
          extra_pos += (size_t) snprintf(extra_buf + extra_pos, sizeof(extra_buf) - extra_pos,
            " ept_loc=%s", (qualification & (1 << 8)) ? "final" : "paging");
        }
        break;
      }

      case VMX_VMEXIT_EPT_MISCONFIGURATION: {
        Bit64u gpa = 0;
        if (vmx_peek_vmcs64(pcpu, (bx_phy_address) vmcs_pa, VMCS_64BIT_GUEST_PHYSICAL_ADDR, &gpa)) {
          extra_pos += (size_t) snprintf(extra_buf + extra_pos, sizeof(extra_buf) - extra_pos,
            " gpa=0x%08x%08x", GET32H(gpa), GET32L(gpa));
        }
        break;
      }
#endif

      case VMX_VMEXIT_IO_INSTRUCTION: {
        unsigned port = (unsigned)((qualification >> 16) & 0xffff);
        const char *dir = (qualification & (1 << 3)) ? "in" : "out";
        unsigned sz = (unsigned)(qualification & 7) + 1;
        extra_pos += (size_t) snprintf(extra_buf + extra_pos, sizeof(extra_buf) - extra_pos,
          " io_port=0x%04x io_dir=%s io_sz=%u%s%s",
          port, dir, sz,
          (qualification & (1 << 4)) ? " io_str=1" : "",
          (qualification & (1 << 5)) ? " io_rep=1" : "");
        break;
      }

      case VMX_VMEXIT_RDMSR:
      case VMX_VMEXIT_WRMSR: {
        Bit32u msr = pcpu->get_reg32(BX_32BIT_REG_ECX);
        extra_pos += (size_t) snprintf(extra_buf + extra_pos, sizeof(extra_buf) - extra_pos,
          " msr_op=%s msr=0x%08x",
          (basic_reason == VMX_VMEXIT_WRMSR) ? "write" : "read",
          (unsigned) msr);
        break;
      }

      case VMX_VMEXIT_CR_ACCESS: {
        static const char *const cr_ops[4] = { "write", "read", "clts", "lmsw" };
        unsigned cr_num = (unsigned)(qualification & 0xf);
        unsigned cr_op = (unsigned)((qualification >> 4) & 0x3);
        extra_pos += (size_t) snprintf(extra_buf + extra_pos, sizeof(extra_buf) - extra_pos,
          " cr=%u cr_op=%s", cr_num, cr_ops[cr_op]);
        break;
      }

      case VMX_VMEXIT_EXCEPTION_NMI: {
        Bit32u int_info = 0;
        if (vmx_peek_vmcs32(pcpu, (bx_phy_address) vmcs_pa, VMCS_32BIT_VMEXIT_INTERRUPTION_INFO, &int_info) &&
            (int_info & 0x80000000U)) {
          unsigned vec = (unsigned)(int_info & 0xff);
          unsigned int_type = (unsigned)((int_info >> 8) & 0x7);
          extra_pos += (size_t) snprintf(extra_buf + extra_pos, sizeof(extra_buf) - extra_pos,
            " vector=0x%02x int_type=%u", vec, int_type);
          if (int_info & (1 << 11)) {
            Bit32u errcode = 0;
            if (vmx_peek_vmcs32(pcpu, (bx_phy_address) vmcs_pa, VMCS_32BIT_VMEXIT_INTERRUPTION_ERR_CODE, &errcode)) {
              extra_pos += (size_t) snprintf(extra_buf + extra_pos, sizeof(extra_buf) - extra_pos,
                " errcode=0x%04x", (unsigned)(errcode & 0xffff));
            }
          }
          if (vec == BX_PF_EXCEPTION) {
            extra_pos += (size_t) snprintf(extra_buf + extra_pos, sizeof(extra_buf) - extra_pos,
              " laddr=0x%08x%08x", GET32H(qualification), GET32L(qualification));
          }
        }
        break;
      }

      default:
        break;
    }
  }

  if (vmx_trace_fp != NULL) {
    fprintf(vmx_trace_fp,
      "VMX TRACE event=vmexit cpu=%u vmcs=%s guest_rip=%s exitcode=0x%x reason=%s qualification=0x%08x%08x%s\n",
      cpu, vmcs_buf, rip_buf, (unsigned) reason, reason_name,
      GET32H(qualification), GET32L(qualification), extra_buf);
  } else {
    pcpu->info(
      "VMX TRACE event=vmexit cpu=%u vmcs=%s guest_rip=%s exitcode=0x%x reason=%s qualification=0x%08x%08x%s",
      cpu, vmcs_buf, rip_buf, (unsigned) reason, reason_name,
      GET32H(qualification), GET32L(qualification), extra_buf);
  }
#else
  UNUSED(cpu);
  UNUSED(reason);
  UNUSED(qualification);
#endif
}
} // namespace vmx_mod

static bool vmtrace_prefix_nocase(const char *s, const char *prefix)
{
  while (*prefix) {
    char a = (*s >= 'A' && *s <= 'Z') ? (char)(*s - 'A' + 'a') : *s;
    char b = (*prefix >= 'A' && *prefix <= 'Z') ? (char)(*prefix - 'A' + 'a') : *prefix;
    if (a != b) return false;
    s++;
    prefix++;
  }
  return true;
}

static bool vmtrace_eq_nocase(const char *a, const char *b)
{
  while (*a && *b) {
    char ca = (*a >= 'A' && *a <= 'Z') ? (char)(*a - 'A' + 'a') : *a;
    char cb = (*b >= 'A' && *b <= 'Z') ? (char)(*b - 'A' + 'a') : *b;
    if (ca != cb) return false;
    a++;
    b++;
  }
  return (*a == '\0' && *b == '\0');
}

void bx_instr_init_env(void)
{
  svm_mod::bx_instr_init_env();
  vmx_mod::bx_instr_init_env();
}

void bx_instr_exit_env(void)
{
  svm_mod::bx_instr_exit_env();
  vmx_mod::bx_instr_exit_env();
}

void bx_instr_initialize(unsigned cpu)
{
  svm_mod::bx_instr_initialize(cpu);
  vmx_mod::bx_instr_initialize(cpu);
}

void bx_instr_reset(unsigned cpu, unsigned type)
{
  svm_mod::bx_instr_reset(cpu, type);
  vmx_mod::bx_instr_reset(cpu, type);
}

void bx_instr_debug_cmd(const char *cmd)
{
  if (cmd == NULL)
    cmd = "";
  while (*cmd == ' ' || *cmd == '\t')
    cmd++;

  if (cmd[0] == '\0' || vmtrace_eq_nocase(cmd, "help")) {
    fprintf(stderr, "vmtrace debugger commands:\n");
    fprintf(stderr, "  instrument \"svm filter <spec>\" - set AMD SVM filter (e.g. all, all,-io, npf)\n");
    fprintf(stderr, "  instrument \"vmx filter <spec>\" - set Intel VMX filter (e.g. all, all,-io, ept)\n");
    fprintf(stderr, "  instrument \"svm <cmd>\"         - forward command to SVM tracer (off|stats|reset|help)\n");
    fprintf(stderr, "  instrument \"vmx <cmd>\"         - forward command to VMX tracer (off|stats|reset|help)\n");
    fprintf(stderr, "  instrument off                   - disable both SVM and VMX tracing\n");
    fprintf(stderr, "  instrument stats                 - print both SVM and VMX exit summaries\n");
    fprintf(stderr, "  instrument reset                 - clear both SVM and VMX counters\n");
    return;
  }

  if (vmtrace_prefix_nocase(cmd, "svm ")) {
    svm_mod::bx_instr_debug_cmd(cmd + 4);
    return;
  }
  if (vmtrace_prefix_nocase(cmd, "vmx ")) {
    vmx_mod::bx_instr_debug_cmd(cmd + 4);
    return;
  }
  if (vmtrace_eq_nocase(cmd, "off") || vmtrace_eq_nocase(cmd, "none") ||
      vmtrace_eq_nocase(cmd, "stats") || vmtrace_eq_nocase(cmd, "reset")) {
    svm_mod::bx_instr_debug_cmd(cmd);
    vmx_mod::bx_instr_debug_cmd(cmd);
    return;
  }

  fprintf(stderr, "vmtrace: unknown command '%s' (try: instrument help)\n", cmd);
}

void bx_instr_svm_vmexit(unsigned cpu, Bit64s reason, Bit64u exitinfo1, Bit64u exitinfo2)
{
  svm_mod::bx_instr_svm_vmexit(cpu, reason, exitinfo1, exitinfo2);
}

void bx_instr_vmexit(unsigned cpu, Bit32u reason, Bit64u qualification)
{
  vmx_mod::bx_instr_vmexit(cpu, reason, qualification);
}

#endif // BX_INSTRUMENTATION
