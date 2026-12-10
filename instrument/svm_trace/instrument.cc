/////////////////////////////////////////////////////////////////////////
//
//  bochs-svm-trace: Opt-in, filterable AMD SVM #VMEXIT instrumentation
//  module for Bochs (requires BX_INSTR_SVM_VMEXIT callback).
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
#include "gui/siminterface.h"

#define LOG_THIS genlog->

#if BX_INSTRUMENTATION

#if BX_SUPPORT_SVM
#include "cpu/svm.h"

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

#endif // BX_INSTRUMENTATION
