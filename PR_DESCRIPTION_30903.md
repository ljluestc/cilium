# PR Description — bpf: enhance FIB-driven redirect support

## Summary
This PR delivers the three planned improvements for FIB-driven redirect support in the datapath:

1. Benefit from `HAVE_FIB_INDEX` on stable kernels (follow-up to probe improvements).
2. Handle `BPF_FIB_LKUP_RET_FRAG_NEEDED` correctly, including user-visible signaling.
3. Implement support for `BPF_FIB_LOOKUP_MARK` (kernel 6.10+).

Closes #30903.

## Background
Current FIB redirect behavior lacks complete coverage for newer/edge return paths and capabilities:
- Some stable kernels can use `HAVE_FIB_INDEX`, but capability gating needs stronger handling.
- `BPF_FIB_LKUP_RET_FRAG_NEEDED` currently leads to failed connectivity in low-MTU paths (for example, Nebula peer scenarios).
- Mark-aware FIB lookup (`BPF_FIB_LOOKUP_MARK`) is available in newer kernels but not yet integrated.

## Problem
Without these enhancements:
- Redirect logic misses opportunities on kernels that support FIB index mode.
- Path MTU failures can surface as opaque connection failures instead of actionable ICMP feedback.
- Policy/routing behaviors that depend on skb mark cannot be expressed through FIB lookup.

## Proposed Changes
1. **FIB index capability path**
   - Extend capability/probe-driven datapath selection to reliably enable FIB index support on eligible stable kernels.
   - Keep fallback behavior unchanged on unsupported kernels.

2. **`FRAG_NEEDED` handling**
   - Handle `BPF_FIB_LKUP_RET_FRAG_NEEDED` explicitly in FIB lookup paths.
   - Map the return code to appropriate control flow and emit corresponding ICMP signaling where applicable so endpoints get PMTU feedback.

3. **Mark-aware FIB lookups**
   - Add datapath plumbings for `BPF_FIB_LOOKUP_MARK` when kernel support is present.
   - Preserve existing behavior when unavailable.

## Scope
- In scope:
  - datapath FIB redirect logic and feature gating
  - return-code handling for FIB lookup error/edge cases
  - mark-based lookup integration and compatibility paths
- Out of scope:
  - unrelated routing policy model changes
  - non-FIB redirect forwarding paths

## Compatibility and Fallback
- Feature gating is kernel-capability driven.
- Unsupported kernels keep current fallback logic.
- No behavior regressions expected for environments not using mark-based routing or affected MTU paths.

## Risk Assessment
- **Risk**: incorrect capability gating could enable unsupported paths.
- **Risk**: ICMP emission changes could alter troubleshooting expectations.
- **Risk**: mark-handling integration could affect route selection in marked traffic scenarios.
- **Mitigation**:
  - strict probe checks with guarded code paths
  - targeted tests for each return code and capability combination
  - verification across mixed-kernel CI matrix

## Validation Plan
- Unit tests:
  - capability gating decisions (`HAVE_FIB_INDEX`, `BPF_FIB_LOOKUP_MARK`)
  - return-code mapping for `FRAG_NEEDED`
- Datapath tests:
  - low-MTU path reproducer validates PMTU/ICMP behavior
  - marked traffic validates mark-aware FIB route selection
  - legacy kernels validate fallback behavior unchanged
- CI:
  - run datapath-focused suites across kernels with and without the new capabilities

## Rollout
- Merge with kernel-gated defaults.
- Document behavior and troubleshooting for `FRAG_NEEDED` / PMTU signaling.
- Include release notes under datapath routing enhancements.

## Checklist
- [x] Full local PR description drafted.
- [ ] Functional datapath implementation complete.
- [ ] Unit/datapath tests added and passing.
- [ ] Release notes and docs updated.
