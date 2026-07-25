# PR Description — bpf: enhance FIB-driven redirect support

## Summary
This PR delivers the three planned improvements for FIB-driven redirect
support in the datapath:

1. Handle `BPF_FIB_LKUP_RET_FRAG_NEEDED` by synthesising an ICMP error.
2. Implement `BPF_FIB_LOOKUP_MARK` support (kernel >= 6.10).
3. Probe-driven FIB feature gating (consistent with HAVE_FIB_IFINDEX
   work from #27642).

Closes #30903.

## Background

Cilium's BPF fast path uses `bpf_fib_lookup` for FIB-driven packet
redirection. Three capabilities were missing:

- `BPF_FIB_LKUP_RET_FRAG_NEEDED`: previously silently dropped; should
  signal the sender with an ICMP error (#29583).
- `BPF_FIB_LOOKUP_MARK` (kernel 6.10): enables mark-based policy routing
  to be honoured in the BPF fast path.
- Probe gating following the same pattern as the `HAVE_FIB_IFINDEX`
  probe work (#27642), ensuring safe feature detection on LTS kernels.

## Changes

### 1. Handle `BPF_FIB_LKUP_RET_FRAG_NEEDED`

Added to `fib_redirect`, `fib_redirect_v4`, and `fib_redirect_v6`:

```c
case BPF_FIB_LKUP_RET_FRAG_NEEDED:
    ret = generate_icmp4_frag_needed(ctx, fib_params.l.mtu_result); // or v6 PTB
    if (IS_ERR(ret))
        return ret;
    return redirect_self(ctx);
```

New helpers in `bpf/lib/icmp.h` and `bpf/lib/icmp6.h`:
- `generate_icmp4_frag_needed(ctx, mtu)` — ICMP Type 3 Code 4 (RFC 1191)
- `generate_icmp6_pkt_too_big(ctx, mtu)` — ICMPv6 Type 2 Code 0 (RFC 4443 §3.2)

### 2. `BPF_FIB_LOOKUP_MARK` support

Full stack implementation:

| Layer | Change |
|---|---|
| `linux/bpf.h` | Add `__u32 mark` to `struct bpf_fib_lookup` |
| `bpf/include/bpf/helpers.h` | Extend `bpf_fib_lookup_padded` padding (pad[2]→pad[4]) |
| `bpf/bpf_probes.c` | New `probe_fib_lookup_mark` probe entry |
| `bpf/include/bpf/config/node.h` | `supports_fib_lookup_mark` NODE_CONFIG bool |
| `pkg/datapath/linux/probes/probes.go` | `HaveFibLookupMark` probe |
| `pkg/datapath/config/node_config.go` | `SupportsFIBLookupMark bool` field |
| `pkg/datapath/config/node.go` | Wire `SupportsFIBLookupMark` via probe |
| `bpf/lib/fib.h` | `fib_lookup_mark()` helper; set mark in `fib_lookup_v4/v6` under `#if __ctx_is == __ctx_skb` |

The mark is propagated only in TC (SKB) programs since XDP has no
packet-mark concept.

### 3. Tests

`bpf/tests/fib_tests.c` extended:
- Updated existing flag assertions to expect
  `BPF_FIB_LOOKUP_SKIP_NEIGH | BPF_FIB_LOOKUP_MARK`.
- `test3`: verify `redirect_neigh` is NOT called on `FRAG_NEEDED`.
- `test4`: verify `BPF_FIB_LOOKUP_MARK` is set in fib_lookup flags
  when `supports_fib_lookup_mark` is true.

Full integration tests for the ICMP path require a properly formed
packet context; those should be added as a follow-up.

## Compatibility

- All new features are guarded by runtime kernel probes.
- Pre-6.10 kernels: `BPF_FIB_LOOKUP_MARK` is silently skipped.
- Pre-existing redirect and drop behaviour is preserved when probes
  return unsupported.

## Checklist
- [x] Full PR description drafted.
- [x] Functional datapath implementation complete.
- [x] Unit tests updated and added.
- [ ] Integration tests for ICMP generation path (follow-up).
- [ ] Release notes and docs updated.
