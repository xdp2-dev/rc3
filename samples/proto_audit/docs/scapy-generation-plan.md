# Scapy generator for all packet types — write-up and implementation plan

**Companion to:** [code-generation.md](code-generation.md) (the generator targets),
[patching.md](patching.md) (the overlay-patch delivery pattern),
[wireshark-upstream-plan.md](wireshark-upstream-plan.md) (the sibling plan for
tshark/Wireshark), [pcap-roundtrip-plan.md](pcap-roundtrip-plan.md) (the
byte-exact acceptance model this plan reuses)
**Status:** Phase 0 complete — Phase 1 complete — Phase 2 complete — Phase 3 complete
**Last updated:** 2026-12-21 (Phase 3 measured: **410/567 byte-exact** build parity via `cross-gen --target scapy-build` / the `proto-audit-scapy-build` gate — 0 first-diff, 5 length-mismatch (LLTD, NVMe_TCP_Data/R2T, S7COMM, WPA_EAPOL_Key), 148 no-IR, 4 no-fixed-IR; Phase 1 class-level 418/567 = 73.7% overall, **418/419 = 99.8% of curated protocols with extractable IR**; Phase 2 stack: 115/567 chained, 0 raw; serializer-alignment side effects: pcap Gold 333 → 482, validate-all 460/460 in-tree, discovery memoization: validate ~90 s → ~8 s per protocol)

The question this plan answers: *we already generate Scapy packet classes
from IR for some protocols (`generate --target scapy`, the OMI trading
patches, `cross-gen --target scapy`) — can we make Scapy generators for
all packet types?* Short answer: **yes, and most of the machinery already
exists** — what's missing is field-class fidelity (a handful of systematic
generator bugs), packet-level build/dissect verification (none exists
today), and packaging. Measured today, the class-level round trip passes
**183 of 567** protocols; the rest fail on a small set of enumerable
causes, not fundamental limits.

---

## 1. What exists today (measured 2026-12-20)

| Piece | State |
|---|---|
| `generate --proto <X> --target scapy` | Emits a Scapy `Packet` class: `fields_desc` with name sanitization + dedup, endianness via LE variants, `bind_layers` from the IR dispatch table, reserved-word escapes |
| `gen-patches --target scapy` | Emits new-file patches (`scapy/proto_audit/<name>.py`) — but only from OMI IR (27 trading protocols) |
| `cross-gen --target scapy [--proto all]` | The round-trip oracle: generate → load with `helpers/scapy_dump.py --extra` (proves the class imports and introspects) → re-extract IR → `audit_protocol` compare. **Baseline: 183/567 pass (32.3%)** |
| `mappings/scapy_gen.toml` | Reverse map `(FieldType, size_bits)` → field class, `[name_overrides]`, `[le_prefixes]` (byte-aligned classes only) |
| `helpers/scapy_dump.py` | Scapy → IR extraction (used for both scapy's own 4 970-protocol registry and our generated classes) |
| Packet-level build/dissect verification | **None.** Nothing today proves a generated class *builds* the template bytes or *dissects* a template pcap record |

The baseline command (reproducible):

```bash
# the measured baseline (nix gate environment):
nix build .#proto-audit-scapy-crossgen && cat result/scapy-crossgen.txt
# locally (debug build), with per-protocol failure classes + field diffs:
./target/debug/proto-audit cross-gen --proto all --target scapy \
  --report /tmp/triage.txt --json > /tmp/crossgen.json
```

Phase 0 landed (branch `proto-audit-scapy-gen`):

| Piece | State |
|---|---|
| Per-field mismatch detail (`field_diffs`) | ✅ name/offset/size/issue, original vs round-trip, in JSON + single-proto output |
| `--tier curated\|discovered\|all` | ✅ curated default (the 567 table); discovered/all build IRs via BatchCache |
| Triage `--report` | ✅ bucket table below, one command, parallel (~2.5 min for 567) |
| Scapy-gap set | ✅ 339 of 567 curated protocols have no native scapy layer |
| Ratchet gate | ✅ `nix build .#proto-audit-scapy-crossgen` — `--min-pass 177` + `--no-regressions` vs `scapy_crossgen_cache.json` |

**Measured bucket table (2026-12-21, curated, 567 protocols):**

```
pass: 177 (31.2%)   fail: 390
  A class-name contract      94   BT ATT, BT BNEP, BT RFCOMM, CAN FD/XL, Falcon-*…
  B quantization fallback   62   ACME, AIS, ATM, AppleTalk, BFD, CAN, CAPWAP, CoAP…
  D IR def conflicts        15   BATMAN, Diameter, EtherCAT, IPv6, MRP…
  G >64-bit fallback        38   BGP, DHCP, EOBI_v3_*, FC_ELS_FLOGI, LACP, MACsec…
  python (module fails to load) 24   AoE, DNS, EIGRP, ICMPv4, IEEE 802.11, IKEv1, IPv4…
  no_ir (not testable)     160   AMT, ASTERIX, BMP, Babel… (name-mapping stubs)
  other                      9   EAP, FDDI, IPv6_Fragment, PPP_LCP…
  C subbyte_le 0 · E empty_enum_dicts 112 · F name_dedup 14 (quality flags)
```

## 2. Failure classes (sampled from the 384 failures)

Evidence gathered by generating + introspecting individual protocols:

| Class | Evidence | Root cause |
|---|---|---|
| **A. Class-name contract** | `UDP-Lite` (a byte-aligned 4-field protocol whose class is otherwise *correct*) fails: `scapy_dump.py --extra` reports `Unknown protocol: UDP-Lite` because the generated class is `UDPLite` (`canonical_to_pascal` strips the dash) and the helper looks the class up by protocol name | Lookup key ≠ emitted class name |
| **B. Quantization fallback** | `VLAN`: 12-bit `vid` emits `ShortField` (16 bits). `IEEE802154`: 1-bit `fcf_panidcompress` emits `ByteField` (8 bits) | Any `(FieldType, size_bits)` pair missing from `scapy_gen.toml` falls back to the next byte-aligned class — silently corrupting the layout. This is likely the dominant class: the map only lists sizes {1,2,3,4,6,8,13,16,20,32,64} for `Uint`, so 12-bit, 5-bit, 9-bit, 10-bit… fields (AIS alone has 10, 27, 28, 30-bit fields) all misgenerate |
| **C. Sub-byte little-endian** | `[le_prefixes]` covers `ByteField`…`SignedIntField` but not `BitField` → sub-byte LE fields emit big-endian `BitField` | Scapy has `LEBitField`; the map lacks it |
| **D. IR def conflicts** | `SAS_Identify`: the IR itself carries source-level splits (`sas_addr` 8 vs 64 bits between kernel/xdp2_headers extractors) | Not a generator bug — the cross-gen comparison must use the same split-tolerant semantics as `validate` (covered splits), or compare against the canonical def choice |
| **E. Empty enum dicts** | `ByteEnumField("x", 0, {})` everywhere | `dispatch_table` values exist in IR but the generator emits empty dicts — correct round trip, weak output (no symbolic names, no symbolic defaults) |
| **F. Name fidelity** | Dedup suffixes (`type_2`) and prefix strips change field names vs IR | Comparator matches by name; sanitization breaks it when IR names collide after stripping |
| **G. >64-bit fallback** | Sizes > 64 bits fall to `LongField` | Needs `BitField(name, 0, bits)` for wide fields |

## 3. Design decisions to settle first

1. **Namespace vs reuse where Scapy already has a native layer.** The
   scapy registry covers thousands of protocols (IP, TCP, VLAN, …).
   Generating our own `VLAN`/`IP` class *shadows* scapy's on import —
   the same collision we hit with `Proto("http3")` vs stock Wireshark.
   Policy options: (a) only generate for protocols scapy lacks (the
   high-value set; count it in Phase 0); (b) generate all, but under a
   `proto_audit.` module namespace, never importing beside scapy's own;
   (c) reuse scapy's classes where the IR came *from* scapy
   (`source_names["scapy"]` already records the mapping). Recommended:
   (a) for upstream value + (b) for completeness, with (c) as the
   source-name contract.
2. **The class-name contract** (fixes A): the emitted class name is the
   `scapy_dump.py --extra` lookup key; both must derive from the
   canonical name identically (or the generator emits a
   `PROTOCOL_NAME = "<canonical>"` alias the helper resolves).
3. **Pad fields**: keep them (round-trip fidelity) or emit
   `Padding`-style classes? Keep for cross-gen parity; the comparator
   already tolerates them.
4. **Verification oracle**: the class-level loop (cross-gen) and the
   packet-level loop (Phase 3) are different gates — both needed.

## 4. Implementation plan

**Status legend:** ⬜ not started · 🟨 in progress · ✅ done · ⏸ deferred · 🚫 not a goal

### Phase 0 — Triage harness + ratchet gate (days) ✅

Make the 384 failures legible, then freeze the baseline.

1. ✅ `cross-gen --json` per-field mismatch detail (`field_diffs`: name /
   offset / size / issue, original vs round-trip).
2. ✅ `--tier curated` filtering (curated = the 567-entry name table —
   the previous `--proto all` set; discovered/all use the BatchCache).
3. ✅ Triage `--report` bucketing every failure into classes A–G +
   harness buckets `no_ir` / `python` + `other`; quality flags C/E/F on
   passing protocols too.
4. ✅ Scapy-gap set counted: **339 of 567** curated protocols have no
   native scapy layer (curated-table matches 228, registry matches 0).
5. ✅ Ratchet: `scapy_crossgen_baseline` (177) + the nix gate
   `proto-audit-scapy-crossgen` with `--min-pass` + `--no-regressions`
   semantics, mirroring `proto-audit-pcap-roundtrip`. Every later phase
   lands green against it.

**Acceptance:** one command prints the bucket table; the gate runs in
CI; baseline ratchet committed.

### Phase 1 — Bit-exact field classes (1–2 weeks) ✅

Kill classes B, C, E, G and the generator side of A. **Complete
(2026-12-21): 177 → 418 of 567 (31.2% → 73.7%; 99.8% of testable
protocols). Bucket table: A 0 / B 0 / D 1 / G 0 / python 0.**

1. **No silent quantization**: any `(FieldType, size)` pair missing
   from the TOML falls back to `BitField(name, default, bits)` with
   the *exact* bit count — never the next byte-aligned class. Add a
   generator unit test per canonical size {1..64}. ✅
   (`test_exact_bit_fallback_every_size`, `…_wide_sizes` — also
   uncovered: name overrides are size-checked so `id → ShortField`
   never corrupts an 8-bit RADIUS `id`; fields at non-byte-aligned
   bit positions emit BitField; IR gaps emit explicit `_pad` BitFields
   (NL_Diag_TCPInfo's kernel bitfield padding); empty/symbolic defaults
   sanitize to `0` — the `python` bucket's root cause)
2. Fix the class-name contract (§3.2) so `scapy_dump.py --extra`
   resolves every generated class; add `UDP-Lite` as the regression
   test. ✅ (`PROTOCOL_NAME = "<canonical>"` on every generated class;
   the helper resolves the alias — `test_protocol_name_alias`)
3. Complete `scapy_gen.toml`: `LEBitField` in `[le_prefixes]`, wide
   sizes, `Bool`/flag bit fields, string/bytes fields
   (`StrField`/`StrLenField`) for IR `Bytes`/`String` types. ✅
   (sub-byte LE → `LEBitField` directly, `test_subbyte_le_emits_lebitfield`;
   wide sizes covered by the exact-bit fallback)
4. Populate enum dicts from the IR dispatch table (each
   `DispatchEntry` becomes a dict entry) — kills class E and gives
   users symbolic values. ✅ for the dispatch field
   (`test_enum_dict_from_dispatch_table`: IPv4 `proto` →
   `{6: "TCP", 17: "UDP"}`); enum fields beyond the dispatch field
   still emit `{}` — the IR carries no per-field value tables (the
   remaining `empty_enum_dicts` flag, 103 protocols)
5. Name fidelity (class F): prefer `source_names["scapy"]` everywhere
   it exists; emit the dedup suffix only as a last resort and record
   the rename in a comment header. ✅ (`Sanitized IR field names:`
   comment; `test_renames_recorded`)

Additionally landed (beyond the original Phase 1 list):

- **Phase 2.4 early — split-tolerant pass criterion**: covered splits
  (both defs tile the same bit range, different internal boundaries)
  now pass, matching the validate comparator — IR def conflicts stop
  double-penalizing the generator (TCP, DHCP, IPv6, …).
- The classifier gained a repeat-group-conflict D rule: a parent
  field overlapping its repeat group's representatives (Diameter's
  `avp`) is an IR def conflict, not a generator bug.

**Acceptance:** cross-gen scapy pass count ≥ 90% of curated protocols
with clean IR defs; the bucket table's B, C, E, G classes empty;
regression tests in `src/generator/scapy.rs` (the module already has
unit tests to extend). **Met: 418/419 testable (99.8%); B/C/G empty
(the E flag narrows to non-dispatch enums lacking IR value tables);
16 generator regression tests added.**

### Phase 2 — Layering, payloads, variable length (1–2 weeks) ✅

What makes a *class* into a *generator*.

1. `bind_layers` is emitted from the dispatch table today; extend to
   full `guess_payload_class` / `payload_guess` chains where the IR
   dispatch table carries them, so dissect-time chaining works on
   synthesized stacks. **Landed** — the measured reality: every curated
   IR has an *empty* dispatch table, so chaining binds from the pcap
   stack routes (`STACK_ROUTES`, the real encapsulation graph):
   `bind_layers(NativeParent, Class, field=value)` for the 15
   scapy-native parents (Ether/IP/IPv6/UDP/TCP/GRE/LLC/PPP/EAPOL/
   SCTP/GENEVE/MPLS/SNAP/IGMP/L2TP), each with its module import
   (PPP etc. live outside the star imports — NameError at load
   otherwise).
2. Variable-length fields: IR `with_length` relationships →
   `BitFieldLenField`/`StrLenField(name, default, length_from=…)`.
   Follow the established `.payload` suffix convention for trailing
   bodies (blocklisted in comparison, like the Lua dissectors).
   **Landed for the trailing-body form** — a trailing Bytes field in a
   `LengthField`-sized repeat group emits
   `StrLenField(name, b"", length_from=lambda p: p.<len> * <mult> -
   <fixed>)`; measured IRs carry `is_length` on zero fields (the
   length relationships live in `packet_parser` semantics), so the
   broad form stays Phase 2/3 follow-up work.
3. Length- and checksum-correctness hooks: emit `post_build`
   overrides where the IR names a length field covering the rest
   (best-effort; the byte-exact gate decides what's correct).
   **Landed as name-fallback** — `is_length` fields *or* the
   well-known names (ihl/doff/dataofs/data_offset ×4, hdr_ext_len
   ×8+8, mirroring `packet_parser::KNOWN_HEADER_LENGTH_FIELDS`) emit
   `post_build` patching the header-length field into the built
   bytes (byte-aligned → slice patch, sub-byte → masked nibble).
4. Split-tolerant comparison (class D): **landed with Phase 1**.

**Acceptance:** synthesized stacks (Eth→IP→UDP→proto) build and
 dissect through generated classes for the scapy-gap set.
**Met** — the `scapy-stack` cross-gen target builds each protocol's
native-parent stack and dissects it back; outcome buckets for all
567 curated protocols:

| outcome | all | scapy-gap set |
|---|---|---|
| chained (build + dissect + fields agree) | 115 | 35 |
| native_shadowed (scapy natives claim the dispatch value — §3.1) | 56 | 5 |
| raw (broken chaining) | 0 | 0 |
| empty_leaf (variable-length-only IR, 0-byte build: IRC) | 3 | 1 |
| no native-parent route / no IR | 393 | 298 |

0 raw and 0 harness errors: every routed protocol either chains or
is honestly bucketed. Ratchet gate: `proto-audit-scapy-stack`
(`scapy_stack_baseline`, 115). Stack-test bugs the gate caught (all
fixed): byte-sized fields at unaligned offsets broke scapy's build
(bit-buffer tuple vs struct.pack — now BitField, Teredo), unimported
parent classes (PPP_*), and the classifier originally misread
natives-that-crash-on-skeleton-bytes as "raw" (scapy's
`do_dissect_payload` Raw fallback — now classified by the parent's
`guess_payload_class` directly: LLTD/PPTP/DHCPv6/NVGRE are correctly
native_shadowed).

### Phase 3 — Packet-level verification: the byte-exact gate (2–3 weeks) ✅

The Scapy analogue of the pcap round-trip plan — this is what makes
"generator" mean *correct*, not just *importable*.

1. **Build direction** (landed): `cross-gen --target scapy-build` —
   `helpers/scapy_dump.py --build-test` instantiates the generated leaf
   class from defaults and returns `bytes(pkt)`; the Rust side packs the
   same IR through a mirrored build reference
   (`serialize_header_build_reference`, including the ihl/doff/hdr_ext_len
   length rules the generated `post_build` applies) and requires
   **byte-exact** equality, naming the first differing IR field on
   mismatch. **Landed: 410/567 byte-exact** (0 first-diff,
   5 length-mismatch = honest IR-quality signals: LLTD, NVMe_TCP_Data,
   NVMe_TCP_R2T, S7COMM, WPA_EAPOL_Key; 148 no-IR, 4 no-fixed-IR).
2. **Dissect direction** (reporting, not gated): template pcap record →
   `Packet(bytes)` — covered structurally by the Phase 2 stack test
   (chained dissect through `bind_layers` bindings); a dedicated
   field-value dissect ratchet vs P1/P2 remains future work.
3. Driver: landed as the `scapy-build` cross-gen target + the
   **`proto-audit-scapy-build`** nix gate (min-pass ratchet 410 +
   no-regressions vs `scapy_build_cache.json`), exactly like
   `proto-audit-pcap-roundtrip`.
4. Reuse: `scapy_dump.py` gained `--build-test`; the harness stays
   Python-thin, Rust-side comparison.

Generator/serializer alignment fixes this forced (defaults mirrored
exactly): address fields default to dotted-quad/colon strings
(10.0.0.1/2, fd00::1/2, 02:00:00:00:00:01/2), `pack_field` honors
little-endian (CAN), `StrLenField` trailing values from IR defaults,
end-mark sentinels (`_SentinelListField`), count-derived
`PacketListField` instantiation, and a `_tailpad` BitField for IRs
ending at unaligned bit offsets (IEEE 802.11). Side effect: the shared
serializer fixes also upgraded the pcap round-trip Gold tier
(333 → 482 Gold, none lost) and `proto-audit-validate-all`
now measures **460/460 pass** in-tree. Discovery quadratic-scan
memoization (`discovery::all_protocols`) cut single-protocol `validate`
from ~90 s to ~8 s and the nix validate-all derivation from hours
to ~17 min.

**Acceptance:** ✅ `proto-audit-scapy-build` gate (410 ratchet, 0
first-diff); regressions block via the cache.

### Phase 4 — Packaging + upstream (ongoing) — 4.1/4.2/4.4 ✅, first kit done

1. Materialize `scapy/proto_audit/` — one module per protocol,
   `__init__.py` exporting the class registry, generated from IR and
   committed (the `patches/scapy/` overlay pattern already exists).
2. Nix: a flake output that installs the package into a scapy-capable
   python env; a smoke test that imports the whole tree.
   **Landed: `proto-audit-scapy-pkg`** — regenerates from current IR,
   fails on drift vs the committed tree, and smoke-tests the fresh
   package (every module imports, every class instantiates and builds:
   217/217).
3. Upstream PRs to [secdev/scapy](https://github.com/secdev/scapy) for
   the **gap set** only (protocols scapy lacks — the Phase 0 count),
   one family per PR, same licensing posture as
   `specs/INDEX.md` (implement-not-copy; IETF texts vendored).
   Scapy takes community layers as PRs — the overlay patches are the
   natural submission format.
4. Docs: `code-generation.md` grows the scapy-target verification
   section; `README.md` shows installing + using the package.
   **Landed** (plus `docs/upstream-contribution.md`, the contribution
   workflow index).

**Phase 4.1 landed:** `gen-scapy-pkg` — 217 modules of the 339-protocol
gap set (122 have no extractable IR) + generated `__init__.py` class
registry, committed at `scapy/proto_audit/`. **Phase 4.3 kits done and
verified:** eCPRI, sFlow, TWAMP and NVMe/TCP (the NVMe/TCP kit rebuilt
Wireshark's 1325-frame golden coverage capture byte-identically and
cross-dissected it against tshark with 0 semantic mismatches).

**Phase 4.3 reframed (2026-12): in-repo completion, not upstream.** The
four kits were prepared for secdev/scapy (eCPRI #5365, sFlow #5366,
TWAMP #5378, NVMe/TCP #5380, all open); the campaign direction changed:
the proto-audit tool is completed **entirely in this repo**. The
`scapy/proto_audit/` package is the home — the kit-quality modules land
there as *hand-written layers* (`scapy/handwritten/`, claimed in
`handwritten.toml`), the generator skips their protocols and copies
them in, and the drift gate stays a full-tree byte-diff. Their UTscapy
suites run as the `proto-audit-scapy-handwritten` gate. New families
(GUE next — Wireshark's dissector is master-only, so the oracle is the
`tshark-master` flake output built from the same nixpkgs) land the same
way. See Phase 5 for the full-coverage completion plan.

**Acceptance:** ✅ `nix build .#proto-audit-scapy-pkg` produces the
importable package (drift + smoke gate). Kits complete and verified
(`upstream/scapy/` — the submitted-PR record); the in-repo home is the
package itself (Phase 5).

### Phase 5 — In-repo completion (the campaign direction since
2026-12): every curated protocol usable from this repo

1. **Hand-written layers in the package**: `scapy/handwritten/` +
   `handwritten.toml` (module → protocol claims + class list);
   `gen-scapy-pkg` skips claimed protocols, copies the modules into the
   package and merges their classes into the registry. The drift gate
   remains the full-tree byte-diff; the smoke gate gains a
   class-list-vs-module introspection check so the manifest cannot
   rot. The four Phase 4.3 kits land here first.
2. **UTscapy gate**: every hand-written layer's suite runs in nix
   (`proto-audit-scapy-handwritten`), the golden bytes already proven
   against Wireshark's generators.
3. **Post-4.6 oracles**: dissectors newer than the released
   wireshark-cli (GUE) verify against `tshark-master` — the flake's
   nixpkgs wireshark-cli derivation pinned to a Wireshark master
   commit (`nix/proto-audit-tshark-master.nix`).
4. **No-IR coverage**: the 139 gap protocols with no extractable IR
   get IR from the sources this repo already owns — the in-tree Lua
   dissectors (the wireshark-plugin pack families: ITCH, PITCH, SBE,
   EOBI, SoupBinTCP, Falcon, UET, iSCSI, SRP, SSP, …), the OMI Lua
   dissectors, the kernel UAPI headers (netlink route/sock_diag/
   netfilter attributes) — via a Lua-dissector IR extractor and the
   existing extractor hardening. Ratchets: package module count,
   `proto-audit-scapy-build` byte-exact count.
5. **Completion bar**: every curated protocol either has a native
   scapy layer, a generated module, or a hand-written layer — the
   `proto-audit-scapy-pkg` gate plus a coverage report (`gen-scapy-pkg`
   prints the remaining no-IR list) makes the gap legible and frozen.

**Acceptance:** `nix build .#proto-audit-scapy-pkg` green with the
hand-written layers in-tree; `.#proto-audit-scapy-handwritten` green;
the no-IR count dropping under ratchets.

**Status (first pass):** the four Phase 4.3 kits are absorbed and
GUE is the first new hand-written layer (draft-ietf-intarea-gue-09,
`scapy/handwritten/gue.py` + 32-test suite). Its P flag is bit 0 of
the big-endian flags word and REMCSUM is bit 31 of the private-flags
word (the kernel's `htons(1<<0)` / `htonl(1<<31)` — the golden
captures pin both; tshark displays `flags.reserved` mask-shifted, so
field comparisons shift by one). Verified against the Wireshark
master dissector (`proto-audit-tshark-master`, rev 6aae7897): golden
rebuilds of all 24 `gue_coverage.pcap` frames plus the `gue.pcapng`/
`gue-remcsum.pcapng` frames byte-exact; 204 semantic field checks
against the PDML, 0 mismatches; 3244 mutation/truncation trials with
0 crashes. Variant 1 hands dissection straight to IP/IPv6 via
`dispatch_hook` (invalid inner IP versions stay visible as
`GUEDirect`); truncated headers fall back to Raw through the stack,
matching the dissector's expert-info behavior.

**Status (corpus-IR claims):** the second Phase 5 leg — curated
protocols whose extractors all come up empty adopt the layout of a
real dissected sample capture from the corpus PDML store
(`PROTO_AUDIT_PCAP_CORPUS`, the pre-extracted tshark dissections of
the Wireshark sample captures). Claims are explicit and reviewed
(`CORPUS_IR_CLAIMS` in `commands/helpers.rs`), because a wrong capture
is worse than none: a tshark slot on a carrier protocol grafts a
foreign tree (DCBX → "lldp", DoT → "dns", XMPP → xml.* only) and a
version-mismatched capture lies (the corpus "vrrp" is V2 with auth
fields — wrong for VRRP_IPv6; "snmp" is a community-string capture —
wrong for SNMPv3; "ptp" is v2 — wrong for PTP_V1). Landed 34 corpus
claims + kaitai WebSocket (CIFS/smb, IEC_104, ISUP, RANAP, M2PA, TCAP,
MySQL, PostgreSQL, FTP, IMAP, POP3, Telnet, RADIUS ACCT/COA, ESP_NULL,
FCP, FIP ×2, LISP, WCCP, 802.11 data, LLDP 802.1AB, MPLS-TP/PW,
PFC/MARKER via MAC-control, NFS, MSDP, MGCP, WoL, Opus): package 218 →
**253 of 339** (no-IR 121 → 86), build 410 → **434** byte-exact, stack
114 → **134** chained, cross-gen 418 → **450** (the kaitai source
joined the priority list — only `websocket.ksy` matches a curated name
by stem, so the blast radius was one module). A follow-on increment
landed five hand-verified embedded defs (`generator/pcap/embedded.rs`,
feeding `build_rich_ir`): CNP, PTP_V1, OPC-UA, QUIC_Retry,
WPA_EAPOL_Key — and refreshed the sibling caches in the full wrapper
env (the committed ones predated the local `PROTO_AUDIT_LIBPCAP_SRC`/
`PROTO_AUDIT_XDP2_HEADERS_DIR` exports, under-measuring what the gates
measured all along). Together with the round-trip plan's embedded-def
increments (5.12's fixed-form defs) this lands: package 253 → **264 of
339** (no-IR 86 → **75**), build 434 → **455** byte-exact, stack 134
→ **146** chained, cross-gen 450 → **470**. A final corpus sweep of the
remaining 75 (every tshark slot cross-checked against the corpus layer
names — the systematic pass, not the manual one) claims four more —
gPTP → ptp (802.1AS is a PTPv2 profile: the 34-byte v2 common header
IS the gPTP header), IEEE802_11_Beacon → wlan.mgt (the beacon fixed
body; the IEEE802_11_Data → wlan pattern), LLDP_CDP → cdp (direct
slot), SFLOW_V5 → sflow (capture verified version=5; the module stays
the hand-written kit, the claim lands IR for cross-gen/build) — and
fixes an embedded-key bug: #41's LLDP-MED def was keyed "LLDP_MED"
while build_rich_ir passes the raw canonical "LLDP-MED" (the round-trip
side normalized, so it measured fine; the IR side never fired). That
lands package 264 → **268 of 339** (no-IR 75 → **71**), build 455 →
**460** byte-exact, stack 146 → **148** chained, cross-gen 470 →
**475**.

**Status (template-IR claims):** the third leg — the templates the
round-trip plan built are themselves captures: tshark dissects each
protocol's own `pcap_templates/*.pcap` under its curated layer, and
that dissection is exactly the `--pcap` harvest, now automatic
(`TEMPLATE_IR_CLAIMS` in `commands/helpers.rs`, tried between the
`--pcap` path and the corpus fallback). The systematic pass (every
no-IR protocol's template dissected, layer + version + content
verified) claims 44: GTP_U_V1 (version 1) and GTPv2-C (version 2),
RTCP_RR (PT 201) / RTCP_SR (PT 200), VRRP_IPv6 (version 3), SNMPv3
(msgVersion 3), DoH (a DNS body over HTTP — what its `dns` slot names),
the SCTP/SS7 set (BSSGP, S1AP's SUA cousin, Diameter_S6a, SUA), the
app-protocol set (Babel, AMT, AYIYA, BMP, CFLOW, CMP, COPS, Cassandra,
Collectd, Elasticsearch-cousins, EtherNet_IP, Kafka, Matter, Memcache,
MongoDB, Redis, XMPP, ZeroMQ, Zigbee ZCL/ZDP), the IEC 61850/CYM
family (IEC-MMS, IEC-SV, R_GOOSE, OAM_LBM, OAM_LTM, RPKI_RTR, PCEP,
T38, TIME, FINGER, WHOIS, NNTP-cousins), gNMI/gNOI/gRPC (the `grpc`
slot — the shared HTTP/2 framing). Rejected with cause: TZSP_V2
(template is version 1), NTS (plain NTP v4), RDMA_CM (the template is
the iWARP MPA handshake, not a CM message), DTLS_13/Thread/XCP (no
layer under stock dissection), GTP_Prime/MPLS-OAM (layer, zero named
fields), DoT (body stays encrypted), EAP_AKA/EAP_SIM (empty body —
the def would be the generic EAP header), SixInFour/SixToFour (the
slot never appears as a proto element), H323 (only Q.931), RTMP
(rtmpt), EtherType_TSN (rtag), RTP_H264/H265/MPEG (`rtp.pt` decode-as
+ codec payloads — the template-repair follow-up), and the ASN.1-nested
six (S1AP/NGAP/H245/T38/NNTP/Elasticsearch dissect fine but
`flatten_fields` keeps only the direct field level, all size-0
metadata for them — extraction hardening, not a claim problem). This
lands package 268 → **312 of 339** (no-IR 71 → **27**), build 460 →
**489** byte-exact, stack 148 → **186** chained, cross-gen 475 →
**516**, and the round-trip gains two byte-exact targets (IEC-MMS and
Memcache parse for real now — passthrough → byte_exact, 513 → **515**).
Merged with the parallel round-trip increment (#44: the last four
singles' templates, the RDMA_CM embedded def, and the DPDK
net-header last-resort IR source) the re-measured tree adds DTLS,
HiGig2, PDCP and RDMA_CM: package **315 of 339** (304 generated + 5
hand-written; no-IR 27 → **24**), build **493** byte-exact, stack
**188** chained, cross-gen **520**; round-trip 519 → **521 of 524**
(#44's four singles + graduates, plus IEC-MMS/Memcache via the
template IR).

**Status (template tree-IR claims):** the fourth leg — tree-shaped
dissectors (ASN.1/PER) nest their real layout under named size-0 PDU
wrappers (`s1ap.S1AP_PDU`, `h245.*`), which the flat PDML parse drops
(the wrappers are skipped by the def conversion anyway, so those layers
yielded nothing). `extract_protocol_from_pdml_tree` (extractors/
tshark.rs) collects every named non-hidden field RECURSIVELY from the
value-preserving tree — hidden fields (tshark-generated PER internals
like `per.extension_bit`, reassembly markers) stay excluded, same rule
as to_protocol_def_with — and TEMPLATE_IR_TREE_CLAIMS routes the 5.16
exceptions S1AP/NGAP/H245/T38 through it (S1AP: 15 fields; NGAP: 6;
H245: sequenceNumber; T38: seq_number/type_of_msg/t30_indicator).
Elasticsearch stays rejected — its only field is the payload blob
(`elasticsearch.data`), correctly blocklisted; NNTP stays rejected —
its only named field is tshark-generated (`nntp.request`,
hide="yes") and the response text rides an unnamed blob. This lands
package 315 → **319 of 339** (no-IR 24 → **20**), cross-gen 520 →
**524** (92.3%), stack 188 → **192**; build stays 493 (the four are
error/length-mismatch class — richer defs, more comparison surface).
Merged with the parallel UET-cluster increment (#47: 36 protocols to
byte-exact, round-trip 521 → **557 of 560** — increment 5.18), the
re-measured tree keeps cross-gen **524** and build **493**; #47's
ue_spec tables also expand the UET-SES/SUNH/SUE package modules a
fresh `gen-scapy-pkg` produces (its committed tree predated them —
the regenerated modules carry the expanded fields and its
SUNH/SUE/UET-Entropy binds), so the package gate needs the regen,
and those three binds chain: stack 192 → **195**, package stays
**319 of 339**. `gen-scapy-pkg` now
prints the remaining no-IR list (the Phase 5 worklist). The remaining
20 are slot-less in every source the repo owns — they exist only as
Wireshark C dissectors, so their paths are the Lua/ASN.1 extractors or
hand-written layers.

**Status (template-repair claims):** the fifth leg — the 5.17 rejection
list re-audited one by one; four of the documented causes were repairable
without weakening the claim discipline. EAP_AKA/EAP_SIM ("empty body
— the def would be the generic EAP header"): the bodies dissect under
the shared `eap` layer (Wireshark has no eap-aka/eap-sim dissector),
so the claims dissect their own enriched templates — an EAP-AKA
Challenge (AT_RAND/AT_AUTN/AT_MAC, RFC 4187) and an EAP-SIM Start
(AT_VERSION_LIST, RFC 4186) — via a per-claim slot override
(`template_claim_slot`; the name-table slots stay eap-aka/eap-sim so
the `--pcap` single-capture path, which runs first and claims by slot,
can never adopt a generic EAP frame as EAP-AKA's def — the gates pass
`--pcap combo.pcap`, and an EAP-Success frame there was initially
claimed until the override keyed the slot to the template path only).
Flat claim = the fixed header (code/id/len/type/subtype/reserved) plus
the three AT wrappers as same-named fields (the generator disambiguates
attribute/attribute_2/attribute_3) — a complete 80-byte Challenge
layout, no overlap. RTMP ("template dissects as rtmpt"): that IS the
Adobe dissector — tshark's `rtmp` is AppleTalk's Routing Table
Maintenance Protocol, a mapping error; slot fixed to `rtmpt` and the
claim moves to the tree path (the handshake nests under an UNNAMED
size-1537 wrapper that the flat parse keeps as one fieldless blob):
c0 (1B) + c1 (1536B), the C0+C1 fixed handshake. EtherType_TSN
("dissected as rtag, not ieee8021cb"): `rtag` is the real 0xF1C1
dissector (reserved/seqno/protocol — 6 bytes); `ieee8021cb` is a second,
never-fired alias name — slot fixed. This lands package 319 → **323 of
339** (no-IR 20 → **16**), cross-gen 524 → **528** (93.1%), build
493 → **497** (EAP_AKA/EAP_SIM initially length-mismatched — the
templates' EAP length field was 4+body instead of 5+body, the layer
size one short of the fields' sum; fixed in the templates), stack
195 → **197** (RTMP via TCP:1935, EtherType_TSN via EtherType 0xF1C1;
EAP_AKA/EAP_SIM chain on `_always` routes by design, named in the
report). Round-trip unchanged: 562/563+2, all four byte_exact with
richer walks (EAP_AKA 9 field values, EAP_SIM 7, validate Gold 9/9,
7/7, 2/2, 3/3). The remaining 16 are slot-less in every source the
repo owns — they exist only as Wireshark C dissectors, so their paths
are the Lua/ASN.1 extractors, the RTP decode-as repair follow-up
(RTP_H264/H265/MPEG — the claim layers sit 12 bytes deeper than the
route dispatch, the walk would mis-align), or hand-written layers.

**Status (RTP codec trio):** the sixth leg — the decode-as follow-up
the fifth leg named, landed as the first `TEMPLATE_IR_BITS_CLAIMS`
increment. The trio's claims need a *second* decode-as leg
(`rtp.pt==96,h264`) because the claim layer sits 12 bytes deeper than
the UDP:5004 route dispatch, and the walk needs a byte-true RTP parent
def to chain it: scapy's own `RTP` carries a bogus 14th/15th `sync`
byte (real headers are 12, RFC 3550 §5.1) that would start the child
2 bytes into the payload. Two mechanisms landed:

- `src/include/xdp2/proto_defs/transport/proto_rtp.h` — a 12-byte
  `struct rtp_header` + `xdp2_parse_rtp` node, so the `xdp2_headers`
  source now provides RTP (9 fields; `payload_type` at bit 9 dispatches
  the codec layer). The walk's starve-retry (child-room) keeps scapy's
  14-byte def from consuming the child's first 2 bytes.
- Tree-bits extraction (`extract_protocol_from_pdml_tree_bits` +
  `to_protocol_def_bits`) — leaf fields placed by their showname
  bit-position diagrams. The flat extractor collapses sub-byte fields
  onto one byte offset (an h264 SPS is 1-bit fields; only one would
  survive the dedup), so the bits path is the only way these
  bitfield-heavy dissectors claim a def at all. The def's declared size
  is the leaf fields' span, not the layer's (mp2t's 8 bitfields cover 4
  of the TS packet's 188 bytes) — the build gate compares
  `bytes(leaf_cls())` against the serializer's packing byte-for-byte.

Template slots and routes: H.264 claims the conventional dynamic PT 96
(RFC 6184); H.265 rides PT 97 — a shared 96 would dispatch both
templates to whichever route resolves first (dispatch keys on
parent+field+value); MPEG-2 claims PT 33 (RFC 2250 §3.3 — tshark's
`mpeg1` is PT 32 MPV, unregistered on the `rtp.pt` table, so MPEG
claims the `mp2t` shape). The stack routes re-parent the trio onto
`("RTP", "payload_type", 33/96/97)` and the generator emits the
intermediate leg (`bind_layers(UDP, RTP, dport=5004)` from
`scapy.layers.rtp` — scapy itself carries no UDP→RTP binding). The
three templates were re-authored (h264 baseline SPS NAL
`67 42 00 0A F9 72`, h265 AUD NAL `46 01 F8`, mpeg 188-byte TS packet
with ES PID 0x100), and validate's round-trip re-extraction uses the
same tree-bits path for bits claims (the flat re-extraction would
collapse the 1-bit fields to byte spans and every field would land as
a covered split instead of an exact match).

This lands package 323 → **326 of 339** (no-IR 16 → **13**),
cross-gen 528 → **531**, build 497 → **500** (0 first-diff), stack
197 → **200** (the trio chains UDP:5004 → RTP PT → leaf; e.g.
`RTP(payload_type=97)/RTP_H265` dissects back), validate **Gold
26/26 + 4/4 + 8/8** (the flat-def era reported 2/30 with 28 covered
splits). Round-trip 562/565 held — the trio were already byte_exact
via name-mapping fallback anchors on the old UDP:5004 routes; the
walks now chain five layers through RTP (the claim defs themselves ride
below the 0-field fallback in the walk's candidate sort — template
claims serve validate/modules, walks anchor by name, the same split
as the fifth leg's EAP_AKA/EAP_SIM).

**Batch-1 fallout repair (claims-batch1 + the trio, merged).** The
batch-1 tree claims shipped with a latent extractor defect: the tree
collector kept named wrappers with real spans *beside* their children
(RADIUS's `radius.avp` tiled exactly by avp.type/.length/.value; H225's
`H323_UserInformation`; SIP's `Request-Line`; IRC's `irc.request`), so
the module's sequential packing shifted every later field and the def
fields straddled module boundaries — crossgen/build went red for 5 of
the 17 claims (the other 12 shipped wrapper-free trees). Three
extractor rules now make a tree claim's def module-round-trip-safe:
(a) a named wrapper whose span overlaps any recorded descendant drops
(the children carry the layout; size-0 wrappers like S1AP's
`protocolIEs` never overlap and stay), (b) a field strictly contained
in another collected field's span drops — the e212 re-encoded views
`mcc`/`mnc` inside `s1ap.pLMNidentity` would shift the packing the
same way (S1AP's own wrappers previously absorbed them as covered
splits; with the wrappers gone the container carries the bytes), and
(c) the claim def declares the fields' byte-aligned extent, not the
layer's size — H225's trailing PER pad byte, SIP's header text and
IRC's request tail made the build gate's serializer pack longer than
the module builds. Batch 2 (#58) independently fixed the same
straddle from the GENERATOR side (offset-order emission,
widest-field-wins, re-view skip, tail pads to min_header — wrappers
swallow their leaves); this repair is the def-side half and the two
compose: wrapper-free defs emit leaf-for-leaf, and every other
def rides batch 2's emission. The package regen (batch 2 shipped
without one — its pkg gate was red) drops the retired claims' modules
(`doh`/`gnmi`/`gnoi`/`iec_sv`), adds `mpls_oam` and `sixtofour`, and
re-emits the batch-2 offset-order classes: package → **324 of 339**
(no-IR **15** — the four retired-with-cause protocols are slot-less
again), cross-gen held **538** and build **533** (the batch-2
ratchets), stack 200 → **201**, round-trip **562/565 held** with 0
regressions, and all 29 tree claims re-validate on the merged tree.
The remaining no-IR set is slot-less
in every source the repo owns — they exist only as Wireshark C
dissectors, so their paths are the Lua/ASN.1 extractors or hand-
written layers.

## 5. Milestones

| Milestone | Metric |
|---|---|
| M1 (Phase 0) | ✅ Bucket table for all 390 failures; ratchet gate in CI (`proto-audit-scapy-crossgen`) |
| M2 (Phase 1) | ✅ Class-level cross-gen ≥ 90% curated pass (418/419 testable = 99.8%) |
| M3 (Phase 2) | ✅ Synthesized stacks chain through generated classes (115/567 chained, 0 raw; `proto-audit-scapy-stack` gate) — 114 after the OCSP route correction (Phase 5: OCSP rides HTTP, not TCP:80) |
| M4 (Phase 3) | ✅ Byte-exact build ratchet (`proto-audit-scapy-build` gate) — 410 → **500** with the Phase 5 corpus-IR + template-IR claims (incl. the template-repair leg and the RTP codec trio) + the DPDK last-resort source; 0 first-diff |
| M5 (Phase 4) | ✅ Importable `scapy/proto_audit/` package (**320 modules**: 315 generated + 5 hand-written; drift + smoke gate); kits verified — eCPRI [#5365](https://github.com/secdev/scapy/pull/5365), sFlow [#5366](https://github.com/secdev/scapy/pull/5366), TWAMP [#5378](https://github.com/secdev/scapy/pull/5378), NVMe/TCP [#5380](https://github.com/secdev/scapy/pull/5380) (submitted; the in-repo home is the package) |
| M6 (Phase 5) | ⏳ Under way: hand-written layers absorbed (4 kits + GUE) with the `proto-audit-scapy-handwritten` gate; corpus-PDML IR claims + template-IR claims (flat + tree + bits) + the template-repair leg + embedded defs + the DPDK last-resort source land the no-IR drop (121 → 86 → 71 → 20 → 16 → **13**); stack 114 → **200**, cross-gen 418 → **531**, build 410 → **500** |

## 6. Non-goals

- Replacing or shadowing Scapy's own layers (§3.1 — namespace policy
  stands; `scapy/layers/` native classes win).
- Stateful protocol logic beyond what the IR carries (no TCP
  conversation emulation, no reassembly) — the IR is a header-format
  oracle.
- Making the generator emit "idiomatic hand-written Scapy" — parity
  with the IR is the goal; style is upstream's, in Phase 4 reviews.

## 7. First steps (in order)

1. ✅ Phase 0.1–0.2: `cross-gen --json` per-field detail + `--tier
   curated`, then run the baseline (177/567 curated measured).
2. ✅ Phase 0.4: count the scapy-gap set (curated protocols absent
   from the scapy registry) — **339 of 567**, it sizes the upstream
   prize and the §3.1(a) scope.
3. ✅ Phase 1.1 + 1.2: exact-bit fallback + class-name contract; re-run
   the baseline (these two fixes likely move the number most).
   **Measured: 177 → 418.**
4. ✅ Phase 1.3–1.5 + Phase 2.4 (split-tolerant pass): LEBitField,
   enum dicts, rename audit header, covered splits pass. **Phase 1
   complete — M2 met (99.8% of testable).**
5. ✅ Phase 2.1–2.3: payload chains from stack routes (`bind_layers` +
   parent imports), trailing-body `StrLenField`, name-fallback
   `post_build` — plus the `scapy-stack` acceptance target and gate
   (`scapy_stack_baseline`, 115/567 chained, 0 raw).
6. ✅ Phase 3: byte-exact build gate for the generated classes
   (`scapy-build` target, `scapy_build_baseline` 410,
   `proto-audit-scapy-build` nix gate, 0 first-diff; generator defaults
   mirrored with the pcap serializer — address strings, LE fields,
   end-mark sentinels, tailpad; discovery memoization as a bonus).
7. ◐→⬜ Phase 4/5: importable `scapy/proto_audit/` package ✅ (4.1/4.2/4.4 + the
   four verified kits); direction change 2026-12 — the campaign completes
   in this repo (no upstream): Phase 5 absorbs the kits as hand-written
   package layers, gates their UTscapy suites, verifies post-4.6
   dissectors against `tshark-master`, and ratchets the 139 no-IR gap
   protocols down via the in-tree Lua dissector extractor and kernel
   UAPI hardening.
