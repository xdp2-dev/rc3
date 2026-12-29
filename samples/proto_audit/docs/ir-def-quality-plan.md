# IR Def Quality Plan — P1/P2 agreement 48.2% → 95%

The pcap round-trip plan closed at 562/565 ByteExact (99.5%): every curated
protocol now has a pcap and byte-exacts it. The *other* acceptance — the
Phase 3 crosscheck: our native P2 parser must extract the same field values
tshark (P1) does — sits at **48.2%** (922/1912, `crosscheck --gold-scan`,
shipped in `nix build .#proto-audit-report`). This plan is the burn-down of
that gap. `--gold-scan --gate 95` is the enforcement hook once reached.

Run-to-run note: repeated scans wobble ±~10 agree / ±2 compared (276–279);
every number below is from the 2026-12-26 artifact and should be re-quoted
from the current report when updated here.

## The arithmetic (what 95% means)

The gate metric is `agree / (agree + mismatch + gap)`. Today 922/1912
(48.2%). Reaching 95% requires converting **895 of the 937 gaps** — our
defs must match tshark field-for-field, range-for-range, value-for-value on
essentially every compared protocol. That is per-protocol def work; this
plan sequences it cheapest-first.

## Step 1 — the taxonomy (measured, 2026-12-26 artifact)

| Bucket | Protocols | P1 fields | Nature | First move |
|---|---|---|---|---|
| **A** — all-gap, no claim | 54 | 646 | def absent at the target layer, or extracts nothing that joins | template-IR claim attempt (tree claims), else hand def |
| **B** — all-gap, claim exists | 14 | 103 | flat claim def carries only direct fields; tshark's are nested | tree extraction / claim repair |
| **C** — partial gaps | 59 | 308 | def coarser or shorter than tshark's layout | granularity enrichment |
| **D** — value mismatches | 13 | 53 | same range, different bits — genuine layout/semantics disagreements | adjudicate against the spec |
| **E** — tshark-computed fields | — | ~20–50 | derived fields no wire-format def can describe (`dns.count.labels`, `per.open_type_length`, `per.enum_index`) | join honesty carve-out (principled, not goalpost-moving) |

Buckets A+B hold 749 of the 937 gaps (80%) across 68 protocols — the
concentration is the opportunity: converting whole protocols beats
chasing fields.

## The program (steps 2–5, cheapest-first)

### Phase 1 — Template-IR claims, batched (step 2)

The 5.17 mechanism (`TEMPLATE_IR_CLAIMS` flat + `TEMPLATE_IR_TREE_CLAIMS`
recursive) extracts a def from tshark's own dissection of the protocol's
template — agreement by construction where the claim *verifies* (round-trip
must not regress; each claim gated per the 5.17/5.21 rules: version bytes,
content bytes, layer name; `template_claim_slot` overrides for layers that
dissect under a foreign name). 45 flat + 13 tree claims exist; the 5.17 pass
rejected 21+ with cause.

Batch 1 (bucket A, worst-first): H225, SIP, IPFIX, PGM, TIPC, BACnet,
GTP-C, GTP-U, VXLAN, SNAP, Syslog, IRC, HTTP, RTCP, RADIUS_ACCT/COA,
LISP_Control, MPLS-OAM — tree claims (nested fields) unless the flat
extraction carries the layer's fields. Expect rejects: ASN.1/PER
size-0-wrapper families (the 5.17 "extraction hardening" list), version
byte mismatches, templates that dissect under a different layer than the
canonical name.

Batch 2 added the dotted-slot subtree rule for monolithic dissectors:
tshark dissects the whole IB frame as ONE `infiniband` layer (lrh/bth/
deth/aeth fields nested) while the name-table slots are dotted
(`infiniband.aeth`) — a dotted slot that finds no layer of its own now
extracts the base layer's tree and keeps the named subtree (boundary =
the base field named exactly the slot, so RETH-nested-inside-AtomicETH
spans correctly; fields stay frame-absolute so `to_protocol_def` rebases
once). Claims resolve through the route key (`IB_BTH` ↔ `IB BTH`) and
route dispatch accepts dotted names whose leaf is the route field
(`infiniband.bth.opcode` for `opcode`). SixToFour rides the GTP-C slot
-override rule (RFC 3056's payload IS the IPv6 packet — the template
dissects `ipv6`, no `6to4` layer exists).

### Phase 2 — Vendored references (step 3)

`specs/` gains the authoritative texts for the queue's protocols, under the
established licensing rules (see `specs/INDEX.md`):

- **IETF RFCs/I-Ds — vendored verbatim** (`rfcNNNN.txt`, fetched from
  rfc-editor.org): 1035 (DNS), 2865/2866/5176 (RADIUS + acct + CoA),
  3208 (PGM), 3261 (SIP), 7011 (IPFIX), 3550 (RTCP), 6830 (LISP),
  7348 (VXLAN), 3056 (6to4), 2328 (OSPF), 5440 (PCEP), 2131/2132 (DHCP),
  5046 (iSER), 8484 (DoH), 5798 (VRRP), 6733 (Diameter), 3868 (SUA),
  3332 (M3UA), 4165 (M2PA), 5424 (Syslog), 2812 (IRC), 9110/9112 (HTTP),
  4379 (MPLS-OAM), 9293 (TCP), 3435 (MGCP), 8415 (DHCPv6), 6762 (mDNS),
  4795 (LLMNR), 4380 (Teredo), 5531 (ONC-RPC), 6275 (Mobile IPv6), …
- **Restricted (IEEE / ITU-T / 3GPP / ASHRAE / T10-T13 / IBTA / AUTOSAR /
  Bluetooth SIG / MS / Cisco)** — *not* redistributed; `specs/` carries our
  BSD-licensed curated field summaries with the canonical URL (the
  `srp.md` / `sas.md` pattern): 802.11 Data/Beacon (IEEE), IB ×10 (IBTA),
  H225/H245/T38 (ITU-T), S1AP/NGAP (3GPP), GTP-C/U/Prime (3GPP), FC-LS
  (T11), BACnet (ASHRAE), SOME/IP (AUTOSAR), BLE_LL (BT SIG), SMB
  (MS-SMB2), ERSPAN/NetFlow (Cisco), LoRaWAN, Thread, NC-SI (DMTF),
  SOME/IP…

The RFCs are the reference for def authoring and the adjudication of
bucket D (53 mismatches: SMB 9, SUA 8, S1AP 7, ERSPAN 6, BACnet 5,
M2PA 5, M3UA 5, NGAP 2, gRPC 2, H245 1, IB ×3). They do not by themselves
produce defs — the def authoring is the cost; the RFC makes it
authoritative instead of guesswork.

### Phase 3 — Def enrichment, worst-first (step 4)

Per-protocol increments in the 5.15–5.20 style, driven by the queue below:
hand-written defs from the Phase 2 texts (or a repaired claim), each
verified by the full gate battery (roundtrip `--no-regressions` ratchet,
validate-all, the gold-scan delta). The queue order is gaps-descending.

### Phase 4 — Join honesty (step 5)

The join classifies tshark-computed convenience fields (bucket E) as gaps
— no wire-format def can ever join `dns.count.labels` (tshark's count of
labels in a name it decoded). Carve these out *principled* (by a
derivation rule, not a name deny-list) — e.g. P1 fields whose value is
derived from other fields' bytes rather than stored at their own range
within the def's described extent, or tshark's generated-field markers —
then re-measure. The Phase 3 lesson holds: the carve-out must not credit
0-field defs (no phantom coverage). Expected yield: small (~1–2 points);
the metric stays honest or the target is renegotiated in the open.

### Optional Phase 5 — a crosscheck ratchet

Once the run-to-run wobble (±~10 agree, 276–279 compared; cause not yet
isolated — single-file scans are stable) is understood or tolerated, a
`crosscheck_baseline` + `--gate 95` CI derivation locks the acceptance the
same way `roundtrip_baseline` locks ByteExact. Until then the report is
informational.

## The queue (worst-first, from the 2026-12-26 artifact)

Bucket A — all-gap, unclaimed (54 protocols; the top 24). Phase 1
column = template-IR claim status after the batch-1 pass (2026-12-26):
*claimed ✓*, *no-layer* (the template dissects no target layer —
GRE_WCCPv2/SixToFour probes found none; hand-def, Phase 3), or the
phase it waits on.

| Protocol | P1 fields | Spec (source) | Phase |
|---|---|---|---|
| IEEE802_11_Data | 63 | IEEE 802.11-2020 (restricted → curated) | 3 |
| SixToFour | 49 | RFC 3056 | ✓ claimed (batch 2: `ipv6` slot override, full) |
| H225 | 32 | ITU-T H.225.0 (restricted → curated) | ✓ claimed (tree; partial 6/28) |
| SIP | 31 | RFC 3261 | ✓ claimed (tree, 29 agree, full) |
| IB AETH/DETH/RETH/ImmDt/RDETH/BTH/… ×10 | 24–28 each (87) | IBTA Vol.1 (restricted → curated) | ✓ claimed (batch 2: dotted-slot subtrees, 10/10 full; MAD stays P1-missing) |
| IPFIX | 28 | RFC 7011 | ✓ claimed (tree, full) |
| TIPC | 22 | tipc.io (curated) | ✓ claimed (tree, full) |
| PGM | 20 | RFC 3208 | ✓ claimed (tree, full) |
| IEEE802_11_Beacon | 19 | IEEE (restricted) | 3 |
| GRE_WCCPv2 | 16 | WCCPv2 I-D (vendorable) | 3 (no target layer) |
| MPLS-OAM | 14 | RFC 4379 | ✓ claimed (tree, 5 agree + 5 reviews of 14 — 5 gaps left) |
| BACnet | 13 | ASHRAE 135 (restricted → curated) | 1 (claim extracted, still 8 gaps — Phase 3) |
| LISP_Control | 13 | RFC 6830 | ✓ claimed (tree, 4 direct, full via reviews) |
| RADIUS_ACCT | 12 | RFC 2866 | ✓ claimed (tree, full) |
| SOME_IP | 12 | AUTOSAR (restricted → curated) | 3 |
| RTCP | 11 | RFC 3550 | ✓ claimed (tree, full) |
| NC-SI | 10 | DMTF (restricted → curated) | 3 |
| GTP-C / GTP-U / GTP_Prime | 9/9/7 | 3GPP TS 29.060 / 32.295 (restricted → curated) | GTP-C/GTP-U ✓ claimed (tree, full; GTP-C slot override `gtpv2`); GTP_Prime 3 |
| SNAP | 9 | IEEE 802 (restricted → curated) | 3 |
| Syslog | 9 | RFC 5424 | ✓ claimed (tree, full) |
| VXLAN | 9 | RFC 7348 | ✓ claimed (tree, 4 byte-aligned + reviews, full) |
| IRC | 8 | RFC 2812 | ✓ claimed (tree, full) |
| RADIUS_COA | 8 | RFC 5176 | ✓ claimed (tree, full) |
| HTTP | 7 | RFC 9110/9112 | retired (variable-length text — claim breaks validate) |
| …30 more (Telnet, IMAP, POP3, LDAP, NFSv4, Modbus TCP, MGCP, MEGACO, Teredo, LISP, ONC-RPC, SNMP_Trap, SSH, PostgreSQL, IPv6_MobileIP, XCP, PPI, H323, M3UA, IEC_104, ERSPAN_V3, SDP, Thread, …) | 146 | mixed | 1→3 |

Bucket B — all-gap, claim exists but joins nothing (14). After batch 1:
Cassandra 9, ZeroMQ 6, VRRP_IPv6 8, EtherType_TSN 3, RTMP 2 now join
(the claim-first ranking fix — see the progress log); MongoDB joins 5 with
4 gaps left; IEC-MMS 1 joins. Retired with cause: DoH 21, gNMI 3, gNOI 3
(the P2 walk claims the layer at the wrong offset; every field parses
wrong bytes — dns.id p1=1234 p2=4854) and HTTP 7 (variable-length text
freezes template-time sizes; round-trip emits `_pad0`, validate FAILS) —
these need the http2/grpc framing walked or a hand def (Phase 3), not a
claim. H245 10 (tree-claimed), SUA 8 remain for claim repair; gRPC 3,
Redis 3 unchanged.

Bucket C — worst partial gaps (59): FC_ELS_FLOGI 23/40, IB AtomicETH 22/27,
SMB 19/36, S1AP 15/28, OSPF 14/22, IB BTH 13/22, PCEP 13/18, DHCP 11/24,
iSER 11/12, DHCPv6 10/15, LoRaWAN 10/14, mDNS 9/24, BLE_LL 8/9, DNS 8/22,
LLMNR 8/21, NetFlow v5 8/30, …

Bucket D — mismatches (53): SMB 9, SUA 8, S1AP 7, ERSPAN 6, BACnet 5,
M2PA 5, M3UA 5, NGAP 2, gRPC 2, H245 1, IB AtomicETH/BTH/RETH 1 each.

## Progress log

| Date | Phase | Change |
|---|---|---|
| 2026-12-26 | — | Plan written; taxonomy measured from the shipped artifact (277 compared, 922/1912 = 48.2%). |
| 2026-12-26 | 2 | **Batch 1 tree claims + claim-first ranking.** 17 protocols claimed (H225, SIP, IPFIX, PGM, TIPC, BACnet, GTP-C slot `gtpv2`, GTP-U, VXLAN, Syslog, IRC, HTTP, RTCP, LISP_Control, MPLS-OAM, RADIUS_ACCT, RADIUS_COA); GRE_WCCPv2/SixToFour rejected (no target layer). Two ranking bugs fixed: the template-claim path ran *after* the generic combo-capture path (claims never fired for layers present in the shared capture), and claim defs lost the field-count ranking to scapy/kernel defs even when tshark's own dissection agreed by construction — claims are curated decisions and now outrank both, non-empty claims only (`generation_source = "tshark-template-claim"`). This also unblocked pre-existing claims (Cassandra, ZeroMQ, VRRP_IPv6, EtherType_TSN, RTMP, MongoDB, IEC-MMS). Retired 5 claims with cause, all measured against their own oracle: DoH/gNMI/gNOI (wrong-offset parses — the http2/grpc framing the oracle walked is opaque to the native walk), IEC-SV (per-protocol agreement 100%→50%), HTTP (variable-length text fields freeze template-time sizes; round-trip emits `_pad0` and validate FAILS). A claim must hold crosscheck AND validate. Shipped artifact: agree 922→1100, gaps 937→692, mismatch 53→53, **48.2%→59.6%**; roundtrip battery 562/565 byte-exact, fail 0, no regressions; `proto-audit-validate-all` EXIT 0; cargo test 661/0/2. BACnet's claim extracted but 8 gaps remain (Phase 3); IEC-SV read 0 this run via the known P1 wobble (no claim in the tree — code path unchanged). |
| 2026-12-26 | 2 (data) | Batch-1 per-protocol conversion (artifact): full conversions — SIP 29, IPFIX 22, PGM 13, TIPC 9, RADIUS_ACCT 12, RTCP 10, VRRP_IPv6 8, RADIUS_COA 8, Syslog 8, IRC 8, Cassandra 9, ZeroMQ 6, GTP-C 5, GTP-U 4, VXLAN 4, LISP_Control 4, EtherType_TSN 3, RTMP 2, MongoDB 5/9; partial — H225 6/28 (22 gaps left), MPLS-OAM 5/10 (5 left). Remaining top gaps: IEEE802_11_Data 63, SixToFour 49, H225 22, IB family (AETH 22, RETH 18, BTH 13, DETH 10 — one curated summary, 87 total), DoH 21, IEEE802_11_Beacon 19, SMB 19, GRE_WCCPv2 16, S1AP 15, OSPF 14. |
| 2026-12-27 | 3 (start) | **Batch 2: IB family + SixToFour + join honesty.** Nine IB subtree claims (AETH, AtomicETH, BTH, DETH, ImmDt, RDETH, RETH — IB LRH/GRH were already clean) via the new dotted-slot subtree rule; the walk's route spellings (`IB_BTH`) resolve to the canonical claim lists through the route key, and route dispatch accepts dotted field names whose leaf is the route field (`infiniband.bth.opcode` for `opcode` — without it the walk stopped at BTH and never claimed the child headers). SixToFour claimed with the `ipv6` slot override (batch 1 had rejected it "no target layer" — RFC 3056's payload IS the IPv6 packet). `compare_fields` now joins on record-absolute offsets (paired layers can start at different bytes — monolithic `infiniband`@18 vs per-header `IB BTH`@26) with a new sibling-coverage class: a p1-only field joining a SIBLING P2 layer's field with equal bits is explained (no agree credit, excluded from the gate) — this alone resolved all 53 byte-mismatches as coordinate artifacts, and IB AETH/DETH/RETH/ImmDt/RDETH/BTH/AtomicETH + SixToFour went to 100% coverage (0 gaps). SMB's claim was retired with measured cause: the def is fine (validate PASS 15/15) but the walk claims SMB at the TCP payload while the wire carries a 4-byte NBSS session header first (tshark: nbss@54 + smb@58) — needs an NBSS protocol hop (entry + routes + def + template), deferred to the next batch. Wobble data point: the gold-scan's P2 def selection also flips run-to-run (IB GRH 8↔6 fields in one run of five) — same ±10-agree class as before. Scapy gates: the batch-1 claim defs carried tshark display groupings into the generated classes, where scapy's sequential field chain re-emits a wrapper over its leaves (SIP 753 vs 275 bytes; the IB subtree wrapper double-built 24 vs 12; S1AP built 70 vs 26) — the class emission now iterates in offset order, lets the WIDEST field at an offset own it (the primary view beats cosmetic sub-views — SixToFour's 2-byte `src_addr_space` view was swallowing the 16-byte `ipv6.src`), skips re-views, and pads the tail to min_header's byte length: byte-exact 500→533, crossgen 531→538 (caches + baselines refreshed with the causes; the four retired claims — DoH/IEC-SV/gNMI/gNOI — recorded at their honest defless state). Shipped artifact (post cache refresh, gold 556/549 templates): compared 278→314, agree 1100→1425, gaps 692→493, mismatch 53→**0**, **59.6%→74.3%**, fully-explained protocols 168→223; gates on the final tree: c-check PASS, pcap-roundtrip ratchet PASS, validate-all EXIT 0 (496/496 Gold), mutation-check PASS, scapy-crossgen PASS, scapy-stack PASS, scapy-build PASS, wireshark-check PASS, falcon-plugin PASS, cargo test 663/0/2. |
| 2026-12-27 | 4 | **Batch 3: 802.11 pair + OSPF/PCEP tree claims + SMB/NBSS carrier hop + PER framing class + FC_ELS_FLOGI.** Four tree claims: OSPF (7→13 agree, validate PASS) and PCEP (3→10) adopt tshark's fixed-header dissection (the xdp2/kernel defs carry only the core header — OSPF's instance_id/auth tail and hello body, PCEP's object headers); IEEE802_11_Data registers as a DLT-105 LINK_ROOT beside the generic IEEE802.11 root (the xdp2 def is a deliberate payload leaf — `__u8 data[0]`, the MAC header belongs to the root), and the gold-scan now passes its protocol as the walk target ONLY for LINK_ROOT protocols (the root-preference case, the same class as CAN_FD vs CAN — without it the generic root claims the header and the target's layer parses at the parent's payload origin with no field overlap; the broader decode-as fallback stays locked — 314→456 compared on this tree if unlocked, a measuring-stick change, not a def fix); IEEE802_11_Beacon claims the mgmt body through the `wlan.mgt` dotted slot (the existing IEEE802.11 → Beacon route dispatches on frame_control 0x0080, the child starts at the parent's payload = the body at offset 24). SMB re-claimed through a NEW NBSS protocol (the batch-2 retirement's measured cause, now fixed): RFC 1002's 4-byte session header rides TCP 139/445 and carries SMB (tshark: nbss@54 + smb@58 — the old direct TCP route parsed every field 4 bytes early); NBSS is claim-only (no xdp2/kernel/scapy struct) with a `nbss → smb.pcap` template alias, a carrier min-header correction in the claim path (the PDML layer spans the whole session PDU — 51 bytes in the template — but the fields describe exactly the 4-byte header; pin min_header to the described extent so the walk continues at the session payload instead of swallowing it), and routes `TCP 139/445 → NBSS`, `NBSS.type 0x00 → SMB`. New explained class `p1_framing`: Wireshark's ASN.1 PER dissector surfaces the encoder's bookkeeping inside the payload layer (`per.extension_present_bit`, `per.optional_field_bit`, `per.open_type_length`, `per.choice_extension_index` … epan/per.c) — real wire bits of the ENCODING, not the payload protocol; no IR def models the optional/extension machinery, so those 26 fields leave the gate denominator with re-view standing (H225 31.6%→100%, T38→100%; NGAP/S1AP's residual `procedureCode`/`criticality` PDU-header gaps remain — whole-protocol items, NGAP has no claim at all). FC_ELS_FLOGI tree claim with the `fcels` slot (the monolithic-layer class — tshark dissects the whole ELS payload as ONE fcels layer; the flat extractor loses the nested logi/cls service-parameter subtrees) + the PDML dialect `fc_type` joins the `fh_type` route aliases (the walk's etherparse FC def spells the frame type fc_type — without the alias the ELS/FCP dispatch never fired on it): the artifact exposed FLOGI's 22 gaps once its wobbly P1 layer compared, 8/40 → 14 agree + 26 re-views, 0 gaps, validate PASS 10/15. The batch also absorbed the PR-59 claims-batch1 fallout repair (wrapper straddles — 5 claim defs changed extent) and re-measured. Shipped artifact: gold 557 (NBSS joins), 550 templates, compared 314→318, agree 1425→1437, gaps 493→382, mismatch 0, **74.3%→79.0%**, fully-explained 223 (the 80.1% pre-merge local read was flattered by the P1 wobble — FC_ELS_FLOGI's P1 layer missing that run); validate 497/497 Gold; roundtrip 563/566; scapy-build byte-exact 533→534, crossgen 538→539 (baselines raised); all 10 nix gates PASS on the final merged tree, cargo test 663/0/2. Remaining gap queue: DoH 21 (retired with cause), SSP_Frame_Hdr 12, SOME_IP 12, DHCP 11, iSER 10, NC-SI 10, LoRaWAN 10, DHCPv6 10; NGAP/S1AP PDU-header fields (procedureCode/criticality) are whole-protocol items. |
| 2026-12-27 | 3 (data) | Batch-2 remaining top gaps (artifact): IEEE802_11_Data 38 (walk can't claim — DLT 105 root), SMB 26 (NBSS hop, next batch), FC_ELS_FLOGI 23, H225 22, DoH 21 (http2/grpc framing walk, not a def), IEEE802_11_Beacon 19, OSPF 14, PCEP 13, SOME_IP 12, DHCP 11. |
| 2026-12-27 | 2 (repair) | **Batch-1 fallout: the tree-claim extractor kept named wrappers with real spans beside their children.** The 17 batch-1 claims shipped with a latent defect that the scapy module round-trip (the third leg of a claim's discipline — crosscheck, validate, module round-trip) caught on 5 of them: H225/SIP/IRC/RADIUS_COA failed crossgen+build, RADIUS_ACCT build-only, and the merged #56 (RTP codec trio) surfaced them as 527/531 crossgen + 496/500 build against the committed ratchets. Root cause: the module packs fields sequentially, so a def whose wrapper overlaps its children shifts every later field — the def fields straddle module boundaries and the split-tolerant pass rule (every mismatch must be a split covered by one roundtrip field) can't absorb them (S1AP's own wrappers pass exactly this way: one early wrapper covers everything after it). Batch 2 fixed the same straddle from the GENERATOR side (offset-order emission, widest-field-wins, re-view skip, tail pads to min_header — wrappers swallow their leaves); this repair fixes the DEF side so the IR itself is wrapper-free, landing on top of batch 2 as the complementary half. Three extractor rules (`extract_protocol_from_pdml_tree` + `try_template_ir`): a named wrapper whose span overlaps any recorded descendant drops (children carry the layout; size-0 wrappers like S1AP's `protocolIEs` stay), a field strictly contained in another collected field's span drops (the e212 re-encoded views mcc/mnc inside s1ap.pLMNidentity), and the claim def declares the fields' byte-aligned extent instead of the layer size (H225's trailing PER pad byte, SIP's header text, IRC's request tail). Claims affected for the better: the 5 broken claims hold (RADIUS_COA 7/7 agree + 26/26 build, RADIUS_ACCT 32/32, H225 33/33, SIP 273/273, IRC 28/28), S1AP's def re-shapes to 9 non-overlapping fields (wrappers dropped, e212 views collapsed into pLMNidentity — agree 9/9, build 25/25), NGAP/T38 re-generate cleanly, and all 29 tree claims re-validate on the merged tree. The package regen (batch 2 shipped without one — its gate was red) drops the retired-claim modules (doh/gnmi/gnoi/iec_sv), adds mpls_oam + sixtofour, and re-emits the batch-2 offset-order classes: 324/339 (no-IR 15), crossgen 538 and build 533 held at the batch-2 ratchets, stack 200 → 201, round-trip 562/565 held 0 regressions, validate 29/29 tree claims ok; all 11 nix gates green, cargo 663/0/2. |
| 2026-12-27 | 3 (kernel) | **SMB/SMB2 gain the kernel leg — fs/smb joins the audit's kernel source.** The audit's kernelSrc tarball carried only include/, drivers/net, drivers/infiniband, net/ — the kernel's own SMB PDU headers (fs/smb/common/smb1pdu.h's struct smb_hdr, smb2pdu.h's struct smb2_hdr) never entered the audit, so SMB had no kernel leg and the xdp2 defs were partial stubs (12 of 32 / 14 of 64 bytes). kernelSrc now also extracts */fs/smb/* (registry 179→184 structs: smb_hdr 18 fields incl. union members, smb2_hdr 14); kernel_scan.py's STRUCT_RE body pattern `[^}]*` truncated at the first nested brace — any uapi struct with an inline union lost its tail — replaced with a brace-balanced body scanner, and the registry walk gains the fs/smb root. The name table wires both: `.kernel("smb_hdr", "fs/smb/common/smb1pdu.h")` + `.xdp2_hdr("smb_hdr", "xdp2/proto_defs/management/proto_smb.h")` on SMB, likewise smb2_hdr on SMB2. The xdp2 defs are enriched to the full wire headers from the kernel structs (SMB1 32 bytes: the kernel's DosError|CifsError and Sequence|SecuritySignature unions flatten to the 4-byte status and 8-byte signature tshark dissects; SMB2 64 bytes: the kernel's Id union flattens to the sync view process_id/tree_id). On the batch-3-merged tree: SMB compare carries 5 sources (xdp2, kernel 13, scapy 12, etherparse, xdp2_headers 12) and SMB validates PASS 14/17 with the batch-3 claim def (SMB2 unchanged at 1/31 — its Negotiate-response template body is beyond the header, pre-existing); crossgen/build pass on the full defs (SMB 13 fields 11 agree + build 33/33; SMB2 14 fields 13 agree + build 72/72) — ratchets hold (crossgen 539, build 534, stack 201, round-trip 563, 0 regressions); the package regen also repairs batch 3's stale commit (nbss.py missing + pre-claim modules for fc_els_flogi/ieee802_11_beacon/ieee802_11_data/pcep — the pkg gate was red on main): 325/340 gap protocols, no-IR 15; all 11 nix gates green, cargo 663/0/2. |
| 2026-12-28 | 5 | **Batch 4: tree-claim cluster + DNS/DHCP family + scan-pairing retirements.** Seventeen tree claims: the monolithic-layer cluster (LoRaWAN — the fhdr.fctrl bit-flags under the exported_pdu hop; SSP_Frame_Hdr — the lua dissector's ssp.frame_hdr tree; NC-SI — the 2-byte IAN/IID + type sub-views; SOME_IP — the 16-byte header's message-id/service-id/method-id views, rides the UDP-30490 decode-as hint so only the gold-scan compares it; XCP — xcp.header_eth.*/packet.* under the UAT-mapped dissection; BLE_LL — btle.data_header.*; MRP — the pn_mrp layer, a slot override like GTP-C/GRE_WCCPv2) — the whole top-of-queue cluster (~66 gaps) went to 100% with validate PASS; the DNS family (DNS/LLMNR/mDNS — the scapy def is a TCP-framed shape: a 16-bit length prefix shifts every field and models the record sections as 16-bit ints; the claims adopt tshark's own dissection and the computed views dns.qry.name.len/count.labels land in re-views naturally — no carve-out needed); DHCP/DHCPv6 (chaddr/sname/file fixed fields + the option TLV tail); GRE_WCCPv2 (the batch-1 "no target layer" rejection retired — the WCCP redirection header is the gre layer's gre.wccp.redirect_header subtree, which needed a NEW tree-based subtree extractor extract_subtree_from_pdml_tree: the wrapper spans its six leaf children so the wrapper-drop rule removes it from the flattened base fields, and the subtree claim must address the tree node); IPv6_MobileIP (the mipv6 layer via a slot override, which needed extract_protocol_from_pdml_tree to flatten nested protos recursively — PDML nests IPv6 extension-header protos INSIDE the ipv6 proto element); CoAP/GTP_Prime/PPI (long tail). Two extraction-semantics fixes with fleet-wide effect, both proven safe by the gates: the recursive proto flatten and the tree-based subtree extractor. New mechanism SCAN_PAIRING_RETIRED_SLOTS: protocols whose name-table slot is load-bearing for validate's layer lookup but names the PAYLOAD's layer (the payload protocol's own row) — the scan drops the pairing, the protocol drops to honest P1-missing: DoH (the slot dns = the DNS message inside the HTTP body; tshark has no doh layer; measured 0/21 all-foreign) and iSER (the alias infiniband = the transport BTH — tshark's iser dissectors never fire on our template: BTH opcodes 0-7/0x20/0x28 × iser flag bytes 80/81/c0 all fail the infiniband.payload heuristic, no TCP-3260 leg; measured 10 transport bth.* fields as iser def gaps; the alias first removed outright flipped validate to 496/1 — it is load-bearing for recognition, restored and only the scan pairing retired). Claims rejected with cause, kept as comments: HTTP (the claim joins the scan 100% — 5 agree + 2 re-views — but FAILs validate's split rule: the variable-length request line tiles with _pad fills that overlap http.request.method, 6 uncovered mismatches; same class as the batch-1 SIP/IRC claims which FAIL the same rule today — the text-header family needs pad tiling for variable lines before it can be claimed) and ERSPAN (the claim extracts the type-II header fine but joins 0/8 — the walk's GRE def consumes 16 bytes for the template's 8-byte checksum-only GRE header, so the ERSPAN layer starts 8 bytes late; the flag-conditional GRE header needs def-model support, ERSPAN_V3 same). Shipped artifact (the merged tree, post PR-61): gold 557, 550 templates, P1-missing 235→234, compared 318→316, agree 1437→1529/3113, gaps 382→172, mismatch 0, **79.0%→89.9%**, fully-explained 223→247 (the pre-merge artifact read 1531/169/248 = 90.1% — the documented ±2-agree run-to-run P1-layer wobble, not a regression; SMB's kernel-leg merge keeps its claim at 100%, SMB2's row rides the same wobble); validate 497/497 Gold; roundtrip byte-exact 563; scapy-build byte-exact 534→538, crossgen 539→543 (baselines raised); all 10 nix gates PASS on the final tree (the first report-build attempt was SIGKILLed at 57min — retried clean), cargo test 663/0/2. Remaining gap queue (long tail, max 8): NetFlow v5 8 (21 beyond-header — the v5 record stream), HTTP 7 (text class, retired), Telnet 6 (text), ERSPAN/ERSPAN_V3 (GRE conditional header), X25 5, H323 5 (the Q.931-per class), iSCSI 4, TLS 4, PTP 4, NTP 4; NGAP/S1AP PDU-header fields still whole-protocol items. |
| 2026-12-28 | 5 | **Batch 5: SMB2 residual — the NBSS carrier reaches SMB2 too.** SMB2's validate FAIL (1/31, pre-existing since batch 3) had SMB's batch-2 retirement cause: the template (smb2.pcap, a 3.1.1 Negotiate REQUEST — nbss@54 + smb2@58) rides the 4-byte NBSS session header, but SMB2 was routed directly on TCP 445, so every header field read 4 bytes early. The route moves beside SMB's (`NBSS.type 0x00 → SMB2`, direct TCP 445 removed) and SMB2 joins TEMPLATE_IR_TREE_CLAIMS: the claim adopts tshark's request-shaped header (channel_sequence + reserved where the kernel's generic smb2_hdr carries Status; header_reserved + tid where it carries the 64-bit Id union) plus the negotiate body — 102 bytes, 24 fields. tshark also synthesizes `smb2.preauth_hash` at a virtual offset PAST the frame with the whole message as its size (the 3.1.1 preauth-integrity display) — a new `drop_out_of_frame` in `extract_protocol_from_pdml_tree` drops fields extending beyond the frame end. The bound is deliberately the FRAME, not the layer: PDML layer `size` is not a reliable field bound (NBSS's node spans the whole session PDU while its fields describe 4 bytes; a synthesized field can start past the frame), while the frame end is. Validate FAIL 1/31 → PASS 24/25 (the 1 tshark field is the beyond-frame preauth_hash); scapy crossgen 24→25 (name_dedup) and build 24→102 PASS; roundtrip record byte_exact with its own target layer (the walk dispatches NBSS→SMB2 through the scan's decode-as target; in the generic gold-scan walk SMB shadows SMB2 on the shared NBSS type-0 route — first-match, the GRE_Cisco/GRE class — SMB2's row is vacuous there by the locked decode-as policy). Gold-scan re-measured honestly on this tree: 279–282 compared, 76.0–76.3%, gaps ~354 — the batch-3 recorded 79.0%/318 did not reproduce on the pre-batch-4 tree, and is equally unreproducible on clean main (stash + rebuild measured the same), identical on clean main pre-batch-4 — measuring-stick drift, not a regression; every enforced gate holds (batch 4’s own artifact then measured 89.9%). PROTO_AUDIT_WORKERS now caps the gold-scan/roundtrip rayon pools (a 16-worker tshark fan-out on a loaded machine OOMs; 4 workers hold the whole scan at 184 MB RSS). All 11 nix gates green, cargo 663/0/2. |
| 2026-12-28 | 6 | **Batch 6: the gap-queue long tail — four claims (NetFlow v5 tree, X25 bits, FDDI tree, NTP tree) + the retirement census.** The gap board after batch 4's cluster: NetFlow v5 8 (21 beyond-header), ERSPAN 6, X25 5, then the 4-gap tier (FDDI, NTP, PTP, TLS, iSCSI, Diameter, MongoDB). Diagnosis per protocol via the walk probe (parse the template with the P2 context + tshark side by side): **NetFlow v5** is FC_ELS_FLOGI's monolithic class — tshark dissects the whole v5 datagram (24-byte header + 48-byte records) as ONE `cflow` layer, so the in-repo defs carry the header only and every record field lands beyond-header; the tree claim adopts header + record[0] (72 bytes), the unix-style sub-views (unix_secs/unix_nsecs nested under timestamp/timedelta) land as re-views and the contained-view drop keeps the primaries — walk 100% (27 agree + 3 re-views of 30), validate 1/32 → PASS 23/29, crossgen 27→28 fields PASS. **X25** is the BITS class (the first non-RTP bits claim): the PLP header is sub-byte views all the way (gfi/a/d/mod/lcn on the first 16-bit word, the two 4-bit address-length nibbles, the X.263 id beyond them — the walk's def stopped at 3 of the 5 dissected bytes); the bits parse reads the showname bit-diagrams and places a/d/mod/lcn exactly — walk 100% (7+1 of 8), validate 0/6 → PASS 8/8, crossgen 8→9 PASS. **FDDI**: the walk's def was the xdp2 tree's 9-byte fc/daddr/saddr/hdr shape (daddr ONE byte where tshark dissects a 6-byte dst — dst/addr could never join); the exported_pdu template is truncated (no src — tshark marks it malformed), so the claim honestly models the 7 dissected bytes (fc + dst) and the hidden `fddi.addr`/`fddi.dst` duplicate views dedup — walk 100% (2 agree + 4 re-views of 6), validate PASS 2/7. **NTP**: tshark's v4 dissection surfaces the four 8-byte timestamps as single fields (reftime/org/rec/xmt) while every in-repo def splits them into _sec/_frac pairs — no P1 view ever joins the splits (the covered-split test needs an AGREED field to overlap); the claim adopts tshark's monolithic views, li/vn/mode join the flags byte as duplicate views — walk 100% (11+3 of 14), validate PASS 6/22. **ERSPAN re-verified and stays retired** (batch-4 cause): the walk's GRE def consumes 16 bytes for the template's 8-byte checksum-only GRE header — ERSPAN starts 8 bytes late and no join can hit (0/8 with both a bits def and the current def); the flag-conditional GRE header needs def-model support (ERSPAN_V3 same class). Retirement census from the gap-name report (147 names): the remaining rows are payload tails (TLS 4 — the handshake body inside the record; MongoDB — the BSON document tail; Diameter — the AVP tail; iSCSI — the CDB tail), text protocols (HTTP 7/Telnet 6/MGCP_NCS — retired), and 1-count long-tail wobble; NGAP/S1AP PDU-header items stay whole-protocol. Shipped artifact: compared 313→315, agree 1525→1564/3109, gaps 166→149, mismatch 0, **90.2% → 91.3%**; crossgen 543 / build 538 held; the four scapy-stack rows FAIL in pre-existing classes (native_shadowed by NetflowHeader/NTPHeader, no native-parent route — verified identical pre-change via stash+rebuild); roundtrip ratchet 562 → 563 (NBSS's batch-3 byte_exact row recorded); pkg regen 0 diffs (claims are walk-side — module generation keeps the multi-source def ranking). All 11 nix gates green, cargo 663/0/2. |
