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
dissect under a foreign name). 44 flat + 5 tree claims exist; the 5.17 pass
rejected 21+ with cause.

Batch 1 (bucket A, worst-first): H225, SIP, IPFIX, PGM, TIPC, BACnet,
GTP-C, GTP-U, VXLAN, SNAP, Syslog, IRC, HTTP, RTCP, RADIUS_ACCT/COA,
LISP_Control, MPLS-OAM — tree claims (nested fields) unless the flat
extraction carries the layer's fields. Expect rejects: ASN.1/PER
size-0-wrapper families (the 5.17 "extraction hardening" list), version
byte mismatches, templates that dissect under a different layer than the
canonical name.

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

Bucket A — all-gap, unclaimed (54 protocols; the top 24):

| Protocol | P1 fields | Spec (source) | Phase |
|---|---|---|---|
| IEEE802_11_Data | 63 | IEEE 802.11-2020 (restricted → curated) | 3 |
| SixToFour | 49 | RFC 3056 | 1→3 |
| H225 | 32 | ITU-T H.225.0 (restricted → curated) | 1 (tree) |
| SIP | 31 | RFC 3261 | 1 (tree) |
| IB AETH/DETH/RETH/ImmDt/RDETH/BTH/… ×10 | 24–28 each (87) | IBTA Vol.1 (restricted → curated) | 3 (one summary) |
| IPFIX | 28 | RFC 7011 | 1 (tree) |
| TIPC | 22 | tipc.io (curated) | 1 (tree) |
| PGM | 20 | RFC 3208 | 1 (tree) |
| IEEE802_11_Beacon | 19 | IEEE (restricted) | 3 |
| GRE_WCCPv2 | 16 | WCCPv2 I-D (vendorable) | 1 |
| MPLS-OAM | 14 | RFC 4379 | 1 |
| BACnet | 13 | ASHRAE 135 (restricted → curated) | 1 |
| LISP_Control | 13 | RFC 6830 | 1 |
| RADIUS_ACCT | 12 | RFC 2866 | 1 |
| SOME_IP | 12 | AUTOSAR (restricted → curated) | 3 |
| RTCP | 11 | RFC 3550 | 1 |
| NC-SI | 10 | DMTF (restricted → curated) | 3 |
| GTP-C / GTP-U / GTP_Prime | 9/9/7 | 3GPP TS 29.060 / 32.295 (restricted → curated) | 1 |
| SNAP | 9 | IEEE 802 (restricted → curated) | 3 |
| Syslog | 9 | RFC 5424 | 1 |
| VXLAN | 9 | RFC 7348 | 1 |
| IRC | 8 | RFC 2812 | 1 |
| RADIUS_COA | 8 | RFC 5176 | 1 |
| HTTP | 7 | RFC 9110/9112 | 1 |
| …30 more (Telnet, IMAP, POP3, LDAP, NFSv4, Modbus TCP, MGCP, MEGACO, Teredo, LISP, ONC-RPC, SNMP_Trap, SSH, PostgreSQL, IPv6_MobileIP, XCP, PPI, H323, M3UA, IEC_104, ERSPAN_V3, SDP, Thread, …) | 146 | mixed | 1→3 |

Bucket B — all-gap, claim exists but joins nothing (14): DoH 21 (RFC 8484;
the DNS fields nest), Cassandra 16, MongoDB 12, H245 10 (tree-claimed),
VRRP_IPv6 10, ZeroMQ 8, SUA 8, EtherType_TSN 3, Redis 3, gNMI 3, gNOI 3,
gRPC 3, RTMP 2, IEC-MMS 1 — tree extraction / claim repair.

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
