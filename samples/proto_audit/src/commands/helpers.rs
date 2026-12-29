use anyhow::{Context, Result};
use std::path::{Path, PathBuf};

use crate::{
    comparator,
    discovery::{self, DiscoveredProtocol, DiscoveryState, Tier, TierFilter},
    extractors, generator, ir, name_mapping, type_mapping, SourcePaths,
};

/// Curated corpus-PDML IR claims (Phase 5, scapy-generation-plan.md §4).
///
/// The corpus PDML store (PROTO_AUDIT_PCAP_CORPUS — tshark dissections of
/// the Wireshark sample captures, pre-extracted at nix build time) holds
/// real dissected layouts for ~300 dissectors. A curated protocol whose
/// own extractors all come up empty (no C struct, no scapy layer, no
/// per-capture pcap arg) can adopt one of those layouts — but only when
/// the capture really shows THIS protocol:
///
/// - a tshark slot pointing at a carrier protocol (DCBX → "lldp",
///   DoT → "dns") would graft a foreign tree;
/// - a version-mismatched capture is worse than none (the corpus "vrrp"
///   capture is VRRPv2 with auth fields — wrong for VRRP_IPv6; "snmp" is
///   a community-string capture — wrong for SNMPv3; "ptp" is v2 — wrong
///   for PTP_V1; "xmpp" carries only xml.* fields).
///
/// Every entry below was verified against the corpus def's field list:
/// (canonical, corpus dissector) pairs where the dissected layout IS the
/// protocol's own header.
const CORPUS_IR_CLAIMS: &[(&str, &str)] = &[
    // direct sample captures of the protocol itself
    ("ESP_NULL", "esp"),
    ("FCOE_FIP", "fip"),
    ("FCoE_Init", "fip"),
    ("FCP", "fcp"),
    ("FTP", "ftp"),
    ("H225", "h225"),
    ("IEC_104", "iec60870_104"),
    ("IMAP", "imap"),
    ("ISUP", "isup"),
    ("LISP_Control", "lisp"),
    ("LLDP_802_1AB", "lldp"), // 802.1AB IS LLDP
    ("gPTP", "ptp"), // IEEE 802.1AS is a PTPv2 profile: the 34-byte
    // v2 common header IS the gPTP header (min_header_bytes agrees); the
    // corpus ptp captures are v2 (rejected for PTP_V1 for exactly this)
    ("IEEE802_11_Beacon", "wlan.mgt"), // the beacon fixed body: timestamp
    // + interval + capabilities — the 802.11 management tree, same pattern
    // as the landed IEEE802_11_Data → wlan generic-MAC claim
    ("LLDP_CDP", "cdp"), // Cisco Discovery Protocol captures (direct slot)
    ("SFLOW_V5", "sflow"), // the corpus sflow captures are verified
    // version=5; the package module stays the hand-written sFlow kit
    // (handwritten.toml claims it) — the claim lands IR for cross-gen/build
    ("M2PA", "m2pa"),
    ("MARKER", "slow"), // slow-proto header + marker subtype
    ("MGCP_NCS", "mgcp"),
    ("MPLS_PW_ETH", "pwethcw"),
    ("MPLS_TP", "mpls"),
    ("MSDP_SA", "msdp"),
    ("MySQL", "mysql"),
    ("NFSv4", "nfs"),
    ("NNTP", "nntp"),
    ("PFC", "macc"), // MAC-control header; PFC is opcode 0x0101
    ("POP3", "pop"),
    ("PWE3", "pwethcw"),
    ("PostgreSQL", "pgsql"),
    ("RANAP", "ranap"),
    ("RTP_OPUS", "opus"),
    ("TCAP", "tcap"),
    ("Telnet", "telnet"),
    ("WoL", "wol"),
    ("IEEE802_11_Data", "wlan"), // the generic 802.11 MAC header
    ("GRE_WCCPv2", "wccp"),
    // alias names: the capture dissects the protocol under its other name
    ("CIFS", "smb"), // CIFS is SMB1
    ("L2TP_AVP", "l2tp"), // l2tp.avp.* fields (L2TPv3)
    // same header layout, different code semantics
    ("RADIUS_ACCT", "radius"),
    ("RADIUS_COA", "radius"),
];

/// Phase 5 template-IR claims: curated protocols whose every extractor
/// comes up empty get IR from tshark's dissection of their own
/// `pcap_templates/` capture — the templates were built for the
/// round-trip plan and dissect under the protocol's curated tshark layer
/// (each claim verified: the right layer appears, and the version/content
/// matches the canonical — GTP_U_V1 is version 1, GTPv2-C is version 2,
/// RTCP_RR is PT 201 / RTCP_SR is PT 200, VRRP_IPv6 is version 3,
/// SNMPv3 is msgVersion 3, the DoH template carries a DNS body over
/// HTTP, which is what its `dns` slot names).
/// Allowlisted because a wrong template is worse than none — rejected
/// with cause: TZSP_V2 (template is version 1), NTS (plain NTP v4, no
/// RFC 8915 extension fields), RDMA_CM (the template is the iWARP MPA
/// handshake, not a Connection Manager message), DTLS_13/Thread/XCP
/// (no layer under stock dissection), GTP_Prime/MPLS-OAM (layer but no
/// named fields), DoT (the DNS body stays encrypted under TLS),
/// SixInFour/SixToFour (tshark shows the inner ipv6 layer;
/// the slot never appears as a proto element), H323 (template dissects
/// only Q.931),
/// RTP_H264/H265/MPEG (need `rtp.pt` decode-as + valid codec payloads —
/// the template-repair follow-up), HiGig2/PDCP (templates landed in the
/// parallel round-trip increment — their IR comes from the DPDK
/// net-header structs, a genuine struct source, so no template claim).
/// Repaired in the leg-5 claims (see TEMPLATE_IR_CLAIMS): EAP_AKA/
/// EAP_SIM (slot + body), RTMP (slot: the Adobe dissector is rtmpt),
/// EtherType_TSN (slot: the layer is rtag).
/// Also unclaimed — the dissectors nest their real fields under named
/// ASN.1 wrappers (S1AP/NGAP/H245/T38/NNTP/Elasticsearch dissect fine,
/// but `flatten_fields` keeps only the direct field level, and their
/// direct fields are all size-0 metadata, so the extraction yields
/// nothing): extraction hardening, not a claim problem.
/// Retired claims (ir-def-quality batch, measured against their own
/// oracle with claim-first ranking active — a claim def that disagrees
/// with tshark on the bytes of its own template is worse than a gap):
/// DoH/gNMI/gNOI (the P2 walk claims the dns/gNMI/gNOI layer at the
/// wrong offset — the http2/grpc framing the oracle walked is opaque
/// to the native walk, so every field parses wrong bytes: dns.id
/// p1=1234 p2=4854, 9 byte mismatches) and IEC-SV (the claim def
/// agrees on 2 fields where the previous def agreed on 3 with zero
/// gaps — per-protocol agreement fell 100% -> 50%). HTTP (tree) is
/// likewise retired: its fields are variable-length text
/// (http.request.method/uri/host…) whose template-time sizes become
/// FIXED offsets in the def — the round-trip regenerates pads
/// (`_pad0` spanning the layer) and validate FAILS, so the claim
/// regresses the very gate it must protect. A claim must hold
/// crosscheck AND validate; these four did not.
const TEMPLATE_IR_CLAIMS: &[&str] = &[
    "AMT", "ASTERIX", "AYIYA", "BMP", "BSSGP", "Babel", "CFLOW", "CMP",
    "COPS", "Cassandra", "Collectd", "Diameter_S6a",
    "EAP_AKA", "EAP_SIM", "EtherNet_IP", "EtherType_TSN", "FINGER",
    "GTP_U_V1", "GTPv2-C", "IEC-MMS",
    "Kafka", "Matter", "Memcache", "MongoDB",
    "OAM_LBM", "OAM_LTM", "PCEP", "RPKI_RTR", "RTCP_RR", "RTCP_SR",
    "R_GOOSE", "Redis", "SNMPv3", "SUA", "TIME",
    "TP-Link-SmartHome", "VRRP_IPv6", "WHOIS", "XMPP", "ZeroMQ",
    "Zigbee_ZCL", "Zigbee_ZDP", "gRPC",
];

// The leg-5 template-repair claims (5.21) — each rejected in the 5.17
// systematic pass with the cause now repaired:
// - EAP_AKA/EAP_SIM: the slots eap-aka/eap-sim name dissectors that do
//   not exist (the body dissects under the shared "eap" layer,
//   eap.aka.*/eap.sim.* nested), and the bodies were empty — the def
//   would have been the generic EAP header. Templates enriched to real
//   attribute bodies (EAP-AKA Challenge with AT_RAND/AT_AUTN/AT_MAC,
//   RFC 4187; EAP-SIM Start with AT_VERSION_LIST, RFC 4186) + a
//   per-claim slot override (template_claim_slot: the eap-aka/eap-sim
//   name-table slots stay, so the --pcap path can never adopt a generic
//   EAP frame as EAP-AKA's def). Flat claim = the EAP-AKA/SIM fixed
//   header (code/id/len/type/subtype/reserved) with the TLV attributes
//   as the trailing payload — the nested AT_* fields overlap the flat
//   layout (real-span wrappers, unlike S1AP's size-0 ones), so the flat
//   parse is the honest shape.
// - EtherType_TSN: the 0xF1C1 dissection is the "rtag" layer (3 named
//   fields: reserved/seqno/protocol — 6 bytes); "ieee8021cb" is a
//   second, never-fired alias name. Slot fixed to "rtag".
// - SMB (batch 2 retired, batch 3 RE-CLAIMED with the NBSS hop): the
//   claim def itself was always fine (15 deduped header fields,
//   validate PASS 15/15) but the walk claimed SMB at the TCP payload
//   (byte 54, route dst_port 445) while the wire carries a 4-byte
//   NBSS session header first — tshark dissects nbss@54 + smb@58, so
//   every field read 4 bytes early and the crosscheck join failed
//   (measured: agree 3, gaps 26→33 with the claim). Batch 3 added the
//   NBSS protocol (name-table entry, TCP 139/445 routes, claim def
//   from the smb.pcap alias) and re-routed SMB behind it
//   ("SMB", "NBSS", "type", 0x00) — see TEMPLATE_IR_TREE_CLAIMS.

/// Template-IR claims that need the TREE parse
/// (`extract_protocol_from_pdml_tree`): tree-shaped dissectors (ASN.1/PER)
/// nest their real layout under named size-0 PDU wrappers, which the flat
/// parse drops (the wrappers are skipped by the def conversion anyway, so
/// these layers yield nothing flat). Each verified: the recursive walk
/// yields named non-hidden fields under the wrappers —
/// S1AP (procedureCode/criticality/id/…), NGAP (the same shape),
/// H245 (sequenceNumber), T38 (seq_number/type_of_msg/t30_indicator).
/// RTMP: the rtmpt handshake nests under an UNNAMED size-1537 wrapper
/// field ("Handshake C0+C1") — the tree walk skips empty names and
/// collects rtmpt.handshake.c0 (1B) + c1 (1536B): the C0+C1 fixed
/// handshake layout (flat parse sees only the unnamed wrapper).
/// NNTP stays rejected: its layer's only named field (`nntp.request`)
/// is tshark-generated (hide="yes") and the response text rides an
/// unnamed blob — the dissection has nothing to harvest, flat or
/// recursive. Elasticsearch stays rejected: its only field is the
/// payload blob (`elasticsearch.data`), correctly blocklisted — no
/// header layout to claim.
///
/// The ir-def-quality batch 1 (plan Phase 1): the crosscheck's 68
/// all-gap protocols hold 80% of the acceptance gap, and 16 of them
/// dissect their own templates with tree-nested fields (measured:
/// H225 36, SIP 31, IPFIX 28, TIPC 22, PGM 20, LISP_Control 14,
/// MPLS-OAM 14, BACnet 13, RTCP 12, RADIUS_ACCT 12, GTP-U 10, Syslog 10,
/// IRC 9, VXLAN 9, RADIUS_COA 8, HTTP 7) — each is a claim-by-
/// construction candidate (the def IS tshark's own dissection of the
/// template bytes). GTP-C rides the same rule with a slot override
/// (the GTPv2-C control-plane template dissects under `gtpv2`, not the
/// name-table's generic `gtp`). SixToFour stayed rejected until batch 2
/// (its payload IS the IPv6 packet — the `ipv6` slot claim); GRE_WCCPv2
/// stayed rejected until batch 4 (its layer is the monolithic `gre` with
/// the WCCP redirection as the `gre.wccp.*` subtree — the dotted-slot
/// subtree rule reaches it; see TEMPLATE_IR_TREE_CLAIMS).

const TEMPLATE_IR_TREE_CLAIMS: &[&str] = &[
    "S1AP", "NGAP", "H245", "T38", "RTMP",
    // ir-def-quality batch 1
    "H225", "SIP", "IPFIX", "PGM", "TIPC", "BACnet", "GTP-C", "GTP-U",
    "VXLAN", "Syslog", "IRC", "RTCP", "LISP_Control", "MPLS-OAM",
    "RADIUS_ACCT", "RADIUS_COA",
    // ir-def-quality batch 2: the IB family — tshark dissects the whole
    // frame as ONE `infiniband` layer (lrh/bth/deth/aeth fields nested)
    // while the name-table slots are dotted (`infiniband.aeth`), so the
    // full-slot extraction finds no layer. The dotted-slot subtree rule
    // below extracts the base layer's tree and keeps the named subtree.
    // IB MAD stays unclaimed (its template dissects no infiniband layer
    // — MAD needs BTH context; P1-missing, the Phase 2 findings class).
    "IB AETH", "IB AtomicETH", "IB BTH", "IB DETH", "IB ImmDt",
    "IB RDETH", "IB RETH",
    // RFC 3056: the 6to4 payload is an IPv6 packet — claimed via the
    // template's `ipv6` layer (see template_claim_slot); the walk's
    // IPv4 layer covers the enclosing ip.* fields.
    "SixToFour",
    // ir-def-quality batch 3: OSPF/PCEP — the kernel/xdp2 defs carry the
    // fixed header only (OSPF's instance_id/auth tail and hello body,
    // PCEP's object headers, gap 14/13); the claims adopt tshark's own
    // dissection of the protocol's template.
    "OSPF", "PCEP",
    // ir-def-quality batch 3: the 802.11 family. IEEE802_11_Data's
    // name-table def (`xdp2_parse_ieee802_11_data`) is a deliberate
    // payload leaf (`__u8 data[0]` — the MAC header belongs to the
    // DLT-105 root `IEEE802.11`), so the target layer (tshark `wlan` =
    // the MAC header) had NO P2 fields: the claim adopts the template's
    // `wlan` layer and `LINK_ROOTS` registers IEEE802_11_Data as a
    // DLT-105 root so the target scan roots AT it (the generic root
    // stays IEEE802.11 — first registration wins). The Beacon's layer
    // is the mgmt body (`wlan.mgt`, after the 24-byte MAC header — the
    // existing IEEE802.11 → Beacon route dispatches on frame_control
    // 0x0080 and the child starts at the parent's payload = the body).
    "IEEE802_11_Data", "IEEE802_11_Beacon",
    // FC_ELS: tshark dissects the whole ELS payload as ONE monolithic
    // `fcels` layer (the IB pattern); the flat claim extractor loses the
    // nested service-parameter subtrees — FLOGI's logi/cls fields (22
    // gaps in the batch-3 artifact). Tree claim keeps them.
    "FC_ELS_FLOGI",
    // ir-def-quality batch 4: tree claims for monolithic/nested layers.
    // LoRaWAN: tshark nests the frame header under `lorawan.fhdr.*`
    // (fctrl's bit-flags under fhdr.fctrl.*) — the flat extractor drops
    // the subtree. Rides exported_pdu (UpperPDU, _always route).
    "LoRaWAN",
    // SSP frame header: the lua/sas_ssp.lua dissector nests the whole
    // header under `ssp.frame_hdr.*` (hashed_dest_addr, the _r_a/_r_b
    // bit-flags, changing_data_ptr …) — the flat extractor keeps only the
    // bare slot fields. The SSP_IU siblings are already clean.
    "SSP_Frame_Hdr",
    // NC-SI: tshark decomposes the 2-byte IAN/IID and the 2-byte type
    // into sub-views (`ncsi.type.code_masked`, `ncsi.type.resp`, …) the
    // flat extractor drops; the fixed header carries them as bitfields.
    "NC-SI",
    // SOME/IP: the 16-byte header's message-id/service-id/method-id
    // views and the nested header fields — the flat def dropped them all
    // (agree 0). Rides UDP 30490 (decode-as hint in the scan).
    "SOME_IP",
    // XCP-on-UDP: tshark nests `xcp.header_eth.*` and `xcp.packet.*`
    // under the xcp layer (the UAT-mapped dissection) — flat drops both.
    "XCP",
    // BLE LL: the data header's bit-flags live under
    // `btle.data_header.*` (llid, nesn, sn, md, …) — flat drops the
    // subtree (the template's btle layer is malformed-flagged but the
    // fields dissect).
    "BLE_LL",
    // MRP: tshark's layer is `pn_mrp` (Profinet MRP) — the slot override
    // addresses it; the nested option/block subtrees flat-drop.
    "MRP",
    // DNS family: the scapy def is a TCP-framed shape (a 16-bit length
    // prefix shifts every field and models the record sections as 16-bit
    // ints) — the tree claims adopt tshark's own dissection (the question
    // subtree with the label-encoded name at its actual extent, then
    // qtype/qclass). The computed views (name.len/count.labels) are the
    // framing carve-out's business, not def fields.
    "DNS", "LLMNR", "mDNS",
    // DHCP: the chaddr/sname/file fixed fields and the option TLV tail —
    // the tree claim adopts the template's dissection (option.type/
    // length/value at their actual per-template offsets, the hw.mac_addr
    // view over chaddr).
    "DHCP", "DHCPv6",
    // GRE WCCPv2 (batch 1 rejected "no target layer" — the dotted-slot
    // subtree rule now reaches it): the WCCP redirection header is the
    // `gre.wccp.*` subtree of the monolithic gre layer (batch 1 couldn't
    // address a nested subtree; the base-layer + named-subtree
    // extraction can).
    "GRE_WCCPv2",
    // HTTP (batch 4, retired with cause): no extractor models it
    // (scapy/etherparse/tshark come up empty), so the scan's walk
    // carries the 0-field name-mapping anchor and the 7 text-header
    // views (method/uri/version/host/user-agent/request.line ×2) gap.
    // A tree claim DOES join the scan 100% (measured: 5 agree + 2
    // re-views), but it FAILS validate's split rule — the request
    // line's variable-length fields tile with _pad fills that overlap
    // (http.request.method[0:24] vs _pad0), 6 uncovered mismatches
    // against the claim's own roundtrip. The claim cannot ship
    // (crosscheck AND validate must both hold); same class as the
    // batch-1 SIP/IRC claims, which FAIL the same split rule today
    // (0/20 and 0/8) — the text-header family can't be claimed until
    // the pad tiling models variable lines.
    // "HTTP",
    // Long-tail claims (batch 4): CoAP (the token + the option TLV
    // views at their per-template offsets), GTP_Prime (the CDR header
    // under the decode-as hint), PPI (the 802.11 per-packet header),
    // IPv6_MobileIP (the mobility header; slot override below — tshark's
    // layer is `mipv6`, the name-table slot `mip6` names the field
    // prefix).
    "CoAP", "GTP_Prime", "PPI", "IPv6_MobileIP",
    // ERSPAN (batch 4, retired with cause): the claim extracts the
    // type-II header fine (3 fields after the same-offset bitfield
    // dedup) but joins 0/8 — the walk's GRE def consumes 16 bytes for
    // the template's 8-byte GRE header (checksum-only variant), so
    // the ERSPAN layer starts 8 bytes late and every field misses.
    // The flag-conditional GRE header (checksum/key/seq present per
    // the flags word) needs def-model support, not a claim — same for
    // ERSPAN_V3. Both rows stand at 0% until that lands.
    // "ERSPAN",
    // ir-def-quality batch 3: the NBSS hop. NBSS is claim-only (no
    // xdp2/kernel/scapy def — the 4-byte session header has no in-repo
    // struct); the claim extracts the nbss layer from the smb.pcap
    // alias. SMB is re-claimed (batch-2 retirement, cause above — the
    // NBSS routes now start the SMB layer at the session payload).
    "NBSS", "SMB",
    // SMB2 rides the same NBSS carrier (route moved off direct TCP 445
    // — the header fields read 4 bytes early, SMB's batch-2 retirement
    // cause). The template is a 3.1.1 Negotiate REQUEST: tshark's
    // request-shaped header (channel_sequence + reserved where the
    // kernel's generic smb2_hdr carries Status; header_reserved + tid
    // where it carries the 64-bit Id union) plus the negotiate body
    // (buffer_code .. client_guid .. negotiate_context.offset/count ..
    // dialect — 102 bytes total). tshark also synthesizes
    // `smb2.preauth_hash` at a virtual offset PAST the frame with the
    // message length as its size (the preauth-integrity hash display
    // for the 3.1.1 exchange) — the frame-bounds repair
    // (`drop_out_of_frame`) keeps that out of the def; without it the
    // claim extent would reach 224 bytes and break the module
    // round-trip. In the generic walk SMB shadows SMB2 on the shared
    // NBSS type-0 route (first-match — the GRE_Cisco/GRE class); the
    // roundtrip scan names its template's protocol, whose decode-as
    // preference dispatches SMB2 through the carrier.
    "SMB2",
    // NetFlow v5: the monolithic-layer class (same as FC_ELS_FLOGI's
    // `fcels`) — tshark dissects the whole v5 datagram (24-byte header
    // + the 48-byte flow records) as ONE `cflow` layer, so the flat
    // extractor's def is the header only and every record field lands
    // beyond-header (21 of 30). The claim adopts header + record[0]
    // (72 bytes): timestamp/timedelta surface as 8-byte fields with
    // unix_secs/unix_nsecs-style re-views nested under them, the
    // contained-view drop keeps the primaries, and the two 2-byte
    // views at offset 22 (samplingmode/samplerate) dedup to one.
    // The slot is shared with NetFlow v9 (both dissect as `cflow`),
    // but the claim reads THIS protocol's own template.
    "NetFlow v5",
    // FDDI: the walk's def was the xdp2 tree's 9-byte
    // fc/daddr/saddr/hdr shape (daddr ONE byte — tshark's dst is 6),
    // so dst/addr never joined. The claim adopts tshark's view of the
    // exported_pdu template: fc + dst (the capture is truncated — no
    // src, tshark marks it malformed; the claim models the 7 dissected
    // bytes and the hidden `fddi.addr`/`fddi.dst` duplicate views
    // dedup away).
    "FDDI",
    // NTP: tshark's v4 dissection surfaces the four 8-byte timestamps
    // as single fields (reftime/org/rec/xmt) while every in-repo def
    // splits them into _sec/_frac pairs — no P1 view ever joins the
    // splits (the covered-split test needs an AGREED field to overlap).
    // The claim adopts tshark's monolithic views; flags keeps the
    // byte view (li/vn/mode sub-views join as duplicate views).
    "NTP",
    // HTTP stayed rejected — see the retired-claims note above.
];

/// Template-IR claims that need the BITS tree parse
/// (`extract_protocol_from_pdml_tree_bits` + `to_protocol_def_bits`):
/// bitfield-heavy dissectors whose every field is sub-byte or
/// byte-crossing. The flat/`to_protocol_def_with` conversion multiplies
/// byte sizes, so all sub-byte fields of a window collapse onto one
/// offset and the (offset, size) dedup drops all but one — a 3-field
/// NAL header becomes a 1-byte def. The bits parse reads each field's
/// showname bit-position diagram (".... .... 0... .... = Transport
/// Error Indicator"), which carries the exact bit offset and size, and
/// collects leaves only (the h264/mp2t named wrappers overlap their
/// children). All three ride the RTP payload_type dispatch —
/// RTP_H264/RTP_H265 need the `rtp.pt==96,h264/h265` decode-as (PT 96
/// is dynamic), RTP_MPEG dissects natively at PT 33 (mp2t, static);
/// their defs are the NAL/TS header bitfields, aligned by the
/// xdp2_headers RTP def (12 bytes — scapy's carries a 14th/15th `sync`
/// byte that would start the child 2 bytes into the payload).
pub(crate) const TEMPLATE_IR_BITS_CLAIMS: &[&str] = &[
    "RTP_H264",
    "RTP_H265",
    "RTP_MPEG",
    // X.25: the PLP header is bitfields all the way down — gfi/a/d/
    // mod/lcn are sub-byte views of the first 16-bit word (the flat
    // conversion would collapse them onto one offset) and the walk's
    // def stopped at 3 of the 5 dissected bytes (type + the two 4-bit
    // address-length nibbles + the X.263 id beyond it). The bits parse
    // reads the showname diagrams and places a/d/mod/lcn exactly.
    "X25",
];

/// Find the protocol's own template capture — the round-trip plan's
/// `load_pcap_template` directory resolution minus the parse (tshark
/// reads the file itself).
fn template_pcap_path(proto: &str) -> Option<std::path::PathBuf> {
    let filenames: Vec<String> =
        crate::generator::template_filename_candidates(proto)
            .into_iter()
            .map(|base| format!("{}.pcap", base))
            .collect();
    let mut dirs: Vec<std::path::PathBuf> = Vec::new();
    if let Ok(d) = std::env::var("PROTO_AUDIT_PCAP_TEMPLATES") {
        dirs.push(std::path::PathBuf::from(d));
    } else {
        dirs.push(std::path::PathBuf::from("pcap_templates"));
        dirs.push(std::path::PathBuf::from(
            "samples/proto_audit/pcap_templates",
        ));
        if let Ok(manifest) = std::env::var("CARGO_MANIFEST_DIR") {
            dirs.push(std::path::PathBuf::from(&manifest).join("pcap_templates"));
        }
    }
    for dir in &dirs {
        for fname in &filenames {
            let p = dir.join(fname);
            if p.exists() {
                return Some(p);
            }
        }
    }
    None
}

/// Resolve the canonical spelling of a template-IR claim for a protocol
/// name in any dialect (the walk's route spellings differ from the
/// canonical names — "IB_BTH" vs "IB BTH"): the claim lists are
/// curated in canonical form, so look the caller's spelling up through
/// the route key.
fn template_claim_canonical(proto: &str) -> Option<&'static str> {
    let rk = crate::generator::route_key(proto);
    TEMPLATE_IR_CLAIMS
        .iter()
        .chain(TEMPLATE_IR_TREE_CLAIMS.iter())
        .chain(TEMPLATE_IR_BITS_CLAIMS.iter())
        .find(|p| crate::generator::route_key(p) == rk)
        .copied()
}

/// Dissect the protocol's own template capture with tshark and harvest
/// its layout — the same extraction the `audit --pcap` path performs.
///
/// A DOTTED slot addresses a nested subtree of a monolithic layer (the
/// IB family: one `infiniband` layer holds the whole frame's fields,
/// the name-table slots are `infiniband.<sub>`): when the full slot
/// extracts nothing (no layer carries that name), the base layer's
/// tree is filtered down to the subtree the full slot names and
/// rebased to the subtree's own start (see [`subtree_pdml`]).
fn try_template_ir(
    proto: &str,
    slot: &str,
    paths: &SourcePaths,
) -> Option<ir::ProtocolDef> {
    let path = template_pcap_path(proto)?;
    let hints = extractors::tshark::decode_as_hints(proto);
    let xml =
        extractors::tshark::run_tshark_with_hints(&path, &paths.tshark_bin, 10, &hints)
            .ok()?;
    let pdml = if TEMPLATE_IR_BITS_CLAIMS.contains(&proto) {
        let packets = extractors::tshark::parse_pdml_tree(&xml).ok()?;
        extractors::tshark::extract_protocol_from_pdml_tree_bits(&packets, slot)?
    } else if TEMPLATE_IR_TREE_CLAIMS.contains(&proto) {
        let packets = extractors::tshark::parse_pdml_tree(&xml).ok()?;
        let direct = extractors::tshark::extract_protocol_from_pdml_tree(&packets, slot);
        match (slot.split_once('.'), direct) {
            // dotted slot, no layer of that name: the base layer's
            // subtree (IB: `infiniband.aeth` → the `infiniband` tree's
            // aeth fields, rebased to the AETH header's own bytes)
            (Some((base, _)), None) => {
                // Tree-based subtree extraction first: the wrapper need
                // not have survived the base extract's wrapper-drop rule
                // (gre.wccp.redirect_header spans its leaf children, so
                // the flattened base def no longer carries it — the
                // tree node does). The flattened lookup stays as
                // fallback for IB-family wrappers that never overlap.
                let sub = extractors::tshark::extract_subtree_from_pdml_tree(
                    &packets, base, slot,
                )
                .or_else(|| {
                    extractors::tshark::extract_protocol_from_pdml_tree(&packets, base)
                        .and_then(|b| subtree_pdml(&b, slot))
                })?;
                sub
            }
            (_, pdml) => pdml?,
        }
    } else {
        let packets = extractors::tshark::parse_pdml(&xml).ok()?;
        extractors::tshark::extract_protocol_from_pdml(&packets, slot)?
    };
    let mut def = if TEMPLATE_IR_BITS_CLAIMS.contains(&proto) {
        extractors::tshark::to_protocol_def_bits(&pdml)
    } else {
        let mut d = extractors::tshark::to_protocol_def(&pdml);
        // A tree claim dissects a real tree whose wrappers may leave
        // the layer's tail bytes unextracted (H225's trailing PER pad
        // byte, SIP's header text, IRC's request tail): to_protocol_def
        // then declares the LAYER's size while the fields stop short,
        // and the build gate — which compares the scapy class's
        // bytes() against the serializer's packing of the same fields —
        // reports a length mismatch on the unextracted tail. Declare
        // the fields' byte-aligned extent instead; the walk preserves
        // the tail bytes. Flat claims are authored so the extent equals
        // the layer size (this is a no-op for them), and the 5.17
        // wrapper-drop rule keeps the extent honest.
        let extent = d
            .fields
            .iter()
            .map(|f| f.offset_bits + f.size_bits)
            .max()
            .unwrap_or(0);
        if extent > 0 && extent < d.min_header_bits {
            d.min_header_bits = (extent + 7) & !7;
        }
        d
    };
    // Carrier-layer min-header corrections (curated): the def conversion
    // takes min_header from the PDML layer's size, which for a session/
    // transport carrier spans the WHOLE PDU — tshark's nbss layer covers
    // the 4-byte session header AND the SMB message it carries (51 bytes
    // in the template). The walk's continuation and child routes key on
    // min_header (parse_layer → header_length → min_len), so the carrier
    // would swallow its own payload and the SMB child would start past
    // the record. The fields describe exactly the 4-byte header
    // (nbss.type + nbss.length) — pin the extent to them.
    if proto == "NBSS" {
        let described = def
            .fields
            .iter()
            .map(|f| f.offset_bits + f.size_bits)
            .max()
            .unwrap_or(0);
        if described > 0 {
            def.min_header_bits = described;
        }
    }
    def.name = proto.to_string();
    def.generation_source = Some("tshark-template-claim".to_string());
    Some(def)
}

/// Filter a monolithic layer's PDML down to one nested subtree and let
/// `to_protocol_def` rebase — the dotted slot (`infiniband.aeth`)
/// claims exactly the header it names, not the whole frame tshark
/// dissected it inside.
///
/// The subtree's boundary comes from the base field named exactly the
/// slot (`infiniband.atomiceth` spans RETH plus its own fields — 28
/// bytes, wider than the `infiniband.atomiceth.*` leaves' extent); when
/// there is no such wrapper the slot-prefixed fields' extent is used.
/// Any base-layer field inside that range is kept — tshark occasionally
/// names a header byte without the prefix (BTH's reserved byte is plain
/// `infiniband.reserved`), and dropping it would leave a hole in the
/// def's tiling. Field positions stay ABSOLUTE here:
/// `to_protocol_def` makes them relative to `pdml.pos`, which is the
/// subtree's start (rebase twice and every field collapses to offset
/// 0).
fn subtree_pdml(
    pdml: &extractors::tshark::PdmlProtocol,
    slot: &str,
) -> Option<extractors::tshark::PdmlProtocol> {
    // Wrapper-derived extent first: the tshark tree nests RETH inside
    // AtomicETH, so the wrapper's own span is the true subtree boundary.
    // The wrapper itself is EXCLUDED from the fields: it is tshark's
    // display grouping (the whole header as one field), and keeping it
    // double-writes the header — the scapy builder concatenates fields,
    // so an IB BTH def with the 12-byte wrapper plus its 7 children
    // builds 24 bytes against the record's 12 (the P1 wrapper field
    // still joins — as a covered split overlapping the agreed leaves).
    let wrapper = pdml
        .fields
        .iter()
        .find(|f| f.size > 0 && f.name == slot)?;
    let (min_pos, end) = (wrapper.pos, wrapper.pos + wrapper.size);
    let fields: Vec<extractors::tshark::PdmlField> = pdml
        .fields
        .iter()
        .filter(|f| {
            f.size > 0
                && f.name != slot
                && f.pos >= min_pos
                && f.pos + f.size <= end
        })
        .cloned()
        .collect();
    if fields.is_empty() {
        return None;
    }
    Some(extractors::tshark::PdmlProtocol {
        name: slot.to_string(),
        show_name: pdml.show_name.clone(),
        pos: min_pos,
        size: end.saturating_sub(min_pos),
        fields,
    })
}

/// Per-claim slot overrides for the template path: the PDML layer name to
/// dissect when it differs from the name-table tshark slot. EAP_AKA/
/// EAP_SIM: Wireshark has no eap-aka/eap-sim dissector — the body dissects
/// under the shared "eap" layer (eap.aka.*/eap.sim.* nested fields). The
/// name-table slots stay eap-aka/eap-sim so the `--pcap` single-capture
/// path (which runs before the template path and claims by slot) can never
/// adopt a generic EAP frame from an unrelated capture as EAP-AKA's def.
fn template_claim_slot<'a>(proto: &str, slot: &'a str) -> &'a str {
    match proto {
        "EAP_AKA" | "EAP_SIM" => "eap",
        // GTP-C is GTPv2-C on the wire: the control-plane template
        // dissects under `gtpv2`, while the name-table slot `gtp` names
        // the GTPv1 dissector (which would claim GTP-U's shape — and a
        // v1-only echo would never adopt a v2 PDU).
        "GTP-C" => "gtpv2",
        // RFC 3056 6to4: the payload IS an IPv6 packet — tshark dissects
        // the template as ip + ipv6 with no `6to4` layer (batch 1 rejected
        // the claim for exactly that reason). The IPv6 header is the
        // walk's SixToFour layer; the enclosing ip.* fields join the
        // walk's IPv4 layer (sibling coverage).
        "SixToFour" => "ipv6",
        // IEEE 802.11 management body: tshark dissects it as the DOTTED
        // `wlan.mgt` layer (the name-table slot `wlan_mgt` is the
        // registry dissector name, and the PDML layer lookup is
        // exact-match — see pdml_name_alias, which already maps the scan
        // side). The claim extracts the real layer directly.
        "IEEE802_11_Beacon" => "wlan.mgt",
        // FC ELS: tshark dissects the whole ELS payload as ONE `fcels`
        // layer (the name-table slot `fc.els` names the registry field
        // prefix, no layer carries it). The claim extracts the real
        // layer directly — the flat extractor loses the nested
        // service-parameter subtrees (FLOGI's logi/cls).
        "FC_ELS_FLOGI" => "fcels",
        // MRP: tshark's layer is `pn_mrp` (Profinet MRP) — the
        // name-table slot `mrp` names the protocol family, no layer
        // carries it. The claim extracts the real layer directly.
        "MRP" => "pn_mrp",
        // GRE WCCPv2 (batch-1 rejection, retired in batch 4): no
        // `wccp` layer exists — the WCCP redirection header is the
        // `gre.wccp.redirect_header` SUBTREE of the monolithic gre
        // layer (dotted slot, base + named-subtree extraction).
        "GRE_WCCPv2" => "gre.wccp.redirect_header",
        // IPv6 Mobile IP: tshark's layer is `mipv6`; the name-table
        // slot `mip6` names the FIELD prefix (mip6.proto …), not a
        // layer. The claim extracts the real layer directly.
        "IPv6_MobileIP" => "mipv6",
        _ => slot,
    }
}

/// Worker count for the heavy battery pools (gold-scan, roundtrip):
/// `PROTO_AUDIT_WORKERS` when set (a memory-bounded machine can cap the
/// pool — each worker runs tshark children and holds PDML trees and rich
/// IR candidates), else `available_parallelism` capped at `cap`. Same
/// pattern as the CROSSGEN_WORKERS knob.
pub(crate) fn pool_workers(cap: usize) -> usize {
    std::env::var("PROTO_AUDIT_WORKERS")
        .ok()
        .and_then(|w| w.parse::<usize>().ok())
        .filter(|w| *w >= 1)
        .unwrap_or_else(|| {
            std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(4)
                .min(cap)
        })
}

/// The corpus PDML store parsed once per process: dissector name →
/// ProtocolDef (first dissected occurrence, same rule as
/// extract_all_protocols_from_pdml). Empty when the env var is unset
/// (cargo-test environments) or the directory is missing.
fn corpus_ir_cache(
) -> &'static std::collections::HashMap<String, ir::ProtocolDef> {
    static CACHE: std::sync::OnceLock<
        std::collections::HashMap<String, ir::ProtocolDef>,
    > = std::sync::OnceLock::new();
    CACHE.get_or_init(|| {
        let Some(dir) = std::env::var("PROTO_AUDIT_PCAP_CORPUS")
            .ok()
            .filter(|d| !d.is_empty())
            .map(std::path::PathBuf::from)
            .filter(|p| p.is_dir())
        else {
            return std::collections::HashMap::new();
        };
        let mut cache = std::collections::HashMap::new();
        let mut files: Vec<std::path::PathBuf> = std::fs::read_dir(&dir)
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.extension().and_then(|e| e.to_str()) == Some("xml")
            })
            .collect();
        files.sort(); // deterministic first-occurrence wins
        for path in files {
            let Ok(xml) = std::fs::read_to_string(&path) else {
                continue;
            };
            let Ok(packets) = extractors::tshark::parse_pdml(&xml) else {
                continue;
            };
            for (name, def) in
                extractors::tshark::extract_all_protocols_from_pdml(&packets)
            {
                cache.entry(name).or_insert(def);
            }
        }
        cache
    })
}

/// Phase 5 corpus claim lookup: a curated (canonical → dissector) claim
/// whose corpus def exists, with the curated variable-length flag applied.
fn try_corpus_ir(proto: &str) -> Option<ir::ProtocolDef> {
    let dissector = CORPUS_IR_CLAIMS
        .iter()
        .find(|(p, _)| *p == proto)
        .map(|(_, d)| *d)?;
    let mut def = corpus_ir_cache().get(dissector)?.clone();
    def.generation_source = Some("tshark-corpus".to_string());
    if let Some(names) = name_mapping::find_by_canonical(proto) {
        if names.variable_length {
            def = def.with_variable_length();
        }
    }
    Some(def)
}

/// Try to extract a protocol from a single source. Returns None on failure
/// (missing path, protocol not found) rather than hard error.
pub(crate) fn try_extract(
    source: &str,
    proto: &str,
    paths: &SourcePaths,
) -> Option<ir::ProtocolDef> {
    match source {
        "xdp2" => {
            let dir = paths.proto_defs_dir.as_ref()?;
            let all_defs = extractors::xdp2::scan_proto_defs_dir(dir).ok()?;
            // Prefer exact var_name match from the name-mapping table when the
            // protocol carries an `.xdp2(...)` slot — canonical names and
            // display strings often diverge (e.g. "ITCH v5 AddOrder" ↔
            // "xdp2_parse_itch_v5_add_order"), so fuzzy substring matches miss.
            let curated_var = name_mapping::find_by_canonical(proto)
                .and_then(|n| n.xdp2);
            let matching = all_defs
                .iter()
                .find(|d| {
                    if let Some(v) = curated_var {
                        return d.var_name == v;
                    }
                    d.display_name.to_lowercase() == proto.to_lowercase()
                        || d.var_name.to_lowercase().contains(&proto.to_lowercase())
                })?;
            Some(extractors::xdp2::to_protocol_def(matching))
        }
        "kernel" => {
            let names = name_mapping::find_by_canonical(proto);
            // Try struct-based extraction from kernel headers
            let struct_result = (|| -> Option<ir::ProtocolDef> {
                let src = paths.kernel_src.as_ref()?;
                let names = names.as_ref()?;
                let struct_name = names.kernel_struct?;
                let header = names.kernel_header?;
                let header_path = src.join(format!("include/uapi/{}", header));
                let header_path = if header_path.exists() {
                    header_path
                } else {
                    let p = src.join(format!("include/{}", header));
                    if p.exists() { p } else { src.join(header) }
                };
                let content = std::fs::read_to_string(&header_path).ok()?;
                let mut def = extractors::kernel::extract_protocol(&content, struct_name, header)
                    .ok()
                    .flatten()?;
                def.name = names.canonical.to_string();
                def.is_variable_length = names.variable_length;
                Some(def)
            })();
            // Fall back to embedded_proto for kernel-defined protocols without C structs
            // (e.g. SK_MEMINFO which is an array indexed by enum constants)
            struct_result.or_else(|| crate::generator::pcap::embedded_proto(proto))
        }
        "scapy" => {
            let helper = paths
                .scapy_helper
                .clone()
                .unwrap_or_else(|| PathBuf::from("helpers/scapy_dump.py"));
            let names = name_mapping::find_by_canonical(proto);
            let scapy_name = names.as_ref().and_then(|n| n.scapy)?;
            let sp =
                extractors::scapy::run_scapy_helper(&helper, scapy_name, &paths.python).ok()?;
            let mut def = extractors::scapy::to_protocol_def(&sp);
            // Use canonical name, not Scapy class name (e.g., "IPv4" not "IP")
            def.name = proto.to_string();
            Some(def)
        }
        "tshark" => {
            let names = name_mapping::find_by_canonical(proto);
            // OMI Lua path: when the protocol has an OMI Lua dissector + sample
            // PCAP, load the Lua dissector at tshark startup so the trading
            // payload is decoded instead of showing up as opaque `data`.
            if let (Some(lua_rel), Some(pcap_rel), Some(lua_dir), Some(pcaps_dir)) = (
                names.as_ref().and_then(|n| n.omi_lua),
                names.as_ref().and_then(|n| n.omi_pcap),
                paths.omi_lua_dir.as_ref(),
                paths.omi_pcaps_dir.as_ref(),
            ) {
                let outer_proto = names.as_ref().and_then(|n| n.tshark).unwrap_or("data");
                let lua_path = lua_dir.join(lua_rel);
                let pcap_path = pcaps_dir.join(pcap_rel);
                let xml = extractors::tshark::run_tshark_with_lua(
                    &pcap_path, &paths.tshark_bin, 1, &lua_path,
                ).ok()?;
                // If the entry names a per-message PDML field, descend into
                // it so extraction yields only the wire layout of that specific
                // message type (not the whole-packet superset).
                let pdml = if let Some(msg_field) =
                    names.as_ref().and_then(|n| n.omi_tshark_field)
                {
                    extractors::tshark::extract_field_as_proto(&xml, outer_proto, msg_field)?
                } else {
                    let packets = extractors::tshark::parse_pdml(&xml).ok()?;
                    extractors::tshark::extract_protocol_from_pdml(&packets, outer_proto)?
                };
                let mut def = extractors::tshark::to_protocol_def(&pdml);
                def.name = proto.to_string();
                return Some(def);
            }
            // Phase 5 template path: dissect the protocol's own
            // round-trip template capture (allowlisted —
            // TEMPLATE_IR_CLAIMS / TEMPLATE_IR_TREE_CLAIMS /
            // TEMPLATE_IR_BITS_CLAIMS; each claim's dissection was
            // reviewed). Runs BEFORE the single-capture path: a claim
            // is a curated decision that this protocol's def comes
            // from its own template — the generic combo-capture path
            // must not eat it when the layer happens to appear in the
            // shared capture too (VXLAN is in combo.pcap, so the
            // ir-def-quality batch would otherwise never fire).
            // The claim lists are curated in canonical form, but the
            // walk may ask under a route spelling ("IB_BTH" vs the
            // canonical "IB BTH") — resolve through the route key so a
            // dialect spelling still claims (the def_candidates
            // dialect-retry only fires when every candidate is empty,
            // and the xdp2 def is not).
            if let Some(canon) = template_claim_canonical(proto) {
                let slot = name_mapping::find_by_canonical(canon)
                    .and_then(|n| n.tshark);
                if let Some(slot) = slot {
                    if let Some(def) =
                        try_template_ir(canon, template_claim_slot(canon, slot), paths)
                    {
                        return Some(def);
                    }
                }
            }
            // single-capture path (audit --pcap): only when a pcap is
            // given does the live dissection run — every failure inside
            // falls through to the corpus claim below instead of
            // returning None early.
            if let Some(def) = paths.pcap.as_ref().and_then(|pcap_path| {
                let dissector = names.as_ref().and_then(|n| n.tshark)?;
                let xml =
                    extractors::tshark::run_tshark(pcap_path, &paths.tshark_bin, 10).ok()?;
                let packets = extractors::tshark::parse_pdml(&xml).ok()?;
                let pdml = extractors::tshark::extract_protocol_from_pdml(
                    &packets,
                    dissector,
                )?;
                let mut def = extractors::tshark::to_protocol_def(&pdml);
                // Use canonical name, not tshark dissector name
                def.name = proto.to_string();
                Some(def)
            }) {
                return Some(def);
            }
            // Phase 5 corpus fallback (scapy-generation-plan.md §4): curated
            // protocols whose extractors all came up empty adopt the layout
            // of a real dissected sample capture from the corpus PDML store.
            // Claimed one-by-one in CORPUS_IR_CLAIMS — see its doc comment.
            if let Some(mut def) = try_corpus_ir(proto) {
                def.name = proto.to_string();
                return Some(def);
            }
            None
        }
        "etherparse" => {
            let src = paths.etherparse_src.as_ref()?;
            let names = name_mapping::find_by_canonical(proto)?;
            let struct_name = names.etherparse_struct?;
            let source_file = names.etherparse_file?;
            let file_path = src.join(source_file);
            let content = std::fs::read_to_string(&file_path).ok()?;
            let mut def = extractors::etherparse::extract_protocol(
                &content, struct_name, source_file,
            )
            .ok()
            .flatten()?;
            def.name = names.canonical.to_string();
            def.is_variable_length = names.variable_length;
            Some(def)
        }
        "libpcap" => {
            let names = name_mapping::find_by_canonical(proto)?;
            let libpcap_name = names.libpcap_name?;
            let libpcap_file = names.libpcap_file?;
            let mappings = type_mapping::load_libpcap_mappings(None).ok()?;
            let mut def = extractors::libpcap::extract_protocol(
                paths.libpcap_src.as_deref(),
                proto,
                libpcap_name,
                libpcap_file,
                &mappings,
            )
            .ok()
            .flatten()?;
            def.name = names.canonical.to_string();
            def.is_variable_length = names.variable_length;
            Some(def)
        }
        "kaitai" => {
            let kaitai_dir = paths.kaitai_dir.as_ref()?;
            // Prefer curated kaitai_file from name mapping for direct path lookup
            let names = name_mapping::find_by_canonical(proto);
            let ksy_path = if let Some(ksy_file) = names.as_ref().and_then(|n| n.kaitai_file) {
                let path = kaitai_dir.join("network").join(ksy_file);
                if path.exists() { Some(path) } else { None }
            } else {
                // Fall back to scanning and display name match
                let ksy_files = extractors::kaitai::scan_kaitai_dir(kaitai_dir).ok()?;
                let proto_lower = proto.to_lowercase();
                ksy_files.into_iter().find(|(name, _)| {
                    name.to_lowercase() == proto_lower
                }).map(|(_, p)| p)
            }?;
            let result = extractors::kaitai::extract_from_ksy(&ksy_path);
            let mut def = result.ok().flatten()?;
            def.name = proto.to_string();
            Some(def)
        }
        "omi" => {
            let names = name_mapping::find_by_canonical(proto)?;
            let omi_struct = names.omi_struct?;
            let omi_file = names.omi_file?;
            let mappings = type_mapping::load_omi_mappings(None).ok()?;
            let mut def = extractors::omi::extract_protocol(
                paths.omi_cstructs_dir.as_deref(),
                proto,
                omi_struct,
                omi_file,
                &mappings,
            )
            .ok()
            .flatten()?;
            def.name = names.canonical.to_string();
            def.is_variable_length = names.variable_length;
            Some(def)
        }
        "suricata" => {
            let suricata_dir = paths.suricata_dir.as_ref()?;
            // Prefer curated suricata_module from name mapping for targeted extraction
            let names = name_mapping::find_by_canonical(proto);
            let curated_module = names.as_ref().and_then(|n| n.suricata_module);
            let modules = extractors::suricata::scan_suricata_dir(suricata_dir).ok()?;
            let search_modules: Vec<_> = if let Some(cm) = curated_module {
                modules.iter().filter(|(m, _)| m == cm).collect()
            } else {
                modules.iter().collect()
            };
            for (module_name, parser_path) in &search_modules {
                if let Ok(protos) = extractors::suricata::extract_from_file(parser_path, module_name) {
                    for (name, mut def) in protos {
                        if name == proto {
                            def.name = proto.to_string();
                            return Some(def);
                        }
                    }
                }
            }
            None
        }
        "dpdk" => {
            let src = paths.dpdk_src.as_ref()?;
            let names = name_mapping::find_by_canonical(proto)?;
            let struct_name = names.dpdk_struct?;
            let header = names.dpdk_header?;
            let header_path = src.join("lib").join("net").join(header);
            let content = std::fs::read_to_string(&header_path).ok()?;
            let mut def = extractors::dpdk::extract_protocol(&content, struct_name, header)
                .ok()
                .flatten()?;
            def.name = names.canonical.to_string();
            def.is_variable_length = names.variable_length;
            Some(def)
        }
        "ndpi" => {
            let src = paths.ndpi_src.as_ref()?;
            let names = name_mapping::find_by_canonical(proto)?;
            let struct_name = names.ndpi_struct?;
            let header = names.ndpi_header?;
            let header_path = src.join(header);
            let content = std::fs::read_to_string(&header_path).ok()?;
            let mut def = extractors::ndpi::extract_protocol(&content, struct_name, header)
                .ok()
                .flatten()?;
            def.name = names.canonical.to_string();
            def.is_variable_length = names.variable_length;
            Some(def)
        }
        "pppd" => {
            let src = paths.pppd_src.as_ref()?;
            let names = name_mapping::find_by_canonical(proto)?;
            let pppd_proto = names.pppd_proto?;
            let mut def = extractors::pppd::extract_protocol(src, pppd_proto)
                .ok()
                .flatten()?;
            def.name = names.canonical.to_string();
            def.is_variable_length = names.variable_length;
            Some(def)
        }
        "rdma" => {
            let src = paths.rdma_src.as_ref()?;
            let names = name_mapping::find_by_canonical(proto)?;
            let struct_name = names.rdma_struct?;
            let header = names.rdma_header?;
            let header_path = src.join(header);
            let content = std::fs::read_to_string(&header_path).ok()?;
            let mut def = extractors::rdma::extract_protocol(&content, struct_name, header)
                .ok()
                .flatten()?;
            def.name = names.canonical.to_string();
            def.is_variable_length = names.variable_length;
            Some(def)
        }
        "xtcp2" => {
            let src = paths.xtcp2_src.as_ref()?;
            let names = name_mapping::find_by_canonical(proto)?;
            let struct_name = names.xtcp2_struct?;
            let mappings = type_mapping::load_xtcp2_mappings(None).ok()?;
            let mut def = extractors::xtcp2::extract_protocol(src, proto, struct_name, &mappings)
                .ok()
                .flatten()?;
            def.name = names.canonical.to_string();
            def.is_variable_length = names.variable_length;
            Some(def)
        }
        "xdp2_headers" => {
            let src = paths.xdp2_headers_dir.as_ref()?;
            let names = name_mapping::find_by_canonical(proto)?;
            let struct_name = names.xdp2_hdr_struct?;
            let header = names.xdp2_hdr_file?;
            let header_path = src.join(header);
            let content = std::fs::read_to_string(&header_path).ok()?;
            let mut def = extractors::xdp2_headers::extract_protocol(&content, struct_name, header)
                .ok()
                .flatten()?;
            def.name = names.canonical.to_string();
            def.is_variable_length = names.variable_length;
            Some(def)
        }
        "ue_spec" => {
            let names = name_mapping::find_by_canonical(proto)?;
            let ue_spec_id = names.ue_spec_id?;
            let mut def = extractors::ue_spec::extract_protocol(ue_spec_id)?;
            def.name = names.canonical.to_string();
            def.is_variable_length = names.variable_length;
            Some(def)
        }
        _ => None,
    }
}

/// Try to extract a Tier 2 (discovered) protocol from a source.
///
/// For discovered protocols, we use tshark_filter/scapy_class/kernel_struct
/// directly from the discovery record instead of going through name_mapping.
pub(super) fn try_extract_discovered(
    source: &str,
    dp: &DiscoveredProtocol,
    paths: &SourcePaths,
) -> Option<ir::ProtocolDef> {
    match source {
        "tshark" => {
            let pcap_path = paths.pcap.as_ref()?;
            let dissector = dp.tshark_filter.as_deref()?;
            let xml = extractors::tshark::run_tshark(pcap_path, &paths.tshark_bin, 10).ok()?;
            let packets = extractors::tshark::parse_pdml(&xml).ok()?;
            let pdml = extractors::tshark::extract_protocol_from_pdml(&packets, dissector)?;
            let mut def = extractors::tshark::to_protocol_def(&pdml);
            def.name = dp.canonical.clone();
            Some(def)
        }
        "scapy" => {
            let helper = paths
                .scapy_helper
                .clone()
                .unwrap_or_else(|| PathBuf::from("helpers/scapy_dump.py"));
            let scapy_name = dp.scapy_class.as_deref()?;
            let sp =
                extractors::scapy::run_scapy_helper(&helper, scapy_name, &paths.python).ok()?;
            let mut def = extractors::scapy::to_protocol_def(&sp);
            def.name = dp.canonical.clone();
            Some(def)
        }
        "kernel" => {
            let src = paths.kernel_src.as_ref()?;
            let struct_name = dp.kernel_struct.as_deref()?;
            let header = dp.kernel_header.as_deref()?;
            let header_path = src.join(format!("include/uapi/{}", header));
            let header_path = if header_path.exists() {
                header_path
            } else {
                let p = src.join(format!("include/{}", header));
                if p.exists() { p } else { src.join(header) }
            };
            let content = std::fs::read_to_string(&header_path).ok()?;
            let mut def = extractors::kernel::extract_protocol(&content, struct_name, header)
                .ok()
                .flatten()?;
            def.name = dp.canonical.clone();
            Some(def)
        }
        "libpcap" => {
            let libpcap_name = dp.libpcap_name.as_deref()?;
            let libpcap_file = dp.libpcap_file.as_deref()?;
            let mappings = type_mapping::load_libpcap_mappings(None).ok()?;
            let mut def = extractors::libpcap::extract_protocol(
                paths.libpcap_src.as_deref(),
                &dp.canonical,
                libpcap_name,
                libpcap_file,
                &mappings,
            )
            .ok()
            .flatten()?;
            def.name = dp.canonical.clone();
            Some(def)
        }
        "kaitai" => {
            let kaitai_dir = paths.kaitai_dir.as_ref()?;
            let kaitai_id = dp.kaitai_id.as_deref().unwrap_or(&dp.canonical);
            let ksy_files = extractors::kaitai::scan_kaitai_dir(kaitai_dir).ok()?;
            let id_lower = kaitai_id.to_lowercase();
            let matched = ksy_files.iter().find(|(name, _)| {
                name.to_lowercase() == id_lower
            });
            let (_, ksy_path) = matched?;
            let mut def = extractors::kaitai::extract_from_ksy(ksy_path).ok().flatten()?;
            def.name = dp.canonical.clone();
            Some(def)
        }
        // xdp2, etherparse not available for discovered protocols
        _ => None,
    }
}

pub(super) const ALL_SOURCES: &[&str] = &["xdp2", "kernel", "scapy", "tshark", "etherparse", "libpcap", "kaitai", "suricata", "omi", "dpdk", "ndpi", "pppd", "rdma", "xtcp2", "xdp2_headers", "ue_spec"];

pub(super) fn parse_source_list(sources: Option<&str>) -> Vec<String> {
    match sources {
        Some(s) => s.split(',').map(|s| s.trim().to_string()).collect(),
        None => ALL_SOURCES.iter().map(|s| s.to_string()).collect(),
    }
}

/// Build a proto map for PCAP stack construction by walking STACK_ROUTES from
/// target back to the root, extracting each protocol along the way.
pub(super) fn build_proto_map(
    target_proto: &str,
    paths: &SourcePaths,
    discovery_state: &DiscoveryState,
) -> std::collections::BTreeMap<String, ir::ProtocolDef> {
    let mut map = std::collections::BTreeMap::new();
    let discovered_protos = discovery::all_protocols(discovery_state);

    // Walk the route from target to root, collecting all protocol names on the path
    let mut protos_needed: Vec<String> = vec![target_proto.to_string()];
    let mut current = target_proto.to_string();
    for _ in 0..10 {
        if generator::is_root(&current) {
            protos_needed.push(current.clone());
            break;
        }
        // Try curated STACK_ROUTES first
        if let Some((_, parent, _, _)) = generator::stack_route_for(&current) {
            protos_needed.push(parent.to_string());
            current = parent.to_string();
        }
        // Then try discovered routes
        else if let Some(route) = try_discovered_route(&current, discovery_state, &discovered_protos) {
            protos_needed.push(route.parent.clone());
            current = route.parent;
        } else {
            break;
        }
    }

    // Try to extract each protocol from available sources
    for proto_name in &protos_needed {
        if let Some(def) = try_extract("kernel", proto_name, paths)
            .or_else(|| try_extract("scapy", proto_name, paths))
            .or_else(|| try_extract("etherparse", proto_name, paths))
        {
            map.insert(proto_name.to_string(), def);
        }
    }
    map
}

/// Try to find a discovered route for a protocol from the tshark registry.
/// Accepts a pre-built protocol map to avoid rebuilding it on every call.
pub(super) fn try_discovered_route(
    proto: &str,
    state: &DiscoveryState,
    discovered_protos: &std::collections::BTreeMap<String, DiscoveredProtocol>,
) -> Option<discovery::routes::StackRoute> {
    let registry = state.tshark.as_ref()?;
    let dp = discovered_protos.get(proto)?;
    let filter = dp.tshark_filter.as_deref()?;
    discovery::routes::discovered_route(filter, registry)
}

/// Build a rich IR ProtocolDef by extracting from available sources and merging.
/// Prefers kernel fields (most accurate struct layout), supplemented by scapy defaults.
pub(crate) fn build_rich_ir(proto: &str, paths: &SourcePaths) -> Result<ir::ProtocolDef> {
    // Try each source in priority order
    let source_priority = [
        "kernel", "xdp2_headers", "ue_spec", "xtcp2", "omi", "kaitai", "scapy", "tshark",
        "etherparse",
    ];
    let mut best: Option<ir::ProtocolDef> = None;

    for source in &source_priority {
        if let Some(def) = try_extract(source, proto, paths) {
            // A non-empty template-IR claim outranks the field-count
            // competition: it is a curated, reviewed decision (see
            // build_rich_ir_candidates for the VXLAN case).
            let is_claim = def.generation_source.as_deref()
                == Some("tshark-template-claim")
                && !def.fields.is_empty();
            if is_claim
                || best
                    .as_ref()
                    .map_or(true, |b| def.fields.len() > b.fields.len())
            {
                best = Some(def);
            }
        }
    }

    // The DPDK net-header struct fills the same last-resort role when
    // nothing else produced fields (HiGig2/PDCP — see
    // build_rich_ir_candidates) and outranks the PDML overlay: it is a
    // genuine struct source, not a dissection snapshot. Guarded the same
    // conservative way so DTLS/TLS/eCPRI keep their primary defs.
    if best.as_ref().map_or(true, |b| b.fields.is_empty()) {
        if let Some(ddef) = try_extract("dpdk", proto, paths) {
            if !ddef.fields.is_empty() {
                let mut ddef = ddef;
                ddef.generation_source = Some("dpdk".to_string());
                best = Some(ddef);
            }
        }
    }
    // Consider the curated embedded definition as a candidate. Embedded defs
    // are hand-written to be PCAP/tshark-correct and are what PCAP generation
    // uses (see resolve_proto), so the IR should agree with them: prefer the
    // embedded def whenever it is at least as detailed as anything the
    // extractors produced (this also covers the case where no extractor
    // produced any fields). The libpcap overlay is a last resort only —
    // PDML-derived defs must not displace primary layouts (see
    // build_rich_ir_candidates for the iSCSI case).
    if let Some(ldef) = try_extract("libpcap", proto, paths) {
        if !ldef.fields.is_empty()
            && best.as_ref().map_or(true, |b| ldef.fields.len() > b.fields.len())
        {
            let mut ldef = ldef;
            ldef.generation_source = Some("libpcap".to_string());
            best = Some(ldef);
        }
    }
    if let Some(edef) = crate::generator::pcap::embedded_proto(proto) {
        if !edef.fields.is_empty()
            && best
                .as_ref()
                .map_or(true, |b| edef.fields.len() > b.fields.len())
        {
            let mut edef = edef;
            edef.generation_source = Some("embedded".to_string());
            best = Some(edef);
        }
    }

    let mut def = best.or_else(|| {
        // Fallback: minimal def from name mapping
        let names = name_mapping::find_by_canonical(proto)?;
        let mut def = ir::ProtocolDef::new(names.canonical, names.min_header_bytes * 8);
        if names.variable_length {
            def = def.with_variable_length();
        }
        Some(def)
    })
    .context(format!(
        "Unknown protocol: {}. Use --from-json for custom protocols.",
        proto
    ))?;

    // Inject RFC/IEEE/IANA metadata from curated table
    if let Some(names) = name_mapping::find_by_canonical(proto) {
        inject_standards_metadata(&mut def, &names);
    }

    Ok(def)
}

/// All source defs for a protocol, ranked: most fields first, ties broken by
/// source priority (kernel > xdp2_headers > …). Includes embedded and 0-field
/// fallbacks last — even a field-less def gives the native parser (P2) a
/// layer to anchor on (plan §3.2: exported_pdu targets with no def fields).
///
/// A def whose every field carries a FOREIGN dissector prefix describes
/// another protocol's tree (tshark's SNAP def repeats the LLC subtree:
/// llc.dsap/llc.ssap/llc.oui/llc.type). Such hybrids are demoted in the
/// candidate ranking and never qualify as opcode overlays — the tshark
/// SNAP def "restates" LLC's dsap because it IS the LLC def.
pub(crate) fn all_fields_foreign(d: &ir::ProtocolDef) -> bool {
    !d.fields.is_empty()
        && d.fields.iter().all(|f| {
            f.name
                .split_once('.')
                .is_some_and(|(p, _)| {
                    crate::generator::route_key(p) != crate::generator::route_key(&d.name)
                })
        })
}

/// The native parser tries candidates in order until one's minimum header
/// fits the available bytes: etherparse's FC header (13 fields, min 28) is
/// richer than kernel's (12 fields, min 24), but a real FC frame is 24 bytes
/// — the fits-aware walk picks the def that matches the wire.
pub(crate) fn build_rich_ir_candidates(proto: &str, paths: &SourcePaths) -> Vec<ir::ProtocolDef> {
    let source_priority = [
        "kernel", "xdp2_headers", "ue_spec", "xtcp2", "omi", "kaitai", "scapy", "tshark",
        "etherparse",
    ];
    let mut cands: Vec<(usize, ir::ProtocolDef)> = Vec::new();
    for (i, source) in source_priority.iter().enumerate() {
        if let Some(def) = try_extract(source, proto, paths) {
            cands.push((i, def));
        }
    }
    // DPDK net-header structs join the last-resort tier (a genuine struct
    // source, checked before the PDML overlays): the walk's def choice
    // must not shift for dpdk-mapped protocols whose primaries already
    // serve them (DTLS/TLS/eCPRI via etherparse/scapy) — HiGig2 and PDCP
    // have no primary def anywhere, their DPDK struct is the only
    // field-bearing one.
    if !cands.iter().any(|(_, d)| !d.fields.is_empty()) {
        if let Some(ddef) = try_extract("dpdk", proto, paths) {
            if !ddef.fields.is_empty() {
                let mut ddef = ddef;
                ddef.generation_source = Some("dpdk".to_string());
                cands.push((source_priority.len(), ddef));
            }
        }
    }
    // Last-resort sources only when no primary source produced
    // fields — the libpcap overlays (PDML-derived) can carry MORE
    // fields than the primary defs (iSCSI: 40+ PDML names) and would
    // displace them in the most-fields-first ranking, breaking the
    // opcode-overlay match (the overlay def must restate the parent's
    // dispatch field at the same offset, which the PDML layout does
    // not). As a last resort they are exactly right: Modbus TCP's only
    // field-bearing def is its 7-byte MBAP libpcap overlay.
    if !cands.iter().any(|(_, d)| !d.fields.is_empty()) {
        if let Some(ldef) = try_extract("libpcap", proto, paths) {
            if !ldef.fields.is_empty() {
                let mut ldef = ldef;
                ldef.generation_source = Some("libpcap".to_string());
                cands.push((source_priority.len(), ldef));
            }
        }
    }
    // Embedded defs only when no source produced fields (same rule as
    // build_rich_ir, so the candidate order never contradicts it)
    if !cands.iter().any(|(_, d)| !d.fields.is_empty()) {
        if let Some(mut edef) = crate::generator::pcap::embedded_proto(proto) {
            if !edef.fields.is_empty() {
                edef.generation_source = Some("embedded".to_string());
                cands.push((source_priority.len(), edef));
            }
        }
    }
    // Name-mapping fallback last (0 fields, but its minimum header still
    // anchors a layer — same rule build_rich_ir applies)
    if let Some(names) = name_mapping::find_by_canonical(proto) {
        let mut def = ir::ProtocolDef::new(names.canonical, names.min_header_bytes * 8);
        if names.variable_length {
            def = def.with_variable_length();
        }
        cands.push((source_priority.len() + 2, def));
    }
    cands.sort_by(|a, b| {
        // A non-empty template-IR claim outranks everything: the claim is
        // a curated, reviewed decision that this protocol's def comes
        // from tshark's own dissection of its template — it agrees with
        // the oracle by construction and must not be outvoted by field
        // count (VXLAN's claim keeps 4 byte-aligned fields after the
        // same-(offset,size) dedup drops sibling bit-flags, and loses to
        // scapy's 8 — though tshark's own 9-field view joins 4 + 5
        // re-views). Then demote foreign-tree hybrids below own-named
        // defs (the predicate is shared with the overlay check — see
        // all_fields_foreign).
        let claim = |d: &ir::ProtocolDef| {
            d.generation_source.as_deref() == Some("tshark-template-claim")
                && !d.fields.is_empty()
        };
        claim(&b.1)
            .cmp(&claim(&a.1))
            .then_with(|| {
                crate::commands::all_fields_foreign(&a.1)
                    .cmp(&crate::commands::all_fields_foreign(&b.1))
            })
            .then_with(|| b.1.fields.len().cmp(&a.1.fields.len()))
            .then_with(|| a.0.cmp(&b.0))
    });
    cands.into_iter().map(|(_, mut d)| {
        if let Some(names) = name_mapping::find_by_canonical(proto) {
            inject_standards_metadata(&mut d, &names);
        }
        d
    }).collect()
}

/// Build a rich IR for a discovered (non-curated) protocol.
/// Priority: scapy batch → tshark PDML batch → tshark registry → per-protocol fallback.
pub(super) fn build_rich_ir_discovered(
    dp: &DiscoveredProtocol,
    batch: &BatchCache,
    paths: &SourcePaths,
) -> Result<ir::ProtocolDef> {
    // Try scapy batch first (highest quality for discovered)
    if let Some(mut def) = batch.get("scapy", dp) {
        def.generation_source = Some("scapy-batch".to_string());
        return Ok(def);
    }

    // Try tshark PDML batch (requires PCAP)
    if let Some(mut def) = batch.get("tshark", dp) {
        def.generation_source = Some("tshark-pdml".to_string());
        return Ok(def);
    }

    // Try tshark registry (no PCAP needed, approximate offsets)
    if let Some(def) = batch.get_from_registry(dp) {
        return Ok(def);
    }

    // Per-protocol fallback: try scapy/tshark extraction individually
    if let Some(mut def) = try_extract_discovered("scapy", dp, paths) {
        def.generation_source = Some("scapy-batch".to_string());
        return Ok(def);
    }
    if let Some(mut def) = try_extract_discovered("tshark", dp, paths) {
        def.generation_source = Some("tshark-pdml".to_string());
        return Ok(def);
    }

    anyhow::bail!(
        "Cannot build IR for discovered protocol '{}' — no source available",
        dp.canonical
    )
}

/// Resolve a protocol name to its canonical form and tshark dissector.
/// For discovered-tier protocols, looks up the discovery state.
pub(super) fn resolve_protocol(
    proto: &str,
    tier_filter: TierFilter,
    discovered_protos: &std::collections::BTreeMap<String, DiscoveredProtocol>,
) -> (String, Option<String>) {
    // First try curated lookup
    if let Some(names) = name_mapping::find_by_canonical(proto) {
        return (
            names.canonical.to_string(),
            names.tshark.map(|s| s.to_string()),
        );
    }

    // Try discovery state for tier=all or tier=discovered
    if tier_filter != TierFilter::Curated {
        if let Some(dp) = discovered_protos.get(proto) {
            return (
                dp.canonical.clone(),
                dp.tshark_filter.clone(),
            );
        }
        // Fuzzy match: try case-insensitive
        let lower = proto.to_lowercase();
        for (canonical, dp) in discovered_protos {
            if canonical.to_lowercase() == lower {
                return (
                    dp.canonical.clone(),
                    dp.tshark_filter.clone(),
                );
            }
        }
    }

    (proto.to_string(), None)
}

/// Pre-loaded batch extraction caches (tshark PDML + Scapy dump-all + tshark registry).
/// Loaded once, reused across all discovered protocol extractions.
pub(super) struct BatchCache {
    /// tshark: dissector_name → ProtocolDef (from parsing PCAP once)
    tshark_cache: Option<std::collections::HashMap<String, ir::ProtocolDef>>,
    /// scapy: class_name → ProtocolDef (from --dump-all once)
    scapy_cache: Option<std::collections::HashMap<String, ir::ProtocolDef>>,
    /// tshark registry: filter_name → ProtocolDef (from `tshark -G fields` metadata)
    tshark_registry_cache: Option<std::collections::HashMap<String, ir::ProtocolDef>>,
}

impl BatchCache {
    /// Load batch caches for discovered-tier extraction.
    pub(crate) fn load(paths: &SourcePaths, discovery_state: &DiscoveryState) -> Self {
        // Batch tshark: run tshark once, parse all protocols from PDML
        let tshark_cache = paths.pcap.as_ref().and_then(|pcap_path| {
            eprintln!("  [batch] Pre-parsing tshark PDML...");
            let xml = extractors::tshark::run_tshark(pcap_path, &paths.tshark_bin, 20).ok()?;
            let packets = extractors::tshark::parse_pdml(&xml).ok()?;
            let cache = extractors::tshark::extract_all_protocols_from_pdml(&packets);
            eprintln!("  [batch] Cached {} tshark protocols", cache.len());
            Some(cache)
        });

        // Batch scapy: run --dump-all once
        let scapy_cache = {
            let helper = paths
                .scapy_helper
                .clone()
                .unwrap_or_else(|| PathBuf::from("helpers/scapy_dump.py"));
            eprintln!("  [batch] Running scapy --dump-all...");
            match extractors::scapy::run_scapy_dump_all(&helper, &paths.python) {
                Ok(cache) => {
                    eprintln!("  [batch] Cached {} scapy protocols", cache.len());
                    Some(cache)
                }
                Err(e) => {
                    eprintln!("  [batch] scapy --dump-all failed: {}", e);
                    None
                }
            }
        };

        // Load PCAP corpus PDML files (pre-extracted at Nix build time)
        let tshark_cache = {
            let mut cache = tshark_cache.unwrap_or_default();
            if let Ok(corpus_dir) = std::env::var("PROTO_AUDIT_PCAP_CORPUS") {
                let corpus_path = std::path::Path::new(&corpus_dir);
                if corpus_path.is_dir() {
                    let before = cache.len();
                    if let Ok(entries) = std::fs::read_dir(corpus_path) {
                        for entry in entries.flatten() {
                            let path = entry.path();
                            if path.extension().and_then(|e| e.to_str()) != Some("xml") {
                                continue;
                            }
                            if let Ok(xml) = std::fs::read_to_string(&path) {
                                if let Ok(packets) = extractors::tshark::parse_pdml(&xml) {
                                    let file_protos =
                                        extractors::tshark::extract_all_protocols_from_pdml(
                                            &packets,
                                        );
                                    for (name, def) in file_protos {
                                        cache.entry(name).or_insert(def);
                                    }
                                }
                            }
                        }
                    }
                    let added = cache.len() - before;
                    if added > 0 {
                        eprintln!(
                            "  [batch] Loaded {} new protocols from PCAP corpus ({} total tshark)",
                            added,
                            cache.len()
                        );
                    }
                }
            }
            if cache.is_empty() {
                None
            } else {
                Some(cache)
            }
        };

        // Build tshark registry cache from DiscoveryState
        let tshark_registry_cache = discovery_state.tshark.as_ref().map(|reg| {
            eprintln!("  [batch] Building tshark registry IR cache...");
            let cache = extractors::tshark_registry::registry_to_ir_map(reg);
            eprintln!("  [batch] Cached {} tshark registry protocols", cache.len());
            cache
        });

        BatchCache {
            tshark_cache,
            scapy_cache,
            tshark_registry_cache,
        }
    }

    /// Look up a protocol from the batch cache by source.
    pub(super) fn get(&self, source: &str, dp: &DiscoveredProtocol) -> Option<ir::ProtocolDef> {
        match source {
            "tshark" => {
                let dissector = dp.tshark_filter.as_deref()?;
                let mut def = self.tshark_cache.as_ref()?.get(dissector)?.clone();
                def.name = dp.canonical.clone();
                Some(def)
            }
            "scapy" => {
                let class_name = dp.scapy_class.as_deref()?;
                let mut def = self.scapy_cache.as_ref()?.get(class_name)?.clone();
                def.name = dp.canonical.clone();
                Some(def)
            }
            _ => None,
        }
    }

    /// Look up a protocol from the tshark registry cache.
    pub(super) fn get_from_registry(&self, dp: &DiscoveredProtocol) -> Option<ir::ProtocolDef> {
        let filter = dp.tshark_filter.as_deref()?;
        let mut def = self.tshark_registry_cache.as_ref()?.get(filter)?.clone();
        def.name = dp.canonical.clone();
        def.generation_source = Some("tshark-registry".to_string());
        Some(def)
    }
}

/// Shared helper: run audit across protocols and sources, return AuditResults.
/// Now tier-aware: includes discovered protocols when tier != "curated".
pub(super) fn run_audit(
    protos: Option<&str>,
    sources: Option<&str>,
    tier: &str,
    discovery_state: &DiscoveryState,
    paths: &SourcePaths,
) -> Vec<ir::AuditResult> {
    let source_list = parse_source_list(sources);
    let tier_filter = TierFilter::from_str(tier);

    // Build the protocol list based on tier
    let proto_list: Vec<(String, Option<DiscoveredProtocol>)> = match protos {
        Some(p) => p
            .split(',')
            .map(|s| (s.trim().to_string(), None))
            .collect(),
        None => {
            if tier_filter == TierFilter::Curated {
                // Curated only: use the existing table
                name_mapping::protocol_table()
                    .iter()
                    .map(|p| (p.canonical.to_string(), None))
                    .collect()
            } else {
                // All or Discovered: merge curated + discovered
                let all_protos = discovery::all_protocols(discovery_state);
                all_protos
                    .into_iter()
                    .filter(|(_, dp)| tier_filter.matches(dp.tier))
                    .map(|(name, dp)| (name, Some(dp)))
                    .collect()
            }
        }
    };

    // Pre-load batch caches: always build tshark registry for fallback,
    // and full batch caches if we have discovered protocols.
    let has_discovered = proto_list
        .iter()
        .any(|(_, dp)| dp.as_ref().map(|d| d.tier == Tier::Discovered).unwrap_or(false));

    let needs_batch = has_discovered
        || source_list.contains(&"tshark".to_string())
        || source_list.contains(&"scapy".to_string());

    let batch = if needs_batch {
        Some(BatchCache::load(paths, discovery_state))
    } else {
        None
    };

    let mut results = Vec::new();
    for (proto, dp_opt) in &proto_list {
        let mut extracted: Vec<(String, ir::ProtocolDef)> = Vec::new();

        // Determine if this is a discovered protocol
        let is_discovered = dp_opt
            .as_ref()
            .map(|dp| dp.tier == Tier::Discovered)
            .unwrap_or(false);

        for source in &source_list {
            let def = if is_discovered {
                // For Tier 2, try batch cache first, then fallback to per-protocol
                let from_cache = dp_opt.as_ref().and_then(|dp| {
                    batch.as_ref().and_then(|b| b.get(source, dp))
                });
                from_cache.or_else(|| {
                    dp_opt
                        .as_ref()
                        .and_then(|dp| try_extract_discovered(source, dp, paths))
                })
            } else {
                // For Tier 1, use curated extraction path.
                // For tshark, fall back to registry when PDML has no data.
                let mut def = try_extract(source, proto, paths);
                // Fall back to batch cache for tshark or scapy
                if def.is_none() && (source == "tshark" || source == "scapy") {
                    if let Some(names) = name_mapping::find_by_canonical(proto) {
                        let dp_stub = DiscoveredProtocol {
                            canonical: proto.to_string(),
                            tshark_filter: names.tshark.map(|s| s.to_string()),
                            scapy_class: names.scapy.map(|s| s.to_string()),
                            kernel_struct: None,
                            kernel_header: None,
                            tier: Tier::Curated,
                            estimated_field_count: 0,
                            min_header_bytes: 0,
                            match_confidence: None,
                            match_method: None,
                            validation_tier: None,
                            libpcap_name: None,
                            libpcap_file: None,
                            kaitai_id: None,
                        };
                        if source == "tshark" {
                            // Try corpus PDML cache first (real packet data),
                            // then fall back to tshark registry (approximate)
                            def = batch.as_ref().and_then(|b| b.get("tshark", &dp_stub));
                            if def.is_none() {
                                def = batch.as_ref().and_then(|b| b.get_from_registry(&dp_stub));
                            }
                        } else {
                            // Scapy: try batch cache (from --dump-all)
                            def = batch.as_ref().and_then(|b| b.get("scapy", &dp_stub));
                        }
                    }
                }
                def
            };

            if let Some(d) = def {
                extracted.push((source.clone(), d));
            }
        }

        if extracted.is_empty() {
            continue;
        }

        let refs: Vec<(&str, &ir::ProtocolDef)> = extracted
            .iter()
            .map(|(name, def)| (name.as_str(), def))
            .collect();
        let mut result = comparator::audit_protocol(proto, &refs);

        // Tag the tier in the protocol name for display
        if is_discovered {
            result.protocol = format!("{} [D]", result.protocol);
        }

        results.push(result);
    }

    results
}

/// Apply --compact and --limit filters to audit results.
pub(super) fn apply_filters(
    results: Vec<ir::AuditResult>,
    compact: bool,
    limit: Option<usize>,
) -> Vec<ir::AuditResult> {
    let mut results = if compact {
        results
            .into_iter()
            .filter(|r| r.total_fields > 0)
            .collect()
    } else {
        results
    };

    if let Some(n) = limit {
        results.truncate(n);
    }

    results
}

/// Truncate a string to max_len, appending "..." if truncated.
pub(super) fn truncate(s: &str, max_len: usize) -> String {
    if s.len() <= max_len {
        s.to_string()
    } else if max_len > 3 {
        format!("{}...", &s[..max_len - 3])
    } else {
        s[..max_len].to_string()
    }
}

/// Inject RFC/IEEE/IANA metadata and layer classification into a ProtocolDef.
pub(super) fn inject_standards_metadata(def: &mut ir::ProtocolDef, names: &name_mapping::ProtocolNames) {
    // Infer protocol layer
    if def.layer.is_none() {
        def.layer = infer_protocol_layer(names.canonical);
    }

    // Add RFC references
    for (i, rfc_num) in names.rfc_numbers.iter().enumerate() {
        let relationship = if i == 0 {
            ir::StandardRelationship::Defines
        } else {
            ir::StandardRelationship::Updates
        };
        def.standards.push(ir::StandardRef {
            id: format!("RFC {}", rfc_num),
            body: ir::StandardBody::Rfc,
            section: None,
            url: Some(format!("https://www.rfc-editor.org/rfc/rfc{}", rfc_num)),
            relationship,
        });
    }

    // Add IEEE references
    for (i, ieee_std) in names.ieee_standards.iter().enumerate() {
        let relationship = if i == 0 {
            ir::StandardRelationship::Defines
        } else {
            ir::StandardRelationship::Updates
        };
        def.standards.push(ir::StandardRef {
            id: format!("IEEE {}", ieee_std),
            body: ir::StandardBody::Ieee,
            section: None,
            url: None,
            relationship,
        });
    }

    // Add IANA registry reference
    if let Some(registry) = names.iana_registry {
        def.iana_registries
            .insert("dispatch".to_string(), registry.to_string());
        def.standards.push(ir::StandardRef {
            id: format!("IANA {}", registry),
            body: ir::StandardBody::Iana,
            section: None,
            url: Some(format!(
                "https://www.iana.org/assignments/{}",
                registry
            )),
            relationship: ir::StandardRelationship::Registry,
        });
    }
}

/// Infer protocol layer from canonical name (avoids needing per-protocol annotation).
pub(super) fn infer_protocol_layer(name: &str) -> Option<ir::ProtocolLayer> {
    let lower = name.to_lowercase();
    match lower.as_str() {
        // L2
        "ethernet" | "vlan" | "qinq" | "pbb" | "stp" | "rstp" | "lldp" | "lacp"
        | "ieee802.1x" | "macsec" | "sll" | "llc" | "snap" | "pppoe" => {
            Some(ir::ProtocolLayer::L2)
        }
        // L3
        "ipv4" | "ipv6" | "arp" | "rarp" | "icmp" | "icmpv6" | "igmp"
        | "ipv6_routing" | "ipv6_fragment" | "ipv6_hopbyhop" | "ipv6_destination"
        | "ipv6_eh" => Some(ir::ProtocolLayer::L3),
        // L4
        "tcp" | "udp" | "sctp" | "dccp" | "udplite" => Some(ir::ProtocolLayer::L4),
        // Tunnel
        "gre" | "vxlan" | "geneve" | "mpls" | "nsh" | "gtp_u" | "gtp_c" | "l2tp"
        | "wireguard" | "lisp" | "erspan" | "ppp" => Some(ir::ProtocolLayer::Tunnel),
        // Security
        "esp" | "ah" | "ipsec" | "tls" | "dtls" | "ikev2" | "eap" => {
            Some(ir::ProtocolLayer::Security)
        }
        // Management
        "bgp" | "ospf" | "isis" | "rip" | "pim" | "bfd" | "ldp" | "rsvp"
        | "snmp" | "radius" | "diameter" | "ntp" => Some(ir::ProtocolLayer::Management),
        // Industrial / IoT
        "mqtt" | "coap" | "modbus_tcp" | "bacnet" | "dnp3" | "zigbee_nwk"
        | "profinet" | "ethercat" | "can" | "can_fd" => Some(ir::ProtocolLayer::Industrial),
        // Storage
        "fc" | "iscsi" | "nvme_tcp" | "roce" => Some(ir::ProtocolLayer::Storage),
        // L7
        "dns" | "dhcp" | "dhcpv6" | "http" | "http2" | "sip" | "rtp" | "rtcp"
        | "stun" | "amqp" | "kafka" => Some(ir::ProtocolLayer::L7),
        _ => None,
    }
}

/// Classify a protocol into XDP2 implementation tiers.
///
/// - Tier 1 (Core): Already in XDP2 proto_defs — needs field enrichment only
/// - Tier 2 (Production): Common transport/tunnel, has kernel struct, not yet in XDP2
/// - Tier 3 (Specialty): Has fields but no kernel struct, or industrial/IoT
/// - Tier 4 (Exclude): Text-based, stateful, no fixed header (HTTP, SIP, TLS post-handshake)
pub(super) fn classify_xdp2_tier(name: &str, dp: &DiscoveredProtocol) -> &'static str {
    let lower = name.to_lowercase();

    // Known text-based/stateful protocols that don't suit XDP/BPF
    const EXCLUDED: &[&str] = &[
        "http", "http2", "http3", "sip", "smtp", "ftp", "imap", "pop3",
        "ssh", "telnet", "xmpp", "rtsp",
    ];
    if EXCLUDED.iter().any(|e| lower == *e) {
        return "4-exclude";
    }

    // Tier 1: Already has an XDP2 proto_def
    if name_mapping::find_by_canonical(name)
        .map(|n| n.xdp2.is_some())
        .unwrap_or(false)
    {
        return "1-core";
    }

    // Tier 2: Has kernel struct (easy C generation)
    if dp.kernel_struct.is_some() {
        return "2-production";
    }

    // Tier 3: Has fields, no kernel struct
    if dp.estimated_field_count > 0 || dp.tier == Tier::Curated {
        return "3-specialty";
    }

    "4-exclude"
}

pub(super) struct PriorityBreakdown {
    pub(super) xdp2_relevance: f64,
    pub(super) source_coverage: f64,
    pub(super) parseability: f64,
    pub(super) prevalence: f64,
    pub(super) has_xdp2: bool,
    pub(super) has_kernel: bool,
    pub(super) is_fixed_length: bool,
    pub(super) tier: String,
}

pub(super) fn score_protocol(
    name: &str,
    dp: &DiscoveredProtocol,
    xdp2_protos: &std::collections::HashSet<String>,
    dispatch_parents: &std::collections::HashSet<&str>,
) -> PriorityBreakdown {
    let lower = name.to_lowercase();

    // XDP2 relevance (0–40)
    let has_xdp2 = xdp2_protos.contains(&lower);
    let is_dispatch_parent = dispatch_parents.contains(lower.as_str());
    let xdp2_relevance = if has_xdp2 && is_dispatch_parent {
        40.0 // Existing XDP2 protocol + dispatch parent
    } else if has_xdp2 {
        35.0 // Existing XDP2 protocol
    } else if is_dispatch_parent {
        30.0 // Not in XDP2 yet, but is a dispatch parent
    } else if dp.kernel_struct.is_some() {
        20.0 // Has kernel struct = easy to generate
    } else if dp.tier == Tier::Curated {
        15.0 // Curated but no kernel struct
    } else {
        5.0 // Discovered only
    };

    // Source coverage (0–30)
    let mut source_count = 0u32;
    if dp.tshark_filter.is_some() {
        source_count += 1;
    }
    if dp.scapy_class.is_some() {
        source_count += 1;
    }
    if dp.kernel_struct.is_some() {
        source_count += 1;
    }
    if dp.tier == Tier::Curated {
        source_count += 1; // curated = at least one additional source
    }
    let source_coverage = (source_count as f64 / 4.0) * 30.0;

    // Parseability (0–20): fixed-length protocols are BPF-friendly
    let is_fixed = dp.min_header_bytes > 0;
    let has_fields = dp.estimated_field_count > 0 || dp.tier == Tier::Curated;
    let parseability = if is_fixed && has_fields {
        20.0
    } else if has_fields {
        12.0
    } else if is_fixed {
        8.0
    } else {
        2.0
    };

    // Prevalence (0–10): common protocol families score higher
    let prevalence = if matches!(
        lower.as_str(),
        "ethernet" | "ipv4" | "ipv6" | "tcp" | "udp" | "arp" | "icmp" | "dns" | "dhcp" | "vlan"
    ) {
        10.0
    } else if matches!(
        lower.as_str(),
        "gre" | "mpls" | "vxlan" | "geneve" | "sctp" | "icmpv6" | "igmp" | "ospf" | "bgp"
        | "rip" | "ppp" | "pppoe" | "http" | "tls" | "stp" | "lldp" | "ntp"
    ) {
        7.0
    } else if dp.tier == Tier::Curated {
        4.0
    } else {
        1.0
    };

    PriorityBreakdown {
        xdp2_relevance,
        source_coverage,
        parseability,
        prevalence,
        has_xdp2,
        has_kernel: dp.kernel_struct.is_some(),
        is_fixed_length: is_fixed,
        tier: dp.tier.to_string(),
    }
}

// ── Validation Cache ──

/// Cache file for validation results.
/// Stored as a JSON map from protocol name → validation entry.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub(super) struct ValidationCacheEntry {
    pub(super) validation_tier: String,
    pub(super) fields_agree: u32,
    pub(super) total_fields: u32,
    pub(super) fields_mismatch: u32,
    pub(super) timestamp: String,
}

/// Default path for the validation cache file.
pub(super) fn validation_cache_path() -> PathBuf {
    std::env::var("PROTO_AUDIT_VALIDATION_CACHE")
        .map(PathBuf::from)
        .unwrap_or_else(|_| {
            let mut p = std::env::current_dir().unwrap_or_default();
            p.push("validation_cache.json");
            p
        })
}

pub(super) fn save_validation_result(protocol: &str, result: &ir::AuditResult) -> Result<()> {
    let path = validation_cache_path();
    let mut cache: std::collections::BTreeMap<String, ValidationCacheEntry> =
        if path.exists() {
            let data = std::fs::read_to_string(&path)?;
            serde_json::from_str(&data).unwrap_or_default()
        } else {
            std::collections::BTreeMap::new()
        };

    let tier_str = result
        .validation_tier
        .as_ref()
        .map(|t| t.to_string())
        .unwrap_or_else(|| "Unvalidated".to_string());

    // Don't downgrade: if protocol is already at a higher tier in cache,
    // only overwrite if the new result is equal or better.
    let tier_rank = |s: &str| -> u8 {
        match s {
            "Gold" => 4,
            "Silver" => 3,
            "Bronze" => 2,
            "Unvalidated" => 1,
            _ => 0,
        }
    };
    if let Some(existing) = cache.get(protocol) {
        if tier_rank(&existing.validation_tier) > tier_rank(&tier_str) {
            // Existing result is better — keep it
            return Ok(());
        }
    }

    cache.insert(
        protocol.to_string(),
        ValidationCacheEntry {
            validation_tier: tier_str,
            fields_agree: result.fields_agree,
            total_fields: result.total_fields,
            fields_mismatch: result.fields_mismatch,
            timestamp: chrono_timestamp(),
        },
    );

    std::fs::write(&path, serde_json::to_string_pretty(&cache)?)?;
    Ok(())
}

/// Load the validation cache, returning a map of protocol → ValidationTier.
pub(super) fn load_validation_cache() -> std::collections::BTreeMap<String, discovery::ValidationTier> {
    let path = validation_cache_path();
    if !path.exists() {
        return std::collections::BTreeMap::new();
    }
    let data = match std::fs::read_to_string(&path) {
        Ok(d) => d,
        Err(_) => return std::collections::BTreeMap::new(),
    };
    let cache: std::collections::BTreeMap<String, ValidationCacheEntry> =
        match serde_json::from_str(&data) {
            Ok(c) => c,
            Err(_) => return std::collections::BTreeMap::new(),
        };
    cache
        .into_iter()
        .filter_map(|(name, entry)| {
            let tier = match entry.validation_tier.as_str() {
                "Gold" => discovery::ValidationTier::Gold,
                "Silver" => discovery::ValidationTier::Silver,
                "Bronze" => discovery::ValidationTier::Bronze,
                _ => discovery::ValidationTier::Unvalidated,
            };
            Some((name, tier))
        })
        .collect()
}

pub(crate) fn chrono_timestamp() -> String {
    use std::time::SystemTime;
    let dur = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default();
    let secs = dur.as_secs();
    // Simple epoch-seconds timestamp (precise enough for cache tracking)
    format!("{}", secs)
}

/// Recursively scan files with a given extension, calling `f` with file contents.
pub(super) fn scan_files_recursive(dir: &Path, ext: &str, f: &mut dyn FnMut(&str)) {
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            scan_files_recursive(&path, ext, f);
        } else if path.extension().map_or(false, |e| e == ext) {
            if let Ok(content) = std::fs::read_to_string(&path) {
                f(&content);
            }
        }
    }
}
