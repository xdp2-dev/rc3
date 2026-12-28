//! P2: native IR-driven packet parser (pcap round-trip plan, Phase 3).
//!
//! Where P1 (`extractors::tshark`) uses tshark as the dissection oracle, P2
//! walks the packet bytes directly from the tool's own merged IR
//! (`commands::helpers::build_rich_ir` — the same definition validate and
//! generate use):
//!
//! 1. the root protocol comes from the capture's link type (`LINK_ROOTS`);
//! 2. each layer's fields are extracted at their IR bit offsets;
//! 3. the next layer is resolved through `STACK_ROUTES` by dispatch-field
//!    value (ether_type, ip protocol, UDP/TCP ports, …);
//! 4. bytes past the last layer become `payload`.
//!
//! P2 works for every protocol with a curated IR definition — including ones
//! tshark cannot dissect (Falcon, EDSA, UET-*), which is what makes it the
//! default parser of the Phase 4 byte-exact gate.

use std::collections::HashMap;
use std::sync::Mutex;

use crate::ir::{Endian, FieldDef, FieldType, ProtocolDef};
use crate::packet_ir::{FieldValue, HexBytes, LayerInstance};

/// Memoized rich-IR resolver for the parser: canonical name → `ProtocolDef`.
///
/// `build_rich_ir` shells out per source (scapy python, tshark), so defs are
/// computed once and shared across calls; workers (rayon) each get their own
/// context or share one via `&P2Context` (interior mutability).
pub struct P2Context<'a> {
    paths: &'a crate::SourcePaths,
    cache: Mutex<HashMap<String, Vec<ProtocolDef>>>,
}

impl<'a> P2Context<'a> {
    pub fn new(paths: &'a crate::SourcePaths) -> Self {
        P2Context {
            paths,
            cache: Mutex::new(HashMap::new()),
        }
    }

    /// Ranked IR defs for a canonical protocol (memoized): most fields
    /// first, ties by source priority. Empty when no source can build it.
    pub fn def_candidates(&self, canonical: &str) -> Vec<ProtocolDef> {
        let key = crate::generator::route_key(canonical);
        if let Some(hit) = self.cache.lock().unwrap().get(&key) {
            return hit.clone();
        }
        let mut cands = crate::commands::build_rich_ir_candidates(canonical, self.paths);
        // Route children may use a dialect spelling ("ISIS" vs the
        // canonical "IS-IS", "MODBUS_TCP" vs "Modbus TCP"): when the
        // exact spelling extracts no fields, retry with the canonical
        // name carrying the same route key — otherwise the empty result
        // would poison the shared cache for the canonical spelling too.
        if cands.iter().all(|d| d.fields.is_empty()) {
            if let Some(pn) = crate::name_mapping::protocol_table()
                .into_iter()
                .find(|p| crate::generator::route_key(&p.canonical) == key)
            {
                let retry =
                    crate::commands::build_rich_ir_candidates(&pn.canonical, self.paths);
                if retry.iter().any(|d| !d.fields.is_empty()) {
                    cands = retry;
                }
            }
        }
        self.cache.lock().unwrap().insert(key, cands.clone());
        cands
    }

    /// Best rich IR def for a canonical protocol (the head of the ranked
    /// candidate list; None when no source can build it).
    pub fn def_for(&self, canonical: &str) -> Option<ProtocolDef> {
        self.def_candidates(canonical).into_iter().next()
    }
}

/// Maximum layer chain depth (defensive: no stack can be deeper in practice).
const MAX_DEPTH: usize = 32;

/// Parse the exported_pdu TLV preamble: `tag 0x000C` (dissector name,
/// padded to 4 bytes) followed by TLVs until the 4-byte end marker
/// (tag 0, length 0). Returns the UpperPDU layer, the preamble length, and
/// the inner protocol named by the dissector TLV.
fn parse_upper_pdu(
    data: &[u8],
    offset: usize,
    target: Option<&str>,
) -> Option<(LayerInstance, usize, String)> {
    let (preamble_len, dissector) = upper_pdu_parts(data, offset)?;
    let canonical = match target {
        Some(t) => t.to_string(),
        None => crate::generator::canonical_for_upper_pdu(&dissector)?.to_string(),
    };
    let layer = LayerInstance {
        protocol: "UpperPDU".to_string(),
        dissector: Some(dissector),
        offset_bytes: offset,
        len_bytes: preamble_len,
        fields: Vec::new(),
        raw: HexBytes(data[offset..offset + preamble_len].to_vec()),
    };
    Some((layer, preamble_len, canonical.to_string()))
}

/// (preamble length incl. end marker, dissector name) of one exported_pdu
/// record starting at `offset`. TLVs are unpadded — Wireshark's exported_pdu
/// reader hands the inner dissector everything after the end marker, so a
/// padded name TLV would leak pad bytes into the inner payload.
pub fn upper_pdu_parts(data: &[u8], offset: usize) -> Option<(usize, String)> {
    let mut pos = offset;
    let mut dissector: Option<String> = None;
    for _ in 0..16 {
        if pos + 4 > data.len() {
            return None;
        }
        let tag = u16::from_be_bytes([data[pos], data[pos + 1]]);
        let len = u16::from_be_bytes([data[pos + 2], data[pos + 3]]) as usize;
        pos += 4;
        if tag == 0 {
            return Some((pos - offset, dissector?));
        }
        if pos + len > data.len() {
            return None;
        }
        if tag == 0x000C {
            let bytes = &data[pos..pos + len];
            dissector = Some(
                String::from_utf8_lossy(bytes)
                    .trim_end_matches('\0')
                    .to_string(),
            );
        }
        pos += len;
    }
    None
}

/// Parse one packet's bytes into protocol layers, starting from the link-type
/// root. Bytes not covered by any layer are left to the caller (payload).
pub fn parse_packet(data: &[u8], link_type: u32, ctx: &P2Context) -> Vec<LayerInstance> {
    parse_packet_as(data, link_type, ctx, None)
}

/// Parse with an optional target-protocol hint (decode-as semantics): after
/// an exported_pdu preamble, the hint names the inner protocol directly —
/// the dissector table is only consulted without one. The roundtrip scan
/// knows each template's protocol; generic dissectors ("fc.els" covers eight
/// ELS messages) cannot pick the right one from the preamble alone.
pub fn parse_packet_as(
    data: &[u8],
    link_type: u32,
    ctx: &P2Context,
    target: Option<&str>,
) -> Vec<LayerInstance> {
    let Some(root) = crate::generator::root_for_link_type_as(link_type, target) else {
        return Vec::new();
    };
    let mut layers = Vec::new();
    let mut offset = 0usize;
    let mut proto = root.to_string();
    for _ in 0..MAX_DEPTH {
        // exported_pdu (DLT_WIRESHARK_UPPER_PDU): a TLV preamble naming the
        // inner dissector, then the payload — no IR def describes the
        // preamble, so this arm runs before the def lookup and resolves the
        // inner protocol from the dissector table (or the decode-as target)
        if proto == "UpperPDU" {
            let Some((layer, preamble_len, inner)) = parse_upper_pdu(data, offset, target) else {
                break;
            };
            layers.push(layer);
            offset += preamble_len;
            if offset >= data.len() {
                break;
            }
            proto = inner;
            continue;
        }
        // Fits-aware def choice: try the ranked candidates until one's
        // minimum header fits the available bytes (etherparse's FC header
        // carries 13 fields but a 28-byte minimum — real FC frames are 24).
        // Child-room retry: an over-consuming def (tshark's LLC merges the
        // SNAP fields into its tree — an 8-byte minimum for a 3-byte
        // header) starves the layer it dispatches (STP needs 35 bytes but
        // only 30 remain); when the dispatched child cannot fit after the
        // candidate and no def of it re-describes the parent's bytes, yield
        // to the next (smaller) candidate. The first fitting candidate
        // remains the fallback when none yields a fittable child.
        let mut def = None;
        let mut first_fit = None;
        for cand in ctx.def_candidates(&proto) {
            let min_len = (cand.min_header_bits as usize + 7) / 8;
            if min_len == 0 || data.len().saturating_sub(offset) < min_len {
                continue;
            }
            let Some(parsed) = parse_layer(data, offset, &cand) else {
                continue;
            };
            if first_fit.is_none() {
                first_fit = Some((cand.clone(), parsed.clone()));
            }
            let avail_after = data.len().saturating_sub(offset + parsed.header_len);
            let avail = data.len().saturating_sub(offset);
            let dbg = std::env::var("P2_DEBUG").is_ok();
            if dbg {
                eprintln!(
                    "[p2] {} cand src={:?} name={} fields={} min={}b hdr={}b dispatch...",
                    proto,
                    cand.generation_source,
                    cand.name,
                    cand.fields.len(),
                    cand.min_header_bits,
                    parsed.header_len
                );
                if std::env::var("P2_DEBUG_FIELDS").is_ok() {
                    for f in &cand.fields {
                        eprintln!(
                            "[p2]   field {} @{} +{}",
                            f.name, f.offset_bits, f.size_bits
                        );
                    }
                }
            }
            match dispatch_child(ctx, target, &cand, &parsed.layer.fields, avail_after) {
                Some((next, route_field, route_value)) => {
                    let next_offset = offset + parsed.header_len;
                    if next_offset < data.len()
                        && !child_fits(ctx, next, data.len() - next_offset)
                        && overlay_child(ctx, next, route_field, route_value, data, offset, &cand)
                            .is_none()
                    {
                        if dbg {
                            eprintln!(
                                "[p2]   retry: child {} starved ({} bytes remain)",
                                next,
                                data.len() - next_offset
                            );
                        }
                        continue; // over-consuming def: try the next candidate
                    }
                    def = Some((cand, parsed));
                    break;
                }
                None => {
                    // Decode-as room: a LEAF candidate that consumes the
                    // whole record starves a decode-as target whose defs
                    // fit only part of it (CAN's 16-byte kernel frame def
                    // vs the 9-byte etherparse one — UDS/ISO-TP/OBD2 ride
                    // the frame payload). A dispatching parent is exempt:
                    // its child may arrive as an opcode overlay that
                    // re-describes the parent's own bytes (the iSCSI BHS
                    // *is* the opcode PDU), so "no room" would skip a
                    // correct def. Yield to a shorter def that leaves the
                    // target room; the greedy one remains the fallback
                    // when nothing shorter fits.
                    if let Some(t) = target {
                        if t != proto
                            && offset + parsed.header_len == data.len()
                            && ctx
                                .def_candidates(t)
                                .iter()
                                .any(|c| (c.min_header_bits as usize + 7) / 8 < avail)
                        {
                            if dbg {
                                eprintln!(
                                    "[p2]   retry: {} consumes the record; decode-as target {} needs room",
                                    cand.name, t
                                );
                            }
                            continue;
                        }
                    }
                    def = Some((cand, parsed)); // leaf: no child to starve
                    break;
                }
            }
        }
        if def.is_none() {
            def = first_fit;
        }
        let Some((def, mut parsed)) = def else {
            if std::env::var("P2_DEBUG").is_ok() {
                eprintln!(
                    "[p2] no fitting def for {} at offset {} (avail {})",
                    proto,
                    offset,
                    data.len().saturating_sub(offset)
                );
            }
            // Decode-as payload fallback: the walk stalled on a layer
            // with no def of its own. When an explicit target names a
            // protocol whose def fits the remaining bytes, dissect them
            // as the target (Wireshark's "Decode As" — e.g. a stock
            // DLT's root protocol has no IR def, but the scan's target
            // does). Never fires without a target, so untargeted parses
            // keep the bytes verbatim.
            decode_as_fallback(ctx, target, &proto, data, offset, &mut layers);
            break;
        };
        // Resolve the next layer before fixing this layer's display length:
        // a dispatching parent covers only its header.
        let avail_after = data.len().saturating_sub(offset + parsed.header_len);
        match dispatch_child(ctx, target, &def, &parsed.layer.fields, avail_after) {
            Some((next, route_field, route_value)) => {
                // An opcode-overlay child re-describes the parent's own bytes
                // (the iSCSI BHS *is* the opcode-specific PDU; an ICReq record
                // is the 8-byte common header plus 8 more PDU bytes) and
                // REPLACES the parent — whether or not bytes remain after
                // the parent's header. Falcon switch-header chains stack
                // overlays on overlays (version switch header → packet-type
                // switch header → message, all re-describing the same bytes):
                // keep replacing while the overlay itself dispatches a
                // deeper overlay, so the deepest message layer wins. A
                // terminal overlay (iSCSI BHS → opcode PDU, NVMe/TCP common
                // header → PDU — no deeper route) is pushed as-is.
                if let Some((overlay, ov_def)) =
                    overlay_child(ctx, &next, route_field, route_value, data, offset, &def)
                {
                    let mut cur_layer = overlay;
                    let mut cur_def = ov_def;
                    // A child the terminal overlay dispatched that does not
                    // re-describe it: the walk continues sequentially after
                    // the overlay instead of stopping (the parser's
                    // overlay-then-sequential shape — UET: the PDS packet
                    // overlays the prologue, then the SES layer follows;
                    // without this the PDS packet's tail could never claim).
                    let mut seq_child: Option<String> = None;
                    let mut seq_child_len = 0usize;
                    loop {
                        let avail = data.len().saturating_sub(offset + cur_layer.len_bytes);
                        match dispatch_child(
                            ctx,
                            target,
                            &cur_def,
                            &cur_layer.fields,
                            avail,
                        ) {
                            Some((next2, rf2, rv2)) => {
                                match overlay_child(
                                    ctx, &next2, rf2, rv2, data, offset, &cur_def,
                                ) {
                                    Some((deeper_layer, deeper_def)) => {
                                        cur_layer = deeper_layer;
                                        cur_def = deeper_def;
                                    }
                                    None => {
                                        let cur_len = cur_layer.len_bytes;
                                        layers.push(cur_layer);
                                        if offset + cur_len < data.len() {
                                            seq_child = Some(next2.to_string());
                                            seq_child_len = cur_len;
                                        }
                                        break;
                                    }
                                }
                            }
                            None => {
                                layers.push(cur_layer);
                                break;
                            }
                        }
                    }
                    if let Some(next2) = seq_child {
                        proto = next2;
                        offset += seq_child_len;
                        continue;
                    }
                    break;
                }
                let next_offset = offset + parsed.header_len;
                if next_offset >= data.len() {
                    // The dispatch consumed the whole record and no child
                    // re-describes it: the record is just the parent's header.
                    layers.push(parsed.layer);
                    break;
                }
                if parsed.layer.len_bytes > parsed.header_len {
                    parsed.layer.len_bytes = parsed.header_len;
                    parsed.layer.raw.0.truncate(parsed.header_len);
                }
                layers.push(parsed.layer);
                proto = next.to_string();
                offset = next_offset;
            }
            None => {
                layers.push(parsed.layer);
                // Decode-as payload fallback: the carrier parsed but
                // routes nowhere (market data on arbitrary per-capture
                // ports — ITCH/EOBI/PITCH over UDP/TCP — payload
                // protocols with no static route: Modbus, SDP, SCSI,
                // ISUP…). With an explicit target whose def fits the
                // remaining payload bytes, dissect them as the target
                // — Wireshark's "Decode As" semantics. Untargeted
                // parses keep payloads verbatim (no phantom layers:
                // netlink-attr captures stay the Netlink layer).
                decode_as_fallback(
                    ctx,
                    target,
                    &def.name,
                    data,
                    offset + parsed.header_len,
                    &mut layers,
                );
                break;
            }
        }
    }
    layers
}

/// Decode-as payload fallback, shared by the two stall points of
/// [`parse_packet_as`] (no def for the current layer; carrier with no
/// route to a child): try the TARGET's def candidates on the
/// remaining bytes and push the first one that fits with ≥1 field.
/// Only ever called with an explicit target hint.
fn decode_as_fallback(
    ctx: &P2Context,
    target: Option<&str>,
    current: &str,
    data: &[u8],
    offset: usize,
    layers: &mut Vec<LayerInstance>,
) {
    let Some(target) = target else { return };
    if target == current || offset >= data.len() {
        return;
    }
    for cand in ctx.def_candidates(target) {
        if cand.name == current {
            continue;
        }
        if let Some(parsed) = parse_layer(data, offset, &cand) {
            if !parsed.layer.fields.is_empty() {
                if std::env::var("P2_DEBUG").is_ok() {
                    eprintln!(
                        "[p2] decode-as fallback: {} at offset {} ({} fields)",
                        target,
                        offset,
                        parsed.layer.fields.len()
                    );
                }
                layers.push(parsed.layer);
                return;
            }
        }
    }
}

/// One parsed layer plus the header length used for chaining.
#[derive(Clone)]
struct ParsedLayer {
    layer: LayerInstance,
    /// Bytes the next layer starts at (header length, options included).
    header_len: usize,
}

/// Extract one layer's fields from `data` at `offset` using the IR def.
fn parse_layer(data: &[u8], offset: usize, def: &ProtocolDef) -> Option<ParsedLayer> {
    let min_len = (def.min_header_bits as usize + 7) / 8;
    let avail = data.len().saturating_sub(offset);
    if avail < min_len || min_len == 0 {
        if std::env::var("P2_DEBUG").is_ok() {
            eprintln!(
                "[p2] parse_layer {} rejected: avail {} < min {}",
                def.name, avail, min_len
            );
        }
        return None;
    }
    let layer = &data[offset..];

    let mut fields = Vec::with_capacity(def.fields.len());
    for f in &def.fields {
        // Fixed-header fields only (matches `serialize_header`; options and
        // trailing variable parts arrive with Phase 5)
        if f.size_bits == 0 || f.offset_bits + f.size_bits > def.min_header_bits {
            continue;
        }
        let Some(raw) = extract_field_bits(layer, f) else {
            continue;
        };
        fields.push(FieldValue {
            name: f.name.clone(),
            offset_bits: f.offset_bits,
            size_bits: f.size_bits,
            raw,
            value: None,
            show: None,
        });
    }

    let header_len = header_length(def, &fields, min_len, avail);
    // Fields past the effective header describe the NEXT layer's bytes
    // (tshark's LLC tree carries the SNAP fields — llc.oui/llc.type sit
    // past the 3-byte LLC header the control byte demands); keeping them
    // would mis-align the layer's emission against its length.
    let header_bits = header_len * 8;
    fields.retain(|f| f.offset_bits as usize + f.size_bits as usize <= header_bits);
    let extent = layer_extent(def, &fields, header_len, avail);
    Some(ParsedLayer {
        layer: LayerInstance {
            protocol: def.name.clone(),
            dissector: None,
            offset_bytes: offset,
            len_bytes: extent,
            fields,
            raw: HexBytes(layer[..extent].to_vec()),
        },
        header_len,
    })
}

/// Header length (where the next layer starts): a length field with a
/// multiplier counts header units (IPv4 ihl×4, TCP data_offset×4); otherwise
/// the minimum header.
///
/// Not every source marks its length fields (`is_length`), so well-known
/// header-length fields carry their semantics here — the same protocol
/// knowledge the generator's fixups encode (`fixup_ipv4`, `fixup_ipv6`, …).
/// (name, multiplier, additional octets)
const KNOWN_HEADER_LENGTH_FIELDS: &[(&str, u32, u32)] = &[
    ("ihl", 4, 0),         // IPv4: 32-bit words
    ("doff", 4, 0),        // kernel tcphdr
    ("dataofs", 4, 0),     // scapy TCP
    ("data_offset", 4, 0), // embedded TCP
    ("hdr_ext_len", 8, 8), // IPv6 EH: 8-octet units after the first 8
];

fn header_length(def: &ProtocolDef, fields: &[FieldValue], min_len: usize, avail: usize) -> usize {
    for f in &def.fields {
        if !f.is_length {
            continue;
        }
        if f.offset_bits + f.size_bits > def.min_header_bits {
            continue;
        }
        let Some(mult) = f.length_multiplier.filter(|m| *m > 1) else {
            continue;
        };
        if let Some(v) = field_u64(fields, &f.name) {
            let len = v as usize * mult as usize;
            if len >= min_len && offset_fits(len, avail) {
                return len;
            }
        }
    }
    // Well-known length fields the source didn't mark: trust the wire value
    // over the def's (possibly inflated) minimum — e.g. scapy models IPv4
    // `options` into min_header_bits=22 even when ihl says 20
    for (name, mult, add) in KNOWN_HEADER_LENGTH_FIELDS {
        if let Some(v) = field_u64(fields, name) {
            let len = v as usize * *mult as usize + *add as usize;
            if len >= 8 && offset_fits(len, avail) {
                return len;
            }
        }
    }
    // IEEE 802.2 LLC: DSAP+SSAP+control — the tshark def carries the SNAP
    // subtree in its field list (an 8-byte minimum); on the wire the header
    // is 3 bytes (unnumbered control 0x03) or 4 (extended control).
    if crate::generator::route_key(&def.name) == "llc" {
        let ctrl = field_u64(fields, "control")
            .or_else(|| field_u64(fields, "ctrl"))
            .or_else(|| field_u64(fields, "llc.control"));
        if let Some(c) = ctrl {
            let len = if c & 0x3 == 0x3 { 3 } else { 4 };
            if offset_fits(len, avail) {
                return len;
            }
        }
    }
    min_len
}

/// Display length (what the layer covers): a plain length field's value
/// (UDP length, IPv4 total_length) clamped to the captured bytes; falls back
/// to the header length.
fn layer_extent(
    def: &ProtocolDef,
    fields: &[FieldValue],
    header_len: usize,
    avail: usize,
) -> usize {
    for f in &def.fields {
        if !f.is_length || f.length_multiplier.filter(|m| *m > 1).is_some() {
            continue;
        }
        if f.offset_bits + f.size_bits > def.min_header_bits {
            continue;
        }
        let Some(v) = field_u64(fields, &f.name) else {
            continue;
        };
        // IPv6 payload_length counts bytes after the fixed 40-byte header
        // (name-keyed, same special case as the generator's fixups)
        let len = if f.name == "payload_length" {
            v as usize + 40
        } else {
            v as usize
        };
        if len >= header_len && offset_fits(len, avail) {
            return len.min(avail);
        }
    }
    header_len.min(avail)
}

fn offset_fits(len: usize, avail: usize) -> bool {
    len > 0 && len <= avail
}

/// The field's raw wire bits, packed right-justified into whole bytes:
/// sub-byte fields carry their masked value (IPv4 version → `04` for `0x45…`),
/// so `raw_to_u64` decodes the numeric value directly. Byte-aligned fields
/// copy their bytes verbatim.
pub fn extract_field_bits(layer: &[u8], f: &FieldDef) -> Option<HexBytes> {
    let off = f.offset_bits as usize;
    let size = f.size_bits as usize;
    if size == 0 || off + size > layer.len() * 8 {
        return None;
    }
    let out_len = (size + 7) / 8;
    let mut out = vec![0u8; out_len];
    if off % 8 == 0 && size % 8 == 0 {
        out.copy_from_slice(&layer[off / 8..off / 8 + size / 8]);
        return Some(HexBytes(out));
    }
    // Unaligned / sub-byte: gather bits right-justified. The field's last
    // bit lands at bit 0 of the packed bytes.
    let pad = out_len * 8 - size;
    for (i, out_byte) in out.iter_mut().enumerate() {
        for j in 0..8 {
            let bit = i * 8 + j; // position within the packed output
            if bit < pad || bit >= pad + size {
                continue;
            }
            let src_bit = off + (bit - pad);
            let byte = layer[src_bit / 8];
            let mask = 1u8 << (7 - (src_bit % 8));
            if byte & mask != 0 {
                *out_byte |= 1u8 << (7 - (bit % 8));
            }
        }
    }
    Some(HexBytes(out))
}

/// Decode a parsed field's raw bits as an unsigned integer (big-endian
/// over the packed bytes; sub-byte fields decode their masked bits).
pub fn field_u64(fields: &[FieldValue], name: &str) -> Option<u64> {
    let fv = fields.iter().find(|v| v.name == name)?;
    raw_to_u64(&fv.raw.0)
}

/// Big-endian decode of up to 8 packed bytes.
pub fn raw_to_u64(raw: &[u8]) -> Option<u64> {
    if raw.len() > 8 {
        return None;
    }
    let mut v: u64 = 0;
    for b in raw {
        v = (v << 8) | *b as u64;
    }
    Some(v)
}

/// Serialize one packet's IR back to bytes — preserve mode (plan §3.4).
///
/// Layers must tile the packet contiguously; the trailing payload is copied
/// verbatim. Described fields (≤64 bits) are re-packed from their extracted
/// values through `pack_field` — the same packing the generator uses — so the
/// round trip exercises the extract/pack pair as two independent code paths.
/// Fields wider than 64 bits and bytes no field describes pass through from
/// the layer's raw bytes. Fixups (checksums, lengths) stay off: the values
/// came from the wire. Target: byte-exact.
pub fn serialize_packet_preserve(
    layers: &[LayerInstance],
    payload: &[u8],
    packet_len: usize,
) -> Result<Vec<u8>, String> {
    let mut buf = vec![0u8; packet_len];
    let mut cursor = 0usize;
    for layer in layers {
        if layer.offset_bytes != cursor {
            return Err(format!(
                "coverage hole at byte {}: layer '{}' starts at byte {}",
                cursor, layer.protocol, layer.offset_bytes
            ));
        }
        let raw = &layer.raw.0;
        if raw.is_empty() {
            return Err(format!("layer '{}' has no bytes", layer.protocol));
        }
        if cursor + raw.len() > packet_len {
            return Err(format!(
                "layer '{}' extends past the packet: {} + {} > {}",
                layer.protocol,
                cursor,
                raw.len(),
                packet_len
            ));
        }
        buf[cursor..cursor + raw.len()].copy_from_slice(raw);
        let base = cursor;
        let layer_end = cursor + raw.len();
        for fv in &layer.fields {
            if fv.size_bits == 0 || fv.size_bits > 64 {
                continue; // no u64 value; raw bytes already carry the field
            }
            if fv.offset_bits + fv.size_bits > (raw.len() * 8) as u32 {
                continue;
            }
            let Some(value) = raw_to_u64(&fv.raw.0) else {
                continue;
            };
            let fd = crate::ir::FieldDef::new(
                &fv.name,
                fv.offset_bits,
                fv.size_bits,
                crate::ir::FieldType::Uint,
            );
            crate::generator::pcap::pack_field(&mut buf[base..layer_end], &fd, value);
        }
        cursor = layer_end;
    }
    if cursor + payload.len() != packet_len {
        return Err(format!(
            "payload tiling: layers cover {} bytes, payload is {}, packet is {}",
            cursor,
            payload.len(),
            packet_len
        ));
    }
    buf[cursor..].copy_from_slice(payload);
    Ok(buf)
}

/// A dispatched child route: (child protocol, route field, route value).
type ChildRoute = (&'static str, &'static str, u64);

/// Pick the next layer after `def`: a routing-table entry whose dispatch
/// field carries the routed value, an `_always` child the target names, or
/// (for ether_type dispatchers) an inherited Ethernet route — see
/// `dispatch_child_via`.
fn dispatch_child(
    ctx: &P2Context,
    target: Option<&str>,
    def: &ProtocolDef,
    fields: &[FieldValue],
    avail_after: usize,
) -> Option<ChildRoute> {
    // Decode-as preference: when the scan names this template's protocol
    // and the target's own route fires on the parsed field value, prefer it
    // over an earlier generic route — GVRP and MVRP share ether_type
    // 0x88F5, MLD and MLDv2_Query share ICMPv6 type 130, GTP_V0 and
    // GTP_Prime share udp 3386, CARP and VRRP share ip proto 112,
    // GRE_Cisco and GRE share ip proto 47: first-match would shadow the
    // target layer, and the scan would grade the record as passthrough
    // (byte-exact file, never its own layer).
    if let Some(tk) = target.map(crate::generator::route_key) {
        for (child, parent, rf, rv) in crate::generator::stack_routes() {
            if *rf == "_always"
                || crate::generator::route_key(child) != tk
                || crate::generator::route_key(parent) != crate::generator::route_key(&def.name)
            {
                continue;
            }
            if route_field_value(def, fields, rf).is_some_and(|v| v == *rv)
                && child_fits(ctx, child, avail_after)
            {
                return Some((child.clone(), rf.clone(), *rv));
            }
        }
    }
    if let Some(r) = dispatch_child_via(def, fields, &crate::generator::route_key(&def.name)) {
        return Some(r);
    }
    // Ethertype fallback: an ether_type dispatch field means the parent
    // forwards the Ethernet namespace (VLAN 0x8100 → IPv4 0x0800 → …)
    if def
        .dispatch_field
        .as_deref()
        .is_some_and(|f| name_eq(f, "ether_type"))
    {
        if let Some(r) = dispatch_child_via(def, fields, "ethernet") {
            return Some(r);
        }
    }
    // IEEE 802.3 length field: an ether_type value below 1536 is a LENGTH —
    // the payload is 802.3 (LLC: DSAP/SSAP/control), not an ethertype-keyed
    // protocol (the legacy ("LLC", "Ethernet_802_3", "_always", 0) route
    // could never fire: no parse produces an "Ethernet_802_3" layer).
    // Ethernet-only: the ether_type aliases include "type", and any other
    // parent with a small type value (PIM, MSDP, CARP …) would leak a
    // phantom LLC layer.
    if crate::generator::route_key(&def.name) == "ethernet"
        && route_field_value(def, fields, "ether_type").is_some_and(|v| v < 1500)
        && child_fits(ctx, "LLC", avail_after)
    {
        return Some(("LLC", "ether_type", 0));
    }
    // `_always` routes: the child always follows the parent — the dispatch
    // field lives in the child, not the parent (SCTP chunks after the
    // common header, EAP after EAPOL). Follow only under a decode-as
    // target (the roundtrip scan names the template's protocol) AND when
    // the routed child is either the target itself or an intermediate
    // ancestor of it (BT_RFCOMM needs the L2CAP hop after HCI_ACL:
    // ("L2CAP", "HCI_ACL", "_always", 0)); generic parses keep the payload
    // verbatim so netlink-attribute captures cannot gain phantom child
    // layers.
    if let Some(tk) = target.map(crate::generator::route_key) {
        let mut ancestors: Vec<String> = Vec::new();
        let mut cur = tk.clone();
        for _ in 0..32 {
            let Some(next) = crate::generator::stack_routes()
                .iter()
                .find(|(c, _, _, _)| crate::generator::route_key(c) == cur)
                .map(|(_, p, _, _)| crate::generator::route_key(p))
            else {
                break;
            };
            if next == cur || ancestors.iter().any(|a| *a == next) {
                break;
            }
            ancestors.push(next.clone());
            cur = next;
        }
        for (child, parent, rf, rv) in crate::generator::stack_routes() {
            if *rf != "_always"
                || crate::generator::route_key(parent) != crate::generator::route_key(&def.name)
            {
                continue;
            }
            let ck = crate::generator::route_key(child);
            let on_path = ck == tk || ancestors.iter().any(|a| *a == ck);
            if on_path && child_fits(ctx, child, avail_after) {
                return Some((child, rf, *rv));
            }
        }
    }
    None
}

/// Does any def of `child` fit `avail` bytes? (Ranked candidates; a
/// 0-field or oversized def cannot describe the payload.) Note the
/// name-mapping fallback anchors with its own declared minimum (RTP's is
/// 12 bytes — the scapy def's 14-byte claim starves a 6-byte h264
/// payload and the walk retries the shorter def), while a 1-byte
/// fallback lets a variable target ride its UDP route (RTP_OPUS).
fn child_fits(ctx: &P2Context, child: &str, avail: usize) -> bool {
    ctx.def_candidates(child)
        .iter()
        .chain(crate::generator::pcap::embedded_proto(child).iter())
        .any(|c| {
            let min = (c.min_header_bits as usize + 7) / 8;
            min > 0 && min <= avail
        })
}

/// An opcode-style dispatch whose child would start past the record end
/// re-describes the parent's own bytes: the iSCSI BHS *is* the
/// opcode-specific PDU (Wireshark dissects the BHS as the specific PDU's
/// subtree). The overlay replaces the generic parent layer only when the
/// child's def fits the parent's bytes and restates the dispatch field
/// with the routed value — a bare Ethernet+IPv4 record must not
/// mis-dispatch (the IPv4 def carries no ether_type field, so it cannot
/// restate the route).
fn overlay_child(
    ctx: &P2Context,
    child: &str,
    route_field: &str,
    route_value: u64,
    data: &[u8],
    offset: usize,
    parent_def: &ProtocolDef,
) -> Option<(LayerInstance, ProtocolDef)> {
    for cand in ctx
        .def_candidates(child)
        .into_iter()
        .chain(crate::generator::pcap::embedded_proto(child))
    {
        if !overlay_def_match(parent_def, &cand, route_field) {
            continue;
        }
        let Some(parsed) = parse_layer(data, offset, &cand) else {
            continue;
        };
        let restates = parsed.layer.fields.iter().any(|f| {
            is_route_field(&f.name, route_field) && raw_to_u64(&f.raw.0) == Some(route_value)
        });
        if restates {
            return Some((parsed.layer, cand));
        }
    }
    None
}

/// Does `child` describe an opcode-overlay of `parent`: the child
/// re-describes the parent's own bytes from the same origin — it restates
/// the dispatch field at the parent's dispatch offset (a VLAN tag cannot
/// overlay the Ethernet header it hangs from: its ether_type sits 16 bits
/// in, not at Ethernet's offset 96). Structural min-header coverage is NOT
/// a gate: a kernel child struct may be nominally smaller than the parent
/// (iscsi_scsi_req's 33 bytes vs the 48-byte BHS) while still re-describing
/// every parent byte.
pub(crate) fn overlay_def_match(
    parent_def: &ProtocolDef,
    child_def: &ProtocolDef,
    route_field: &str,
) -> bool {
    // A child whose every field carries a foreign dissector prefix is
    // another protocol's tree (tshark's SNAP def = the LLC subtree) — its
    // "restate" is vacuous and must not replace the parent layer.
    if crate::commands::all_fields_foreign(child_def) {
        return false;
    }
    let Some(parent_offset) = parent_def
        .fields
        .iter()
        .find(|f| is_route_field(&f.name, route_field))
        .map(|f| f.offset_bits)
    else {
        return false;
    };
    child_def
        .fields
        .iter()
        .any(|f| is_route_field(&f.name, route_field) && f.offset_bits == parent_offset)
}

fn dispatch_child_via(
    def: &ProtocolDef,
    fields: &[FieldValue],
    parent_key: &str,
) -> Option<ChildRoute> {
    for (child, parent, route_field, route_value) in crate::generator::stack_routes() {
        if crate::generator::route_key(parent) != parent_key {
            continue;
        }
        if *route_field == "_always" {
            continue; // followed only via the decode-as target (dispatch_child)
        }
        if let Some(v) = route_field_value(def, fields, route_field) {
            if v == *route_value {
                return Some((child, route_field, *route_value));
            }
        }
        // Port dispatch is bidirectional: server→client packets carry the
        // well-known port as source, not destination
        let alt = if *route_field == "dst_port" {
            Some("src_port")
        } else if *route_field == "src_port" {
            Some("dst_port")
        } else {
            None
        };
        if let Some(alt) = alt {
            if let Some(v) = route_field_value(def, fields, alt) {
                if v == *route_value {
                    return Some((child, route_field, *route_value));
                }
            }
        }
    }
    None
}

/// Route dispatch-field dialect groups: the routing table's field names vs
/// the spellings each IR source uses (kernel `h_proto`/`dest`, scapy
/// `proto`/`sport`, embedded `ether_type`). Separator-insensitive comparison
/// alone doesn't cross dialects, so dispatch fields get explicit synonyms.
const ROUTE_FIELD_ALIASES: &[(&str, &[&str])] = &[
    (
        "ether_type",
        &[
            "ethertype",
            "type",
            "h_proto",
            "eth_proto",
            "ether_proto",
            "proto_id",
        ],
    ),
    (
        "protocol",
        &[
            "proto",
            "next_protocol",
            "ip_proto",
            "protocol_num",
            "next_proto",
            "protonum",
        ],
    ),
    ("next_header", &["nexthdr", "nxt", "next_header_raw", "nh"]),
    (
        "dst_port",
        &[
            "dest",
            "dport",
            "destination_port",
            "dest_port",
            "destination",
        ],
    ),
    ("src_port", &["source", "sport", "source_port"]),
    (
        "protocol_type",
        &["proto", "protocol", "next_proto", "etype", "protocol_id"],
    ),
    ("packet_type", &["type", "packettype"]),
    ("opcode", &["op_code", "operation", "cmd", "command"]),
    ("lnh", &["lnh", "next_header"]),
    ("cid", &["cid", "channel_id"]),
    (
        "protocol_id",
        &["protocol_id", "proto_id", "protocol", "proto"],
    ),
    // ICMPv6 subtype dispatch: the kernel/tshark def spells the route's
    // "type" field icmp6_type (MLD 130, MLDv2_Report 143, IPv6_ND 135 …).
    ("type", &["icmp6_type", "icmpv6_type"]),
    // IEEE 802.2: the tshark LLC def prefixes every field (llc.dsap …)
    ("dsap", &["llc.dsap", "dsap"]),
    ("ssap", &["llc.ssap", "ssap"]),
    // FC: the kernel fc_frame_header spells the embedded def's "type"
    // field fh_type (storage/proto_fc.h) — both dialects dispatch children
    ("fh_type", &["fh_type", "type", "fc_type"]),
];

/// Whether an IR field name is a dialect spelling of the route's dispatch
/// field.
fn is_route_field(field_name: &str, route_field: &str) -> bool {
    if name_eq(field_name, route_field) {
        return true;
    }
    // Tshark template defs carry dotted field names — the IB claim's
    // BTH def reads its opcode as "infiniband.bth.opcode" — and the
    // route tables are curated in leaf form ("opcode"). A dotted name
    // whose leaf segment is the route field is the same wire bit.
    if let Some(leaf) = field_name.rsplit('.').next() {
        if !leaf.is_empty() && name_eq(leaf, route_field) {
            return true;
        }
    }
    ROUTE_FIELD_ALIASES
        .iter()
        .find(|(rf, _)| rf == &route_field)
        .map(|(_, aliases)| aliases.iter().any(|a| name_eq(field_name, a)))
        .unwrap_or(false)
}

/// Read a dispatch field's value: matches the route's field name (with its
/// dialect synonyms) against the def's field name or any of its source
/// names (kernel/scapy/… spellings).
fn route_field_value(def: &ProtocolDef, fields: &[FieldValue], route_field: &str) -> Option<u64> {
    let matches = |names: &std::collections::BTreeMap<String, String>| {
        names.values().any(|n| is_route_field(n, route_field))
    };
    for f in &def.fields {
        if is_route_field(&f.name, route_field) || matches(&f.source_names) {
            if let Some(fv) = fields.iter().find(|v| v.name == f.name) {
                return field_value_u64(f, &fv.raw.0);
            }
        }
    }
    None
}

/// Decode a field's raw bytes honoring the def's byte order: little-endian
/// route fields (L2CAP cid/psm) must compare as the route value, not the
/// big-endian reading `raw_to_u64` produces.
fn field_value_u64(f: &crate::ir::FieldDef, raw: &[u8]) -> Option<u64> {
    if raw.len() > 8 {
        return None;
    }
    if f.endian == crate::ir::Endian::Little {
        let mut v: u64 = 0;
        for b in raw.iter().rev() {
            v = (v << 8) | *b as u64;
        }
        return Some(v);
    }
    raw_to_u64(raw)
}

/// Case/separator-insensitive field-name comparison (route "ether_type" vs
/// IR "ethertype", kernel "h_proto" only matches if a source name agrees).
fn name_eq(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b) || crate::generator::route_key(a) == crate::generator::route_key(b)
}

#[allow(unused)] // FieldType/Endian carry Phase 5 semantics
fn _phase5(_f: &FieldDef, _t: FieldType, _e: Endian) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_extract_bits_byte_aligned() {
        let layer = [0x45, 0x00, 0x00, 0x1c];
        let f = FieldDef::new("total_length", 16, 16, FieldType::Uint);
        assert_eq!(
            extract_field_bits(&layer, &f).unwrap(),
            HexBytes(vec![0x00, 0x1c])
        );
    }

    #[test]
    fn test_extract_bits_sub_byte_msb_first() {
        // IPv4 version/ihl from 0x45: version(4b)=4, ihl(4b)=5
        let layer = [0x45];
        let version = FieldDef::new("version", 0, 4, FieldType::Uint);
        let ihl = FieldDef::new("ihl", 4, 4, FieldType::Uint);
        assert_eq!(
            extract_field_bits(&layer, &version).unwrap(),
            HexBytes(vec![0x04])
        );
        assert_eq!(
            extract_field_bits(&layer, &ihl).unwrap(),
            HexBytes(vec![0x05])
        );
        // IPv4 flags(3b@48) + fragment_offset(13b@51) from 0x4F/0xFF
        let layer = [0x45, 0x00, 0x00, 0x1c, 0x00, 0x00, 0x4f, 0xff];
        let flags = FieldDef::new("flags", 48, 3, FieldType::Flags);
        let frag = FieldDef::new("fragment_offset", 51, 13, FieldType::Uint);
        assert_eq!(
            extract_field_bits(&layer, &flags).unwrap(),
            HexBytes(vec![0x02])
        ); // DF
        assert_eq!(
            extract_field_bits(&layer, &frag).unwrap(),
            HexBytes(vec![0x0f, 0xff])
        );
    }

    #[test]
    fn test_extract_bits_out_of_bounds() {
        let layer = [0x45, 0x00];
        let f = FieldDef::new("in_bounds", 8, 8, FieldType::Uint);
        assert!(extract_field_bits(&layer, &f).is_some());
        let f = FieldDef::new("too_far", 9, 8, FieldType::Uint);
        assert!(extract_field_bits(&layer, &f).is_none());
        // Beyond the fixed header is the caller's decision, not the
        // extractor's (bounds are against the bytes handed in)
        let f = FieldDef::new("overrun", 0, 24, FieldType::Uint);
        assert!(extract_field_bits(&layer, &f).is_none());
    }

    #[test]
    fn test_raw_to_u64() {
        assert_eq!(raw_to_u64(&[0x01, 0x02]), Some(0x0102));
        assert_eq!(raw_to_u64(&[0x04]), Some(4));
        assert_eq!(raw_to_u64(&[0; 9]), None);
    }

    #[test]
    fn test_parse_packet_dns_template_stack() {
        // Real dns.pcap template: Ethernet → IPv4 → UDP → DNS (P2 walks the
        // bytes via the embedded defs + STACK_ROUTES)
        let paths = crate::SourcePaths::default();
        let ctx = P2Context::new(&paths);
        let bytes = std::fs::read("pcap_templates/dns.pcap").unwrap();
        let parsed = crate::pcapfile::read_pcap(&bytes).unwrap();
        let pkt = &parsed.packets[0];
        let layers = parse_packet(&pkt.data, parsed.link_type(), &ctx);

        let names: Vec<&str> = layers.iter().map(|l| l.protocol.as_str()).collect();
        assert_eq!(names, ["Ethernet", "IPv4", "UDP", "DNS"], "stack chain");
        // Offsets match tshark's: eth@0 ip@14 udp@34 dns@42
        assert_eq!(layers[0].offset_bytes, 0);
        assert_eq!(layers[1].offset_bytes, 14);
        assert_eq!(layers[1].len_bytes, 20); // ihl*4
        assert_eq!(layers[2].offset_bytes, 34);
        assert_eq!(layers[2].len_bytes, 8);
        assert_eq!(layers[3].offset_bytes, 42);
        // Field values: eth 3, ip 12, udp 4 (DNS def has no kernel struct)
        assert_eq!(layers[0].fields.len(), 3);
        assert_eq!(layers[1].fields.len(), 12);
        assert_eq!(layers[2].fields.len(), 4);
        // ip.proto == 17 (UDP)
        let proto = layers[1]
            .fields
            .iter()
            .find(|f| f.name == "protocol")
            .unwrap();
        assert_eq!(raw_to_u64(&proto.raw.0), Some(17));
        // udp dst port 53
        let dport = layers[2]
            .fields
            .iter()
            .find(|f| f.name == "dst_port")
            .unwrap();
        assert_eq!(raw_to_u64(&dport.raw.0), Some(53));
    }

    #[test]
    fn test_parse_packet_vlan_template() {
        // vlan.pcap is a bare Ethernet+VLAN header (inner ethertype 0x0000,
        // no payload): the chain covers both layers and stops cleanly.
        // The ethertype fallback is exercised by the QinQ/double-tag case in
        // the crosscheck corpus.
        let paths = crate::SourcePaths::default();
        let ctx = P2Context::new(&paths);
        let bytes = std::fs::read("pcap_templates/vlan.pcap").unwrap();
        let parsed = crate::pcapfile::read_pcap(&bytes).unwrap();
        let pkt = &parsed.packets[0];
        let layers = parse_packet(&pkt.data, parsed.link_type(), &ctx);
        let names: Vec<&str> = layers.iter().map(|l| l.protocol.as_str()).collect();
        assert_eq!(names, ["Ethernet", "VLAN"], "stack chain");
        let vlan = &layers[1];
        assert_eq!(vlan.offset_bytes, 14);
        assert_eq!(vlan.len_bytes, 4);
        assert_eq!(vlan.fields.len(), 4);
        let get = |n: &str| raw_to_u64(&vlan.fields.iter().find(|f| f.name == n).unwrap().raw.0);
        assert_eq!(get("priority"), Some(0));
        assert_eq!(get("dei"), Some(0));
        assert_eq!(get("vid"), Some(1)); // TCI 0x0001
        assert_eq!(get("ether_type"), Some(0x0000));
    }

    /// Extract/pack are inverses: serialize_packet_preserve rebuilds the
    /// exact wire bits from extracted values, including sub-byte fields.
    #[test]
    fn preserve_serializer_inverts_extraction() {
        let mut layer_bytes = vec![0u8; 8];
        // Field A: 3 bits at offset 5; Field B: 12 bits at offset 24;
        // Field C: 48 bits at offset 16 — exercise sub-byte, byte-aligned,
        // and >32-bit packing through pack_field
        let fa = crate::ir::FieldDef::new("a", 5, 3, crate::ir::FieldType::Uint);
        let fb = crate::ir::FieldDef::new("b", 24, 12, crate::ir::FieldType::Uint);
        let fc = crate::ir::FieldDef::new("c", 16, 48, crate::ir::FieldType::Uint);
        // seed distinct bit patterns via packing
        crate::generator::pcap::pack_field(&mut layer_bytes, &fa, 0b101);
        crate::generator::pcap::pack_field(&mut layer_bytes, &fb, 0x9A7);
        crate::generator::pcap::pack_field(&mut layer_bytes, &fc, 0x010203040506);
        let fields = [&fa, &fb, &fc]
            .iter()
            .map(|f| FieldValue {
                name: f.name.clone(),
                offset_bits: f.offset_bits,
                size_bits: f.size_bits,
                raw: extract_field_bits(&layer_bytes, f).unwrap(),
                value: None,
                show: None,
            })
            .collect::<Vec<_>>();
        let layer = crate::packet_ir::LayerInstance {
            protocol: "T".into(),
            dissector: None,
            offset_bytes: 0,
            len_bytes: 8,
            fields,
            raw: crate::packet_ir::HexBytes(layer_bytes.clone()),
        };
        // Blank buffer: every described bit must come back from the values
        let blank = vec![0u8; 8];
        let layer_blank = crate::packet_ir::LayerInstance {
            raw: crate::packet_ir::HexBytes(blank),
            ..layer.clone()
        };
        let out = serialize_packet_preserve(std::slice::from_ref(&layer_blank), &[], 8)
            .expect("serialize");
        assert_eq!(out, layer_bytes, "preserve must rebuild the exact bits");
    }
}
