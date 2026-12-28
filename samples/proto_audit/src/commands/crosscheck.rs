//! `crosscheck`: P1 (tshark PDML) vs P2 (native IR parser) agreement report
//! (pcap round-trip plan, Phase 3).
//!
//! P2 (`packet_parser`) walks packet bytes with the tool's own merged IR;
//! P1 is tshark. This command runs both over the same capture and joins:
//!
//! - **layers** by canonical protocol name in stack order;
//! - **field values** by byte range within a layer pair: a byte-aligned P2
//!   field joins the P1 field covering the same bytes; a sub-byte P2 field
//!   (IR offsets are bit-granular) joins the P1 field whose byte range
//!   contains it, and its masked bits are compared against the P1 raw bytes.
//!
//! Disagreements fall into explained classes: `p1_only` (tshark
//! heuristic/generated fields, sub-byte splits tshark shows separately, and
//! app-layer fields beyond the IR's fixed header), `byte_mismatch` (same
//! range, different bits — a def or parser bug), and `p2_only` (IR fields
//! tshark doesn't surface).
//!
//! `--gold-scan` measures the Phase 3 acceptance: on every Gold-tier
//! protocol's template, P2 must extract ≥95% of the field values P1 does.

use anyhow::{Context, Result};
use rayon::prelude::*;
use serde::Serialize;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use crate::{extractors, generator, ir, name_mapping, packet_ir, packet_parser, pcapfile, SourcePaths};

/// Scan-pairing retirements (ir-def-quality batch 4): protocols whose
/// name-table tshark slot stays load-bearing for `validate`'s layer
/// lookup, but must not pair the SCAN's P1 target — the slot names the
/// PAYLOAD's layer, which is that protocol's own scan row; pairing the
/// wrapper's walk layer against it measures foreign fields (all-gap by
/// construction). The protocol drops to honest P1-missing (no layer of
/// its own exists); the `roundtrip` command's own pairing is untouched.
const SCAN_PAIRING_RETIRED_SLOTS: &[(&str, &str)] = &[
    // DoH (RFC 8484): the template dissects as http + dns — the dns
    // layer is the DNS message inside the HTTP body (DNS's own row),
    // not a DoH dissection. tshark has no `doh` layer; the walk's DoH
    // layer (the 0-field anchor at the TCP payload — the HTTP request
    // bytes) can never join it: measured 0/21, 21 gaps, all foreign.
    ("DoH", "dns"),
    // iSER: the alias maps to the TRANSPORT layer (infiniband = BTH),
    // not an iser dissection — tshark's iser dissectors never fire on
    // our template (measured: BTH opcodes 0-7/0x20/0x28 × iser flag
    // bytes 80/81/c0 all fail the infiniband.payload heuristic, and
    // no TCP-3260 leg exists), so the pairing measured 10 transport
    // bth.* fields as iser def gaps. The alias stays for validate's
    // recognition; the scan drops the pairing (honest P1-missing).
    ("iSER", "infiniband"),
];

/// [`dissector_names_for`] minus the retired scan-pairing slots.
fn scan_names_for(canonical: &str) -> Vec<&'static str> {
    let mut names = crate::commands::dissector_names_for(canonical);
    for (proto, slot) in SCAN_PAIRING_RETIRED_SLOTS {
        if proto.eq_ignore_ascii_case(canonical) {
            names.retain(|n| n != slot);
        }
    }
    names
}

/// Field-value agreement counters for one layer pair (or a whole file).
#[derive(Serialize, Default, Clone)]
struct FieldAgreement {
    /// P1 field values compared
    p1_total: usize,
    /// P2 field values compared
    p2_total: usize,
    /// Same byte range, same bits
    agree: usize,
    /// Same byte range, different bits (def/parser bug)
    byte_mismatch: usize,
    /// No P2 counterpart at that byte range (explained class)
    p1_only: usize,
    /// P2 field with no P1 counterpart
    p2_only: usize,
    /// p1-only re-views: bytes already extracted and agreed on (duplicate
    /// views like `eth.addr`, sub-views like `eth.dst.oui`) — explained
    p1_review: usize,
    /// p1-only fields beyond the IR def's fixed header (variable parts;
    /// Phase 5 fills these) — explained
    p1_beyond: usize,
    /// p1-only fields that join a SIBLING P2 layer's field with equal
    /// bits — tshark dissected one monolithic layer (the whole IB frame
    /// is one `infiniband` layer) while the native walk parsed per-header
    /// layers; those fields are the sibling's, not this def's gaps —
    /// explained, and the agree credit belongs to the sibling's own entry
    p1_sibling: usize,
    /// p1-only fields that belong to the ENCODING, not the protocol: the
    /// ASN.1 PER engine emits its bookkeeping under `per.*` names
    /// (extension_present_bit, optional_field_bit, open_type_length,
    /// choice_extension_index …) inside the payload layer (h225, s1ap,
    /// ngap, t38). The IR defs model the decoded structure, not the
    /// encoder's framing bits — explained, same standing as re-views
    p1_framing: usize,
    /// p1-only fields inside the fixed header that no P2 field covers —
    /// genuine gaps, they count in the gate denominator
    p1_gap: usize,
    /// Up to 8 `name: p1=<hex> p2=<hex>` examples
    mismatch_examples: Vec<String>,
    /// Up to 8 p1-only field names
    p1_only_examples: Vec<String>,
    /// Up to 8 unexplained p1-only names
    gap_examples: Vec<String>,
    /// Up to 8 sibling-joined p1-only names
    sibling_examples: Vec<String>,
}

impl FieldAgreement {
    /// P1 fields P2 reproduced, as a fraction (0.0–1.0). The gate metric:
    /// explained classes (re-views, beyond-fixed-header) don't count in the
    /// denominator; genuine gaps and byte mismatches do.
    fn coverage(&self) -> f64 {
        let denom = self.agree + self.byte_mismatch + self.p1_gap;
        if denom == 0 {
            return 1.0; // nothing P1 requires of P2
        }
        self.agree as f64 / denom as f64
    }

    fn add(&mut self, other: &FieldAgreement) {
        self.p1_total += other.p1_total;
        self.p2_total += other.p2_total;
        self.agree += other.agree;
        self.byte_mismatch += other.byte_mismatch;
        self.p1_only += other.p1_only;
        self.p2_only += other.p2_only;
        self.p1_review += other.p1_review;
        self.p1_beyond += other.p1_beyond;
        self.p1_sibling += other.p1_sibling;
        self.p1_framing += other.p1_framing;
        self.p1_gap += other.p1_gap;
        if self.mismatch_examples.len() < 8 {
            self.mismatch_examples
                .extend(other.mismatch_examples.iter().cloned());
        }
        if self.p1_only_examples.len() < 8 {
            self.p1_only_examples
                .extend(other.p1_only_examples.iter().cloned());
        }
        if self.gap_examples.len() < 8 {
            self.gap_examples.extend(other.gap_examples.iter().cloned());
        }
        if self.sibling_examples.len() < 8 {
            self.sibling_examples
                .extend(other.sibling_examples.iter().cloned());
        }
    }
}

/// One paired layer in the report.
#[derive(Serialize)]
struct LayerAgreement {
    /// Canonical protocol name (agreed on both sides)
    protocol: String,
    /// Packet-relative offset of the layer
    offset: usize,
    p1_len: usize,
    p2_len: usize,
    fields: FieldAgreement,
}

/// Agreement over one packet.
#[derive(Serialize)]
struct PacketAgreement {
    index: usize,
    layers_p1: usize,
    layers_p2: usize,
    layers: Vec<LayerAgreement>,
    /// (protocol, field count) of unpaired P1 layers
    p1_only_layers: Vec<(String, usize)>,
    /// (protocol, field count) of unpaired P2 layers
    p2_only_layers: Vec<(String, usize)>,
}

impl PacketAgreement {
    fn totals(&self) -> FieldAgreement {
        let mut f = FieldAgreement::default();
        for l in &self.layers {
            f.add(&l.fields);
        }
        for (_, n) in &self.p1_only_layers {
            f.p1_total += n;
            f.p1_only += n;
        }
        for (_, n) in &self.p2_only_layers {
            f.p2_total += n;
            f.p2_only += n;
        }
        f
    }
}

/// Entry point: `crosscheck --pcap F [--protocol P]` (single file, full
/// detail) or `crosscheck --gold-scan` (Phase 3 acceptance over Gold-tier
/// protocols' templates).
pub(crate) fn cmd_crosscheck(
    pcap: Option<&Path>,
    protocol: Option<&str>,
    gold_scan: bool,
    gate: f64,
    report: Option<&Path>,
    json_output: bool,
    paths: &SourcePaths,
) -> Result<()> {
    if gold_scan {
        return gold_scan_mode(gate, report, json_output, paths);
    }
    let Some(pcap) = pcap else {
        anyhow::bail!("crosscheck needs --pcap FILE (or --gold-scan)");
    };
    let packets = crosscheck_file(pcap, protocol, paths)?;
    let totals = packets
        .iter()
        .map(|p| p.totals())
        .fold(FieldAgreement::default(), |mut a, f| {
            a.add(&f);
            a
        });

    let output = CrosscheckOutput {
        source: pcap.display().to_string(),
        protocol: protocol.map(str::to_string),
        packets,
        totals: totals.clone(),
    };

    if let Some(path) = report {
        std::fs::write(path, render_text(&output))?;
        std::fs::write(
            path.with_extension("json"),
            serde_json::to_string_pretty(&output)?,
        )?;
        eprintln!("  Report written to {} (+ .json)", path.display());
    }
    if json_output {
        println!("{}", serde_json::to_string_pretty(&output)?);
    } else {
        print!("{}", render_text(&output));
    }
    Ok(())
}

/// Full P1-vs-P2 agreement over one pcap file.
#[derive(Serialize)]
struct CrosscheckOutput {
    source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    protocol: Option<String>,
    packets: Vec<PacketAgreement>,
    totals: FieldAgreement,
}

/// Run P1 + P2 over a capture and pair the layers of every packet.
fn crosscheck_file(
    pcap: &Path,
    protocol: Option<&str>,
    paths: &SourcePaths,
) -> Result<Vec<PacketAgreement>> {
    let bytes = std::fs::read(pcap).with_context(|| format!("reading {}", pcap.display()))?;
    let parsed = pcapfile::read_pcap(&bytes)
        .map_err(|e| anyhow::anyhow!("parsing {}: {}", pcap.display(), e))?;

    // P1: tshark PDML
    let xml = extractors::tshark::run_tshark(pcap, &paths.tshark_bin, 10_000)?;
    let tree = extractors::tshark::parse_pdml_tree(&xml)?;
    let p1 = extractors::tshark::pdml_to_packet_ir(&tree, Some(&parsed), &pcap.display().to_string());

    // P2: native IR parser
    let ctx = packet_parser::P2Context::new(paths);
    let mut out = Vec::new();
    for (i, rec) in parsed.packets.iter().enumerate() {
        let p2_layers = packet_parser::parse_packet(&rec.data, pcapfile::PcapFile::link_type_for(&parsed, rec), &ctx);
        // P1 packet i
        let p1_layers = p1
            .packets
            .get(i)
            .map(|p| p.layers.as_slice())
            .unwrap_or(&[]);
        let mut agreement = pair_layers(p1_layers, &p2_layers);
        if let Some(proto) = protocol {
            agreement = filter_protocol(agreement, proto);
        }
        out.push(agreement);
    }
    Ok(out)
}

/// Pair P1 and P2 layers by canonical protocol name in stack order.
fn pair_layers(p1: &[packet_ir::LayerInstance], p2: &[packet_ir::LayerInstance]) -> PacketAgreement {
    let mut layers = Vec::new();
    let mut used_p1 = vec![false; p1.len()];
    let mut used_p2 = vec![false; p2.len()];

    for (j, l2) in p2.iter().enumerate() {
        let key2 = generator::route_key(&l2.protocol);
        if let Some((i, l1)) = p1
            .iter()
            .enumerate()
            .find(|(i, l1)| !used_p1[*i] && generator::route_key(&l1.protocol) == key2)
        {
            used_p1[i] = true;
            used_p2[j] = true;
            // Sibling layers: the record's other P2 layers, for the
            // monolithic-layer split class (see compare_fields)
            let siblings: Vec<&packet_ir::LayerInstance> = p2
                .iter()
                .enumerate()
                .filter(|(k, _)| *k != j)
                .map(|(_, l)| l)
                .collect();
            let siblings: Vec<packet_ir::LayerInstance> =
                siblings.into_iter().cloned().collect();
            layers.push(LayerAgreement {
                protocol: l2.protocol.clone(),
                offset: l2.offset_bytes,
                p1_len: l1.len_bytes,
                p2_len: l2.len_bytes,
                fields: compare_fields(l1, l2, None, &siblings),
            });
        }
    }

    let p1_only_layers = p1
        .iter()
        .enumerate()
        .filter(|(i, _)| !used_p1[*i])
        .map(|(_, l)| (l.protocol.clone(), l.fields.len()))
        .collect();
    let p2_only_layers = p2
        .iter()
        .enumerate()
        .filter(|(j, _)| !used_p2[*j])
        .map(|(_, l)| (l.protocol.clone(), l.fields.len()))
        .collect();

    PacketAgreement {
        index: 0,
        layers_p1: p1.len(),
        layers_p2: p2.len(),
        layers,
        p1_only_layers,
        p2_only_layers,
    }
}

/// Keep only the layer pair(s) for one protocol (single-file --protocol).
fn filter_protocol(mut pkt: PacketAgreement, protocol: &str) -> PacketAgreement {
    let key = generator::route_key(protocol);
    let mut fields = FieldAgreement::default();
    let mut p1_only_layers = Vec::new();
    let mut p2_only_layers = Vec::new();
    for l in pkt.layers.drain(..) {
        if generator::route_key(&l.protocol) == key {
            fields.add(&l.fields);
        }
    }
    for (proto, n) in pkt.p1_only_layers.drain(..) {
        if generator::route_key(&proto) == key {
            p1_only_layers.push((proto, n));
        }
    }
    for (proto, n) in pkt.p2_only_layers.drain(..) {
        if generator::route_key(&proto) == key {
            p2_only_layers.push((proto, n));
        }
    }
    // Collapse into a single pseudo-layer pair so the text output stays uniform
    pkt.layers.push(LayerAgreement {
        protocol: protocol.to_string(),
        offset: 0,
        p1_len: 0,
        p2_len: 0,
        fields,
    });
    pkt.p1_only_layers = p1_only_layers;
    pkt.p2_only_layers = p2_only_layers;
    pkt
}

/// Compare field values of one layer pair by byte range.
///
/// Join rules: a byte-aligned P2 field joins the P1 field covering the
/// exact same bytes; a sub-byte P2 field joins the P1 field whose byte
/// range contains it (tshark reports sub-byte fields as their whole
/// byte(s) with the masked value in `value`).
///
/// P1-only fields classify into explained classes: re-views of bytes a P2
/// field already agreed on (duplicate/sub-views like `eth.addr` or
/// `eth.dst.oui`), fields beyond the IR def's fixed header (variable parts
/// — Phase 5), and genuine gaps (`p1_gap`, which count in the gate).
///
/// `header_boundary` is the first bit past the last field the P2 def
/// describes (None when unknown — single-file mode — then beyond-header
/// fields count as gaps).
///
/// `siblings` are the OTHER P2 layers of the same record. tshark often
/// dissects a frame as ONE monolithic layer (the whole IB frame is one
/// `infiniband` layer holding lrh/bth/deth/aeth fields) while the
/// native walk parses it as SEPARATE per-header layers — every sibling
/// header's fields then land in the paired target layer's P1-only list.
/// A P1-only field that joins a SIBLING layer's field with equal bits is
/// that layer's field, not this def's gap: it is counted `p1_sibling`
/// (excluded from the gate, like re-views/beyond — no agree credit:
/// the credit belongs to the sibling's own entry). The join is the same
/// `p1_matches_p2` test the target layer uses — a sibling with garbage
/// values does NOT earn coverage (the bytes must actually agree).
fn compare_fields(
    l1: &packet_ir::LayerInstance,
    l2: &packet_ir::LayerInstance,
    header_boundary: Option<u32>,
    siblings: &[packet_ir::LayerInstance],
) -> FieldAgreement {
    // Field offsets are LAYER-relative on both sides, but the paired
    // layers do not always share an origin: tshark's monolithic layer
    // (the whole IB frame is one `infiniband` layer at byte X) pairs
    // with the native walk's per-header layer (IB BTH at X+4). Convert
    // everything to record-absolute bits — the join, the re-view
    // overlap test, the sibling test, and the header-boundary test all
    // become origin-correct (identical behavior when the origins
    // coincide, which they do for every non-split layer).
    let abs = |l: &packet_ir::LayerInstance| -> Vec<packet_ir::FieldValue> {
        l.fields
            .iter()
            .map(|f| packet_ir::FieldValue {
                name: f.name.clone(),
                offset_bits: f.offset_bits + (l.offset_bytes as u32) * 8,
                size_bits: f.size_bits,
                raw: f.raw.clone(),
                value: f.value.clone(),
                show: f.show.clone(),
            })
            .collect()
    };
    let f1s = abs(l1);
    let f2s = abs(l2);
    let sibs: Vec<Vec<packet_ir::FieldValue>> = siblings.iter().map(abs).collect();
    let boundary_abs =
        header_boundary.map(|h| h + (l2.offset_bytes as u32) * 8);

    let mut a = FieldAgreement {
        p1_total: l1.fields.len(),
        p2_total: l2.fields.len(),
        ..Default::default()
    };
    let mut used_p2 = vec![false; f2s.len()];
    let mut agreed_p2 = vec![false; f2s.len()];
    // p1-only fields wait for classification until every join has run:
    // the covered-split (re-view) test checks whether the bytes overlap a
    // P2 field that agreed with ANOTHER P1 view, and tshark emits a
    // monolithic wrapper (`infiniband.bth`, 12 bytes) BEFORE the leaves
    // it groups (`infiniband.bth.opcode` …) — classifying inline would
    // see no agreed P2 field yet and mark the wrapper a gap.
    let mut p1_only: Vec<(&packet_ir::FieldValue, bool)> = Vec::new();

    for f1 in &f1s {
        // Best unused join: prefer an equal-bits one
        let mut best: Option<(usize, bool)> = None;
        let mut duplicate_view = false;
        for (j, f2) in f2s.iter().enumerate() {
            if let Some(eq) = p1_matches_p2(f1, f2) {
                if used_p2[j] {
                    duplicate_view = true;
                } else if best.is_none() || (eq && !best.unwrap().1) {
                    best = Some((j, eq));
                }
            }
        }
        match best {
            Some((j, true)) => {
                used_p2[j] = true;
                agreed_p2[j] = true;
                a.agree += 1;
            }
            Some((j, false)) => {
                used_p2[j] = true;
                a.byte_mismatch += 1;
                if a.mismatch_examples.len() < 8 {
                    a.mismatch_examples.push(format!(
                        "{}: p1={} p2={}",
                        f1.name,
                        hex(&f1.raw.0),
                        hex(&f2s[j].raw.0)
                    ));
                }
            }
            None => {
                a.p1_only += 1;
                p1_only.push((f1, duplicate_view));
            }
        }
    }
    for (f1, duplicate_view) in p1_only {
        if a.p1_only_examples.len() < 8 {
            let note = if duplicate_view { " (duplicate view)" } else { "" };
            a.p1_only_examples.push(format!("{}{}", f1.name, note));
        }
        // Explained class 1: the bytes overlap a P2 field that
        // agreed with another P1 view (tshark blows 1-bit views up
        // to whole bytes — `ip.flags.rb` shares its byte with the
        // 3-bit `flags` field P2 agreed on; a monolithic wrapper
        // overlaps the leaves it groups)
        let covered = f2s.iter().zip(&agreed_p2).any(|(f2, ok)| {
            *ok && overlaps(f2, f1)
        });
        // Explained class 2: a sibling layer's field joins these
        // bytes with equal bits, or a sibling layer's fields TILE the
        // bytes exactly (a monolithic wrapper is the concatenation of
        // the sibling's leaves — tshark groups them; byte-equality
        // keeps it honest: a sibling with wrong bits does NOT earn
        // coverage)
        let sibling = sibs.iter().any(|fs| {
            fs.iter().any(|f2| p1_matches_p2(f1, f2) == Some(true))
                || sibling_tiles(f1, fs)
        });
        // Explained class 3: beyond what the IR def describes
        let beyond = boundary_abs
            .map(|h| f1.offset_bits >= h)
            .unwrap_or(false);
        if covered {
            a.p1_review += 1;
        } else if sibling {
            a.p1_sibling += 1;
            if a.sibling_examples.len() < 8 {
                a.sibling_examples.push(f1.name.clone());
            }
        } else if beyond {
            a.p1_beyond += 1;
        } else if is_framing_field(&f1.name) {
            // Explained class 4: the encoding engine's bookkeeping — the
            // ASN.1 PER framing bits tshark surfaces inside the payload
            // layer (`per.extension_present_bit` …). Not decoded
            // structure: no def models the encoder's optional/extension
            // machinery, and the bits are not the payload layer's bytes.
            a.p1_framing += 1;
        } else {
            a.p1_gap += 1;
            if a.gap_examples.len() < 8 {
                a.gap_examples.push(f1.name.clone());
            }
        }
    }
    for used in &used_p2 {
        if !used {
            a.p2_only += 1;
        }
    }
    a
}

/// Whether a P2 field's bit range overlaps the P1 field's bit range
/// (P2 offsets are bit-granular; P1 byte-granular).
/// Whether a p1-only field is the ENCODING ENGINE's bookkeeping, not a
/// protocol field: Wireshark's ASN.1 PER dissector surfaces its framing
/// decisions inside the payload layer under `per.*` names
/// (per.extension_present_bit, per.optional_field_bit, per.open_type_length,
/// per.choice_extension_index, per.small_number_bit … — see epan/per.c).
/// Those bits are real wire bits of the PER ENCODING, but no protocol IR
/// def models the encoder's optional/extension machinery; they are not
/// the payload protocol's gaps (h225, s1ap, ngap, t38 in the corpus).
fn is_framing_field(name: &str) -> bool {
    name.starts_with("per.")
}

fn overlaps(f2: &packet_ir::FieldValue, f1: &packet_ir::FieldValue) -> bool {
    let start2 = f2.offset_bits as usize;
    let end2 = start2 + f2.size_bits as usize;
    let start1 = f1.offset_bits as usize;
    let end1 = start1 + f1.size_bits as usize;
    start1 < end2 && start2 < end1
}

/// Does a sibling layer's fields tile this P1-only field's bytes exactly,
/// with equal bytes? A monolithic wrapper (`infiniband.bth`, 12 bytes) is
/// the concatenation of the sibling BTH layer's leaves — tshark groups
/// them for display, the native walk claims each header separately. The
/// tiling must be contiguous, start- and end-aligned with the wrapper, and
/// byte-equal — a sibling that merely overlaps with different values does
/// NOT earn coverage.
fn sibling_tiles(
    f1: &packet_ir::FieldValue,
    sib: &[packet_ir::FieldValue],
) -> bool {
    if f1.size_bits % 8 != 0 {
        return false;
    }
    let start = f1.offset_bits as usize;
    let end = start + f1.size_bits as usize;
    let mut fields: Vec<&packet_ir::FieldValue> = sib
        .iter()
        .filter(|f| {
            f.size_bits > 0
                && (f.offset_bits as usize) >= start
                && (f.offset_bits as usize + f.size_bits as usize) <= end
        })
        .collect();
    if fields.is_empty() {
        return false;
    }
    fields.sort_by_key(|f| f.offset_bits);
    let mut cursor = start;
    let mut raw: Vec<u8> = Vec::new();
    for f in fields {
        if (f.offset_bits as usize) != cursor {
            return false; // not contiguous
        }
        cursor += f.size_bits as usize;
        raw.extend_from_slice(&f.raw.0);
    }
    cursor == end && raw == f1.raw.0
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Join one P1 field with one P2 field: `None` = not counterparts,
/// `Some(equal)` = compared bits.
fn p1_matches_p2(f1: &packet_ir::FieldValue, f2: &packet_ir::FieldValue) -> Option<bool> {
    let off1 = f1.offset_bits as usize;
    let end1 = off1 + f1.size_bits as usize;
    let off2 = f2.offset_bits as usize;
    let end2 = off2 + f2.size_bits as usize;

    if off2 % 8 == 0 && f2.size_bits % 8 == 0 {
        // Byte-aligned P2 field: the P1 counterpart covers exactly the same bytes
        if off2 != off1 || f2.size_bits != f1.size_bits {
            return None;
        }
        return Some(f1.raw.0 == f2.raw.0);
    }
    // Sub-byte P2 field: its bits must lie inside the P1 field's bytes
    if off2 < off1 || end2 > end1 || off1 % 8 != 0 {
        return None;
    }
    let bits = extract_bits(&f1.raw.0, off2 - off1, f2.size_bits as usize)?;
    Some(bits == f2.raw.0)
}

/// Extract `size` bits at `offset` (from the first byte's MSB) out of whole
/// bytes, right-justified — the mirror of `packet_parser::extract_field_bits`.
fn extract_bits(bytes: &[u8], offset: usize, size: usize) -> Option<Vec<u8>> {
    if size == 0 || offset + size > bytes.len() * 8 {
        return None;
    }
    let out_len = (size + 7) / 8;
    let pad = out_len * 8 - size;
    let mut out = vec![0u8; out_len];
    for bit in 0..size {
        let src_bit = offset + bit;
        let byte = bytes[src_bit / 8];
        if byte & (1u8 << (7 - (src_bit % 8))) != 0 {
            let out_bit = pad + bit;
            out[out_bit / 8] |= 1u8 << (7 - (out_bit % 8));
        }
    }
    Some(out)
}

// ── Phase 3 acceptance: Gold-protocol template scan ──

/// One protocol's target-layer agreement entry.
#[derive(Serialize)]
struct GoldEntry {
    protocol: String,
    template: String,
    /// Target layer found on the P1 (tshark) side
    p1_layer: bool,
    /// Target layer found on the P2 (native) side
    p2_layer: bool,
    /// Target-layer field agreement (p1 layer present)
    fields: FieldAgreement,
    /// Coverage: agree / p1_total
    coverage_pct: f64,
}

#[derive(Serialize)]
struct GoldSummary {
    gold_protocols: usize,
    with_template: usize,
    entries: usize,
    p1_layer_missing: usize,
    p2_layer_missing: usize,
    compared: usize,
    agree: usize,
    p1_total: usize,
    p2_total: usize,
    byte_mismatch: usize,
    p1_only: usize,
    p1_review: usize,
    p1_beyond: usize,
    p1_sibling: usize,
    p1_framing: usize,
    p1_gap: usize,
    p2_only: usize,
    coverage_pct: f64,
    /// Field-name → count of unexplained-gap occurrences
    gap_names: BTreeMap<String, usize>,
    entries_detail: Vec<GoldEntry>,
}

/// Scan every Gold-tier protocol's template and measure target-layer P1 vs
/// P2 field-value agreement.
fn gold_scan_mode(gate: f64, report: Option<&Path>, json_output: bool, paths: &SourcePaths) -> Result<()> {
    // Gold set from the validation cache
    let cache_path = super::helpers::validation_cache_path();
    let cache: BTreeMap<String, super::helpers::ValidationCacheEntry> = if cache_path.exists() {
        serde_json::from_str(&std::fs::read_to_string(&cache_path)?)?
    } else {
        anyhow::bail!(
            "validation cache {} not found (set PROTO_AUDIT_VALIDATION_CACHE)",
            cache_path.display()
        );
    };
    let gold: Vec<&str> = cache
        .iter()
        .filter(|(_, v)| v.validation_tier == "Gold")
        .map(|(k, _)| k.as_str())
        .collect();
    anyhow::ensure!(!gold.is_empty(), "no Gold-tier protocols in the cache");

    // Templates: reuse the pcap-coverage candidate logic
    let dirs = crate::commands::template_dirs();
    let template_dir = dirs
        .iter()
        .find(|d| d.is_dir())
        .context("pcap_templates directory not found (set PROTO_AUDIT_PCAP_TEMPLATES)")?;

    let mut jobs = Vec::new();
    for canonical in &gold {
        let candidates = generator::template_filename_candidates(canonical);
        let hit = std::fs::read_dir(template_dir)?
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().to_string())
            .find(|f| {
                let base = f.trim_end_matches(".pcap");
                candidates.iter().any(|c| c.eq_ignore_ascii_case(base))
            });
        if let Some(file) = hit {
            jobs.push((*canonical, file));
        }
    }
    eprintln!(
        "  Gold protocols: {} ({} with templates)",
        gold.len(),
        jobs.len()
    );

    // P2 context shared across the pool (memoized rich IR defs)
    let ctx = Arc::new(packet_parser::P2Context::new(paths));
    let done = AtomicUsize::new(0);
    let workers = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .min(16);
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(workers)
        .build()?;

    let per_job: Vec<GoldEntry> = pool.install(|| {
        jobs.par_iter()
            .map(|(canonical, file)| {
                let e = crosscheck_target(template_dir, canonical, file, &ctx, paths)
                    .unwrap_or_else(|err| {
                        eprintln!("  warning: {} {}: {}", canonical, file, err);
                        GoldEntry {
                            protocol: canonical.to_string(),
                            template: file.clone(),
                            p1_layer: false,
                            p2_layer: false,
                            fields: FieldAgreement::default(),
                            coverage_pct: 0.0,
                        }
                    });
                let n = done.fetch_add(1, Ordering::Relaxed) + 1;
                if n % 25 == 0 || n == jobs.len() {
                    eprintln!("  [{}/{}] templates cross-checked", n, jobs.len());
                }
                e
            })
            .collect()
    });

    let mut summary = GoldSummary {
        gold_protocols: gold.len(),
        with_template: jobs.len(),
        entries: per_job.len(),
        p1_layer_missing: 0,
        p2_layer_missing: 0,
        compared: 0,
        agree: 0,
        p1_total: 0,
        p2_total: 0,
        byte_mismatch: 0,
        p1_only: 0,
        p1_review: 0,
        p1_beyond: 0,
        p1_sibling: 0,
        p1_framing: 0,
        p1_gap: 0,
        p2_only: 0,
        coverage_pct: 0.0,
        gap_names: BTreeMap::new(),
        entries_detail: per_job,
    };
    for e in &summary.entries_detail {
        if !e.p1_layer {
            summary.p1_layer_missing += 1;
        }
        if !e.p2_layer {
            summary.p2_layer_missing += 1;
        }
        if e.p1_layer && e.p2_layer {
            summary.compared += 1;
            summary.agree += e.fields.agree;
            summary.p1_total += e.fields.p1_total;
            summary.p2_total += e.fields.p2_total;
            summary.byte_mismatch += e.fields.byte_mismatch;
            summary.p1_only += e.fields.p1_only;
            summary.p1_review += e.fields.p1_review;
            summary.p1_beyond += e.fields.p1_beyond;
            summary.p1_sibling += e.fields.p1_sibling;
            summary.p1_framing += e.fields.p1_framing;
            summary.p1_gap += e.fields.p1_gap;
            summary.p2_only += e.fields.p2_only;
            // Name histogram over the unexplained gaps
            for name in &e.fields.gap_examples {
                *summary.gap_names.entry(name.clone()).or_default() += 1;
            }
        }
    }
    let gate_denom = summary.agree + summary.byte_mismatch + summary.p1_gap;
    summary.coverage_pct = if gate_denom > 0 {
        (summary.agree as f64 / gate_denom as f64) * 100.0
    } else {
        100.0
    };

    if let Some(path) = report {
        std::fs::write(path, render_gold_text(&summary))?;
        std::fs::write(
            path.with_extension("json"),
            serde_json::to_string_pretty(&summary)?,
        )?;
        eprintln!("  Report written to {} (+ .json)", path.display());
    }
    if json_output {
        println!("{}", serde_json::to_string_pretty(&summary)?);
        return Ok(());
    }
    print!("{}", render_gold_text(&summary));

    if summary.coverage_pct < gate {
        anyhow::bail!(
            "P2 coverage {:.1}% below the {:.1}% gate",
            summary.coverage_pct,
            gate
        );
    }
    Ok(())
}

/// Crosscheck one (Gold protocol, template) target layer.
fn crosscheck_target(
    template_dir: &Path,
    canonical: &str,
    file: &str,
    ctx: &packet_parser::P2Context,
    paths: &SourcePaths,
) -> Result<GoldEntry> {
    let path = template_dir.join(file);

    // P1 with decode-as retry (same strategy as the Phase 2 scan)
    let mut xml = extractors::tshark::run_tshark(&path, &paths.tshark_bin, 10)?;
    let mut tree = extractors::tshark::parse_pdml_tree(&xml)?;
    let names = scan_names_for(canonical);
    let contains = |t: &[Vec<extractors::tshark::PdmlProtoNode>]| {
        t.iter().flatten().any(|p| names.contains(&p.name.as_str()))
    };
    if !contains(&tree) {
        let hints = extractors::tshark::decode_as_hints(canonical);
        if !hints.is_empty() {
            let refs: Vec<&str> = hints.iter().map(|s| *s).collect();
            if let Ok(xml2) =
                extractors::tshark::run_tshark_with_hints(&path, &paths.tshark_bin, 10, &refs)
            {
                if let Ok(t2) = extractors::tshark::parse_pdml_tree(&xml2) {
                    if contains(&t2) {
                        tree = t2;
                        xml = xml2;
                    }
                }
            }
        }
    }
    let _ = xml;
    let bytes = std::fs::read(&path)?;
    let parsed = pcapfile::read_pcap(&bytes).map_err(|e| anyhow::anyhow!("{}", e))?;
    let p1 = extractors::tshark::pdml_to_packet_ir(&tree, Some(&parsed), file);

    // The P2 def bounds the beyond-header class: a P1 field starting at or
    // past the last bit any def field describes is beyond the fixed header
    // (some sources inflate min_header_bits past their own fields — scapy
    // DNS models a 22-byte header but describes fields only through 14)
    // A def with no fields describes nothing: every P1 field counts as a
    // gap (boundary None), not "beyond-header" — no coverage credit for
    // empty defs
    let header_boundary = ctx
        .def_for(canonical)
        .filter(|d| !d.fields.is_empty())
        .map(|d| {
            d.fields
                .iter()
                .map(|f| f.offset_bits + f.size_bits)
                .max()
                .unwrap_or(0)
        });
    let mut p1_layer_seen = false;

    // Target layer on both sides
    let p1_layer = p1
        .packets
        .iter()
        .flat_map(|p| p.layers.iter())
        .find(|l| l.dissector.as_deref().is_some_and(|d| names.contains(&d)));

    let key = generator::route_key(canonical);
    let mut fields = FieldAgreement::default();
    let mut p2_layer_found = false;
    let mut p1_total = 0usize;

    for (i, rec) in parsed.packets.iter().enumerate() {
        // P1 target layer in this packet (independent of P2's reach)
        let l1 = p1.packets.get(i).and_then(|p| {
            p.layers
                .iter()
                .find(|l| l.dissector.as_deref().is_some_and(|d| names.contains(&d)))
        });
        // Walk with THIS protocol as the decode-as target, but ONLY for
        // the root-preference case: a protocol that is one of its DLT's
        // LINK_ROOTS (IEEE802_11_Data registers DLT 105 beside the
        // generic IEEE802.11 root; CAN_FD beside CAN) roots the walk at
        // its own def — otherwise the generic root claims the header and
        // the target's layer parses at the wrong origin (the parent's
        // payload) with no field overlap. The broader fallback paths
        // (decode-as, overlays) stay locked to their explicit-target
        // callers: the scan has always measured the generic walk, and
        // unlocking them here would quietly change the acceptance
        // denominator (314 → 456 compared on the batch-3 tree).
        let target_hint = if generator::is_root(canonical) {
            Some(canonical)
        } else {
            None
        };
        let p2_layers = packet_parser::parse_packet_as(
            &rec.data,
            pcapfile::PcapFile::link_type_for(&parsed, rec),
            ctx,
            target_hint,
        );
        let l2 = p2_layers
            .iter()
            .find(|l| generator::route_key(&l.protocol) == key);
        if let (Some(l1), Some(l2)) = (l1, l2) {
            // Sibling layers: the record's other P2 layers, for the
            // monolithic-layer split class (see compare_fields)
            let siblings: Vec<packet_ir::LayerInstance> = p2_layers
                .iter()
                .filter(|l| l.protocol != l2.protocol || l.offset_bytes != l2.offset_bytes)
                .cloned()
                .collect();
            let f = compare_fields(l1, l2, header_boundary, &siblings);
            p1_total += f.p1_total;
            fields.add(&f);
        }
        if l1.is_some() {
            p1_layer_seen = true;
        }
        if l2.is_some() {
            p2_layer_found = true;
        }
    }
    let _ = p1_layer;
    let p1_layer = p1_layer_seen;

    // coverage over THIS protocol's target layer
    let mut entry = GoldEntry {
        protocol: canonical.to_string(),
        template: file.to_string(),
        p1_layer: p1_total > 0,
        p2_layer: p2_layer_found,
        fields,
        coverage_pct: 0.0,
    };
    entry.fields.p1_total = p1_total;
    entry.coverage_pct = entry.fields.coverage() * 100.0;
    Ok(entry)
}

/// Text rendering for the single-file mode.
fn render_text(o: &CrosscheckOutput) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    let _ = writeln!(
        out,
        "proto-audit crosscheck — P1 (tshark) vs P2 (native IR) agreement"
    );
    let _ = writeln!(out, "source: {}", o.source);
    if let Some(p) = &o.protocol {
        let _ = writeln!(out, "protocol filter: {}", p);
    }
    let t = &o.totals;
    let _ = writeln!(
        out,
        "packets: {}  layers paired: P1 {} / P2 {}",
        o.packets.len(),
        o.packets.iter().map(|p| p.layers.len()).sum::<usize>(),
        o.packets.iter().filter(|p| !p.layers.is_empty()).count(),
    );
    let _ = writeln!(
        out,
        "fields: agree {}/{} ({:.1}%)  mismatch {}  p1-only {} (re-views {}, beyond-header {}, sibling-covered {}, framing {}, gaps {})  p2-only {}",
        t.agree,
        t.p1_total,
        t.coverage() * 100.0,
        t.byte_mismatch,
        t.p1_only,
        t.p1_review,
        t.p1_beyond,
        t.p1_sibling,
        t.p1_framing,
        t.p1_gap,
        t.p2_only
    );
    out.push('\n');
    for p in &o.packets {
        let _ = writeln!(out, "packet #{}: P1 {} layers / P2 {} layers", p.index + 1, p.layers_p1, p.layers_p2);
        for l in &p.layers {
            let f = &l.fields;
            let _ = writeln!(
                out,
                "  {:<16} @{:<5} P1 +{}B / P2 +{}B: agree {}/{} (cov {:.0}%) mismatch {} p1-only {} (rev {} beyond {} sib {} frm {} gap {}) p2-only {}",
                l.protocol,
                l.offset,
                l.p1_len,
                l.p2_len,
                f.agree,
                f.p1_total,
                f.coverage() * 100.0,
                f.byte_mismatch,
                f.p1_only,
                f.p1_review,
                f.p1_beyond,
                f.p1_sibling,
                f.p1_framing,
                f.p1_gap,
                f.p2_only
            );
            if !f.mismatch_examples.is_empty() {
                for m in &f.mismatch_examples {
                    let _ = writeln!(out, "      mismatch: {}", m);
                }
            }
            if !f.p1_only_examples.is_empty() {
                let _ = writeln!(
                    out,
                    "      p1-only: {}",
                    f.p1_only_examples.join(", ")
                );
            }
        }
        for (proto, n) in &p.p1_only_layers {
            let _ = writeln!(out, "  P1-only layer: {} ({} fields)", proto, n);
        }
        for (proto, n) in &p.p2_only_layers {
            let _ = writeln!(out, "  P2-only layer: {} ({} fields)", proto, n);
        }
    }
    out
}

/// Text rendering for the gold scan.
fn render_gold_text(s: &GoldSummary) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    let _ = writeln!(
        out,
        "proto-audit crosscheck gold-scan — P2 (native IR) vs P1 (tshark) target-layer agreement"
    );
    let _ = writeln!(
        out,
        "gold: {} protocols, {} with templates, {} P1-missing, {} P2-missing",
        s.gold_protocols, s.with_template, s.p1_layer_missing, s.p2_layer_missing
    );
    let _ = writeln!(
        out,
        "compared: {} protocols — agree {}/{} ({:.1}%)  mismatch {}  p1-only {} (re-views {}, beyond-header {}, sibling-covered {}, framing {})  gaps {}  p2-only {}",
        s.compared, s.agree, s.p1_total, s.coverage_pct, s.byte_mismatch, s.p1_only, s.p1_review, s.p1_beyond, s.p1_sibling, s.p1_framing, s.p1_gap, s.p2_only
    );
    out.push('\n');
    let _ = writeln!(
        out,
        "{:<26} {:<20} {:>6} {:>5} {:>6} {:>5} {:>5} {:>5} {:>5} {:>5} {:>6}",
        "protocol", "template", "cov%", "p1", "agree", "mism", "rev", "beyond", "sib", "frm", "gaps"
    );
    let mut entries: Vec<&GoldEntry> = s.entries_detail.iter().collect();
    entries.sort_by(|a, b| a.coverage_pct.partial_cmp(&b.coverage_pct).unwrap());
    for e in entries {
        let _ = writeln!(
            out,
            "{:<26} {:<20} {:>5.1}% {:>5} {:>6} {:>5} {:>5} {:>5} {:>5} {:>5} {:>6}",
            e.protocol,
            e.template,
            e.coverage_pct,
            e.fields.p1_total,
            e.fields.agree,
            e.fields.byte_mismatch,
            e.fields.p1_review,
            e.fields.p1_beyond,
            e.fields.p1_sibling,
            e.fields.p1_framing,
            e.fields.p1_gap
        );
    }
    if !s.gap_names.is_empty() {
        out.push('\n');
        let _ = writeln!(out, "unexplained-gap field names (gate offenders):");
        let mut names: Vec<(&String, &usize)> = s.gap_names.iter().collect();
        names.sort_by_key(|(_, n)| std::cmp::Reverse(**n));
        for (name, count) in names.iter().take(24) {
            let _ = writeln!(out, "  {:>5}  {}", count, name);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_extract_bits_mirrors_parser() {
        // ip.version: whole byte 0x45, sub-field 4 bits at offset 0 → 0x04
        assert_eq!(extract_bits(&[0x45], 0, 4), Some(vec![0x04]));
        assert_eq!(extract_bits(&[0x45], 4, 4), Some(vec![0x05]));
        // Fragment offset (13b @ bit 3 of the flags byte pair)
        assert_eq!(extract_bits(&[0x4f, 0xff], 3, 13), Some(vec![0x0f, 0xff]));
        assert_eq!(extract_bits(&[0x00], 0, 9), None);
    }

    #[test]
    fn test_p1_matches_p2_join() {
        use crate::packet_ir::FieldValue;
        let mk = |name: &str, off: u32, size: u32, raw: Vec<u8>| FieldValue {
            name: name.into(),
            offset_bits: off,
            size_bits: size,
            raw: crate::packet_ir::HexBytes(raw),
            value: None,
            show: None,
        };
        // Byte-aligned exact join
        let f1 = mk("ip.len", 16, 16, vec![0x00, 0x32]);
        let f2 = mk("total_length", 16, 16, vec![0x00, 0x32]);
        assert_eq!(p1_matches_p2(&f1, &f2), Some(true));
        let f2b = mk("total_length", 16, 16, vec![0x00, 0x33]);
        assert_eq!(p1_matches_p2(&f1, &f2b), Some(false));
        // Sub-byte join: P1 whole byte, P2 masked nibble
        let v1 = mk("ip.version", 0, 8, vec![0x45]);
        let v2 = mk("version", 0, 4, vec![0x04]);
        assert_eq!(p1_matches_p2(&v1, &v2), Some(true));
        let i2 = mk("ihl", 4, 4, vec![0x05]);
        assert_eq!(p1_matches_p2(&v1, &i2), Some(true));
        // Different range → not counterparts
        let x2 = mk("ttl", 64, 8, vec![0x40]);
        assert_eq!(p1_matches_p2(&f1, &x2), None);
        // Sub-byte P2 field outside P1 range → None
        assert_eq!(p1_matches_p2(&v1, &mk("tos", 8, 8, vec![0x00])), None);
    }

    #[test]
    fn test_compare_fields_classes() {
        use crate::packet_ir::{FieldValue, LayerInstance};
        let mk = |name: &str, off: u32, size: u32, raw: Vec<u8>| FieldValue {
            name: name.into(),
            offset_bits: off,
            size_bits: size,
            raw: crate::packet_ir::HexBytes(raw),
            value: None,
            show: None,
        };
        let l1 = LayerInstance {
            protocol: "IPv4".into(),
            dissector: Some("ip".into()),
            offset_bytes: 14,
            len_bytes: 20,
            raw: Default::default(),
            fields: vec![
                mk("ip.version", 0, 8, vec![0x45]),        // agree (sub-byte)
                mk("ip.dsfield", 8, 8, vec![0x00]),        // agree
                mk("ip.dsfield.dscp", 8, 8, vec![0x00]),   // re-view of tos
                mk("ip.len", 16, 16, vec![0x00, 0x32]),    // agree
                mk("ip.analysis.timeout", 32, 16, vec![0x00, 0x00]), // gap
                mk("ip.opt.ra", 160, 32, vec![0x94, 0x04, 0x00, 0x00]), // beyond header
            ],
        };
        let l2 = LayerInstance {
            protocol: "IPv4".into(),
            dissector: None,
            offset_bytes: 14,
            len_bytes: 20,
            raw: Default::default(),
            fields: vec![
                mk("version", 0, 4, vec![0x04]),
                mk("tos", 8, 8, vec![0x00]),
                mk("total_length", 16, 16, vec![0x00, 0x32]),
                mk("src_addr", 96, 32, vec![0x0a, 0, 0, 1]), // p2-only
            ],
        };
        let a = compare_fields(&l1, &l2, Some(160), &[]); // boundary past every described field
        assert_eq!(a.p1_total, 6);
        assert_eq!(a.agree, 3);
        assert_eq!(a.byte_mismatch, 0);
        assert_eq!(a.p1_only, 3);
        assert_eq!(a.p1_review, 1); // dsfield.dscp re-view of tos
        assert_eq!(a.p1_beyond, 1); // ip.opt.ra past bit 160
        assert_eq!(a.p1_gap, 1); // analysis.timeout (unexplained)
        assert_eq!(a.p2_only, 1); // src_addr
        assert_eq!(a.coverage(), 0.75); // 3 / (3 + 0 + 1)
        assert_eq!(a.gap_examples, vec!["ip.analysis.timeout".to_string()]);
    }

    #[test]
    fn test_compare_fields_sibling_coverage() {
        // Monolithic-layer split: tshark dissected one layer holding two
        // headers' fields; the walk parsed them as two layers. The target
        // layer's own def describes only its header — the other header's
        // P1 fields join the SIBLING layer's fields with equal bits, and
        // must not be charged as gaps (nor credited as agrees).
        use crate::packet_ir::{FieldValue, LayerInstance};
        let mk = |name: &str, off: u32, size: u32, raw: Vec<u8>| FieldValue {
            name: name.into(),
            offset_bits: off,
            size_bits: size,
            raw: crate::packet_ir::HexBytes(raw),
            value: None,
            show: None,
        };
        let l1 = LayerInstance {
            protocol: "infiniband".into(),
            dissector: Some("infiniband".into()),
            offset_bytes: 0,
            len_bytes: 8,
            raw: Default::default(),
            fields: vec![
                mk("infiniband.lrh.vl", 0, 8, vec![0x00]),   // sibling's
                mk("infiniband.bth.opcode", 32, 8, vec![0x0c]), // target's
                mk("infiniband.bth.p_key", 48, 16, vec![0xff, 0xff]), // target's
            ],
        };
        let l2 = LayerInstance {
            protocol: "IB BTH".into(),
            dissector: None,
            offset_bytes: 4,
            len_bytes: 4,
            raw: Default::default(),
            fields: vec![
                mk("opcode", 0, 8, vec![0x0c]),
                mk("p_key", 16, 16, vec![0xff, 0xff]),
            ],
        };
        let sibling = LayerInstance {
            protocol: "IB LRH".into(),
            dissector: None,
            offset_bytes: 0,
            len_bytes: 4,
            raw: Default::default(),
            fields: vec![mk("vl", 0, 8, vec![0x00])],
        };
        let a = compare_fields(&l1, &l2, None, &[sibling]);
        assert_eq!(a.agree, 2);
        assert_eq!(a.p1_sibling, 1); // lrh.vl joined the sibling, not a gap
        assert_eq!(a.p1_gap, 0);
        assert_eq!(a.sibling_examples, vec!["infiniband.lrh.vl".to_string()]);
        assert_eq!(a.coverage(), 1.0); // 2 / (2 + 0 + 0)

        // A sibling with WRONG bits does not earn coverage: the field
        // stays a gap (bytes must actually agree)
        let bad = LayerInstance {
            protocol: "IB LRH".into(),
            dissector: None,
            offset_bytes: 0,
            len_bytes: 4,
            raw: Default::default(),
            fields: vec![mk("vl", 0, 8, vec![0x77])],
        };
        let a2 = compare_fields(&l1, &l2, None, &[bad]);
        assert_eq!(a2.p1_sibling, 0);
        assert_eq!(a2.p1_gap, 1);
    }
}
