//! `roundtrip`: PCAP → PacketIR → PCAP with byte-exact comparison.
//!
//! Phase 1 (pcap round-trip plan): pcap/pcapng file I/O with the read → write
//! identity guarantee.
//! Phase 2 (P1): tshark PDML dissection fills the PacketIR layers and field
//! values — tshark is the independent oracle. `--scan-templates` reports
//! per-protocol field-value coverage across the whole template corpus, and
//! `--corpus-sample N` does the same for N corpus PDML files.
//! Phase 3 (P2 native parser) and Phase 4 (serializer + byte-exact gate)
//! arrive in later phases.

use anyhow::{Context, Result};
use rayon::prelude::*;
use serde::Serialize;
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use crate::{extractors, generator, ir, name_mapping, packet_ir, pcapfile, SourcePaths};

/// Memoized rich-IR cache for the template scan: canonical → def (None = no
/// fields available). `build_rich_ir` shells out per source (scapy python,
/// tshark), so results are computed once per canonical and shared across
/// rayon workers.
type DefCache = Arc<Mutex<HashMap<String, Option<ir::ProtocolDef>>>>;

/// Summary of the read → write identity check.
#[derive(Serialize)]
struct IdentityCheck {
    /// Re-emitted bytes equal the input bytes
    pass: bool,
    original_bytes: usize,
    emitted_bytes: usize,
}

#[derive(Serialize)]
struct RoundtripOutput {
    source: String,
    format: String,
    byte_order: &'static str,
    precision: String,
    link_type: u32,
    packet_count: usize,
    truncated_records: usize,
    layer_count: usize,
    field_values: usize,
    payload_bytes: usize,
    /// Whether the P1 (tshark PDML) dissection ran
    p1_dissected: bool,
    identity: IdentityCheck,
    packet_ir: packet_ir::PacketFile,
}

// #[allow] — the mode router grew one parameter per Phase; see cmd_roundtrip doc
#[allow(clippy::too_many_arguments)]
pub(crate) fn cmd_roundtrip(
    pcap: Option<&Path>,
    stage: &str,
    proto: Option<&str>,
    synthesize_fixtures: bool,
    output: &Path,
    dry_run: bool,
    tier: &str,
    gate: f64,
    min_byte_exact: usize,
    update_cache: bool,
    no_regressions: bool,
    write: Option<&Path>,
    json_output: bool,
    scan_templates: bool,
    corpus_sample: usize,
    report: Option<&Path>,
    mutate: Option<&str>,
    tshark_scan: bool,
    allow_findings: bool,
    findings_dir: &Path,
    paths: &SourcePaths,
) -> Result<()> {
    // Phase 5.3: regenerate stub templates with def-driven payloads
    if synthesize_fixtures {
        return crate::commands::roundtrip_scan::synthesize_fixtures_mode(
            output, dry_run, paths,
        );
    }

    // Adversarial mutation corpus (upstream-plan Phase 4): wins over the
    // golden-path modes — a mutant never round-trips byte-exact by
    // construction, so the byte-exact scan is meaningless for it.
    if let Some(classes) = mutate {
        let classes = crate::mutation::MutationClass::parse(classes)
            .ok_or_else(|| anyhow::anyhow!(
                "unknown --mutate '{}' (available: truncate, zero, length, bitflip, all)",
                classes
            ))?;
        return crate::commands::mutation_scan_mode(
            proto,
            &classes,
            tshark_scan,
            allow_findings,
            findings_dir,
            report,
            json_output,
            paths,
        );
    }

    // --proto (single name or all) is the Phase 4 value-driven round trip:
    // pcap → P2 PacketIR → preserve-mode serialize → byte-exact comparison
    // with per-protocol tier assignment. Wins over every other mode.
    if let Some(proto) = proto {
        return crate::commands::roundtrip_scan::serialize_scan_mode(
            proto, tier, gate, min_byte_exact, update_cache, no_regressions, report, json_output, paths,
        );
    }

    match stage {
        "parse" => {}
        "serialize" => {
            // Single-file value-driven round trip (Phase 4)
            let pcap = pcap.ok_or_else(|| {
                anyhow::anyhow!("--stage serialize needs --pcap FILE (or use --proto all)")
            })?;
            return serialize_stage_single(pcap, write, report, json_output, paths);
        }
        other => anyhow::bail!(
            "unknown stage '{}' (available: parse, serialize)",
            other
        ),
    }

    // Explicit scan/corpus modes win over the ambient --pcap (the Nix wrapper
    // always sets PROTO_AUDIT_PCAP, so a bare `--pcap` would otherwise shadow
    // --scan-templates).
    if scan_templates {
        return scan_templates_mode(report, json_output, paths);
    }
    if corpus_sample > 0 {
        return corpus_sample_mode(corpus_sample, report, json_output);
    }
    if let Some(pcap) = pcap {
        return roundtrip_single(pcap, write, json_output, paths);
    }
    anyhow::bail!(
        "nothing to do: pass --pcap FILE, --scan-templates, or --corpus-sample N"
    )
}

/// Single-file mode: parse → PacketIR (P1 tshark dissection) → identity check.
fn roundtrip_single(
    pcap: &Path,
    write: Option<&Path>,
    json_output: bool,
    paths: &SourcePaths,
) -> Result<()> {
    let bytes = std::fs::read(pcap)
        .with_context(|| format!("reading {}", pcap.display()))?;

    let parsed = pcapfile::read_pcap(&bytes)
        .map_err(|e| anyhow::anyhow!("parsing {}: {}", pcap.display(), e))?;

    // P1: tshark PDML dissection → layers + field values. tshark failures
    // (missing binary, unsupported capture) fall back to the framing view.
    let (pir, p1_dissected) = match extractors::tshark::run_tshark(pcap, &paths.tshark_bin, 10_000)
    {
        Ok(xml) => {
            let tree = extractors::tshark::parse_pdml_tree(&xml)?;
            (
                extractors::tshark::pdml_to_packet_ir(&tree, Some(&parsed), &pcap.display().to_string()),
                true,
            )
        }
        Err(e) => {
            eprintln!("  warning: tshark dissection unavailable ({}); framing view only", e);
            (
                packet_ir::PacketFile::from_pcap(&parsed, &pcap.display().to_string()),
                false,
            )
        }
    };

    // Re-serialize from the parsed structure and byte-compare (Phase 1.6).
    let emitted = pcapfile::write_pcap(&parsed);
    let identity = IdentityCheck {
        pass: emitted == bytes,
        original_bytes: bytes.len(),
        emitted_bytes: emitted.len(),
    };

    if let Some(path) = write {
        std::fs::write(path, &emitted)
            .with_context(|| format!("writing {}", path.display()))?;
        eprintln!("  Re-serialized PCAP written to {}", path.display());
    }

    let truncated = parsed.packets.iter().filter(|p| p.truncated).count();
    let layer_count: usize = pir.packets.iter().map(|p| p.layers.len()).sum();
    let output = RoundtripOutput {
        source: pcap.display().to_string(),
        format: pir.format.clone(),
        byte_order: match parsed.byte_order {
            pcapfile::ByteOrder::Little => "little",
            pcapfile::ByteOrder::Big => "big",
        },
        precision: parsed.precision.as_str().to_string(),
        link_type: parsed.link_type(),
        packet_count: parsed.packets.len(),
        truncated_records: truncated,
        layer_count,
        field_values: pir.field_value_count(),
        payload_bytes: pir.payload_bytes(),
        p1_dissected,
        identity,
        packet_ir: pir,
    };

    if json_output {
        println!("{}", serde_json::to_string_pretty(&output)?);
    } else {
        println!("Roundtrip parse: {}", output.source);
        println!(
            "  Format:      {} ({}-endian, {} timestamps), link type {}",
            output.format, output.byte_order, output.precision, output.link_type
        );
        println!(
            "  Packets:     {} ({} truncated)",
            output.packet_count, output.truncated_records
        );
        if output.p1_dissected {
            println!(
                "  Layers:      {} ({} field values; P1: tshark PDML)",
                output.layer_count, output.field_values
            );
            for p in &output.packet_ir.packets {
                for l in &p.layers {
                    println!(
                        "    {:<14} {:<24} @{:<5} +{}B, {} fields",
                        l.dissector.as_deref().unwrap_or("?"),
                        l.protocol,
                        l.offset_bytes,
                        l.len_bytes,
                        l.fields.len()
                    );
                }
            }
        } else {
            println!("  Layers:      0 (tshark unavailable — framing view only)");
        }
        println!(
            "  Payload:     {} bytes (not covered by any layer)",
            output.payload_bytes
        );
        if output.identity.pass {
            println!(
                "  Identity:    PASS (read → write → {}/{} bytes)",
                output.identity.emitted_bytes, output.identity.original_bytes
            );
        } else {
            println!(
                "  Identity:    FAIL ({} bytes emitted vs {} original)",
                output.identity.emitted_bytes, output.identity.original_bytes
            );
        }
    }

    if !output.identity.pass {
        // Keep going (exit 0) for now — a FAIL here is a pcapfile bug worth
        // seeing in full; the Phase 4 gate will make this an error.
        eprintln!(
            "  warning: read → write identity FAILED for {} — this is a pcapfile bug, please report",
            output.source
        );
    }

    Ok(())
}

/// Single-file serialize stage (Phase 4): P2 parse → preserve serialize →
/// byte-exact comparison, per-record tiers + first-diff sites.
fn serialize_stage_single(
    pcap: &Path,
    write: Option<&Path>,
    report: Option<&Path>,
    json_output: bool,
    paths: &SourcePaths,
) -> Result<()> {
    let fv = crate::commands::roundtrip_scan::roundtrip_file(pcap, paths, None)?;

    if let Some(path) = write {
        // Rebuild the pcap with each record's re-serialized bytes
        let bytes = std::fs::read(pcap)?;
        let parsed = pcapfile::read_pcap(&bytes).map_err(|e| anyhow::anyhow!("{}", e))?;
        let ctx = crate::packet_parser::P2Context::new(paths);
        let link_type = parsed.link_type();
        let mut out = parsed.clone();
        for rec in out.packets.iter_mut() {
            let layers = crate::packet_parser::parse_packet(&rec.data, link_type, &ctx);
            let payload_start = layers
                .last()
                .map(|l| l.offset_bytes + l.raw.0.len())
                .unwrap_or(0);
            let payload = rec.data[payload_start.min(rec.data.len())..].to_vec();
            if let Ok(emitted) =
                crate::packet_parser::serialize_packet_preserve(&layers, &payload, rec.data.len())
            {
                rec.data = emitted;
            }
        }
        let emitted = pcapfile::write_pcap(&out);
        std::fs::write(path, &emitted)
            .with_context(|| format!("writing {}", path.display()))?;
        eprintln!("  Re-serialized PCAP written to {}", path.display());
    }

    let text = crate::commands::roundtrip_scan::render_single_for_stage(&fv);
    if let Some(path) = report {
        std::fs::write(path, &text)?;
        eprintln!("  report written to {}", path.display());
    }
    if json_output {
        println!("{}", serde_json::to_string_pretty(&fv)?);
    } else {
        println!("{}", text);
    }
    Ok(())
}

// ── Phase 2 acceptance: template scan + corpus sample ──

/// One (template, protocol) coverage entry.
#[derive(Serialize)]
struct ScanEntry {
    template: String,
    canonical: String,
    /// PDML layer found for this protocol (dissector name)
    layer: Option<String>,
    /// Field values captured in the target layer
    pdml_fields: usize,
    /// Fields in the IR schema definition
    ir_fields: usize,
    /// IR fields that got a value (byte-range covered by a PDML field)
    ir_covered: usize,
    layered_bytes: usize,
    packet_bytes: usize,
}

#[derive(Serialize)]
struct ScanSummary {
    mode: &'static str,
    files: usize,
    entries: usize,
    layers_total: usize,
    field_values_total: usize,
    layer_found: usize,
    layer_missing: usize,
    ir_fields_total: usize,
    ir_covered_total: usize,
    /// Mean per-protocol field-value coverage (entries with IR fields)
    coverage_pct: f64,
    layered_bytes: usize,
    packet_bytes: usize,
    payload_bytes: usize,
    entries_detail: Vec<ScanEntry>,
}

/// Directory candidates for `pcap_templates/` (env var first, then repo
/// locations) — mirrors `pcap_coverage`.
pub(crate) fn template_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Ok(d) = std::env::var("PROTO_AUDIT_PCAP_TEMPLATES") {
        dirs.push(PathBuf::from(d));
    }
    dirs.push(PathBuf::from("pcap_templates"));
    dirs.push(PathBuf::from("samples/proto_audit/pcap_templates"));
    if let Ok(manifest) = std::env::var("CARGO_MANIFEST_DIR") {
        dirs.push(PathBuf::from(manifest).join("pcap_templates"));
    }
    dirs
}

/// Dissect every template with tshark (P1) and report per-protocol field-value
/// coverage: for each canonical protocol claiming a template, how many of its
/// IR schema fields got a value from the PDML.
///
/// tshark startup dominates (~2s per file), so files are dissected on a rayon
/// pool; results merge in sorted file order so reports are deterministic.
fn scan_templates_mode(report: Option<&Path>, json_output: bool, paths: &SourcePaths) -> Result<()> {
    let dirs = template_dirs();
    let template_dir = dirs
        .iter()
        .find(|d| d.is_dir())
        .context("pcap_templates directory not found (set PROTO_AUDIT_PCAP_TEMPLATES)")?;

    let mut files: Vec<String> = std::fs::read_dir(template_dir)?
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|x| x.to_str()) == Some("pcap"))
        .filter_map(|p| p.file_name().and_then(|n| n.to_str()).map(|s| s.to_string()))
        .collect();
    files.sort();
    anyhow::ensure!(!files.is_empty(), "no .pcap templates in {}", template_dir.display());

    // file stem → claiming canonical protocols (same candidate logic as the
    // pcap-coverage manifest)
    let mut claims: BTreeMap<String, Vec<&'static str>> = BTreeMap::new();
    for pn in name_mapping::protocol_table() {
        let candidates = generator::template_filename_candidates(pn.canonical);
        for file in &files {
            let base = file.trim_end_matches(".pcap");
            if candidates.iter().any(|c| c.eq_ignore_ascii_case(base)) {
                claims.entry(base.to_string()).or_default().push(pn.canonical);
            }
        }
    }

    // Rich IR (the tool's canonical merged view of each protocol — same IR
    // validate/generate use) is built lazily per canonical and memoized
    // across workers; the subprocess cost (scapy python, tshark on the combo
    // pcap, kernel header parse) is paid once per protocol.
    let def_cache: DefCache = Arc::new(Mutex::new(HashMap::new()));
    eprintln!(
        "  Scanning {} templates ({} claiming protocols)",
        files.len(),
        claims.values().map(|v| v.len()).sum::<usize>()
    );

    let workers = super::helpers::pool_workers(16);
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(workers)
        .build()
        .expect("failed to build rayon thread pool");
    let done = AtomicUsize::new(0);

    let per_file: Vec<(String, Vec<ScanEntry>, FileStats)> = pool.install(|| {
        files
            .par_iter()
            .map(|file| {
                let base = file.trim_end_matches(".pcap").to_string();
                let claiming = claims.get(&base).cloned().unwrap_or_default();
                let result = if claiming.is_empty() {
                    (file.clone(), Vec::new(), FileStats::default())
                } else {
                    scan_one_template(template_dir, file, &claiming, &def_cache, paths)
                    .unwrap_or_else(|e| {
                        eprintln!("  warning: {}: {}", file, e);
                        (file.clone(), Vec::new(), FileStats::default())
                    })
                };
                let n = done.fetch_add(1, Ordering::Relaxed) + 1;
                if n % 25 == 0 || n == files.len() {
                    eprintln!("  [{}/{}] templates dissected", n, files.len());
                }
                result
            })
            .collect()
    });

    let mut entries = Vec::new();
    let mut stats = FileStats::default();
    let mut layer_found = 0usize;
    let mut layer_missing = 0usize;
    let mut ir_fields_total = 0usize;
    let mut ir_covered_total = 0usize;
    for (_, mut file_entries, file_stats) in per_file {
        for e in &file_entries {
            if e.layer.is_some() {
                layer_found += 1;
            } else {
                layer_missing += 1;
            }
            ir_fields_total += e.ir_fields;
            ir_covered_total += e.ir_covered;
        }
        stats += file_stats;
        entries.append(&mut file_entries);
    }

    let coverage_pct = if ir_fields_total > 0 {
        (ir_covered_total as f64 / ir_fields_total as f64) * 100.0
    } else {
        0.0
    };

    let summary = ScanSummary {
        mode: "scan-templates",
        files: files.len(),
        entries: entries.len(),
        layers_total: stats.layers,
        field_values_total: stats.field_values,
        layer_found,
        layer_missing,
        ir_fields_total,
        ir_covered_total,
        coverage_pct,
        layered_bytes: stats.layered_bytes,
        packet_bytes: stats.packet_bytes,
        payload_bytes: stats.payload_bytes,
        entries_detail: entries,
    };

    emit_scan_report(&summary, report, json_output)
}

/// Per-file accumulators for the template scan.
#[derive(Default)]
struct FileStats {
    layers: usize,
    field_values: usize,
    layered_bytes: usize,
    packet_bytes: usize,
    payload_bytes: usize,
}

impl std::ops::AddAssign for FileStats {
    fn add_assign(&mut self, rhs: Self) {
        self.layers += rhs.layers;
        self.field_values += rhs.field_values;
        self.layered_bytes += rhs.layered_bytes;
        self.packet_bytes += rhs.packet_bytes;
        self.payload_bytes += rhs.payload_bytes;
    }
}

/// Dissect one template and produce coverage entries for every claiming
/// protocol.
fn scan_one_template(
    template_dir: &Path,
    file: &str,
    claiming: &[&'static str],
    def_cache: &DefCache,
    paths: &SourcePaths,
) -> Result<(String, Vec<ScanEntry>, FileStats)> {
    let path = template_dir.join(file);

    // P1 dissection (no decode-as hints first; rerun with hints only if a
    // claiming protocol's layer is missing)
    let xml = extractors::tshark::run_tshark(&path, &paths.tshark_bin, 10)
        .with_context(|| format!("tshark on {}", path.display()))?;
    let mut tree = extractors::tshark::parse_pdml_tree(&xml)?;
    let pcap = std::fs::read(&path).with_context(|| format!("reading {}", path.display()))?;
    let parsed = pcapfile::read_pcap(&pcap)
        .map_err(|e| anyhow::anyhow!("parsing {}: {}", path.display(), e))?;

    let mut entries = Vec::new();
    let mut stats = FileStats::default();

    for canonical in claiming {
        // Retry with decode-as hints when the natural dissection missed
        // this protocol's layer
        if !tree_contains(&tree, canonical) {
            let hints = extractors::tshark::decode_as_hints(canonical);
            if !hints.is_empty() {
                let hint_refs: Vec<&str> = hints.iter().map(|s| *s).collect();
                if let Ok(xml2) = extractors::tshark::run_tshark_with_hints(
                    &path,
                    &paths.tshark_bin,
                    10,
                    &hint_refs,
                ) {
                    if let Ok(t2) = extractors::tshark::parse_pdml_tree(&xml2) {
                        tree = t2;
                    }
                }
            }
        }

        let pir = extractors::tshark::pdml_to_packet_ir(&tree, Some(&parsed), file);


        stats.layers += pir.packets.iter().map(|p| p.layers.len()).sum::<usize>();
        stats.field_values += pir.field_value_count();
        stats.layered_bytes += pir.layered_bytes();
        stats.packet_bytes += pir
            .packets
            .iter()
            .map(|p| p.incl_len as usize)
            .sum::<usize>();
        stats.payload_bytes += pir.payload_bytes();

        // IR schema: the rich merged IR (kernel/scapy/… sources), same
        // definition validate uses
        let def = rich_ir_cached(canonical, paths, def_cache);

        let (layer, pdml_fields, ir_fields, ir_covered) = match (find_target_layer(&pir, canonical), def)
        {
            (Some(l), Some(d)) => (
                Some(l.dissector.clone().unwrap_or_default()),
                l.fields.len(),
                d.fields.len(),
                count_ir_fields_covered(&d, l),
            ),
            (Some(l), None) => (Some(l.dissector.clone().unwrap_or_default()), l.fields.len(), 0, 0),
            (None, _) => (None, 0, 0, 0),
        };

        entries.push(ScanEntry {
            template: file.to_string(),
            canonical: canonical.to_string(),
            layer,
            pdml_fields,
            ir_fields,
            ir_covered,
            layered_bytes: pir.layered_bytes(),
            packet_bytes: pir
            .packets
            .iter()
            .map(|p| p.incl_len as usize)
            .sum(),
        });
    }

    Ok((file.to_string(), entries, stats))
}

/// Rich IR for a canonical protocol, memoized in the scan's def cache.
fn rich_ir_cached(
    canonical: &str,
    paths: &SourcePaths,
    cache: &DefCache,
) -> Option<ir::ProtocolDef> {
    if let Some(hit) = cache.lock().unwrap().get(canonical) {
        return hit.clone();
    }
    let def = super::helpers::build_rich_ir(canonical, paths).ok();
    cache
        .lock()
        .unwrap()
        .insert(canonical.to_string(), def.clone());
    def
}

/// Corpus sample mode: PDML-only PacketIR for N corpus files (no pcap bytes —
/// the PDML values are the oracle).
fn corpus_sample_mode(sample: usize, report: Option<&Path>, json_output: bool) -> Result<()> {
    let corpus_dir = std::env::var("PROTO_AUDIT_PCAP_CORPUS")
        .context("PROTO_AUDIT_PCAP_CORPUS not set (Nix pcap-corpus PDML dir)")?;
    let dir = PathBuf::from(corpus_dir);
    anyhow::ensure!(dir.is_dir(), "corpus dir {} not found", dir.display());

    let mut files: Vec<String> = std::fs::read_dir(&dir)?
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|x| x.to_str()) == Some("xml"))
        .filter_map(|p| p.file_name().and_then(|n| n.to_str()).map(|s| s.to_string()))
        .collect();
    files.sort();

    let mut entries = Vec::new();
    let mut layers_total = 0usize;
    let mut field_values_total = 0usize;
    let mut layer_found = 0usize;
    let mut layer_missing = 0usize;
    let mut packet_bytes = 0usize;

    for file in files.iter().take(sample) {
        let path = dir.join(file);
        let xml = std::fs::read_to_string(&path)
            .with_context(|| format!("reading {}", path.display()))?;
        let tree = extractors::tshark::parse_pdml_tree(&xml)?;
        let pir = extractors::tshark::pdml_to_packet_ir(&tree, None, file);

        // The deepest real layer in the first packet carries the protocol's
        // fields (skip `data` and tshark's undissected-payload wrapper)
        let target = pir.packets.first().and_then(|p| {
            p.layers
                .iter()
                .rev()
                .find(|l| l.protocol != "data" && l.dissector.as_deref() != Some("fake-field-wrapper"))
        });

        // Label the entry by the target layer's dissector
        let canonical = target
            .and_then(|l| l.dissector.clone())
            .and_then(|d| extractors::tshark::dissector_to_canonical(&d).map(|c| c.to_string()))
            .unwrap_or_else(|| "unknown".to_string());

        let (layer, pdml_fields) = match target {
            Some(l) => (Some(l.dissector.clone().unwrap_or_default()), l.fields.len()),
            None => (None, 0),
        };

        layers_total += pir.packets.iter().map(|p| p.layers.len()).sum::<usize>();
        field_values_total += pir.field_value_count();
        packet_bytes += pir.packets.iter().map(|p| p.incl_len as usize).sum::<usize>();
        if layer.is_some() {
            layer_found += 1;
        } else {
            layer_missing += 1;
        }

        entries.push(ScanEntry {
            template: file.clone(),
            canonical,
            layer,
            pdml_fields,
            ir_fields: 0, // corpus dissectors are not curated — IR def unknown
            ir_covered: 0,
            layered_bytes: 0,
            packet_bytes: pir.packets.iter().map(|p| p.incl_len as usize).sum(),
        });
    }

    let summary = ScanSummary {
        mode: "corpus-sample",
        files: files.len().min(sample),
        entries: entries.len(),
        layers_total,
        field_values_total,
        layer_found,
        layer_missing,
        ir_fields_total: 0,
        ir_covered_total: 0,
        coverage_pct: 0.0,
        layered_bytes: 0,
        packet_bytes,
        payload_bytes: 0,
        entries_detail: entries,
    };

    emit_scan_report(&summary, report, json_output)
}

/// Whether any packet's layers include the canonical protocol's dissector.
fn tree_contains(tree: &[Vec<extractors::tshark::PdmlProtoNode>], canonical: &str) -> bool {
    let names = dissector_names_for(canonical);
    tree.iter().flatten().any(|p| names.contains(&p.name.as_str()))
}

/// tshark dissector names under which the canonical protocol's layer appears.
pub(crate) fn dissector_names_for(canonical: &str) -> Vec<&'static str> {
    let mut names = Vec::new();
    if let Some(pn) = name_mapping::find_by_canonical(canonical) {
        if let Some(t) = pn.tshark {
            names.push(t);
        }
    }
    if let Some(alias) = extractors::tshark::pdml_name_alias(canonical) {
        if !names.contains(&alias) {
            names.push(alias);
        }
    }
    names
}

/// Find the first layer (any packet) belonging to the canonical protocol.
fn find_target_layer<'a>(
    pir: &'a packet_ir::PacketFile,
    canonical: &str,
) -> Option<&'a packet_ir::LayerInstance> {
    let names = dissector_names_for(canonical);
    pir.packets
        .iter()
        .flat_map(|p| p.layers.iter())
        .find(|l| l.dissector.as_deref().is_some_and(|d| names.contains(&d)))
}

/// Count IR schema fields whose bit range lies inside a PDML field's byte
/// range (byte-granular containment: PDML merges sub-byte fields).
fn count_ir_fields_covered(def: &crate::ir::ProtocolDef, layer: &packet_ir::LayerInstance) -> usize {
    def.fields
        .iter()
        .filter(|f| {
            layer.fields.iter().any(|v| {
                v.offset_bits <= f.offset_bits
                    && f.offset_bits + f.size_bits <= v.offset_bits + v.size_bits
            })
        })
        .count()
}

/// Write the scan report (text) + full JSON, and print a summary.
fn emit_scan_report(summary: &ScanSummary, report: Option<&Path>, json_output: bool) -> Result<()> {
    if let Some(path) = report {
        let text = render_scan_text(summary);
        std::fs::write(path, text).with_context(|| format!("writing {}", path.display()))?;
        let json_path = path.with_extension("json");
        std::fs::write(
            &json_path,
            serde_json::to_string_pretty(summary)?,
        )
        .with_context(|| format!("writing {}", json_path.display()))?;
        eprintln!("  Report written to {} (+ .json)", path.display());
    }

    if json_output {
        println!("{}", serde_json::to_string_pretty(summary)?);
        return Ok(());
    }

    print!("{}", render_scan_text(summary));
    Ok(())
}

fn render_scan_text(s: &ScanSummary) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    let _ = writeln!(out, "proto-audit roundtrip {} — P1 (tshark PDML) field-value coverage", s.mode);
    let _ = writeln!(out, "files: {}  entries: {}  layers: {}  field values: {}",
        s.files, s.entries, s.layers_total, s.field_values_total);
    let _ = writeln!(out, "target layer: {} found / {} missing", s.layer_found, s.layer_missing);
    if s.ir_fields_total > 0 {
        let _ = writeln!(out, "IR fields: {}/{} covered ({:.1}%)",
            s.ir_covered_total, s.ir_fields_total, s.coverage_pct);
        let _ = writeln!(out, "bytes: {} layered / {} packet / {} payload",
            s.layered_bytes, s.packet_bytes, s.payload_bytes);
    }
    out.push('\n');
    let _ = writeln!(out, "{:<28} {:<18} {:<10} {:>6} {:>9} {:>9}",
        "protocol", "template/file", "layer", "pdml", "ir", "covered");
    for e in &s.entries_detail {
        let _ = writeln!(out, "{:<28} {:<18} {:<10} {:>6} {:>9} {:>9}",
            e.canonical,
            e.template,
            e.layer.as_deref().unwrap_or("-"),
            e.pdml_fields,
            e.ir_fields,
            e.ir_covered);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_dissector_names_for_grouped_and_dialect() {
        // Grouped alias arms resolve for every member (regression: a hasty
        // normalization pass once truncated multi-key arms)
        for c in ["RTP", "RTP_H264", "RTP_H265", "RTP_MPEG", "RTP_OPUS"] {
            assert!(
                dissector_names_for(c).contains(&"rtp"),
                "{c} should resolve to the rtp dissector"
            );
        }
        for c in ["RTCP_SR", "RTCP_RR"] {
            assert!(dissector_names_for(c).contains(&"rtcp"), "{c}");
        }
        // Name-table spellings that diverge from alias-arm spellings still
        // resolve after key normalization
        assert!(dissector_names_for("SRV6").contains(&"ipv6.routing"));
        assert!(dissector_names_for("IB LRH").contains(&"infiniband"));
    }
}
