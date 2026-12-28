//! `pcap-coverage`: per-protocol PCAP coverage inventory.
//!
//! Phase 0 of the pcap round-trip plan ([docs/pcap-roundtrip-plan.md]):
//! build an authoritative manifest of which curated protocols have PCAP files,
//! across every available pcap source:
//!
//! | Source | Where | Matched by |
//! |---|---|---|
//! | `templates` | `PROTO_AUDIT_PCAP_TEMPLATES` (repo `pcap_templates/`) | shared filename candidates |
//! | `corpus` | `PROTO_AUDIT_PCAP_CORPUS` (Nix `pcap-corpus`, PDML) | tshark dissector → canonical |
//! | `omi` | `PROTO_AUDIT_OMI_PCAPS_DIR` (omi-data-packets) | `omi_pcap` or OMI struct name |
//! | `xtcp2` | `PROTO_AUDIT_XTCP2_PCAPS` (xtcp2 testdata) | netlink inet_diag attr types |
//!
//! The manifest contains no absolute paths (relative names only) so it is
//! reproducible under Nix and diffable when checked in.

use anyhow::Result;
use serde::Serialize;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::{generator, name_mapping, netlink, SourcePaths};

use super::validate::NETLINK_ATTR_PROTOS;

/// Status of one pcap source.
#[derive(Serialize)]
struct SourceStatus {
    /// Whether the source directory was found and scanned
    available: bool,
    /// How many pcap files it contains (templates/corpus PDML files/OMI
    /// pcaps/xtcp2 pcaps — the unit differs per source; see `unit`)
    file_count: usize,
    /// What `file_count` counts
    unit: &'static str,
}

/// PCAP coverage of a single protocol across all sources.
#[derive(Serialize, Default)]
pub(crate) struct ProtocolCoverage {
    /// Canonical name
    canonical: String,
    /// Has a PCAP generation path (STACK_ROUTES entry or link-layer root)
    routable: bool,
    /// Template files in `pcap_templates/` (basenames)
    templates: Vec<String>,
    /// Corpus PDML files whose dissection contains this protocol (labels)
    corpus: Vec<String>,
    /// OMI sample pcaps (paths relative to the omi-data-packets root)
    omi: Vec<String>,
    /// xtcp2 netlink testdata pcaps containing this attribute type
    xtcp2: Vec<String>,
}

impl ProtocolCoverage {
    fn has_any(&self) -> bool {
        !self.templates.is_empty()
            || !self.corpus.is_empty()
            || !self.omi.is_empty()
            || !self.xtcp2.is_empty()
    }
}

/// Top-level manifest written by `--output`.
#[derive(Serialize)]
pub(crate) struct PcapManifest {
    sources: BTreeMap<String, SourceStatus>,
    summary: ManifestSummary,
    pub(crate) protocols: BTreeMap<String, ProtocolCoverage>,
}

#[derive(Serialize)]
struct ManifestSummary {
    curated_total: usize,
    routable_total: usize,
    with_pcap: usize,
    without_pcap: usize,
    without_pcap_routable: usize,
    with_templates: usize,
    with_corpus: usize,
    with_omi: usize,
    with_xtcp2: usize,
    /// Corpus dissectors that match no curated protocol
    corpus_dissectors_unmatched: usize,
}

// ── Source scanning ─────────────────────────────────────────────────────────

/// Directories to look for templates in. Mirrors `load_pcap_template`'s
/// search order, but scans every candidate in turn instead of stopping at
/// the env-var directory — a coverage report should find pcaps wherever
/// they are (the env var merely takes priority).
fn template_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Ok(d) = std::env::var("PROTO_AUDIT_PCAP_TEMPLATES") {
        dirs.push(PathBuf::from(d));
    }
    dirs.push(PathBuf::from("pcap_templates"));
    dirs.push(PathBuf::from("samples/proto_audit/pcap_templates"));
    if let Ok(manifest) = std::env::var("CARGO_MANIFEST_DIR") {
        dirs.push(PathBuf::from(&manifest).join("pcap_templates"));
    }
    dirs
}

/// Scan a template directory, returning `.pcap` basenames (sans extension).
fn scan_templates() -> (bool, usize, Vec<String>) {
    for dir in template_dirs() {
        if let Ok(entries) = std::fs::read_dir(&dir) {
            let mut names: Vec<String> = entries
                .flatten()
                .map(|e| e.path())
                .filter(|p| {
                    p.is_file()
                        && p.extension().and_then(|e| e.to_str()) == Some("pcap")
                })
                .filter_map(|p| p.file_stem().and_then(|s| s.to_str()).map(String::from))
                .collect();
            names.sort();
            return (true, names.len(), names);
        }
    }
    (false, 0, Vec::new())
}

/// Scan the corpus summary, returning dissector → PDML file labels.
fn scan_corpus() -> Option<(usize, BTreeMap<String, Vec<String>>)> {
    let corpus_dir = std::env::var("PROTO_AUDIT_PCAP_CORPUS").ok()?;
    let summary_path = Path::new(&corpus_dir)
        .parent()
        .map(|p| p.join("corpus_summary.json"))?;
    let data = std::fs::read_to_string(&summary_path).ok()?;
    let summary: serde_json::Value = serde_json::from_str(&data).ok()?;

    let mut out = BTreeMap::new();
    if let Some(protocols) = summary.get("protocols").and_then(|p| p.as_object()) {
        for (dissector, info) in protocols {
            let pcaps: Vec<String> = info
                .get("pcaps")
                .and_then(|p| p.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default();
            out.insert(dissector.clone(), pcaps);
        }
    }
    Some((out.len(), out))
}

/// Recursively collect `.pcap`/`.pcapng` files under `root`, as paths
/// relative to `root`.
fn collect_pcaps_under(root: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().and_then(|e| e.to_str()) == Some("pcap")
                || path.extension().and_then(|e| e.to_str()) == Some("pcapng")
            {
                if let Ok(rel) = path.strip_prefix(root) {
                    out.push(rel.to_string_lossy().replace('\\', "/"));
                }
            }
        }
    }
    out.sort();
    out
}

/// OMI candidate pcap basenames (sans extension, lowercase) for a protocol:
/// `omi_pcap` when wired, else derived from the OMI struct name
/// (`AddOrderNoMpidAttributionMessageT` → `addordernompidattributionmessage`).
fn omi_pcap_candidates(proto: &name_mapping::ProtocolNames) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(pcap) = proto.omi_pcap {
        // Basename of the wired pcap (match by filename anywhere in the tree)
        if let Some(stem) = Path::new(pcap).file_stem() {
            out.push(stem.to_string_lossy().to_lowercase());
        }
    }
    if let Some(s) = proto.omi_struct {
        let stem = s.strip_suffix('T').unwrap_or(s);
        out.push(stem.to_lowercase());
        // Some feeds append "Message" to the struct but not the pcap filename
        if let Some(trimmed) = stem.strip_suffix("Message") {
            out.push(trimmed.to_lowercase());
        }
    }
    out.sort();
    out.dedup();
    out
}

/// Scan xtcp2 testdata: map canonical NL_Diag_* protocols to pcaps that
/// contain their inet_diag attribute type.
fn scan_xtcp2(
    xtcp2_pcaps: Option<&Path>,
) -> Option<(usize, BTreeMap<String, Vec<String>>)> {
    let root = xtcp2_pcaps.map(|p| p.to_path_buf()).or_else(|| {
        std::env::var("PROTO_AUDIT_XTCP2_PCAPS").ok().map(PathBuf::from)
    })?;
    let pcaps = netlink::find_xtcp2_pcaps(&root).ok()?;
    if pcaps.is_empty() {
        return None;
    }

    // attr_type → canonical protocol names
    let mut attr_to_protos: BTreeMap<u16, Vec<String>> = BTreeMap::new();
    for (attr_type, name) in NETLINK_ATTR_PROTOS {
        attr_to_protos.entry(*attr_type).or_default().push(name.to_string());
    }

    let mut by_proto: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for pcap in &pcaps {
        let Ok(data) = std::fs::read(&pcap.path) else {
            continue;
        };
        let Ok(records) = netlink::parse_netlink_pcap(&data) else {
            continue;
        };
        let mut attrs_present: Vec<u16> = records
            .iter()
            .flat_map(|r| r.attributes.iter().map(|a| a.attr_type))
            .collect();
        attrs_present.sort();
        attrs_present.dedup();
        // Store paths relative to the testdata root — the manifest is
        // checked in and must not embed absolute store paths
        let rel = pcap
            .path
            .strip_prefix(&root)
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .unwrap_or_else(|_| pcap.path.to_string_lossy().replace('\\', "/"));
        for attr_type in attrs_present {
            if let Some(names) = attr_to_protos.get(&attr_type) {
                for name in names {
                    by_proto
                        .entry(name.clone())
                        .or_default()
                        .push(rel.clone());
                }
            }
        }
    }
    for v in by_proto.values_mut() {
        v.sort();
        v.dedup();
    }
    Some((pcaps.len(), by_proto))
}

// ── Manifest assembly ───────────────────────────────────────────────────────

/// Round-trip pcap resolution for one protocol (plan §3.6 order: hand
/// template > OMI > xtcp2; the corpus is PDML-only — no raw captures to
/// round trip). Exposed for the Phase 4/5 `roundtrip --proto` scan.
pub(crate) fn roundtrip_pcap_for(
    manifest: &PcapManifest,
    canonical: &str,
    paths: &SourcePaths,
) -> Option<PathBuf> {
    let cov = manifest.protocols.get(canonical)?;

    // 1. Hand templates (basenames resolved against the template dirs)
    for name in &cov.templates {
        for dir in crate::commands::template_dirs() {
            let p = dir.join(name);
            if p.exists() {
                return Some(p);
            }
        }
    }

    // 2. OMI sample pcaps (paths relative to the omi-data-packets root)
    if let Some(root) = paths
        .omi_pcaps_dir
        .as_ref()
        .filter(|d| d.is_dir())
    {
        if let Some(rel) = cov.omi.first() {
            let p = root.join(rel);
            if p.exists() {
                return Some(p);
            }
        }
    }

    // 3. xtcp2 netlink testdata (paths relative to the testdata root)
    if let Some(rel) = cov.xtcp2.first() {
        let root = paths
            .xtcp2_pcaps
            .clone()
            .or_else(|| std::env::var("PROTO_AUDIT_XTCP2_PCAPS").ok().map(PathBuf::from));
        if let Some(root) = root.filter(|d| d.is_dir()) {
            let p = root.join(rel);
            if p.exists() {
                return Some(p);
            }
        }
    }

    None
}

/// Build the full coverage manifest from all available sources.
pub(crate) fn build_pcap_manifest(paths: &SourcePaths) -> PcapManifest {
    let table = name_mapping::protocol_table();

    // Scan sources
    let (tmpl_available, tmpl_count, tmpl_names) = scan_templates();
    let corpus = scan_corpus();
    let omi_files: Vec<String> = paths
        .omi_pcaps_dir
        .as_ref()
        .filter(|d| d.is_dir())
        .map(|d| collect_pcaps_under(d))
        .unwrap_or_default();
    let xtcp2 = scan_xtcp2(paths.xtcp2_pcaps.as_deref());

    let mut sources: BTreeMap<String, SourceStatus> = BTreeMap::new();
    sources.insert(
        "templates".into(),
        SourceStatus {
            available: tmpl_available,
            file_count: tmpl_count,
            unit: "pcap files",
        },
    );
    sources.insert(
        "corpus".into(),
        SourceStatus {
            available: corpus.is_some(),
            file_count: corpus.as_ref().map(|(n, _)| *n).unwrap_or(0),
            unit: "dissectors with PDML",
        },
    );
    sources.insert(
        "omi".into(),
        SourceStatus {
            available: paths
                .omi_pcaps_dir
                .as_ref()
                .map(|d| d.is_dir())
                .unwrap_or(false),
            file_count: omi_files.len(),
            unit: "pcap files",
        },
    );
    sources.insert(
        "xtcp2".into(),
        SourceStatus {
            available: xtcp2.is_some(),
            file_count: xtcp2.as_ref().map(|(n, _)| *n).unwrap_or(0),
            unit: "pcap files",
        },
    );

    // Corpus: dissector → canonical mapping
    let corpus_by_canonical: BTreeMap<String, Vec<String>> = corpus
        .as_ref()
        .map(|(_, by_dissector)| {
            let mut m: BTreeMap<String, Vec<String>> = BTreeMap::new();
            for (dissector, labels) in by_dissector {
                if let Some(pn) = name_mapping::find_by_tshark_name(dissector) {
                    m.entry(pn.canonical.to_string())
                        .or_default()
                        .extend(labels.iter().cloned());
                }
            }
            for v in m.values_mut() {
                v.sort();
                v.dedup();
            }
            m
        })
        .unwrap_or_default();

    // OMI: basename (lowercase) → relative paths
    let omi_by_basename: BTreeMap<String, Vec<String>> = omi_files
        .iter()
        .map(|rel| {
            let base = Path::new(rel)
                .file_stem()
                .map(|s| s.to_string_lossy().to_lowercase())
                .unwrap_or_default();
            (base, rel.clone())
        })
        .fold(BTreeMap::new(), |mut acc, (base, rel)| {
            acc.entry(base).or_default().push(rel);
            acc
        });

    // Assemble per-protocol coverage
    let mut protocols: BTreeMap<String, ProtocolCoverage> = BTreeMap::new();
    for pn in &table {
        let routable =
            generator::stack_route_for(pn.canonical).is_some() || generator::is_root(pn.canonical);
        let mut cov = ProtocolCoverage {
            canonical: pn.canonical.to_string(),
            routable,
            ..Default::default()
        };

        // Templates: match shared filename candidates
        let candidates = generator::template_filename_candidates(pn.canonical);
        for base in &tmpl_names {
            if candidates.iter().any(|c| c.eq_ignore_ascii_case(base)) {
                cov.templates.push(format!("{}.pcap", base));
            }
        }

        // Corpus: exact dissector mapping
        if let Some(labels) = corpus_by_canonical.get(pn.canonical) {
            cov.corpus = labels.clone();
        }

        // OMI: wired pcap path, else struct-derived basename
        for cand in omi_pcap_candidates(pn) {
            if let Some(rels) = omi_by_basename.get(&cand) {
                cov.omi.extend(rels.iter().cloned());
            }
        }
        cov.omi.sort();
        cov.omi.dedup();

        // xtcp2: attr-type presence
        if let Some((_, by_proto)) = &xtcp2 {
            if let Some(files) = by_proto.get(pn.canonical) {
                cov.xtcp2 = files.clone();
            }
        }

        protocols.insert(pn.canonical.to_string(), cov);
    }

    // Summary
    let curated_total = protocols.len();
    let with_pcap = protocols.values().filter(|c| c.has_any()).count();
    let routable_total = protocols.values().filter(|c| c.routable).count();
    let without_pcap_routable = protocols
        .values()
        .filter(|c| c.routable && !c.has_any())
        .count();
    let summary = ManifestSummary {
        curated_total,
        routable_total,
        with_pcap,
        without_pcap: curated_total - with_pcap,
        without_pcap_routable,
        with_templates: protocols.values().filter(|c| !c.templates.is_empty()).count(),
        with_corpus: protocols.values().filter(|c| !c.corpus.is_empty()).count(),
        with_omi: protocols.values().filter(|c| !c.omi.is_empty()).count(),
        with_xtcp2: protocols.values().filter(|c| !c.xtcp2.is_empty()).count(),
        corpus_dissectors_unmatched: corpus
            .as_ref()
            .map(|(n, by_dissector)| {
                n - by_dissector
                    .keys()
                    .filter(|d| name_mapping::find_by_tshark_name(d).is_some())
                    .count()
            })
            .unwrap_or(0),
    };

    PcapManifest {
        sources,
        summary,
        protocols,
    }
}

// ── Command ─────────────────────────────────────────────────────────────────

pub(crate) fn cmd_pcap_coverage(
    output: Option<&Path>,
    report: Option<&Path>,
    fail_on_missing: bool,
    max_missing: Option<usize>,
    json_output: bool,
    paths: &SourcePaths,
) -> Result<()> {
    let manifest = build_pcap_manifest(paths);

    // Missing list: routable protocols with zero pcap sources, sorted
    let missing: Vec<&str> = manifest
        .protocols
        .values()
        .filter(|c| c.routable && !c.has_any())
        .map(|c| c.canonical.as_str())
        .collect();

    // Outputs
    let manifest_json = serde_json::to_string_pretty(&manifest)?;

    if let Some(path) = output {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(path, &manifest_json)?;
        eprintln!("  Manifest written to {}", path.display());
    }
    if let Some(path) = report {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(path, text_report(&manifest))?;
        eprintln!("  Report written to {}", path.display());
    }
    if json_output {
        println!("{}", manifest_json);
    } else if report.is_none() {
        print!("{}", text_report(&manifest));
    }

    // Gate
    if fail_on_missing {
        let allowed = max_missing.unwrap_or(0);
        let missing_count = missing.len();
        if missing_count > allowed {
            eprintln!(
                "\n  GAP GATE FAILED: {} routable protocols without any pcap source (allowed: {})",
                missing_count, allowed
            );
            eprintln!(
                "  First 40: {}",
                missing
                    .iter()
                    .take(40)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            if missing_count > 40 {
                eprintln!("  ... and {} more", missing_count - 40);
            }
            anyhow::bail!(
                "pcap coverage gate: {} > {} routable protocols missing pcaps",
                missing_count,
                allowed
            );
        } else if missing_count < allowed {
            eprintln!(
                "\n  GAP GATE PASSED with room to spare: {} missing (baseline allows {}). \
                 Update the baseline downward in flake.nix.",
                missing_count, allowed
            );
        } else {
            eprintln!("\n  GAP GATE PASSED: {} missing (baseline: {})", missing_count, allowed);
        }
    }

    Ok(())
}

/// Human-readable text report (also used for `--report` and stdout).
fn text_report(manifest: &PcapManifest) -> String {
    let mut out = String::new();
    let s = &manifest.summary;

    out.push_str("PCAP Coverage Manifest (pcap round-trip plan, Phase 0)\n");
    out.push_str(&"=".repeat(72));
    out.push('\n');

    out.push_str("\nSources:\n");
    for (name, status) in &manifest.sources {
        out.push_str(&format!(
            "  {:<10} {:<3} {:>5} {}\n",
            name,
            if status.available { "yes" } else { "NO" },
            status.file_count,
            status.unit
        ));
    }

    out.push_str(&format!(
        "\nSummary:\n  Curated protocols:          {}\n  Routable:                   {}\n  With >=1 pcap source:       {}\n  Without any pcap source:     {} (routable: {})\n  - templates:                {}\n  - corpus:                   {}\n  - omi:                      {}\n  - xtcp2:                    {}\n",
        s.curated_total,
        s.routable_total,
        s.with_pcap,
        s.without_pcap,
        s.without_pcap_routable,
        s.with_templates,
        s.with_corpus,
        s.with_omi,
        s.with_xtcp2,
    ));
    if s.corpus_dissectors_unmatched > 0 {
        out.push_str(&format!(
            "  Corpus dissectors with no curated protocol: {}\n",
            s.corpus_dissectors_unmatched
        ));
    }

    let missing_routable: Vec<&ProtocolCoverage> = manifest
        .protocols
        .values()
        .filter(|c| c.routable && !c.has_any())
        .collect();
    let missing_unroutable: Vec<&ProtocolCoverage> = manifest
        .protocols
        .values()
        .filter(|c| !c.routable && !c.has_any())
        .collect();

    out.push_str(&format!(
        "\nRoutable protocols without any pcap source ({}):\n",
        missing_routable.len()
    ));
    for c in &missing_routable {
        out.push_str(&format!("  {}\n", c.canonical));
    }
    out.push_str(&format!(
        "\nNon-routable protocols without pcaps ({} — no pcap generation path yet):\n",
        missing_unroutable.len()
    ));
    for c in &missing_unroutable {
        out.push_str(&format!("  {}\n", c.canonical));
    }

    out
}

// ── Tests ──────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_omi_pcap_candidates_wired() {
        let pn = name_mapping::find_by_canonical("ITCH v5 AddOrder").unwrap();
        let cands = omi_pcap_candidates(&pn);
        assert!(cands.contains(&"addordernompidattributionmessage".to_string()));
    }

    #[test]
    fn test_omi_pcap_candidates_struct_derived() {
        // Struct without a wired pcap: candidate = struct minus 'T'
        let pn = name_mapping::find_by_canonical("ITCH v5 AddOrderMPID").unwrap();
        assert!(pn.omi_pcap.is_none());
        let cands = omi_pcap_candidates(&pn);
        assert!(cands.contains(&"addorderwithmpidattributionmessage".to_string()));
    }

    #[test]
    fn test_collect_pcaps_under() {
        let dir = std::env::temp_dir().join(format!("pa_cov_{}", std::process::id()));
        let sub = dir.join("Nasdaq/Feed");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::write(sub.join("OrderAdd.pcap"), b"x").unwrap();
        std::fs::write(dir.join("top.pcap"), b"x").unwrap();
        std::fs::write(dir.join("ignore.txt"), b"x").unwrap();

        let files = collect_pcaps_under(&dir);
        assert_eq!(
            files,
            vec![
                "Nasdaq/Feed/OrderAdd.pcap".to_string(),
                "top.pcap".to_string(),
            ]
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn test_manifest_templates_match_via_candidates() {
        // Requires the repo's pcap_templates dir (tests run from crate root)
        let (available, count, names) = scan_templates();
        assert!(available, "pcap_templates dir must be discoverable in tests");
        assert!(count > 300, "expected the full template set, got {}", count);

        // Spot-check the alias fixes from Phase 0.3
        for (canonical, template) in [
            ("IS-IS", "isis"),
            ("UDP-Lite", "udplite"),
            ("MAC Control", "mac_control"),
            ("Slow Protocols", "slow_protocols"),
            ("TP-Link-SmartHome", "tplink_smarthome"),
            ("IEEE 802.11", "ieee802.11"),
        ] {
            let cands = generator::template_filename_candidates(canonical);
            assert!(
                names.iter().any(|n| cands.iter().any(|c| c.eq_ignore_ascii_case(n))),
                "{} should match template {}.pcap via {:?}",
                canonical,
                template,
                cands
            );
        }
    }

    #[test]
    fn test_manifest_summary_counts() {
        let paths = SourcePaths::default();
        let manifest = build_pcap_manifest(&paths);
        let s = &manifest.summary;
        // 568 = 567 + NBSS (batch 3 name-table entry — the 4-byte RFC
        // 1002 session-header carrier that routes TCP → SMB)
        assert_eq!(s.curated_total, 568);
        assert!(s.with_templates >= 374);
        // Every protocol appears exactly once
        assert_eq!(manifest.protocols.len(), s.curated_total);
        // Templates + corpus + omi + xtcp2 can't exceed curated total
        assert!(s.with_pcap <= s.curated_total);
        assert!(s.without_pcap_routable <= s.without_pcap);
    }
}
