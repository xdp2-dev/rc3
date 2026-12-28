//! tshark PDML XML extractor.
//!
//! Parses Protocol Description Markup Language (PDML) XML output from
//! `tshark -T pdml`. Each `<proto>` element contains `<field>` elements
//! with explicit position (`pos`) and size (`size`) attributes.
//!
//! Usage:
//!   tshark -r capture.pcap -T pdml -c 1 | proto-audit parse-pdml --proto ip

use anyhow::{Context, Result};
use roxmltree::Document;
use std::collections::HashMap;
use std::path::Path;
use std::process::Command;

use crate::ir::{Endian, FieldDef, FieldType, ProtocolDef, SourceInfo};
use crate::name_mapping;
use crate::type_mapping::{self, TsharkMappings};

/// A field extracted from PDML XML.
#[derive(Debug, Clone)]
pub struct PdmlField {
    /// tshark filter name (e.g., "ip.version")
    pub name: String,
    /// Human-readable name (e.g., "Version")
    pub show_name: String,
    /// Byte position in packet
    pub pos: u32,
    /// Size in bytes
    pub size: u32,
    /// Raw hex value
    pub value: String,
    /// Display value
    pub show: String,
    /// tshark hide="yes" (generated fields like reassembly markers)
    pub hide: bool,
}

/// A protocol extracted from PDML XML.
#[derive(Debug, Clone)]
pub struct PdmlProtocol {
    /// tshark dissector name (e.g., "ip")
    pub name: String,
    /// Human-readable name (e.g., "Internet Protocol Version 4")
    pub show_name: String,
    /// Fields in this protocol layer
    pub fields: Vec<PdmlField>,
    /// Byte position in packet
    pub pos: u32,
    /// Size in bytes
    pub size: u32,
}

/// A field in the PDML tree, keeping nesting and every value attribute.
///
/// This is the value-preserving view used by [`pdml_to_packet_ir`] (pcap
/// round-trip plan Phase 2): PDML `value` carries the masked sub-field
/// extraction, `unmaskedvalue` the raw wire bytes it was extracted from.
#[derive(Debug, Clone, Default)]
pub struct PdmlFieldNode {
    /// tshark filter name (e.g., "ip.version")
    pub name: String,
    /// Human-readable name
    pub show_name: String,
    /// Byte position in packet
    pub pos: u32,
    /// Size in bytes
    pub size: u32,
    /// tshark `value` attribute (masked extraction for sub-byte fields)
    pub value: String,
    /// tshark `unmaskedvalue` attribute (raw wire bytes for masked fields)
    pub unmasked_value: String,
    /// tshark `show` display value
    pub show: String,
    /// tshark `hide="yes"` (fields hidden in the UI; still real values)
    pub hide: bool,
    /// Nested sub-fields
    pub children: Vec<PdmlFieldNode>,
}

/// A protocol layer in the PDML tree (nested sub-protos kept as children).
#[derive(Debug, Clone, Default)]
pub struct PdmlProtoNode {
    /// tshark dissector name (e.g., "ip")
    pub name: String,
    /// Human-readable name
    pub show_name: String,
    /// Byte position in packet
    pub pos: u32,
    /// Size in bytes
    pub size: u32,
    /// Direct fields of this layer
    pub fields: Vec<PdmlFieldNode>,
    /// Nested sub-protos (e.g. IPv6 extension headers inside `<proto ipv6>`)
    pub children: Vec<PdmlProtoNode>,
}

fn xml_attr(node: &roxmltree::Node, name: &str) -> String {
    node.attribute(name).unwrap_or("").to_string()
}

fn xml_attr_u32(node: &roxmltree::Node, name: &str) -> u32 {
    node.attribute(name).and_then(|s| s.parse().ok()).unwrap_or(0)
}

fn parse_field_node(field_node: &roxmltree::Node) -> PdmlFieldNode {
    let mut children = Vec::new();
    for child in field_node.children().filter(|n| n.has_tag_name("field")) {
        children.push(parse_field_node(&child));
    }
    PdmlFieldNode {
        name: xml_attr(field_node, "name"),
        show_name: xml_attr(field_node, "showname"),
        pos: xml_attr_u32(field_node, "pos"),
        size: xml_attr_u32(field_node, "size"),
        value: xml_attr(field_node, "value"),
        unmasked_value: xml_attr(field_node, "unmaskedvalue"),
        show: xml_attr(field_node, "show"),
        hide: field_node.attribute("hide") == Some("yes"),
        children,
    }
}

fn parse_proto_node(proto_node: &roxmltree::Node) -> PdmlProtoNode {
    let mut fields = Vec::new();
    let mut children = Vec::new();
    for child in proto_node.children() {
        if child.has_tag_name("field") {
            fields.push(parse_field_node(&child));
        } else if child.has_tag_name("proto") {
            children.push(parse_proto_node(&child));
        }
    }
    PdmlProtoNode {
        name: xml_attr(proto_node, "name"),
        show_name: xml_attr(proto_node, "showname"),
        pos: xml_attr_u32(proto_node, "pos"),
        size: xml_attr_u32(proto_node, "size"),
        fields,
        children,
    }
}

/// Parse PDML XML into the value-preserving tree (one entry per packet).
///
/// Unlike [`parse_pdml`] (which flattens to leaf fields for schema
/// extraction), this keeps field nesting, `unmaskedvalue`, `hide`, and
/// nested protos so [`pdml_to_packet_ir`] can carry every wire value into
/// the PacketIR instance layer.
pub fn parse_pdml_tree(xml: &str) -> Result<Vec<Vec<PdmlProtoNode>>> {
    let doc = Document::parse(xml).context("parsing PDML XML")?;
    let mut packets = Vec::new();
    for packet_node in doc
        .root()
        .children()
        .filter(|n| n.is_element())
        .flat_map(|n| n.children())
        .filter(|n| n.has_tag_name("packet"))
    {
        let mut protos = Vec::new();
        for proto_node in packet_node.children().filter(|n| n.has_tag_name("proto")) {
            protos.push(parse_proto_node(&proto_node));
        }
        packets.push(protos);
    }
    Ok(packets)
}

/// `-X lua_script:` argument values for every `.lua` file in
/// `PROTO_AUDIT_LUA_DIR` (sorted by path, so the load order is stable).
///
/// Empty when the env var is unset or the directory does not exist (e.g.
/// cargo-test environments without the nix wrapper).
pub(crate) fn lua_script_args() -> Vec<String> {
    let dir = match std::env::var("PROTO_AUDIT_LUA_DIR") {
        Ok(d) if !d.is_empty() => d,
        _ => return Vec::new(),
    };
    let mut paths: Vec<std::path::PathBuf> = match std::fs::read_dir(&dir) {
        Ok(entries) => entries
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| {
                p.is_file()
                    && p.extension().map(|x| x == "lua").unwrap_or(false)
            })
            .collect(),
        Err(_) => return Vec::new(),
    };
    paths.sort();
    paths
        .into_iter()
        .map(|p| format!("lua_script:{}", p.display()))
        .collect()
}

/// Run tshark and capture PDML output for a pcap file.
///
/// `pcap_path` is the path to the capture file.
/// `tshark_bin` is the tshark binary (default: "tshark").
/// `count` is the max number of packets to decode.
pub fn run_tshark(
    pcap_path: &Path,
    tshark_bin: &str,
    count: u32,
) -> Result<String> {
    run_tshark_with_hints(pcap_path, tshark_bin, count, &[])
}

/// Run tshark with optional decode-as hints.
///
/// `decode_as` entries are tshark `-d` arguments, e.g. `"udp.port==5004,rtp"`.
/// Multiple hints are passed as separate `-d` flags. Entries prefixed with
/// `o:` are passed as `-o` preference overrides instead — needed for
/// dissectors that only register on heuristic tables gated behind
/// preferences (STT on `ip.try_heuristic_first`, TCAP on `tcap.ssn`).
///
/// Protocol dissectors under `PROTO_AUDIT_LUA_DIR` (one `.lua` per wire
/// format) are loaded as `-X lua_script:` arguments — covering protocols
/// stock Wireshark has no dissector for (SRP, Falcon, SSP, ...). See
/// `lua/` and `specs/` in the crate root.
pub fn run_tshark_with_hints(
    pcap_path: &Path,
    tshark_bin: &str,
    count: u32,
    decode_as: &[&str],
) -> Result<String> {
    let mut cmd = Command::new(tshark_bin);
    for arg in lua_script_args() {
        cmd.args(["-X", &arg]);
    }
    cmd.args([
        "-r",
        &pcap_path.to_string_lossy(),
        "-T",
        "pdml",
        "-c",
        &count.to_string(),
    ]);
    for hint in decode_as {
        if let Some(pref) = hint.strip_prefix("o:") {
            cmd.args(["-o", pref]);
        } else {
            cmd.args(["-d", hint]);
        }
    }
    let output = cmd
        .output()
        .with_context(|| format!("running tshark on {}", pcap_path.display()))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        anyhow::bail!("tshark failed: {}", stderr.trim());
    }

    String::from_utf8(output.stdout).context("tshark output is not valid UTF-8")
}

/// Run tshark with a Lua dissector preloaded via `-X lua_script:<path>`.
///
/// Used by the OMI tshark path, where stock Wireshark cannot decode trading
/// protocol payloads (they appear as opaque `data`) until the matching
/// `wireshark-lua` dissector is loaded at startup.
pub fn run_tshark_with_lua(
    pcap_path: &Path,
    tshark_bin: &str,
    count: u32,
    lua_script: &Path,
) -> Result<String> {
    let mut cmd = Command::new(tshark_bin);
    cmd.args([
        "-X",
        &format!("lua_script:{}", lua_script.display()),
        "-r",
        &pcap_path.to_string_lossy(),
        "-T",
        "pdml",
        "-c",
        &count.to_string(),
    ]);
    let output = cmd
        .output()
        .with_context(|| format!("running tshark on {}", pcap_path.display()))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        anyhow::bail!("tshark failed: {}", stderr.trim());
    }

    String::from_utf8(output.stdout).context("tshark output is not valid UTF-8")
}

/// Look up tshark decode-as hints for a protocol.
///
/// Some protocols need explicit `-d` hints because tshark can't detect them
/// heuristically from synthetic PCAP content (e.g., RTP on UDP/5004).
pub fn decode_as_hints(proto: &str) -> Vec<&'static str> {
    match proto {
        // UDP-based protocols that need port-based decode-as
        "RTP" => vec!["udp.port==5004,rtp"],
        "RTCP" => vec!["udp.port==5005,rtcp"],
        "LISP" => vec!["udp.port==4341,lisp"],
        "MGCP" => vec!["udp.port==2427,mgcp"],
        "SRT" => vec!["udp.port==1935,srt"],
        "HSRP" => vec!["udp.port==1985,hsrp"],
        "GLBP" => vec!["udp.port==3222,glbp"],
        "CARP" => vec!["ip.proto==112,vrrp"],
        "VRRP" => vec!["ip.proto==112,vrrp"],
        "Teredo" => vec!["udp.port==3544,teredo"],
        "MPLS_OAM" => vec!["udp.port==3503,mpls-echo"],
        "TWAMP" => vec!["udp.port==862,twamp.test"],
        // STT uses heuristic dissector, not port-based decode-as
        // NVGRE is GRE with Key bit — tshark dissects as "gre", no separate dissector
        "NVGRE" => vec!["ip.proto==47,gre"],
        // GUE: lua/gue.lua registers on udp.port 6080 — a decode-as hint
        // here would OVERRIDE that registration (decode-as replaces the
        // port-table dissector), so the port table owns the dissection
        // (same pattern as NATS/NETCONF, which carry no hints either).
        "GUE" => vec![],
        "OWAMP" => vec!["udp.port==861,owamp.test"],
        "MPLS_Echo" => vec!["udp.port==3503,mpls-echo"],
        "CAPWAP" => vec!["udp.port==5247,capwap"],
        "LWAPP" => vec!["udp.port==12222,lwapp"],
        "TZSP" => vec!["udp.port==37008,tzsp"],
        "TPLINK_SMARTHOME" => vec!["udp.port==9999,tplink-smarthome"],
        // WOL: tshark recognizes WOL via magic FF pattern, no decode-as needed
        // TCP-based protocols that need port-based decode-as
        "TACACS" => vec!["tcp.port==49,tacplus"],
        "ZeroMQ" => vec!["tcp.port==5555,zmtp"],
        "NVMe" => vec!["tcp.port==4420,nvme-tcp"],
        // NVMe/TCP family (inc-4 follow-up): every child PDU rides TCP 4420 —
        // without the hint tshark dissects the stream as plain data and
        // the child's PDU tree never appears
        "NVMe_TCP" | "NVMe_TCP_ICReq" | "NVMe_TCP_ICResp" | "NVMe_TCP_R2T"
        | "NVMe_TCP_Data" | "NVMe_TCP_Rsp" => vec!["tcp.port==4420,nvme-tcp"],
        "DNP3" => vec!["tcp.port==20000,dnp3"],
        "AMQP" => vec!["tcp.port==5672,amqp"],
        "ENIP" => vec!["tcp.port==44818,enip"],
        "FTP" => vec!["tcp.port==21,ftp"],
        "SMTP" => vec!["tcp.port==25,smtp"],
        "Telnet" => vec!["tcp.port==23,telnet"],
        "NFS" => vec!["tcp.port==2049,rpc"],
        // iSCSI family: port 3260 is registered by default, but the children
        // need the hint's dissector name in the PDML-lookup fallback chain
        // (their layers appear as "iscsi", and the name table has no entry for
        // the child names)
        "iSCSI" | "iSCSI_SCSI_Cmd" | "iSCSI_SCSI_Rsp" | "iSCSI_TMF" | "iSCSI_TMF_Rsp"
        | "iSCSI_Data_Out" | "iSCSI_Data_In" | "iSCSI_R2T" | "iSCSI_NOP_Out" | "iSCSI_NOP_In"
        | "iSCSI_Login_Req" | "iSCSI_Login_Rsp" | "iSCSI_Text" | "iSCSI_Text_Rsp"
        | "iSCSI_Logout" | "iSCSI_Logout_Rsp" | "iSCSI_Async" | "iSCSI_Reject"
            => vec!["tcp.port==3260,iscsi"],
        "CIP" => vec!["tcp.port==44818,enip"],
        "VXLAN_GBP" => vec!["udp.port==4789,vxlan"],
        "sFlow" => vec!["udp.port==6343,sflow"],
        "BMP" => vec!["tcp.port==11019,bmp"],
        "SNMP_Trap" => vec!["udp.port==162,snmp"],
        "SOME_IP" => vec!["udp.port==30490,someip"],
        "RPKI_RTR" => vec!["tcp.port==323,rpkirtr"],
        "Collectd" => vec!["udp.port==25826,collectd"],
        "POP3" => vec!["tcp.port==110,pop"],
        "NNTP" => vec!["tcp.port==119,nntp"],
        "Cassandra" => vec!["tcp.port==9042,cql"],
        "XMPP" => vec!["tcp.port==5222,xmpp"],
        "RTMP" => vec!["tcp.port==1935,rtmpt"],
        "Babel" => vec!["udp.port==6696,babel"],
        "COPS" => vec!["tcp.port==3288,cops"],
        "MEGACO" => vec!["udp.port==2944,megaco"],
        "PCEP" => vec!["tcp.port==4189,pcep"],
        "MongoDB" => vec!["tcp.port==27017,mongo"],
        "Elasticsearch" => vec!["tcp.port==9200,elasticsearch"],
        "PostgreSQL" => vec!["tcp.port==5432,pgsql"],
        "MySQL" => vec!["tcp.port==3306,mysql"],
        "gRPC" => vec!["tcp.port==50051,http2"],
        "gNMI" => vec!["tcp.port==9339,http2"],
        "gNOI" => vec!["tcp.port==9340,http2"],
        // H.323: q931 rides TPKT via a TCP heuristic (HEURISTIC_ENABLE) —
        // any decode-as on tcp.port PREEMPTS the heuristic, so no hint at all
        "H323" => vec![],
        "IEC_104" => vec!["tcp.port==2404,iec60870_104"],
        // S7COMM: port 102 dissects natively (tpkt→cotp→s7comm heuristics);
        // cotp/q931 are not registered on tcp.port, which makes tshark error out
        "S7COMM" => vec!["tcp.port==102,tpkt"],
        // RTP codec dissectors: the rtp.pt decode-as table has h264/h265 at
        // PT 96 (dynamic) and mp2t at PT 33 (static, MPEG-II transport
        // streams, RFC 2250 §3.3); PT 32 (MPV) maps to "mpeg1" in tshark,
        // not "mpeg-pes" — decode-as cannot reach mpeg-pes from rtp.pt
        // (unregistered on that table), so RTP_MPEG claims the mp2t shape.
        // PT 111 (OPUS) has no tshark dissector — the body stays rtp.payload
        // and RTP_OPUS rides the UDP:5004 route directly.
        // H.264/H.265 both ride dynamic PTs (96/97 here — 96 is the
        // conventional H.264 PT, RFC 6184; H.265 claims 97 so the two
        // routes stay distinct — a shared 96 would dispatch both templates
        // to whichever route the walk resolves first). MPEG-2 TS is PT 33
        // (RFC 2250 §3.3; tshark's mpeg1 lives on PT 32 but no mp2t table
        // entry), and RTP_OPUS rides the UDP:5004 route directly (its
        // claim needs no h264-style second leg).
        "RTP_H264" => vec!["udp.port==5004,rtp", "rtp.pt==96,h264"],
        "RTP_H265" => vec!["udp.port==5004,rtp", "rtp.pt==97,h265"],
        "RTP_MPEG" | "RTP_OPUS" => vec!["udp.port==5004,rtp"],
        "RTCP_SR" | "RTCP_RR" => vec!["udp.port==5005,rtcp"],
        "Diameter_S6a" => vec!["tcp.port==3868,diameter"],
        "EtherNet_IP" => vec!["tcp.port==44818,enip"],
        "MSDP_SA" => vec!["tcp.port==639,msdp"],
        "NTS" => vec!["udp.port==123,ntp"],
        "LMP" => vec!["udp.port==701,lmp"],
        // BSSGP: GPRS-NS wraps BSSGP over UDP 23000 (NS_UNITDATA PDU 0x00)
        "BSSGP" => vec!["udp.port==23000,gprs-ns"],
        // GTP' (GTP Prime): filter name is gtpprime (no underscore)
        "GTP_Prime" => vec!["udp.port==3386,gtpprime"],
        // DTLS 1.3 uses the DTLS 1.2 legacy record version 0xFEFD
        "DTLS_13" => vec!["udp.port==4433,dtls"],
        // H.245 over TPKT (RFC 2458) — port 1503 not registered by default
        "H245" => vec!["tcp.port==1503,h245"],
        // Matter over UDP 5540 is decode-as only
        "Matter" => vec!["udp.port==5540,matter"],
        // T.38 IFP over UDP 4000 (matches the STACK route) — decode-as only
        "T38" => vec!["udp.port==4000,t38"],
        // Thread: OpenThread sniffer format (channel byte + 802.15.4 frame)
        "Thread" => vec!["udp.port==61631,openthread"],
        // STT registers only as an "ip" heuristic (stt_ip); the IP dissector
        // tries heuristics first only with this preference, otherwise the
        // fixed proto=6 table hands the payload to TCP unconditionally.
        // The o: prefix routes this through tshark's -o (preference) flag.
        "STT" => vec!["o:ip.try_heuristic_first:TRUE"],
        // TCAP registers on sccp.ssn via the tcap.ssn preference range, which
        // defaults to empty — opt SSN 146 (national TCAP) in.
        "TCAP" => vec!["o:tcap.ssn:146"],
        // XCP-on-UDP has no fixed port: the XCP_Mapping_UDP_TCP UAT maps
        // ports (uat: entries reach UATs by their filename)
        "XCP" => vec![
            "o:uat:XCP_Mapping_UDP_TCP:\"ANY\",\"\",\"UDP\",\"5555\",\"0\"",
        ],
        // WebSocket frames after the HTTP upgrade — decode-as the port
        "WebSocket" => vec!["tcp.port==80,websocket"],
        // CAN children ride the can.subdissector table (SocketCAN DLT 227)
        "CAN_J1939" => vec!["can.subdissector,j1939"],
        "CAN_OBD2" => vec!["can.subdissector,iso15765", "iso15765.subdissector,obd-ii"],
        "CAN_TP" => vec!["can.subdissector,iso15765"],
        "UDS" => vec!["can.subdissector,iso15765", "iso15765.subdissector,uds"],
        // NFSv4: record-marking + ONC-RPC call (COMPOUND proc 1)
        "NFSv4" => vec!["tcp.port==2049,rpc"],
        _ => vec![],
    }
}

/// Return the PDML `<proto name="...">` that tshark uses for this protocol,
/// when it differs from the canonical name or the name_mapping tshark field.
/// This is NOT passed to tshark as a `-d` flag — it's only used for searching
/// PDML output in round-trip validation (`cmd_validate_single`).
///
/// Why this exists: tshark's PDML output uses `<proto name="X">` where X is
/// the dissector's *filter name*, which often diverges from both the canonical
/// protocol name and the `name_mapping::tshark` field.  Common divergence
/// patterns:
///
///  1. Wrapper protocols: CARP → "vrrp" (shared IP proto 112), SRv6 →
///     "ipv6.routing" (SRH is a routing-header sub-dissector).
///  2. Abbreviated names: FCoE → "fcoe", EtherCAT → "ecatf", MongoDB →
///     "mongo", PostgreSQL → "pgsql".
///  3. Sub-protocols sharing a parent: SCTP_Chunk/SCTP_Init/SCTP_Sack all
///     appear as "sctp"; LLDP_* variants appear as "lldp".
///
/// When adding entries, verify with: `tshark -r <pcap> -T pdml | grep 'proto name'`
pub fn pdml_name_alias(proto: &str) -> Option<&'static str> {
    // Dialect-insensitive keys: the name table (e.g. "SRV6") and the alias
    // arms (e.g. "SRv6") use different spellings of the same protocol, so
    // match on the separator/case-normalized form. Keys in the arms below
    // are normalized (uppercase, no separators).
    match proto.to_uppercase().replace(['-', '_', ' '], "").as_str() {
        // Ethertype-based protocols where tshark layer name differs
        "AVTP" => Some("ieee1722"),
        "ETHERCAT" => Some("ecatf"),
        "PROFINET" => Some("pn_dcp"),
        "FCOE" => Some("fcoe"),
        "MACSEC" => Some("macsec"),
        "WOL" => Some("wol"),
        // FC family: fcels/fcct/fcp all require the fc frame context, so
        // their layers only appear in FC-rooted (DLT 224) captures
        "FCELSFLOGI" | "FCELSLOGO" | "FCELSPRLI" | "FCELSADISC" | "FCELSRSCN"
        | "FCELSSCR" | "FCELSLSACC" | "FCELSLSRJT" => Some("fcels"),
        "FCCTHDR" | "FCNSGIDFT" | "FCNSGPNFTRSP" => Some("fcct"),
        "FCPCMND" | "FCPTXRDY" | "FCPRSP" | "FCPRSPEXT" | "FCPSRR" => Some("fcp"),
        // GRE_WCCPv2 = GRE with the WCCP redirection option — the layer is gre
        "GREWCCPV2" => Some("gre"),
        // GVRP moved into the MRP dissector (layer "mrp-mvrp") in modern tshark
        "GVRP" => Some("mrp-mvrp"),
        // tshark renamed mip6 → mipv6
        "IPV6MOBILEIP" => Some("mipv6"),
        "MPLSPWETH" => Some("mpls"),
        // EAP methods (TLS/TTLS/PEAP/AKA/SIM) appear as fields under the eap
        // proto layer, not as separate protos
        "EAPTLS" | "EAPTTLS" | "EAPPEAP" | "EAPAKA" | "EAPSIM" => Some("eap"),
        // Zigbee children: NWK/APS/ZCL/ZDP are separate PDML protos inside
        // a valid 802.15.4 (FCS-correct) frame
        "ZIGBEENWK" => Some("zbee_nwk"),
        "ZIGBEEAPS" => Some("zbee_aps"),
        "ZIGBEEZCL" => Some("zbee_zcl"),
        "ZIGBEEZDP" => Some("zbee_zdp"),
        // CNP rides RoCEv2 — the layer is infiniband
        "CNP" => Some("infiniband"),
        // S7COMM: tshark dissects port 102 as tpkt/cotp/s7comm natively
        "S7COMM" => Some("s7comm"),
        "MSTP" => Some("stp"),
        // IP-proto based
        "L2TPV3" => Some("l2tp"),
        "IPV6HOPBYHOP" => Some("ipv6.hopopts"),
        "IPV6MOBILEIP" => Some("mip6"),
        "ERSPAN" => Some("erspan"),
        // Bluetooth sub-protocols
        "L2CAP" => Some("btl2cap"),
        "BTATT" => Some("btatt"),
        "BTSMP" => Some("btsmp"),
        "HCICMD" => Some("bthci_cmd"),
        "HCISCO" => Some("bthci_sco"),
        "HCIEVENT" => Some("bthci_evt"),
        "HCIISO" => Some("bthci_iso"),
        "LMP" => Some("lmp"),
        // PPP sub-protocols
        "PPPLCP" => Some("lcp"),
        "PPPIPCP" => Some("ipcp"),
        "PPPIPV6CP" => Some("ipv6cp"),
        "PPPCCP" => Some("ccp"),
        "PPPCHAP" => Some("chap"),
        // CAN sub-protocols
        "CANJ1939" => Some("j1939"),
        "CANOBD2" => Some("obd-ii"),
        "CANTP" => Some("iso15765"),
        // Thread: the OpenThread sniffer dissector (channel + 802.15.4)
        "THREAD" => Some("openthread"),
        // PWE3: the PW Ethernet control word layer inside MPLS
        "PWE3" => Some("pwethcw"),
        // PFC rides MAC Control (ethertype 0x8808, opcode 0x0101)
        "PFC" => Some("macc"),
        // IEEE 802.11 management frames add the dotted wlan.mgt layer
        "IEEE80211BEACON" => Some("wlan.mgt"),
        // FINGER over TCP 79
        "FINGER" => Some("finger"),
        // NLAttr rides the netlink layer (DLT 253 netlink-route family)
        "NLATTR" => Some("netlink"),
        // iSER over RoCEv2: the transport layer is infiniband. (The SCAN
        // pairing on this alias is retired in SCAN_PAIRING_RETIRED_SLOTS —
        // the infiniband layer is the transport's BTH, not an iser
        // dissection; validate's lookup keeps using it for recognition.)
        "ISER" => Some("infiniband"),
        // ATM RFC1483 (DLT 100) dissects as the llc layer
        "ATM" => Some("llc"),
        // InfiniBand sub-protocols
        "IBLRH" | "IBGRH" | "IBBTH" | "IBDETH" | "IBRETH"
        | "IBAETH" | "IBRDETH" | "IBATOMICETH" | "IBIMMDT"
        | "IBMAD" => Some("infiniband"),
        // sFlow / VXLAN_GBP use decode_as_hints (real hints), but also need alias
        "VXLANGBP" => Some("vxlan"),
        "SFLOW" => Some("sflow"),
        "SOCKS" => Some("socks"),
        "IRC" => Some("irc"),
        "TACACS" => Some("tacplus"),
        "MMRP" => Some("mrp-mmrp"),
        "PVST" => Some("stp"),
        "RSTP" => Some("stp"),
        // TWAMP/OWAMP: tshark uses dotted sub-dissector names
        "TWAMP" => Some("twamp.test"),
        "OWAMP" => Some("owamp.test"),
        // MPLS Echo: tshark dissector name
        "MPLSECHO" => Some("mpls-echo"),
        // More PDML name aliases for Bronze protocols
        "MRP" => Some("pn_mrp"),
        "RTMP" => Some("rtmpt"),
        "ETHERTYPETSN" => Some("rtag"),
        "PROFINETDCP" => Some("pn_rt"),
        "MARKER" => Some("marker"),
        "POP3" => Some("pop"),
        "CFLOW" => Some("cflow"),
        "SFLOWV5" => Some("sflow"),
        "MONGODB" => Some("mongo"),
        "CASSANDRA" => Some("cql"),
        "POSTGRESQL" => Some("pgsql"),
        // FCoE_Init is the FIP Discovery protocol (ethertype 0x8914)
        "FCOEINIT" => Some("fip"),
        "IEC104" => Some("iec60870_104"),
        "DOT" => Some("tls"),
        "RADIUSACCT" => Some("radius"),
        "RADIUSCOA" => Some("radius"),
        "ESPNULL" => Some("esp"),
        "MPLSTP" => Some("mpls"),
        "L2TPAVP" => Some("l2tp"),
        "SNMPV3" => Some("snmp"),
        "MGCPNCS" => Some("mgcp"),
        "LLDPCDP" => Some("cdp"),
        "PTPV1" => Some("ptp"),
        "LISPCONTROL" => Some("lisp"),
        "GTPUV1" => Some("gtp"),
        "GTPV0" => Some("gtp"),
        // GTP' dissector filter name is gtpprime (no underscore)
        "GTPPRIME" => Some("gtpprime"),
        "NFSV4" => Some("nfs"),
        "CIFS" => Some("smb"),
        "DCBX" => Some("lldp"),
        "GREWCCPV2" => Some("wccp"),
        "QUICINITIAL" => Some("quic"),
        "QUICRETRY" => Some("quic"),
        "DTLS13" => Some("dtls"),
        "VXLANGPB" => Some("vxlan"),
        "SNMPTRAP" => Some("snmp"),
        // H.323: Q.931 over TPKT (dissected by the q931_tcp heuristic)
        "H323" => Some("q931"),
        "GRPC" => Some("grpc"),
        "GNMI" => Some("grpc"),
        "GNOI" => Some("grpc"),
        // RTP/RTCP sub-types share dissector names
        "RTPH264" | "RTPH265" | "RTPMPEG" | "RTPOPUS" => Some("rtp"),
        "RTCPSR" | "RTCPRR" => Some("rtcp"),
        // Misc aliases
        "NTS" => Some("ntp"),
        "GPTP" => Some("ptp"),
        "DHCPOPTION" => Some("dhcp"),
        "DHCPV6OPTION" => Some("dhcpv6"),
        "DIAMETERS6A" => Some("diameter"),
        "SCTPCHUNK" | "SCTPINIT" | "SCTPDATA" | "SCTPSACK" => Some("sctp"),
        "SIXINFOUR" | "SIXTOFOUR" => Some("ipv6"),
        "LLDP8021AB" | "LLDPMED" | "LLDPEXTDOT1" | "LLDPEXTDOT3"
            => Some("lldp"),
        "MPLSPWETH" => Some("pw_eth_cw"),
        "GRECISCO" => Some("gre"),
        "ETHERNETIP" => Some("enip"),
        "OAMLBM" | "OAMLTM" | "Y1731" => Some("cfm"),
        "MSDPSA" => Some("msdp"),
        "TZSPV2" => Some("tzsp"),
        "WPAEAPOLKEY" => Some("eapol"),
        "GOOSE" => Some("goose"),
        "IECGOOSE" => Some("goose"),
        // PPP PAP: tshark uses "pap"
        "PPPPAP" => Some("pap"),
        // MLD Report: tshark shows as icmpv6
        "MLDREPORTV1" => Some("icmpv6"),
        // ── tshark PDML naming quirks ──
        //
        // These aliases exist because tshark's PDML `<proto name="...">` does
        // NOT always match the dissector filter name in `tshark -G protocols`,
        // or because tshark uses a parent/wrapper protocol name instead of the
        // canonical sub-protocol name.  When adding new entries here, verify
        // with:  tshark -r <pcap> -T pdml | grep '<proto name='
        //
        // CARP: tshark registers a "carp" dissector (IP proto 112) but it
        // produces zero PDML fields and fails to parse standalone packets.
        // The VRRPv3 dissector at the same protocol number works and exposes
        // equivalent fields, so we map CARP → "vrrp" for round-trip
        // validation.  The decode_as_hints() entry also uses "vrrp".
        "CARP" => Some("vrrp"),
        // SRv6: the SRH dissector is a sub-dissector of ipv6.routing (routing
        // type 4).  tshark puts all SRH fields (ipv6.routing.srh.*) inside the
        // `<proto name="ipv6.routing">` PDML element — there is no separate
        // `<proto name="ipv6.routing.srh">` layer.
        "SRV6" => Some("ipv6.routing"),
        // AppleTalk: EtherType 0x809B triggers LLAP (LocalTalk bridging) which
        // in turn contains the DDP layer.  The PDML proto is "ddp".
        "APPLETALK" => Some("ddp"),
        // NLAttr: part of the "netlink" PDML layer, not a separate proto.
        "NLATTR" => Some("netlink"),
        // Zigbee sub-layers (IEEE 802.15.4 → zbee_nwk → zbee_aps)
        "ZIGBEENWK" => Some("zbee_nwk"),
        "ZIGBEEAPS" => Some("zbee_aps"),
        // NVMe over Fabrics/TCP: the tshark dissector is "nvme-tcp", not "nvme"
        // (which is the NVMe command-set dissector used inside nvme-tcp/rdma).
        "NVME" => Some("nvme-tcp"),
        _ => None,
    }
}

/// Recursively collect named `<field>` elements from a node tree.
///
/// Many protocols (LLDP, ENIP, etc.) wrap fields inside unnamed parent
/// `<field>` elements (TLV containers). This function descends into those
/// wrappers to collect all leaf fields with actual names.
///
/// Some dissectors instead nest a whole TLV inside a *named* header field
/// (e.g. PROFINET MRP nests the MRP_Test value fields inside the outer
/// `pn_mrp.type` TLV-header field). To capture those, after pushing a named
/// field we also descend into it when it has child fields that extend beyond
/// the field's own bytes (the TLV-container signal) — but not into plain
/// leaf fields whose only children are bitmask sub-fields at the same
/// position, which would add per-bit noise for every protocol.
fn extract_fields_recursive(node: &roxmltree::Node, fields: &mut Vec<PdmlField>) {
    for field_node in node.children().filter(|n| n.has_tag_name("field")) {
        let field_name = field_node
            .attribute("name")
            .unwrap_or("")
            .to_string();

        if field_name.is_empty() || field_name == "_ws.expert" {
            // Unnamed wrapper or expert info — recurse into children
            extract_fields_recursive(&field_node, fields);
            continue;
        }

        let pos: u32 = field_node
            .attribute("pos")
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let size: u32 = field_node
            .attribute("size")
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);

        fields.push(PdmlField {
            name: field_name,
            show_name: field_node
                .attribute("showname")
                .unwrap_or("")
                .to_string(),
            pos,
            size,
            value: field_node
                .attribute("value")
                .unwrap_or("")
                .to_string(),
            show: field_node
                .attribute("show")
                .unwrap_or("")
                .to_string(),
            hide: field_node.attribute("hide") == Some("yes"),
        });

        // Descend into named TLV-header containers: a named field whose child
        // fields extend beyond its own [pos, pos+size) byte range wraps nested
        // TLV content (type/length/value). Bitmask detail children stay within
        // the parent's bytes and are intentionally skipped.
        let field_end = pos + size;
        let is_tlv_container = field_node
            .children()
            .filter(|n| n.has_tag_name("field"))
            .any(|c| {
                c.attribute("pos")
                    .and_then(|s| s.parse::<u32>().ok())
                    .map(|cpos| cpos >= field_end)
                    .unwrap_or(false)
            });
        if is_tlv_container {
            extract_fields_recursive(&field_node, fields);
        }
    }
}

/// Parse PDML XML and extract all protocol layers.
///
/// Kept for schema extraction (`to_protocol_def`): flattens each layer to its
/// leaf fields (children of named fields are not visited). Value-preserving
/// tree parsing is [`parse_pdml_tree`].
pub fn parse_pdml(xml: &str) -> Result<Vec<Vec<PdmlProtocol>>> {
    let tree = parse_pdml_tree(xml)?;
    Ok(tree
        .iter()
        .map(|protos| {
            let mut out = Vec::new();
            flatten_protos(protos, &mut out);
            out
        })
        .collect())
}

/// Flatten a proto tree into the leaf-field, document-order view used by the
/// legacy [`PdmlProtocol`] type (parent before nested children).
fn flatten_protos(protos: &[PdmlProtoNode], out: &mut Vec<PdmlProtocol>) {
    for p in protos {
        let mut fields = Vec::new();
        flatten_fields(&p.fields, &mut fields);
        out.push(PdmlProtocol {
            name: p.name.clone(),
            show_name: p.show_name.clone(),
            pos: p.pos,
            size: p.size,
            fields,
        });
        flatten_protos(&p.children, out);
    }
}

fn flatten_fields(fields: &[PdmlFieldNode], out: &mut Vec<PdmlField>) {
    for f in fields {
        if f.name.is_empty() || f.name == "_ws.expert" {
            flatten_fields(&f.children, out);
            continue;
        }
        out.push(PdmlField {
            name: f.name.clone(),
            show_name: f.show_name.clone(),
            pos: f.pos,
            size: f.size,
            value: f.value.clone(),
            show: f.show.clone(),
            hide: f.hide,
        });
    }
}

/// Extract a single protocol layer from PDML, identified by dissector name.
///
/// If multiple packets contain the protocol, fields from the first occurrence
/// are used (since PDML fields include packet-specific values).
pub fn extract_protocol_from_pdml(
    packets: &[Vec<PdmlProtocol>],
    dissector_name: &str,
) -> Option<PdmlProtocol> {
    // Some protocols appear multiple times in PDML (e.g., PBB has an outer
    // wrapper proto and an inner proto with the actual fields). Return the
    // instance with the most fields.
    let mut best: Option<PdmlProtocol> = None;
    for packet in packets {
        for proto in packet {
            if proto.name == dissector_name {
                if best.as_ref().map_or(true, |b| proto.fields.len() > b.fields.len()) {
                    best = Some(proto.clone());
                }
            }
        }
    }
    best
}

/// Extract a nested `<field name="X">` within a `<proto>` layer and return it
/// as a synthetic `PdmlProtocol` whose `pos`/`size` match the field and whose
/// `fields` are the field's (recursive) named children.
///
/// Used for OMI trading protocols where a single outer Lua dissector groups
/// many distinct wire messages as sibling `<field>` elements. The caller knows
/// which message (by field name, e.g.
/// `nasdaq.nsmequities.totalview.itch.v5.0.addordernompidattributionmessage`)
/// they want to treat as "the protocol" for cross-source comparison.
pub fn extract_field_as_proto(
    xml: &str,
    outer_proto: &str,
    field_name: &str,
) -> Option<PdmlProtocol> {
    let doc = Document::parse(xml).ok()?;
    for packet in doc.descendants().filter(|n| n.has_tag_name("packet")) {
        // Find the outer proto (may appear at top level, not nested in this case)
        let proto = packet
            .descendants()
            .find(|n| n.has_tag_name("proto") && n.attribute("name") == Some(outer_proto))?;

        // Depth-first search for a <field name="field_name"> under the proto
        let target = proto
            .descendants()
            .find(|n| n.has_tag_name("field") && n.attribute("name") == Some(field_name))?;

        let pos: u32 = target.attribute("pos").and_then(|s| s.parse().ok()).unwrap_or(0);
        let size: u32 = target.attribute("size").and_then(|s| s.parse().ok()).unwrap_or(0);
        let show_name = target.attribute("showname").unwrap_or("").to_string();

        let mut fields = Vec::new();
        extract_fields_recursive(&target, &mut fields);

        return Some(PdmlProtocol {
            name: field_name.to_string(),
            show_name,
            fields,
            pos,
            size,
        });
    }
    None
}

/// Extract a single protocol layer from PDML, identified by dissector name.
///
/// Tree-shaped dissectors (ASN.1/PER: S1AP, NGAP, H245, T38, Elasticsearch)
/// nest their real layout under named size-0 PDU wrappers
/// (`s1ap.S1AP_PDU`, `h245.*`) — the flat parse keeps only the direct
/// field level, and those wrappers are skipped by the def conversion
/// (size 0), so such layers yield nothing. This variant parses the
/// value-preserving TREE and collects every named, non-hidden field
/// RECURSIVELY (document order: parent before children), returning the
/// instance with the most collectable fields — the flat function's
/// tiebreak rule. Hidden fields (tshark-generated PER internals like
/// `per.extension_bit`, reassembly markers) stay excluded — same rule as
/// [`to_protocol_def_with`].
pub fn extract_protocol_from_pdml_tree(
    packets: &[Vec<PdmlProtoNode>],
    dissector_name: &str,
) -> Option<PdmlProtocol> {
    /// Does any recorded descendant overlap `f`'s span? (Both sides in
    /// PDML bytes.) A named wrapper with a real span that overlaps its
    /// children double-counts those bits — the children carry the
    /// layout (RADIUS's `radius.avp` beside radius.avp.type/.length/.value;
    /// H225's H323_UserInformation; SIP's Request-Line), so the wrapper
    /// stays out of the def. Size-0 wrappers (S1AP's protocolIEs) never
    /// overlap and are kept; hidden/expert descendants recurse to their
    /// own children the same way `collect_tree_fields` does.
    fn overlaps_descendant(f: &PdmlFieldNode) -> bool {
        fn any_overlap(nodes: &[PdmlFieldNode], pos: u32, size: u32) -> bool {
            nodes.iter().any(|c| {
                (!c.name.is_empty()
                    && c.name != "_ws.expert"
                    && !c.hide
                    && c.size > 0
                    && c.pos < pos + size
                    && pos < c.pos + c.size)
                    || any_overlap(&c.children, pos, size)
            })
        }
        f.size > 0 && any_overlap(&f.children, f.pos, f.size)
    }
    fn collect_tree_fields(fields: &[PdmlFieldNode], out: &mut Vec<PdmlField>) {
        for f in fields {
            if f.name.is_empty() || f.name == "_ws.expert" {
                collect_tree_fields(&f.children, out);
                continue;
            }
            if !f.hide {
                if overlaps_descendant(f) {
                    collect_tree_fields(&f.children, out);
                    continue;
                }
                out.push(PdmlField {
                    name: f.name.clone(),
                    show_name: f.show_name.clone(),
                    pos: f.pos,
                    size: f.size,
                    value: f.value.clone(),
                    show: f.show.clone(),
                    hide: f.hide,
                });
            }
            collect_tree_fields(&f.children, out);
        }
    }
    /// Post-collection repair for the module round-trip's pass rule
    /// (every mismatch must be a split COVERED by one roundtrip
    /// field). A field strictly contained in another collected
    /// field's span — the e212 re-encoded views mcc/mnc inside
    /// s1ap.pLMNidentity — shifts the generated module's sequential
    /// packing and straddles a module boundary, so the container
    /// carries the bytes and the view drops. Runs after the wrapper
    /// drop, so wrapper/child pairs (H225's nonStandardIdentifier
    /// over nsiOID) never reach it: the wrapper is gone and the leaf
    /// stays.
    fn repair_tree_fields(fields: &mut Vec<PdmlField>) {
        let spans: Vec<(u32, u32)> =
            fields.iter().map(|f| (f.pos, f.pos + f.size)).collect();
        let mut idx = 0;
        fields.retain(|_| {
            let i = idx;
            idx += 1;
            let (lo, hi) = spans[i];
            spans.iter().enumerate().all(|(j, &(l, h))| {
                j == i || !(h > 0 && l <= lo && hi <= h && (l, h) != (lo, hi))
            })
        });
    }
    /// Frame-bounds repair: a dissected field cannot live outside the
    /// captured bytes. tshark occasionally synthesizes a display field
    /// with a position/size beyond the frame — SMB2's negotiate exchange
    /// emits `smb2.preauth_hash` (the preauth-integrity hash of the
    /// messages so far) at a virtual offset past the frame, with the
    /// synthesized length equal to the whole SMB2 message. A def field
    /// with such a span would push the claim extent past the layer and
    /// break the module round-trip, so fields extending past the FRAME
    /// drop. The bound is the frame, not the layer: many dissectors'
    /// PDML nodes carry only their fixed header as `size` while their
    /// nested fields run on into the payload (netlink attributes beyond
    /// the 16-byte nlmsghd layer node, bluetooth/BNEP, Geneve options) —
    /// those fields are real wire bytes and stay. Size-0 fields at the
    /// boundary stay (position markers, S1AP's protocolIEs pattern).
    fn drop_out_of_frame(fields: &mut Vec<PdmlField>, frame_end: u32) {
        fields.retain(|f| f.size == 0 || f.pos + f.size <= frame_end);
    }
    let mut best: Option<PdmlProtocol> = None;
    // IPv6-style PDML nests extension-header protos INSIDE the enclosing
    // `<proto>` element (mipv6 inside ipv6, hopopts inside ipv6) — the
    // tree parse keeps them as PdmlProtoNode children, so the walk
    // over top-level protos alone misses them. Flatten recursively:
    // every nested proto joins the scan at its own tree level.
    fn flatten_protos<'a>(proto: &'a PdmlProtoNode, out: &mut Vec<&'a PdmlProtoNode>) {
        out.push(proto);
        for child in &proto.children {
            flatten_protos(child, out);
        }
    }
    for packet in packets {
        let mut protos: Vec<&PdmlProtoNode> = Vec::new();
        for proto in packet {
            flatten_protos(proto, &mut protos);
        }
        for proto in protos {
            if proto.name != dissector_name {
                continue;
            }
            let mut fields = Vec::new();
            collect_tree_fields(&proto.fields, &mut fields);
            repair_tree_fields(&mut fields);
            // The frame end: the furthest byte any dissected layer reaches
            // (the `frame` node's size; max over nodes for robustness).
            let frame_end = packet
                .iter()
                .map(|p| p.pos + p.size)
                .max()
                .unwrap_or(0);
            drop_out_of_frame(&mut fields, frame_end);
            let cand = PdmlProtocol {
                name: proto.name.clone(),
                show_name: proto.show_name.clone(),
                pos: proto.pos,
                size: proto.size,
                fields,
            };
            if best
                .as_ref()
                .map_or(true, |b| cand.fields.len() > b.fields.len())
            {
                best = Some(cand);
            }
        }
    }
    best
}

/// Parse a tshark bit-position diagram — the showname prefix before
/// " = " made of '.', '0', '1' and spaces (".... .... 0... .... ....
/// .... .... .... = Transport Error Indicator: 0"). Diagram position i
/// is the i-th MSB-first bit of the window starting at the field's
/// `pos`, so the first and last non-dot positions place the field
/// exactly: mp2t.tei's '0' at position 8 is bit 8 of the 4-byte TS
/// word, h264.pic_width_in_mbs_minus1's ".... ..01  0... ...." is bits
/// 6-8 of its 2-byte window. Returns (first bit, bit count).
fn diagram_bits(show_name: &str) -> Option<(usize, usize)> {
    let (prefix, _) = show_name.split_once(" = ")?;
    if prefix.is_empty()
        || !prefix
            .chars()
            .all(|c| c == '.' || c == '0' || c == '1' || c == ' ')
    {
        return None;
    }
    let pat: String = prefix.chars().filter(|c| *c != ' ').collect();
    let first = pat.find(|c| c != '.')?;
    let last = pat.rfind(|c| c != '.')?;
    Some((first, last - first + 1))
}

/// Tree-IR extraction with exact bit placement for bitfield-heavy
/// dissectors (the RTP codec payload layers: h264/h265 NAL units, mp2t
/// packets). Two refinements over [`extract_protocol_from_pdml_tree`]:
/// - only leaf fields are collected — interior nodes (named wrappers
///   such as mp2t.header, or the unnamed "NAL Unit Payload" wrappers)
///   are containers whose own spans overlap the leaves and would
///   double-claim bytes;
/// - each field's placement comes from the showname bit-position
///   diagram when present, giving the exact bit offset/size — the
///   byte-size conversion ([`to_protocol_def_with`]) collapses every
///   sub-byte field of a window onto the same byte offset, where the
///   (offset, size) dedup drops all but one.
/// Fields whose `pos` sits below the protocol's own start (RBSP
/// pseudo-views such as h265.pic_type, which tshark reports at pos 0)
/// carry no wire placement and are skipped.
/// Extract a nested subtree by its wrapper field name (the gre layer's
/// `gre.wccp.redirect_header`): find the base layer, locate the wrapper
/// node (recursively — it may sit below other wrappers), then collect
/// its span with the same rules as [`extract_protocol_from_pdml_tree`]
/// (the wrapper itself is display grouping and stays out; nested
/// wrappers that overlap their own children drop in favor of the
/// children). Unlike matching a flattened base def's field list, the
/// wrapper need NOT survive the wrapper-drop rule —
/// `gre.wccp.redirect_header` spans its six leaf children, is dropped
/// from the base layer's fields, and the subtree claim must still
/// address it. Field positions stay absolute; `to_protocol_def`
/// rebases to `pdml.pos` (the wrapper's start).
pub fn extract_subtree_from_pdml_tree(
    packets: &[Vec<PdmlProtoNode>],
    base_layer: &str,
    slot: &str,
) -> Option<PdmlProtocol> {
    // Self-contained mirror of extract_protocol_from_pdml_tree's
    // collection semantics (those helpers are nested there): drop
    // named wrappers that overlap their own children, keep size-0
    // wrappers and hidden/expert recursion, and never emit empty
    // names/_ws.expert.
    fn overlaps_descendant(f: &PdmlFieldNode) -> bool {
        fn any_overlap(nodes: &[PdmlFieldNode], pos: u32, size: u32) -> bool {
            nodes.iter().any(|c| {
                (!c.name.is_empty()
                    && c.name != "_ws.expert"
                    && !c.hide
                    && c.size > 0
                    && c.pos < pos + size
                    && pos < c.pos + c.size)
                    || any_overlap(&c.children, pos, size)
            })
        }
        f.size > 0 && any_overlap(&f.children, f.pos, f.size)
    }
    fn collect(fields: &[PdmlFieldNode], out: &mut Vec<PdmlField>) {
        for f in fields {
            if f.name.is_empty() || f.name == "_ws.expert" {
                collect(&f.children, out);
                continue;
            }
            if !f.hide {
                if overlaps_descendant(f) {
                    collect(&f.children, out);
                    continue;
                }
                out.push(PdmlField {
                    name: f.name.clone(),
                    show_name: f.show_name.clone(),
                    pos: f.pos,
                    size: f.size,
                    value: f.value.clone(),
                    show: f.show.clone(),
                    hide: f.hide,
                });
            }
            collect(&f.children, out);
        }
    }
    fn find_wrapper<'a>(fields: &'a [PdmlFieldNode], slot: &str) -> Option<&'a PdmlFieldNode> {
        for f in fields {
            if f.name == slot && f.size > 0 {
                return Some(f);
            }
            if let Some(hit) = find_wrapper(&f.children, slot) {
                return Some(hit);
            }
        }
        None
    }
    for packet in packets {
        for proto in packet {
            if proto.name != base_layer {
                continue;
            }
            let wrapper = find_wrapper(&proto.fields, slot)?;
            let (lo, hi) = (wrapper.pos, wrapper.pos + wrapper.size);
            let mut fields = Vec::new();
            collect(&wrapper.children, &mut fields);
            fields.retain(|f| f.size > 0 && f.pos >= lo && f.pos + f.size <= hi);
            if fields.is_empty() {
                continue;
            }
            return Some(PdmlProtocol {
                name: slot.to_string(),
                show_name: proto.show_name.clone(),
                pos: lo,
                size: hi.saturating_sub(lo),
                fields,
            });
        }
    }
    None
}

pub fn extract_protocol_from_pdml_tree_bits(
    packets: &[Vec<PdmlProtoNode>],
    dissector_name: &str,
) -> Option<PdmlProtocol> {
    fn collect_leaf_fields(fields: &[PdmlFieldNode], out: &mut Vec<PdmlField>) {
        for f in fields {
            if f.children.is_empty() {
                if !f.name.is_empty() {
                    out.push(PdmlField {
                        name: f.name.clone(),
                        show_name: f.show_name.clone(),
                        pos: f.pos,
                        size: f.size,
                        value: f.value.clone(),
                        show: f.show.clone(),
                        hide: f.hide,
                    });
                }
            } else {
                collect_leaf_fields(&f.children, out);
            }
        }
    }
    let mut best: Option<PdmlProtocol> = None;
    for packet in packets {
        for proto in packet {
            if proto.name != dissector_name {
                continue;
            }
            let mut fields = Vec::new();
            collect_leaf_fields(&proto.fields, &mut fields);
            let cand = PdmlProtocol {
                name: proto.name.clone(),
                show_name: proto.show_name.clone(),
                pos: proto.pos,
                size: proto.size,
                fields,
            };
            if best
                .as_ref()
                .map_or(true, |b| cand.fields.len() > b.fields.len())
            {
                best = Some(cand);
            }
        }
    }
    best
}

/// Convert a [`PdmlProtocol`] from
/// [`extract_protocol_from_pdml_tree_bits`] into a [`ProtocolDef`]:
/// leaf fields placed by their showname bit diagrams (byte-sized when
/// a field carries no diagram). The def's declared size is the leaf
/// fields' span, not the layer's — the leaf fields may cover only the
/// header (mp2t's 8 bitfields of a 188-byte TS packet), and the build
/// gate compares the module's `bytes(leaf_cls())` against the pcap
/// serializer's packing of the same IR defaults byte-for-byte, so the
/// two must agree on the fields' span (a 188-byte declared minimum
/// would make every build a length mismatch).
pub fn to_protocol_def_bits(pdml: &PdmlProtocol) -> ProtocolDef {
    let mappings = type_mapping::load_tshark_mappings(None)
        .expect("embedded tshark mappings should always parse");
    let proto_byte_offset = pdml.pos;
    let mut fields = Vec::new();

    for pf in &pdml.fields {
        if pf.size == 0 || pf.hide || pf.name.is_empty() {
            continue;
        }
        if is_blocked_tshark_field(&pf.name, &mappings) {
            continue;
        }
        // RBSP pseudo-views report pos 0 — below the protocol's own
        // start, i.e. no wire placement at all
        if pf.pos < proto_byte_offset {
            continue;
        }
        let (offset_bits, size_bits) = match diagram_bits(&pf.show_name) {
            Some((first, len)) => (
                (pf.pos - proto_byte_offset) as u32 * 8 + first as u32,
                len as u32,
            ),
            None => ((pf.pos - proto_byte_offset) * 8, pf.size * 8),
        };
        if size_bits == 0 {
            continue;
        }
        let field_type = infer_field_type(&pf.name, &pf.show, size_bits, &mappings);
        let endian = if size_bits <= 8 {
            Endian::Na
        } else {
            Endian::Big
        };
        fields.push(
            FieldDef::new(pf.name.clone(), offset_bits, size_bits, field_type)
                .with_endian(endian)
                .with_description(pf.show_name.clone())
                .with_source_name("tshark", pf.name.clone()),
        );
    }

    // Deduplicate fields with same offset (tshark sometimes expands
    // bitfields without a diagram, e.g. the ue(v) RBSP fields that share
    // their byte)
    fields.sort_by_key(|f| (f.offset_bits, f.size_bits));
    fields.dedup_by(|a, b| a.offset_bits == b.offset_bits && a.size_bits == b.size_bits);

    let field_count = fields.len() as u32;
    let total_bits = fields
        .iter()
        .map(|f| f.offset_bits + f.size_bits)
        .max()
        .unwrap_or(0);

    ProtocolDef::new(pdml.name.clone(), total_bits)
        .with_fields(fields)
        .with_source(
            "tshark",
            SourceInfo::new(pdml.name.clone())
                .with_field_count(field_count)
                .with_min_header_bytes((total_bits + 7) / 8),
        )
}

/// Map a tshark PDML dissector name (the `<proto name="...">` attribute) to
/// the canonical protocol name.
///
/// Reverse of the `name_mapping` `tshark` slot plus [`pdml_name_alias`]. When
/// several canonical protocols share a dissector (e.g. STP/RSTP/PVST/MSTP all
/// dissect as "stp"), the first in table order wins — the layer's
/// `dissector` field keeps the unambiguous name.
pub fn dissector_to_canonical(dissector: &str) -> Option<&'static str> {
    use std::sync::OnceLock;
    static REVERSE: OnceLock<HashMap<&'static str, &'static str>> = OnceLock::new();
    let map = REVERSE.get_or_init(|| {
        let mut m = HashMap::new();
        for pn in name_mapping::protocol_table() {
            if let Some(t) = pn.tshark {
                m.entry(t).or_insert(pn.canonical);
            }
            if let Some(alias) = pdml_name_alias(pn.canonical) {
                m.entry(alias).or_insert(pn.canonical);
            }
        }
        m
    });
    map.get(dissector).copied()
}

/// Build a PacketIR instance file from parsed PDML (tree) packets, the pcap
/// the PDML was dissected from, and the pcap framing.
///
/// This is the P1 parser of the pcap round-trip plan (§3.3): tshark is the
/// independent oracle. Layers keep their raw bytes, every field with a wire
/// value becomes a `FieldValue` (merged sub-byte views keep the unmasked
/// bytes as `raw` and tshark's masked extraction as `value`), and the bytes
/// not covered by any layer end up in the packet `payload`.
///
/// `pcap` may be `None` for PDML-only sources (e.g. the pcap-corpus), in which
/// case framing is synthesized from `geninfo`/`frame` metadata and `raw`/
/// `payload` stay empty — the PDML values alone are the oracle.
pub fn pdml_to_packet_ir(
    packets: &[Vec<PdmlProtoNode>],
    pcap: Option<&crate::pcapfile::PcapFile>,
    source: &str,
) -> crate::packet_ir::PacketFile {
    let mappings = type_mapping::load_tshark_mappings(None)
        .expect("embedded tshark mappings should always parse");

    let mut file = match pcap {
        Some(p) => crate::packet_ir::PacketFile::from_pcap(p, source),
        None => synth_framing_from_pdml(packets, source),
    };

    for (i, protos) in packets.iter().enumerate() {
        if i >= file.packets.len() {
            break; // PDML truncated by `-c` — keep framing-only for the rest
        }
        let data = pcap.and_then(|p| p.packets.get(i)).map(|r| r.data.as_slice());
        let data_len = data.map_or(usize::MAX, |d| d.len());

        let mut layers = Vec::new();
        collect_layers(protos, &mappings, data_len, data, &mut layers);

        // Payload: the trailing bytes after the last layer (interior gaps are
        // rare; "data" pseudo-layers usually cover them).
        if let Some(d) = data {
            let end = layers
                .iter()
                .map(|l| l.offset_bytes + l.len_bytes)
                .max()
                .unwrap_or(0)
                .min(d.len());
            file.packets[i].payload = crate::packet_ir::HexBytes(d[end..].to_vec());
        }
        file.packets[i].layers = layers;
    }

    file
}

/// Synthesize packet framing for PDML-only sources (no pcap bytes available).
fn synth_framing_from_pdml(
    packets: &[Vec<PdmlProtoNode>],
    source: &str,
) -> crate::packet_ir::PacketFile {
    let link_type = packets
        .iter()
        .flatten()
        .find(|p| p.name == "frame")
        .and_then(|frame| {
            frame
                .fields
                .iter()
                .find(|f| f.name == "frame.encap_type")
                .and_then(|f| f.show.parse::<u32>().ok())
        })
        .unwrap_or(0);

    let instances = packets
        .iter()
        .map(|protos| {
            // geninfo (falling back to frame) carries the frame length in `size`
            let len = protos
                .iter()
                .find(|p| p.name == "geninfo" || p.name == "frame")
                .map(|p| p.size)
                .unwrap_or(0);
            crate::packet_ir::PacketInstance {
                ts_sec: 0,
                ts_frac: 0,
                precision: "us".to_string(),
                incl_len: len,
                orig_len: len,
                interface: 0,
                link_type,
                layers: Vec::new(),
                payload: crate::packet_ir::HexBytes(Vec::new()),
            }
        })
        .collect();

    crate::packet_ir::PacketFile {
        source: source.to_string(),
        format: "pdml".to_string(),
        link_type,
        packets: instances,
    }
}

/// Walk the proto tree in document order, building one `LayerInstance` per
/// protocol layer (nested protos included; `geninfo`/`frame` skipped).
#[allow(clippy::too_many_arguments)]
fn collect_layers(
    protos: &[PdmlProtoNode],
    mappings: &TsharkMappings,
    data_len: usize,
    data: Option<&[u8]>,
    out: &mut Vec<crate::packet_ir::LayerInstance>,
) {
    use crate::packet_ir::{HexBytes, LayerInstance};

    for proto in protos {
        // Capture metadata pseudo-protocols: no wire layer of their own.
        // `fake-field-wrapper` is tshark's wrapper for undissected payload.
        if proto.name.is_empty()
            || proto.name == "geninfo"
            || proto.name == "frame"
            || proto.name == "_ws.malformed"
            || proto.name == "fake-field-wrapper"
        {
            continue;
        }

        let offset = proto.pos as usize;
        let declared = proto.size as usize;
        if data_len != usize::MAX && declared > 0 && offset >= data_len {
            continue; // entirely outside the captured bytes
        }
        let len = if data_len != usize::MAX {
            declared.min(data_len.saturating_sub(offset))
        } else {
            declared
        };

        let raw = match data {
            Some(d) => {
                let start = offset.min(d.len());
                HexBytes(d[start..start + len].to_vec())
            }
            None => HexBytes(Vec::new()),
        };

        let mut fields = Vec::new();
        collect_field_values(&proto.fields, proto.pos, proto.size, mappings, data_len, &mut fields);

        out.push(LayerInstance {
            protocol: dissector_to_canonical(&proto.name)
                .unwrap_or(proto.name.as_str())
                .to_string(),
            dissector: Some(proto.name.clone()),
            offset_bytes: offset,
            len_bytes: len,
            fields,
            raw,
        });

        // Nested protos (e.g. IPv6 extension headers inside `<proto ipv6>`)
        collect_layers(&proto.children, mappings, data_len, data, out);
    }
}

/// Collect `FieldValue`s from a field subtree, document order (parent before
/// children). Unnamed wrappers are descended into; blocked/zero-size/no-value
/// fields and their subtrees are skipped.
fn collect_field_values(
    fields: &[PdmlFieldNode],
    layer_pos: u32,
    layer_size: u32,
    mappings: &TsharkMappings,
    data_len: usize,
    out: &mut Vec<crate::packet_ir::FieldValue>,
) {
    use crate::packet_ir::{FieldValue, HexBytes};

    for f in fields {
        // Unnamed wrapper (TLV container) — descend
        if f.name.is_empty() || f.name == "_ws.expert" {
            collect_field_values(&f.children, layer_pos, layer_size, mappings, data_len, out);
            continue;
        }
        // Payload/padding/analysis pseudo-fields: no header bytes
        if mappings.is_blocked(&f.name) {
            continue;
        }
        // Zero-size fields are metadata (frame.number, checksum.status, …);
        // descend anyway — a zero-size wrapper may have sized children
        if f.size == 0 {
            collect_field_values(&f.children, layer_pos, layer_size, mappings, data_len, out);
            continue;
        }
        // Field must lie inside the layer and inside the captured bytes
        if f.pos < layer_pos || f.pos + f.size > layer_pos + layer_size {
            continue;
        }
        if data_len != usize::MAX && (f.pos as usize) + (f.size as usize) > data_len {
            continue;
        }
        // No wire view of its own (e.g. tls.record value="") — still
        // descend: the children usually carry the real fields
        if f.value.is_empty() && f.unmasked_value.is_empty() {
            collect_field_values(&f.children, layer_pos, layer_size, mappings, data_len, out);
            continue;
        }

        // For masked sub-byte fields the unmasked bytes are the wire view;
        // tshark's masked extraction is kept separately in `value`.
        let raw_hex = if f.unmasked_value.is_empty() {
            f.value.as_str()
        } else {
            f.unmasked_value.as_str()
        };
        let raw = HexBytes::from_hex(raw_hex).unwrap_or_default();
        let value = if f.unmasked_value.is_empty() || f.value == raw_hex {
            None
        } else {
            Some(f.value.clone())
        };

        out.push(FieldValue {
            name: f.name.clone(),
            offset_bits: (f.pos - layer_pos) * 8,
            size_bits: f.size * 8,
            raw,
            value,
            show: if f.show.is_empty() {
                None
            } else {
                Some(f.show.clone())
            },
        });

        collect_field_values(&f.children, layer_pos, layer_size, mappings, data_len, out);
    }
}

/// Infer field type from tshark field name patterns using loaded mappings.
fn infer_field_type(name: &str, _show: &str, bits: u32, mappings: &TsharkMappings) -> FieldType {
    mappings.infer_field_type(name, bits)
}

/// Check if a tshark field name should be filtered out using loaded mappings.
fn is_blocked_tshark_field(name: &str, mappings: &TsharkMappings) -> bool {
    mappings.is_blocked(name)
}

/// Convert a PdmlProtocol to an IR ProtocolDef.
///
/// `proto_offset` is the byte offset of this protocol layer in the packet
/// (from PDML `pos` attribute). Field offsets are made relative to the
/// protocol header start.
pub fn to_protocol_def(pdml: &PdmlProtocol) -> ProtocolDef {
    let mappings = type_mapping::load_tshark_mappings(None)
        .expect("embedded tshark mappings should always parse");
    to_protocol_def_with(pdml, &mappings)
}

/// Convert using explicit mappings.
pub fn to_protocol_def_with(pdml: &PdmlProtocol, mappings: &TsharkMappings) -> ProtocolDef {
    let proto_byte_offset = pdml.pos;
    let mut fields = Vec::new();

    for pf in &pdml.fields {
        if pf.size == 0 {
            continue; // Skip zero-size fields (metadata)
        }

        // Skip UI-hidden fields: `hide="yes"` marks tshark-GENERATED
        // fields (reassembly markers like fc.reassembled) that carry a
        // byte span on the wire they don't own — including one shifts
        // every later field's offset and inflates the field count
        // (the 13-field FC def outranked the correct 12-field kernel def
        // via the field-count tiebreak in build_rich_ir_candidates).
        if pf.hide {
            continue;
        }

        // Skip payload/padding/trailer fields that aren't part of the header
        if is_blocked_tshark_field(&pf.name, mappings) {
            continue;
        }

        let rel_byte_offset = pf.pos.saturating_sub(proto_byte_offset);
        let offset_bits = rel_byte_offset * 8;
        let size_bits = pf.size * 8;

        let field_type = infer_field_type(&pf.name, &pf.show, size_bits, mappings);
        let endian = if size_bits <= 8 {
            Endian::Na
        } else {
            Endian::Big // Network protocols default to big-endian
        };

        fields.push(
            FieldDef::new(pf.name.clone(), offset_bits, size_bits, field_type)
                .with_endian(endian)
                .with_description(pf.show_name.clone())
                .with_source_name("tshark", pf.name.clone()),
        );
    }

    // Deduplicate fields with same offset (tshark sometimes expands bitfields)
    fields.sort_by_key(|f| (f.offset_bits, f.size_bits));
    fields.dedup_by(|a, b| a.offset_bits == b.offset_bits && a.size_bits == b.size_bits);

    let field_count = fields.len() as u32;

    ProtocolDef::new(pdml.name.clone(), pdml.size * 8)
        .with_fields(fields)
        .with_source("tshark", SourceInfo::new(pdml.name.clone())
            .with_field_count(field_count)
            .with_min_header_bytes(pdml.size))
}

/// Extract ALL protocols from pre-parsed PDML packets in one pass.
///
/// Returns a map from dissector name → ProtocolDef.
/// This eliminates per-protocol tshark subprocess calls for audit/matrix at scale.
pub fn extract_all_protocols_from_pdml(
    packets: &[Vec<PdmlProtocol>],
) -> std::collections::HashMap<String, ProtocolDef> {
    let mappings = type_mapping::load_tshark_mappings(None)
        .expect("embedded tshark mappings should always parse");

    let mut result = std::collections::HashMap::new();

    for packet in packets {
        for proto in packet {
            // Skip frame/data pseudo-protocols and already-seen ones
            if proto.name == "frame"
                || proto.name == "data"
                || proto.name == "_ws.malformed"
                || proto.name.is_empty()
            {
                continue;
            }

            // Keep the first occurrence (like extract_protocol_from_pdml)
            if result.contains_key(&proto.name) {
                continue;
            }

            let def = to_protocol_def_with(proto, &mappings);
            if !def.fields.is_empty() {
                result.insert(proto.name.clone(), def);
            }
        }
    }

    result
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_PDML: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<?xml-stylesheet type="text/xsl" href="pdml2html.xsl"?>
<pdml version="0" creator="wireshark/4.2.0">
<packet>
  <proto name="eth" showname="Ethernet II" pos="0" size="14">
    <field name="eth.dst" showname="Destination" pos="0" size="6" value="ffffffffffff" show="ff:ff:ff:ff:ff:ff"/>
    <field name="eth.src" showname="Source" pos="6" size="6" value="001122334455" show="00:11:22:33:44:55"/>
    <field name="eth.type" showname="Type" pos="12" size="2" value="0800" show="0x0800"/>
  </proto>
  <proto name="ip" showname="Internet Protocol Version 4" pos="14" size="20">
    <field name="ip.version" showname="Version" pos="14" size="1" value="45" show="4"/>
    <field name="ip.hdr_len" showname="Header Length" pos="14" size="1" value="45" show="20"/>
    <field name="ip.dsfield" showname="Differentiated Services" pos="15" size="1" value="00" show="0x00"/>
    <field name="ip.len" showname="Total Length" pos="16" size="2" value="003c" show="60"/>
    <field name="ip.id" showname="Identification" pos="18" size="2" value="1234" show="0x1234"/>
    <field name="ip.flags" showname="Flags" pos="20" size="1" value="40" show="0x40"/>
    <field name="ip.frag_offset" showname="Fragment Offset" pos="20" size="2" value="4000" show="0"/>
    <field name="ip.ttl" showname="Time to Live" pos="22" size="1" value="40" show="64"/>
    <field name="ip.proto" showname="Protocol" pos="23" size="1" value="06" show="6"/>
    <field name="ip.checksum" showname="Header Checksum" pos="24" size="2" value="0000" show="0x0000"/>
    <field name="ip.src" showname="Source Address" pos="26" size="4" value="c0a80001" show="192.168.0.1"/>
    <field name="ip.dst" showname="Destination Address" pos="30" size="4" value="c0a80002" show="192.168.0.2"/>
  </proto>
</packet>
</pdml>"#;

    #[test]
    fn test_parse_pdml() {
        let packets = parse_pdml(SAMPLE_PDML).unwrap();
        assert_eq!(packets.len(), 1);
        assert_eq!(packets[0].len(), 2); // eth + ip
    }

    #[test]
    fn test_extract_ip_from_pdml() {
        let packets = parse_pdml(SAMPLE_PDML).unwrap();
        let ip = extract_protocol_from_pdml(&packets, "ip").unwrap();
        assert_eq!(ip.name, "ip");
        assert_eq!(ip.size, 20);
        assert_eq!(ip.pos, 14);
        assert!(ip.fields.len() >= 10);
    }

    #[test]
    fn test_pdml_to_protocol_def() {
        let packets = parse_pdml(SAMPLE_PDML).unwrap();
        let ip = extract_protocol_from_pdml(&packets, "ip").unwrap();
        let proto = to_protocol_def(&ip);

        assert_eq!(proto.name, "ip");
        assert_eq!(proto.min_header_bits, 160);

        // Check that offsets are relative to protocol start
        let version = proto.fields.iter().find(|f| f.name == "ip.version").unwrap();
        assert_eq!(version.offset_bits, 0); // pos=14 - proto_pos=14 = 0

        let ttl = proto.fields.iter().find(|f| f.name == "ip.ttl").unwrap();
        assert_eq!(ttl.offset_bits, 64); // pos=22 - 14 = 8 bytes = 64 bits

        let src = proto.fields.iter().find(|f| f.name == "ip.src").unwrap();
        assert_eq!(src.offset_bits, 96);
        assert_eq!(src.field_type, FieldType::Ipv4Addr);
        assert_eq!(src.size_bits, 32);
    }

    #[test]
    fn test_payload_fields_filtered() {
        let pdml_with_payload = r#"<?xml version="1.0" encoding="utf-8"?>
<pdml version="0" creator="wireshark/4.2.0">
<packet>
  <proto name="udp" showname="User Datagram Protocol" pos="34" size="8">
    <field name="udp.srcport" showname="Source Port" pos="34" size="2" value="d903" show="55555"/>
    <field name="udp.dstport" showname="Destination Port" pos="36" size="2" value="0035" show="53"/>
    <field name="udp.length" showname="Length" pos="38" size="2" value="002e" show="46"/>
    <field name="udp.checksum" showname="Checksum" pos="40" size="2" value="1234" show="0x1234"/>
    <field name="udp.checksum.status" showname="Checksum Status" pos="40" size="0" value="" show="2"/>
    <field name="udp.payload" showname="Payload" pos="42" size="25" value="abcd" show=""/>
  </proto>
</packet>
</pdml>"#;
        let packets = parse_pdml(pdml_with_payload).unwrap();
        let udp = extract_protocol_from_pdml(&packets, "udp").unwrap();
        let proto = to_protocol_def(&udp);

        // udp.payload and udp.checksum.status should be filtered out
        assert!(
            proto.fields.iter().all(|f| f.name != "udp.payload"),
            "udp.payload should be filtered"
        );
        assert!(
            proto.fields.iter().all(|f| f.name != "udp.checksum.status"),
            "udp.checksum.status should be filtered"
        );
        // Real header fields should remain
        assert!(proto.fields.iter().any(|f| f.name == "udp.srcport"));
        assert!(proto.fields.iter().any(|f| f.name == "udp.dstport"));
        assert!(proto.fields.iter().any(|f| f.name == "udp.length"));
        assert!(proto.fields.iter().any(|f| f.name == "udp.checksum"));
    }

    #[test]
    fn test_extract_eth_from_pdml() {
        let packets = parse_pdml(SAMPLE_PDML).unwrap();
        let eth = extract_protocol_from_pdml(&packets, "eth").unwrap();
        let proto = to_protocol_def(&eth);

        assert_eq!(proto.name, "eth");
        assert_eq!(proto.min_header_bits, 112); // 14 bytes

        let dst = proto.fields.iter().find(|f| f.name == "eth.dst").unwrap();
        assert_eq!(dst.offset_bits, 0);
        assert_eq!(dst.size_bits, 48);
        assert_eq!(dst.field_type, FieldType::MacAddr);
    }

    #[test]
    fn test_extract_all_protocols_from_pdml() {
        let packets = parse_pdml(SAMPLE_PDML).unwrap();
        let all = extract_all_protocols_from_pdml(&packets);

        // Should find both eth and ip (but not frame/data)
        assert!(all.contains_key("eth"), "should contain eth");
        assert!(all.contains_key("ip"), "should contain ip");
        assert!(!all.contains_key("frame"), "should skip frame pseudo-protocol");

        // Verify the extracted definitions are correct
        let ip = &all["ip"];
        assert_eq!(ip.min_header_bits, 160);
        assert!(!ip.fields.is_empty());

        let eth = &all["eth"];
        assert_eq!(eth.min_header_bits, 112);
    }

    // ── Phase 2: tree parsing + pdml_to_packet_ir ──

    const TREE_PDML: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<pdml version="0" creator="wireshark/4.2.0">
<packet>
  <proto name="geninfo" pos="0" showname="General information" size="34">
    <field name="num" pos="0" show="1" showname="Number" value="1" size="34"/>
  </proto>
  <proto name="frame" showname="Frame 1: 34 bytes" size="34" pos="0">
    <field name="frame.encap_type" showname="Encapsulation type: Ethernet (1)" size="0" pos="0" show="1"/>
    <field name="frame.len" showname="Frame Length: 34 bytes" size="0" pos="0" show="34"/>
  </proto>
  <proto name="eth" showname="Ethernet II" pos="0" size="14">
    <field name="eth.dst" showname="Destination: 02:00:00:00:00:02" size="6" pos="0" show="02:00:00:00:00:02" value="020000000002">
      <field name="eth.dst.oui" showname="Destination OUI: 02:00:00" hide="yes" size="3" pos="0" show="131072" value="020000"/>
      <field name="eth.dst.lg" showname="LG bit: Locally administered" hide="yes" size="3" pos="0" show="True" value="1" unmaskedvalue="020000"/>
    </field>
    <field name="eth.type" showname="Type: IPv4 (0x0800)" size="2" pos="12" show="0x0800" value="0800"/>
  </proto>
  <proto name="ip" showname="Internet Protocol Version 4" pos="14" size="20">
    <field name="ip.version" showname="Version: 4" size="1" pos="14" show="4" value="45"/>
    <field name="ip.hdr_len" showname="Header Length: 20 bytes (5)" size="1" pos="14" show="20" value="45"/>
    <field name="ip.len" showname="Total Length: 20" size="2" pos="16" show="20" value="0014"/>
    <field name="ip.padding" showname="Padding" size="0" pos="34" show="00"/>
  </proto>
</packet>
</pdml>"#;

    /// eth (14B) + ip (20B) = 34 bytes
    fn tree_pdml_packet_bytes() -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x02]); // dst
        b.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01]); // src
        b.extend_from_slice(&[0x08, 0x00]); // type
        b.extend_from_slice(&[0x45, 0x00]); // version/hdr_len + dscp
        b.extend_from_slice(&[0x00, 0x14]); // total len
        b.extend_from_slice(&[0x00, 0x01]); // id
        b.extend_from_slice(&[0x00, 0x00]); // flags/frag
        b.extend_from_slice(&[0x40, 0x06]); // ttl, proto
        b.extend_from_slice(&[0x00, 0x00]); // checksum
        b.extend_from_slice(&[0x0a, 0x00, 0x00, 0x01]); // src
        b.extend_from_slice(&[0x0a, 0x00, 0x00, 0x02]); // dst
        b
    }

    fn tree_test_pcap() -> crate::pcapfile::PcapFile {
        use crate::pcapfile::{ByteOrder, FileFormat, PacketRecord, PcapFile, TimestampPrecision};
        PcapFile {
            format: FileFormat::Pcap,
            byte_order: ByteOrder::Little,
            precision: TimestampPrecision::Micro,
            global_header: None,
            link_types: vec![1],
            tsresol: Vec::new(),
            packets: vec![PacketRecord {
                ts_sec: 1,
                ts_frac: 2,
                incl_len: 34,
                orig_len: 34,
                data: tree_pdml_packet_bytes(),
                truncated: false,
                interface: 0,
                precision: TimestampPrecision::Micro,
            }],
            blocks: Vec::new(),
            trailing: Vec::new(),
        }
    }

    #[test]
    fn test_parse_pdml_tree_keeps_nesting() {
        let packets = parse_pdml_tree(TREE_PDML).unwrap();
        assert_eq!(packets.len(), 1);
        assert_eq!(packets[0].len(), 4); // geninfo, frame, eth, ip

        let eth = packets[0].iter().find(|p| p.name == "eth").unwrap();
        assert_eq!(eth.fields.len(), 2); // eth.dst + eth.type
        // Children of the named field are kept in the tree (unlike parse_pdml)
        assert_eq!(eth.fields[0].children.len(), 2);
        assert_eq!(eth.fields[0].children[1].unmasked_value, "020000");
        assert!(eth.fields[0].children[1].hide);
    }

    #[test]
    fn test_parse_pdml_leaf_view_unchanged() {
        // The legacy flatten used by schema extraction: children of named
        // fields are NOT visited (eth.dst.oui/lg absent)
        let legacy = parse_pdml(TREE_PDML).unwrap();
        let eth = legacy[0].iter().find(|p| p.name == "eth").unwrap();
        assert_eq!(eth.fields.len(), 2);
        assert!(eth.fields.iter().all(|f| f.name != "eth.dst.oui"));
        assert!(eth.fields.iter().all(|f| f.name != "eth.dst.lg"));
    }

    #[test]
    fn test_dissector_to_canonical() {
        assert_eq!(dissector_to_canonical("ip").unwrap(), "IPv4");
        assert_eq!(dissector_to_canonical("eth").unwrap(), "Ethernet");
        // pdml_name_alias direction (CARP → vrrp)
        assert!(dissector_to_canonical("vrrp").is_some());
        // Shared dissectors resolve to the first canonical in table order
        assert!(dissector_to_canonical("stp").is_some());
        assert!(dissector_to_canonical("no-such-dissector-xyz").is_none());
    }

    #[test]
    fn test_pdml_name_alias_dialect_insensitive() {
        // Exact spellings keep working
        assert_eq!(pdml_name_alias("CARP").unwrap(), "vrrp");
        assert_eq!(pdml_name_alias("NVMe").unwrap(), "nvme-tcp");
        // Name-table spellings that diverge from the alias arms (SRV6 vs
        // SRv6) resolve after normalization
        assert_eq!(pdml_name_alias("SRV6").unwrap(), "ipv6.routing");
        assert_eq!(pdml_name_alias("SRv6").unwrap(), "ipv6.routing");
        assert_eq!(pdml_name_alias("IPv6_HopByHop").unwrap(), "ipv6.hopopts");
        assert_eq!(pdml_name_alias("ipv6 hopbyhop").unwrap(), "ipv6.hopopts");
        // Unknown protocols stay unknown
        assert!(pdml_name_alias("no-such-protocol").is_none());
    }

    #[test]
    fn test_pdml_to_packet_ir_layers_and_values() {
        let packets = parse_pdml_tree(TREE_PDML).unwrap();
        let pcap = tree_test_pcap();
        let pir = pdml_to_packet_ir(&packets, Some(&pcap), "test.pcap");

        assert_eq!(pir.packets.len(), 1);
        let p = &pir.packets[0];
        // geninfo/frame skipped: eth + ip only
        assert_eq!(p.layers.len(), 2);

        let eth = &p.layers[0];
        assert_eq!(eth.protocol, "Ethernet");
        assert_eq!(eth.dissector.as_deref(), Some("eth"));
        assert_eq!(eth.offset_bytes, 0);
        assert_eq!(eth.len_bytes, 14);
        assert_eq!(eth.raw.0.len(), 14);

        // eth.dst + eth.type + nested oui/lg (hide fields included)
        let names: Vec<&str> = eth.fields.iter().map(|f| f.name.as_str()).collect();
        assert!(names.contains(&"eth.dst"));
        assert!(names.contains(&"eth.dst.oui"));
        assert!(names.contains(&"eth.type"));

        // Masked sub-field: raw = unmasked bytes, value = masked extraction
        let lg = eth.fields.iter().find(|f| f.name == "eth.dst.lg").unwrap();
        assert_eq!(lg.offset_bits, 0);
        assert_eq!(lg.size_bits, 24); // merged byte range, not the 1-bit view
        assert_eq!(lg.raw.0, vec![0x02, 0x00, 0x00]);
        assert_eq!(lg.value.as_deref(), Some("1"));
        assert_eq!(lg.show.as_deref(), Some("True"));

        // Normal field: value attr equals raw, so no separate `value`
        let etype = eth.fields.iter().find(|f| f.name == "eth.type").unwrap();
        assert_eq!(etype.offset_bits, 12 * 8);
        assert_eq!(etype.raw.0, vec![0x08, 0x00]);
        assert!(etype.value.is_none());

        let ip = &p.layers[1];
        assert_eq!(ip.protocol, "IPv4");
        assert_eq!(ip.dissector.as_deref(), Some("ip"));
        assert_eq!(ip.offset_bytes, 14);
        assert_eq!(ip.len_bytes, 20);
        // Offsets are layer-relative
        let ver = ip.fields.iter().find(|f| f.name == "ip.version").unwrap();
        assert_eq!(ver.offset_bits, 0);
        assert_eq!(ver.raw.0, vec![0x45]);
        // Blocked (.padding) and zero-size fields skipped
        assert!(ip.fields.iter().all(|f| f.name != "ip.padding"));

        // eth + ip cover all 34 bytes → payload empty
        assert_eq!(pir.payload_bytes(), 0);
        assert_eq!(pir.layered_bytes(), 34);
        assert!(pir.field_value_count() >= 6);
    }

    #[test]
    fn test_pdml_to_packet_ir_trailing_payload() {
        // Packet where the ip layer stops at 34 but the capture has 10 more
        // undissected bytes (no `data` proto) → those become the payload
        let pdml = r#"<?xml version="1.0" encoding="utf-8"?>
<pdml version="0" creator="wireshark/4.2.0">
<packet>
  <proto name="eth" showname="Ethernet II" pos="0" size="14">
    <field name="eth.type" showname="Type: IPv4" size="2" pos="12" show="0x0800" value="0800"/>
  </proto>
  <proto name="ip" showname="IPv4" pos="14" size="20">
    <field name="ip.version" showname="Version: 4" size="1" pos="14" show="4" value="45"/>
  </proto>
</packet>
</pdml>"#;
        let packets = parse_pdml_tree(pdml).unwrap();
        let mut pcap = tree_test_pcap();
        let mut data = tree_pdml_packet_bytes();
        data.extend_from_slice(&[0xaa; 10]);
        pcap.packets[0].data = data;
        pcap.packets[0].incl_len = 44;
        pcap.packets[0].orig_len = 44;

        let pir = pdml_to_packet_ir(&packets, Some(&pcap), "test.pcap");
        let p = &pir.packets[0];
        assert_eq!(p.layers.len(), 2);
        assert_eq!(pir.layered_bytes(), 34);
        assert_eq!(pir.payload_bytes(), 10);
        assert_eq!(p.payload.0, vec![0xaa; 10]);
    }

    #[test]
    fn test_pdml_to_packet_ir_data_layer() {
        // A `data` pseudo-layer covers the undissected bytes → payload empty
        let pdml = r#"<?xml version="1.0" encoding="utf-8"?>
<pdml version="0" creator="wireshark/4.2.0">
<packet>
  <proto name="eth" showname="Ethernet II" pos="0" size="14">
    <field name="eth.type" showname="Type: IPv4" size="2" pos="12" show="0x0800" value="0800"/>
  </proto>
  <proto name="data" showname="Data (10 bytes)" pos="14" size="10">
    <field name="data.data" showname="Data: aaaaaaaa" size="10" pos="14" show="aa" value="aaaaaaaaaaaaaaaaaaaa"/>
  </proto>
</packet>
</pdml>"#;
        let packets = parse_pdml_tree(pdml).unwrap();
        let mut pcap = tree_test_pcap();
        let mut data = tree_pdml_packet_bytes();
        data.truncate(14);
        data.extend_from_slice(&[0xaa; 10]);
        pcap.packets[0].data = data;
        pcap.packets[0].incl_len = 24;
        pcap.packets[0].orig_len = 24;

        let pir = pdml_to_packet_ir(&packets, Some(&pcap), "test.pcap");
        let p = &pir.packets[0];
        assert_eq!(p.layers.len(), 2);
        let dl = &p.layers[1];
        assert_eq!(dl.protocol, "data");
        assert_eq!(dl.offset_bytes, 14);
        assert_eq!(dl.len_bytes, 10);
        // data.data is blocklisted → raw bytes carry the coverage
        assert!(dl.fields.is_empty());
        assert_eq!(pir.payload_bytes(), 0);
        assert_eq!(pir.layered_bytes(), 24);
    }

    #[test]
    fn test_pdml_to_packet_ir_pdml_only() {
        // Corpus-style PDML without a pcap: framing synthesized from
        // geninfo/frame metadata, raw/payload empty, values still captured
        let packets = parse_pdml_tree(TREE_PDML).unwrap();
        let pir = pdml_to_packet_ir(&packets, None, "corpus.xml");

        assert_eq!(pir.format, "pdml");
        assert_eq!(pir.link_type, 1); // from frame.encap_type
        assert_eq!(pir.packets.len(), 1);
        let p = &pir.packets[0];
        assert_eq!(p.incl_len, 34); // geninfo size
        assert_eq!(p.layers.len(), 2);
        assert!(p.layers[0].raw.0.is_empty()); // no bytes available
        assert!(pir.field_value_count() >= 6);
        assert_eq!(pir.payload_bytes(), 0);
    }

    #[test]
    fn test_pdml_to_packet_ir_valueless_wrapper_keeps_children() {
        // tls.record/tls.handshake carry value="" — the wrapper itself has
        // no wire view, but its children are the real fields
        let pdml = r#"<?xml version="1.0" encoding="utf-8"?>
<pdml version="0" creator="wireshark/4.2.0">
<packet>
  <proto name="tls" showname="Transport Layer Security" size="6" pos="0">
    <field name="tls.record" showname="TLSv1 Record Layer" size="6" pos="0" show="" value="">
      <field name="tls.record.content_type" showname="Content Type: Handshake (22)" size="1" pos="0" show="22" value="16"/>
      <field name="tls.record.version" showname="Version: TLS 1.0 (0x0301)" size="2" pos="1" show="0x0301" value="0301"/>
      <field name="tls.record.length" showname="Length: 45" size="2" pos="3" show="45" value="002d"/>
    </field>
  </proto>
</packet>
</pdml>"#;
        let packets = parse_pdml_tree(pdml).unwrap();
        let pir = pdml_to_packet_ir(&packets, None, "test.xml");
        let tls = &pir.packets[0].layers[0];
        assert_eq!(tls.fields.len(), 3);
        assert!(tls.fields.iter().any(|f| f.name == "tls.record.content_type"));
        assert_eq!(pir.field_value_count(), 3);
    }

    #[test]
    fn test_pdml_to_packet_ir_json() {
        let packets = parse_pdml_tree(TREE_PDML).unwrap();
        let pcap = tree_test_pcap();
        let pir = pdml_to_packet_ir(&packets, Some(&pcap), "test.pcap");
        let json = serde_json::to_string_pretty(&pir).unwrap();
        let back: crate::packet_ir::PacketFile = serde_json::from_str(&json).unwrap();
        assert_eq!(back, pir);
        // Optional oracle fields serialize leanly
        assert!(json.contains("\"dissector\": \"ip\""));
        assert!(json.contains("\"value\": \"1\"")); // masked extraction
        assert!(json.contains("\"show\": \"4\""));
    }

    #[test]
    fn lua_script_args_loads_sorted_lua_files_only() {
        let dir = std::env::temp_dir().join("proto-audit-lua-test");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("b_second.lua"), "").unwrap();
        std::fs::write(dir.join("a_first.lua"), "").unwrap();
        std::fs::write(dir.join("not_lua.txt"), "").unwrap();

        std::env::set_var("PROTO_AUDIT_LUA_DIR", &dir);
        let args = lua_script_args();
        std::env::remove_var("PROTO_AUDIT_LUA_DIR");

        assert_eq!(args.len(), 2);
        assert!(args[0].starts_with("lua_script:"));
        assert!(args[0].ends_with("a_first.lua"));
        assert!(args[1].ends_with("b_second.lua"));
        // Unset or missing directory yields no arguments
        assert!(lua_script_args().is_empty());
        std::env::set_var("PROTO_AUDIT_LUA_DIR", dir.join("missing"));
        assert!(lua_script_args().is_empty());
        std::env::remove_var("PROTO_AUDIT_LUA_DIR");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
