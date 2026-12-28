//! Embedded minimal protocol definitions for PCAP stack construction.

use crate::ir::{
    ElementSize, Endian, FieldDef, FieldType, ProtocolDef, RepeatGroup, RepeatTerm,
};

/// Embedded minimal protocol definitions for stack construction.
pub fn embedded_proto(name: &str) -> Option<ProtocolDef> {
    match name {
        "Ethernet" => Some(
            ProtocolDef::new("Ethernet", 112)
                .with_fields(vec![
                    FieldDef::new("dst_mac", 0, 48, FieldType::MacAddr).with_endian(Endian::Big),
                    FieldDef::new("src_mac", 48, 48, FieldType::MacAddr).with_endian(Endian::Big),
                    FieldDef::new("ether_type", 96, 16, FieldType::Enum).with_endian(Endian::Big),
                ])
                .with_dispatch_field("ether_type"),
        ),
        "IPv4" => Some(
            ProtocolDef::new("IPv4", 160)
                .with_variable_length()
                .with_fields(vec![
                    FieldDef::new("version", 0, 4, FieldType::Uint).with_default_value("4"),
                    FieldDef::new("ihl", 4, 4, FieldType::Uint)
                        .with_length(Some(4))
                        .with_default_value("5"),
                    FieldDef::new("tos", 8, 8, FieldType::Uint),
                    FieldDef::new("total_length", 16, 16, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("identification", 32, 16, FieldType::Uint)
                        .with_endian(Endian::Big),
                    FieldDef::new("flags", 48, 3, FieldType::Flags),
                    FieldDef::new("fragment_offset", 51, 13, FieldType::Uint)
                        .with_endian(Endian::Big),
                    FieldDef::new("ttl", 64, 8, FieldType::Uint).with_default_value("64"),
                    FieldDef::new("protocol", 72, 8, FieldType::Enum).with_dispatch(),
                    FieldDef::new("checksum", 80, 16, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("src_addr", 96, 32, FieldType::Ipv4Addr).with_endian(Endian::Big),
                    FieldDef::new("dst_addr", 128, 32, FieldType::Ipv4Addr)
                        .with_endian(Endian::Big),
                ])
                .with_dispatch_field("protocol"),
        ),
        "IPv6" => Some(
            ProtocolDef::new("IPv6", 320)
                .with_fields(vec![
                    FieldDef::new("version", 0, 4, FieldType::Uint).with_default_value("6"),
                    FieldDef::new("traffic_class", 4, 8, FieldType::Uint),
                    FieldDef::new("flow_label", 12, 20, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("payload_length", 32, 16, FieldType::Uint)
                        .with_endian(Endian::Big),
                    FieldDef::new("next_header", 48, 8, FieldType::Enum).with_dispatch(),
                    FieldDef::new("hop_limit", 56, 8, FieldType::Uint).with_default_value("64"),
                    FieldDef::new("src_addr", 64, 128, FieldType::Ipv6Addr)
                        .with_endian(Endian::Big),
                    FieldDef::new("dst_addr", 192, 128, FieldType::Ipv6Addr)
                        .with_endian(Endian::Big),
                ])
                .with_dispatch_field("next_header"),
        ),
        "UDP" => Some(
            ProtocolDef::new("UDP", 64)
                .with_fields(vec![
                    FieldDef::new("src_port", 0, 16, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("dst_port", 16, 16, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("length", 32, 16, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("checksum", 48, 16, FieldType::Uint).with_endian(Endian::Big),
                ])
                .with_dispatch_field("dst_port"),
        ),
        "TCP" => Some(
            ProtocolDef::new("TCP", 160)
                .with_variable_length()
                .with_fields(vec![
                    FieldDef::new("src_port", 0, 16, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("dst_port", 16, 16, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("seq", 32, 32, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("ack", 64, 32, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("data_offset", 96, 4, FieldType::Uint)
                        .with_length(Some(4))
                        .with_default_value("5"),
                    FieldDef::new("reserved", 100, 3, FieldType::Pad),
                    FieldDef::new("flags", 103, 9, FieldType::Flags),
                    FieldDef::new("window", 112, 16, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("checksum", 128, 16, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("urgent_ptr", 144, 16, FieldType::Uint).with_endian(Endian::Big),
                ])
                .with_dispatch_field("dst_port"),
        ),
        "GRE" => Some(
            ProtocolDef::new("GRE", 32)
                .with_variable_length()
                .with_fields(vec![
                    FieldDef::new("flags_version", 0, 16, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("protocol_type", 16, 16, FieldType::Enum)
                        .with_endian(Endian::Big),
                ])
                .with_dispatch_field("protocol_type"),
        ),
        // ── IGMP (dispatch on type for IGMPv3 subtypes) ──
        "IGMP" => Some(
            ProtocolDef::new("IGMP", 64)
                .with_fields(vec![
                    FieldDef::new("type", 0, 8, FieldType::Enum).with_dispatch(),
                    FieldDef::new("max_resp", 8, 8, FieldType::Uint),
                    FieldDef::new("checksum", 16, 16, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("group_addr", 32, 32, FieldType::Ipv4Addr)
                        .with_endian(Endian::Big),
                ])
                .with_dispatch_field("type"),
        ),
        // ── ICMPv6 (dispatch on type for ND, MLD subtypes) ──
        "ICMPv6" => Some(
            ProtocolDef::new("ICMPv6", 32)
                .with_fields(vec![
                    FieldDef::new("type", 0, 8, FieldType::Enum).with_dispatch(),
                    FieldDef::new("code", 8, 8, FieldType::Uint),
                    FieldDef::new("checksum", 16, 16, FieldType::Uint).with_endian(Endian::Big),
                ])
                .with_dispatch_field("type"),
        ),
        // ── SCTP (96 bits, child of IPv4 protocol=132) ──
        "SCTP" => Some(ProtocolDef::new("SCTP", 96).with_fields(vec![
            FieldDef::new("src_port", 0, 16, FieldType::Uint).with_endian(Endian::Big),
            FieldDef::new("dst_port", 16, 16, FieldType::Uint).with_endian(Endian::Big),
            FieldDef::new("vtag", 32, 32, FieldType::Uint).with_endian(Endian::Big),
            FieldDef::new("checksum", 64, 32, FieldType::Uint).with_endian(Endian::Big),
        ])),
        // ── EAPOL (32 bits, child of Ethernet ether_type=0x888E) ──
        "EAPOL" => Some(ProtocolDef::new("EAPOL", 32).with_fields(vec![
            FieldDef::new("version", 0, 8, FieldType::Uint).with_default_value("2"),
            FieldDef::new("type", 8, 8, FieldType::Uint),
            FieldDef::new("length", 16, 16, FieldType::Uint).with_endian(Endian::Big),
        ])),
        // ── ENIP (192 bits, child of TCP dst_port=44818) ──
        "ENIP" => Some(ProtocolDef::new("ENIP", 192).with_fields(vec![
            FieldDef::new("command", 0, 16, FieldType::Uint).with_endian(Endian::Big),
            FieldDef::new("length", 16, 16, FieldType::Uint).with_endian(Endian::Big),
            FieldDef::new("session_handle", 32, 32, FieldType::Uint).with_endian(Endian::Big),
            FieldDef::new("status", 64, 32, FieldType::Uint).with_endian(Endian::Big),
            FieldDef::new("sender_context", 96, 64, FieldType::Uint).with_endian(Endian::Big),
            FieldDef::new("options", 160, 32, FieldType::Uint).with_endian(Endian::Big),
        ])),
        // ── Bluetooth: HCI H4 (8 bits, root DLT=187) ──
        "HCI" => Some(
            ProtocolDef::new("HCI", 8)
                .with_fields(vec![
                    FieldDef::new("type", 0, 8, FieldType::Enum).with_dispatch()
                ])
                .with_dispatch_field("type"),
        ),
        // ── HCI ACL (32 bits, child of HCI type=0x02) ──
        "HCI_ACL" => Some(ProtocolDef::new("HCI_ACL", 32).with_fields(vec![
            FieldDef::new("handle_flags", 0, 16, FieldType::Uint).with_endian(Endian::Little),
            FieldDef::new("dlen", 16, 16, FieldType::Uint).with_endian(Endian::Little),
        ])),
        // ── L2CAP (32 bits, child of HCI_ACL, dispatch on cid) ──
        "L2CAP" => Some(
            ProtocolDef::new("L2CAP", 32)
                .with_fields(vec![
                    FieldDef::new("len", 0, 16, FieldType::Uint).with_endian(Endian::Little),
                    FieldDef::new("cid", 16, 16, FieldType::Enum)
                        .with_endian(Endian::Little)
                        .with_dispatch(),
                ])
                .with_dispatch_field("cid"),
        ),
        // ── L2CAP connectionless data channel (16 bits, child of L2CAP
        // CID 0x0002): the 2-byte PSM precedes the payload ──
        "L2CAP_CL" => Some(
            ProtocolDef::new("L2CAP_CL", 16)
                .with_fields(vec![
                    FieldDef::new("psm", 0, 16, FieldType::Enum)
                        .with_endian(Endian::Little)
                        .with_dispatch(),
                ])
                .with_dispatch_field("psm"),
        ),
        // ── Bluetooth H4 envelope (DLT 187): 1-byte packet type ──
        "HCI_H4" => Some(
            ProtocolDef::new("HCI_H4", 8)
                .with_fields(vec![
                    FieldDef::new("type", 0, 8, FieldType::Enum).with_dispatch()
                ])
                .with_dispatch_field("type"),
        ),
        // ── Bluetooth H4 pseudoheader (DLT 201): 4-byte direction word ──
        "HCI_PHDR" => Some(ProtocolDef::new("HCI_PHDR", 32).with_fields(vec![
            FieldDef::new("direction", 0, 32, FieldType::Uint).with_endian(Endian::Little),
        ])),
        // ── SS7 MTP3 (DLT 141, 40 bits): SIO (si/ni/spare) + ITU routing
        // label (DPC 14b, OPC 14b, SLS 4b packed LE) ──
        "MTP3" => Some(
            ProtocolDef::new("MTP3", 40)
                .with_fields(vec![
                    FieldDef::new("si", 0, 4, FieldType::Enum).with_dispatch(),
                    FieldDef::new("ni", 4, 2, FieldType::Uint),
                    FieldDef::new("sio_spare", 6, 2, FieldType::Pad),
                    FieldDef::new("dpc", 8, 14, FieldType::Uint).with_endian(Endian::Little),
                    FieldDef::new("opc", 22, 14, FieldType::Uint).with_endian(Endian::Little),
                    FieldDef::new("sls", 36, 4, FieldType::Uint).with_endian(Endian::Little),
                ])
                .with_dispatch_field("si"),
        ),
        // ── SS7 SCCP (DLT 142): the 2020-format UDT — type, class, three
        // pointers (relative to their own position), then the variable part
        // (called/calling party addresses) and the data carrying TCAP ──
        "SCCP" => Some(ProtocolDef::new("SCCP", 88).with_fields(vec![
            FieldDef::new("msg_type", 0, 8, FieldType::Enum),
            FieldDef::new("class", 8, 8, FieldType::Uint),
            FieldDef::new("ptr1", 16, 8, FieldType::Uint),
            FieldDef::new("ptr2", 24, 8, FieldType::Uint),
            FieldDef::new("ptr3", 32, 8, FieldType::Uint),
            FieldDef::new("called_len", 40, 8, FieldType::Uint),
            FieldDef::new("called_ai", 48, 8, FieldType::Uint),
            FieldDef::new("called_ssn", 56, 8, FieldType::Uint),
            FieldDef::new("calling_len", 64, 8, FieldType::Uint),
            FieldDef::new("calling_ai", 72, 8, FieldType::Uint),
            FieldDef::new("calling_ssn", 80, 8, FieldType::Uint),
        ])),
        // ── CLTP over UDP (16 bits): LI byte + TPDU code 0x4 (UD_TPDU) ──
        "CLTP" => Some(ProtocolDef::new("CLTP", 16).with_fields(vec![
            FieldDef::new("li", 0, 8, FieldType::Uint),
            FieldDef::new("tpdu", 8, 8, FieldType::Uint),
        ])),
        // ── InfiniBand: LRH (64 bits, root DLT=247, dispatch on lnh) ──
        "IB_LRH" => Some(
            ProtocolDef::new("IB_LRH", 64)
                .with_fields(vec![
                    FieldDef::new("vl", 0, 4, FieldType::Uint),
                    FieldDef::new("lver", 4, 4, FieldType::Uint),
                    FieldDef::new("sl", 8, 4, FieldType::Uint),
                    FieldDef::new("reserved", 12, 2, FieldType::Pad),
                    FieldDef::new("lnh", 14, 2, FieldType::Enum).with_dispatch(),
                    FieldDef::new("dlid", 16, 16, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("pktlen_raw", 32, 16, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("slid", 48, 16, FieldType::Uint).with_endian(Endian::Big),
                ])
                .with_dispatch_field("lnh"),
        ),
        // ── InfiniBand: GRH (320 bits, similar to IPv6) ──
        "IB_GRH" => Some(ProtocolDef::new("IB_GRH", 320).with_fields(vec![
            FieldDef::new("ip_version", 0, 4, FieldType::Uint).with_default_value("6"),
            FieldDef::new("traffic_class", 4, 8, FieldType::Uint),
            FieldDef::new("flow_label", 12, 20, FieldType::Uint).with_endian(Endian::Big),
            FieldDef::new("payload_length", 32, 16, FieldType::Uint).with_endian(Endian::Big),
            FieldDef::new("next_header", 48, 8, FieldType::Uint),
            FieldDef::new("hop_limit", 56, 8, FieldType::Uint).with_default_value("64"),
            FieldDef::new("sgid", 64, 128, FieldType::Ipv6Addr).with_endian(Endian::Big),
            FieldDef::new("dgid", 192, 128, FieldType::Ipv6Addr).with_endian(Endian::Big),
        ])),
        // ── InfiniBand: BTH (96 bits, dispatch on opcode) ──
        "IB_BTH" => Some(
            ProtocolDef::new("IB_BTH", 96)
                .with_fields(vec![
                    FieldDef::new("opcode", 0, 8, FieldType::Enum).with_dispatch(),
                    FieldDef::new("se_m_flags", 8, 8, FieldType::Uint),
                    FieldDef::new("pkey", 16, 16, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("dest_qp", 32, 32, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("ack_psn", 64, 32, FieldType::Uint).with_endian(Endian::Big),
                ])
                .with_dispatch_field("opcode"),
        ),
        // ── CAN (128 bits, root DLT=227) ──
        "CAN" => Some(ProtocolDef::new("CAN", 128).with_fields(vec![
            FieldDef::new("can_id", 0, 32, FieldType::Uint).with_endian(Endian::Little),
            FieldDef::new("len", 32, 8, FieldType::Uint),
            FieldDef::new("pad", 40, 8, FieldType::Pad),
            FieldDef::new("res", 48, 16, FieldType::Pad),
            FieldDef::new("data", 64, 64, FieldType::Bytes),
        ])),
        // ── CAN FD (576 bits, root DLT=227) ──
        "CAN_FD" => Some(ProtocolDef::new("CAN_FD", 576).with_fields(vec![
            FieldDef::new("can_id", 0, 32, FieldType::Uint).with_endian(Endian::Little),
            FieldDef::new("len", 32, 8, FieldType::Uint),
            FieldDef::new("flags", 40, 8, FieldType::Uint),
            FieldDef::new("res", 48, 16, FieldType::Pad),
            FieldDef::new("data", 64, 512, FieldType::Bytes),
        ])),
        // ── CAN XL (128 bits min, root DLT=227) ──
        "CAN_XL" => Some(ProtocolDef::new("CAN_XL", 128).with_fields(vec![
            FieldDef::new("priority", 0, 32, FieldType::Uint).with_endian(Endian::Little),
            FieldDef::new("flags", 32, 8, FieldType::Uint),
            FieldDef::new("sdu_type", 40, 8, FieldType::Uint),
            FieldDef::new("len", 48, 16, FieldType::Uint).with_endian(Endian::Little),
            FieldDef::new("af", 64, 32, FieldType::Uint).with_endian(Endian::Little),
            FieldDef::new("reserved", 96, 32, FieldType::Pad),
        ])),
        // ── IEEE 802.11 (192 bits, root DLT=105) ──
        "IEEE802.11" => Some(ProtocolDef::new("IEEE802.11", 192).with_fields(vec![
            FieldDef::new("frame_control", 0, 16, FieldType::Uint).with_endian(Endian::Little),
            FieldDef::new("duration", 16, 16, FieldType::Uint).with_endian(Endian::Little),
            FieldDef::new("addr1", 32, 48, FieldType::MacAddr).with_endian(Endian::Big),
            FieldDef::new("addr2", 80, 48, FieldType::MacAddr).with_endian(Endian::Big),
            FieldDef::new("addr3", 128, 48, FieldType::MacAddr).with_endian(Endian::Big),
            FieldDef::new("seq_ctrl", 176, 16, FieldType::Uint).with_endian(Endian::Little),
        ])),
        // DLT 105 target-preferred root (see LINK_ROOTS): the data-frame
        // MAC header — same 24-byte 3-address shape as the generic root,
        // with the frame_control dispatch the route table keys on. The
        // gold-scan roots the walk at the claim def via def_for; this
        // embedded def serves the generator's stack building.
        "IEEE802_11_Data" => Some(ProtocolDef::new("IEEE802_11_Data", 192).with_fields(vec![
            FieldDef::new("frame_control", 0, 16, FieldType::Uint).with_endian(Endian::Little),
            FieldDef::new("duration", 16, 16, FieldType::Uint).with_endian(Endian::Little),
            FieldDef::new("addr1", 32, 48, FieldType::MacAddr).with_endian(Endian::Big),
            FieldDef::new("addr2", 80, 48, FieldType::MacAddr).with_endian(Endian::Big),
            FieldDef::new("addr3", 128, 48, FieldType::MacAddr).with_endian(Endian::Big),
            FieldDef::new("seq_ctrl", 176, 16, FieldType::Uint).with_endian(Endian::Little),
        ])),
        // ── IEEE 802.15.4 (24 bits min, root DLT=195) ──
        "IEEE802154" => Some(ProtocolDef::new("IEEE802154", 24).with_fields(vec![
            FieldDef::new("frame_control", 0, 16, FieldType::Uint).with_endian(Endian::Little),
            FieldDef::new("seq_num", 16, 8, FieldType::Uint),
        ])),
        // ── Linux SLL (128 bits, root DLT=113) ──
        "SLL" => Some(ProtocolDef::new("SLL", 128).with_fields(vec![
            FieldDef::new("pkttype", 0, 16, FieldType::Uint).with_endian(Endian::Big),
            FieldDef::new("hatype", 16, 16, FieldType::Uint).with_endian(Endian::Big),
            FieldDef::new("halen", 32, 16, FieldType::Uint).with_endian(Endian::Big),
            FieldDef::new("addr", 48, 64, FieldType::Bytes),
            FieldDef::new("protocol", 112, 16, FieldType::Uint).with_endian(Endian::Big),
        ])),
        // ── Linux SLL2 (160 bits, root DLT=276) ──
        "SLL2" => Some(ProtocolDef::new("SLL2", 160).with_fields(vec![
            FieldDef::new("protocol", 0, 16, FieldType::Uint).with_endian(Endian::Big),
            FieldDef::new("reserved", 16, 16, FieldType::Pad),
            FieldDef::new("ifindex", 32, 32, FieldType::Uint).with_endian(Endian::Big),
            FieldDef::new("hatype", 64, 16, FieldType::Uint).with_endian(Endian::Big),
            FieldDef::new("pkttype", 80, 8, FieldType::Uint),
            FieldDef::new("halen", 88, 8, FieldType::Uint),
            FieldDef::new("addr", 96, 64, FieldType::Bytes),
        ])),
        // ── Netlink (160 bits = 20 bytes, root DLT=253) ──
        // DLT_NETLINK requires a 4-byte pseudo-header: family(u16 LE) + pad(u16)
        // followed by the 16-byte nlmsghdr.
        // NOTE: pack_field always uses BE byte order, so LE values must be
        // pre-swapped: nlmsg_len=16 LE → bytes 10 00 00 00 → BE 0x10000000.
        "Netlink" => Some(ProtocolDef::new("Netlink", 160).with_fields(vec![
                    // Pseudo-header: Netlink family (0 = NETLINK_ROUTE)
                    FieldDef::new("nl_family", 0, 16, FieldType::Uint)
                        .with_endian(Endian::Little),
                    FieldDef::new("nl_pad", 16, 16, FieldType::Pad),
                    // nlmsghdr starts at byte 4
                    // nlmsg_len=16 in LE = 0x10000000 in BE
                    FieldDef::new("nlmsg_len", 32, 32, FieldType::Uint)
                        .with_endian(Endian::Little)
                        .with_default_value("268435456"),
                    // type=3 (NLMSG_DONE) in LE = 0x0300 in BE
                    FieldDef::new("type", 64, 16, FieldType::Uint)
                        .with_endian(Endian::Little)
                        .with_default_value("768"), // 3 LE = 0x0300 BE
                    FieldDef::new("flags", 80, 16, FieldType::Uint).with_endian(Endian::Little),
                    FieldDef::new("seq", 96, 32, FieldType::Uint).with_endian(Endian::Little),
                    FieldDef::new("pid", 128, 32, FieldType::Uint).with_endian(Endian::Little),
                ])),
        // ── GenNetlink (32 bits, child of Netlink) ──
        "GenNetlink" => Some(ProtocolDef::new("GenNetlink", 32).with_fields(vec![
            FieldDef::new("cmd", 0, 8, FieldType::Uint),
            FieldDef::new("version", 8, 8, FieldType::Uint).with_default_value("1"),
            FieldDef::new("reserved", 16, 16, FieldType::Pad),
        ])),
        // ── PPP (32 bits, root DLT=9) ──
        "PPP" => Some(ProtocolDef::new("PPP", 32).with_fields(vec![
            FieldDef::new("address", 0, 8, FieldType::Uint).with_default_value("255"),
            FieldDef::new("control", 8, 8, FieldType::Uint).with_default_value("3"),
            FieldDef::new("protocol", 16, 16, FieldType::Uint).with_endian(Endian::Big),
        ])),
        // ── ATM AAL5 (64 bits min, root DLT=11) ──
        "ATM" => Some(ProtocolDef::new("ATM", 64).with_fields(vec![
            FieldDef::new("llc_dsap", 0, 8, FieldType::Uint).with_default_value("170"),
            FieldDef::new("llc_ssap", 8, 8, FieldType::Uint).with_default_value("170"),
            FieldDef::new("llc_control", 16, 8, FieldType::Uint).with_default_value("3"),
            FieldDef::new("snap_oui", 24, 24, FieldType::Uint),
            FieldDef::new("snap_type", 48, 16, FieldType::Uint).with_endian(Endian::Big),
        ])),
        // ── Radiotap (8-byte header, root DLT=127; the 802.11 frame follows,
        // `len` covers only this header, `present` is a flags bitmask) ──
        "Radiotap" => Some(ProtocolDef::new("Radiotap", 64).with_fields(vec![
            FieldDef::new("it_version", 0, 8, FieldType::Uint).with_default_value("0"),
            FieldDef::new("it_pad", 8, 8, FieldType::Uint).with_default_value("0"),
            FieldDef::new("it_len", 16, 16, FieldType::Uint).with_endian(Endian::Little).with_default_value("8"),
            FieldDef::new("it_present", 32, 32, FieldType::Uint).with_endian(Endian::Little).with_default_value("0"),
        ])),
        // ── PPI (pcap packet pipeline information header, root DLT=192) ──
        "PPI" => Some(ProtocolDef::new("PPI", 64).with_fields(vec![
            FieldDef::new("pph_dlt", 0, 32, FieldType::Uint).with_endian(Endian::Little).with_default_value("1"),
            FieldDef::new("pph_len", 32, 16, FieldType::Uint).with_endian(Endian::Little).with_default_value("8"),
            FieldDef::new("pph_flags", 48, 8, FieldType::Uint),
            FieldDef::new("pph_version", 56, 8, FieldType::Uint),
        ])),
        // ── Fibre Channel (192 bits, root DLT=224) ──
        "FC" => Some(ProtocolDef::new("FC", 192).with_fields(vec![
            FieldDef::new("r_ctl", 0, 8, FieldType::Uint),
            FieldDef::new("d_id", 8, 24, FieldType::Uint).with_endian(Endian::Big),
            FieldDef::new("cs_ctl", 32, 8, FieldType::Uint),
            FieldDef::new("s_id", 40, 24, FieldType::Uint).with_endian(Endian::Big),
            FieldDef::new("type", 64, 8, FieldType::Uint),
            FieldDef::new("f_ctl", 72, 24, FieldType::Uint).with_endian(Endian::Big),
            FieldDef::new("seq_id", 96, 8, FieldType::Uint),
            FieldDef::new("df_ctl", 104, 8, FieldType::Uint),
            FieldDef::new("seq_cnt", 112, 16, FieldType::Uint).with_endian(Endian::Big),
            FieldDef::new("ox_id", 128, 16, FieldType::Uint).with_endian(Endian::Big),
            FieldDef::new("rx_id", 144, 16, FieldType::Uint).with_endian(Endian::Big),
            FieldDef::new("parameter", 160, 32, FieldType::Uint).with_endian(Endian::Big),
        ])),
        // ── ERF (128 bits, root DLT=197) ──
        "ERF" => Some(ProtocolDef::new("ERF", 128).with_fields(vec![
            FieldDef::new("timestamp", 0, 64, FieldType::Uint).with_endian(Endian::Big),
            FieldDef::new("type", 64, 8, FieldType::Uint),
            FieldDef::new("flags", 72, 8, FieldType::Uint),
            FieldDef::new("rlen", 80, 16, FieldType::Uint).with_endian(Endian::Big),
            FieldDef::new("color", 96, 16, FieldType::Uint).with_endian(Endian::Big),
            FieldDef::new("wlen", 112, 16, FieldType::Uint).with_endian(Endian::Big),
        ])),
        // ── MPEG-TS (1504 bits = 188 bytes, root DLT=243) ──
        "MPEG_TS" => Some(ProtocolDef::new("MPEG_TS", 1504).with_fields(vec![
            FieldDef::new("sync", 0, 8, FieldType::Uint).with_default_value("71"), // 0x47
            FieldDef::new("pid_raw", 8, 16, FieldType::Uint).with_endian(Endian::Big),
            FieldDef::new("flags_cc", 24, 8, FieldType::Uint).with_default_value("16"), // no adaptation, payload only (0x10)
        ])),
        // ── Zigbee NWK (64 bits, child of IEEE802154) ──
        "Zigbee_NWK" => Some(ProtocolDef::new("Zigbee_NWK", 64).with_fields(vec![
            FieldDef::new("frame_control", 0, 16, FieldType::Uint).with_endian(Endian::Little),
            FieldDef::new("dst_addr", 16, 16, FieldType::Uint).with_endian(Endian::Little),
            FieldDef::new("src_addr", 32, 16, FieldType::Uint).with_endian(Endian::Little),
            FieldDef::new("radius", 48, 8, FieldType::Uint).with_default_value("1"),
            FieldDef::new("seq_num", 56, 8, FieldType::Uint),
        ])),
        // ── Ethernet 802.3 (112 bits, same as Ethernet but with length field) ──
        "Ethernet_802_3" => Some(ProtocolDef::new("Ethernet_802_3", 112).with_fields(vec![
            FieldDef::new("dst_mac", 0, 48, FieldType::MacAddr).with_endian(Endian::Big),
            FieldDef::new("src_mac", 48, 48, FieldType::MacAddr).with_endian(Endian::Big),
            FieldDef::new("length", 96, 16, FieldType::Uint).with_endian(Endian::Big),
        ])),
        // ── LLC (24 bits, child of Ethernet_802_3, dispatch on dsap) ──
        "LLC" => Some(
            ProtocolDef::new("LLC", 24)
                .with_fields(vec![
                    FieldDef::new("dsap", 0, 8, FieldType::Enum).with_dispatch(),
                    FieldDef::new("ssap", 8, 8, FieldType::Uint),
                    FieldDef::new("control", 16, 8, FieldType::Uint).with_default_value("3"),
                ])
                .with_dispatch_field("dsap"),
        ),
        // ── SNAP (40 bits, child of LLC dsap=0xAA, dispatch on protocol_id) ──
        "SNAP" => Some(
            ProtocolDef::new("SNAP", 40)
                .with_fields(vec![
                    FieldDef::new("oui", 0, 24, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("protocol_id", 24, 16, FieldType::Enum)
                        .with_endian(Endian::Big)
                        .with_dispatch(),
                ])
                .with_dispatch_field("protocol_id"),
        ),
        // ── LLDP (mandatory TLV: chassis ID type=1, length=7, subtype=4, 4-byte value) ──
        "LLDP" => Some(ProtocolDef::new("LLDP", 72).with_fields(vec![
                    // TLV type=1 (Chassis ID), length=5
                    FieldDef::new("tlv_type_len", 0, 16, FieldType::Uint)
                        .with_endian(Endian::Big)
                        .with_default_value("514"), // (1 << 9) | 5 = 0x0205
                    FieldDef::new("chassis_subtype", 16, 8, FieldType::Uint)
                        .with_default_value("4"), // MAC address subtype
                    FieldDef::new("chassis_id", 24, 32, FieldType::Uint)
                        .with_endian(Endian::Big)
                        .with_default_value("33554433"), // 02:00:00:01
                    // End of LLDPDU TLV (type=0, length=0)
                    FieldDef::new("end_tlv", 56, 16, FieldType::Uint),
                ])),
        // ── CFM (Connectivity Fault Management, 802.1ag) ──
        "CFM" => Some(ProtocolDef::new("CFM", 32).with_fields(vec![
            // MD level (3 bits) + version (5 bits)
            FieldDef::new("md_level_version", 0, 8, FieldType::Uint).with_default_value("0"), // MD level 0, version 0
            FieldDef::new("opcode", 8, 8, FieldType::Uint).with_default_value("1"),           // CCM
            FieldDef::new("flags", 16, 8, FieldType::Uint).with_default_value("4"), // interval=4 (1s)
            FieldDef::new("first_tlv_offset", 24, 8, FieldType::Uint).with_default_value("70"), // standard CCM first TLV offset
        ])),
        // ── BATMAN (B.A.T.M.A.N. Advanced OGM v2, 192 bits = 24 bytes) ──
        "BATMAN" => Some(ProtocolDef::new("BATMAN", 192).with_fields(vec![
            FieldDef::new("packet_type", 0, 8, FieldType::Uint).with_default_value("1"), // BATADV_OGM2
            FieldDef::new("version", 8, 8, FieldType::Uint).with_default_value("15"),
            FieldDef::new("ttl", 16, 8, FieldType::Uint).with_default_value("50"),
            FieldDef::new("flags", 24, 8, FieldType::Uint),
            FieldDef::new("seqno", 32, 32, FieldType::Uint).with_endian(Endian::Big),
            FieldDef::new("orig", 64, 48, FieldType::MacAddr).with_endian(Endian::Big),
            FieldDef::new("tvlv_len", 112, 16, FieldType::Uint).with_endian(Endian::Big),
            FieldDef::new("throughput", 128, 32, FieldType::Uint).with_endian(Endian::Big),
            FieldDef::new("reserved", 160, 32, FieldType::Pad),
        ])),
        // ── TRILL ──
        "TRILL" => Some(ProtocolDef::new("TRILL", 48).with_fields(vec![
                    // V(2)=0, R(2)=0, M(1)=0, Op-Length(5)=0, Hop Count(6)
                    FieldDef::new("flags_hopcount", 0, 16, FieldType::Uint)
                        .with_endian(Endian::Big)
                        .with_default_value("63"), // hop count=63
                    FieldDef::new("egress_nick", 16, 16, FieldType::Uint)
                        .with_endian(Endian::Big)
                        .with_default_value("1"),
                    FieldDef::new("ingress_nick", 32, 16, FieldType::Uint)
                        .with_endian(Endian::Big)
                        .with_default_value("2"),
                ])),
        // ── WOL (Wake-on-LAN: 6x FF sync + 16x target MAC = 102 bytes = 816 bits) ──
        // tshark "wol" dissector needs: 6 bytes 0xFF + 16 copies of same MAC.
        // With MAC=00:00:00:00:00:00, the 96 zero bytes satisfy the repeat check.
        "WOL" => Some(ProtocolDef::new("WOL", 816).with_fields(vec![
                    FieldDef::new("sync", 0, 48, FieldType::Uint)
                        .with_endian(Endian::Big)
                        .with_default_value("281474976710655"), // 0xFFFFFFFFFFFF
                ])),
        // ── VLAN (802.1Q, 32 bits: TCI + inner ethertype) ──
        "VLAN" => Some(
            ProtocolDef::new("VLAN", 32)
                .with_fields(vec![
                    FieldDef::new("priority", 0, 3, FieldType::Uint),
                    FieldDef::new("dei", 3, 1, FieldType::Uint),
                    FieldDef::new("vid", 4, 12, FieldType::Uint),
                    FieldDef::new("ether_type", 16, 16, FieldType::Enum)
                        .with_endian(Endian::Big)
                        .with_dispatch(),
                ])
                .with_dispatch_field("ether_type"),
        ),
        // ── QinQ (802.1ad, same layout as VLAN) ──
        "QinQ" => Some(
            ProtocolDef::new("QinQ", 32)
                .with_fields(vec![
                    FieldDef::new("priority", 0, 3, FieldType::Uint),
                    FieldDef::new("dei", 3, 1, FieldType::Uint),
                    FieldDef::new("vid", 4, 12, FieldType::Uint),
                    FieldDef::new("ether_type", 16, 16, FieldType::Enum)
                        .with_endian(Endian::Big)
                        .with_dispatch(),
                ])
                .with_dispatch_field("ether_type"),
        ),
        // ── PBB (Provider Backbone Bridging I-TAG, 32 bits) ──
        "PBB" => Some(ProtocolDef::new("PBB", 32).with_fields(vec![
                    FieldDef::new("flags", 0, 8, FieldType::Uint),
                    FieldDef::new("isid", 8, 24, FieldType::Uint)
                        .with_endian(Endian::Big)
                        .with_default_value("1"),
                ]),
        ),
        // ── MVRP (Multiple VLAN Registration Protocol, IEEE 802.1ak) ── 0x88F5
        // MRPDU: ProtocolVersion(1) + Message* + EndMark(0x0000). A Message is
        // AttributeType(1)+AttributeLength(1) + a VectorAttribute list ending in
        // an EndMark. The representative instance carries one MVRP message (VID
        // attribute) with a single VectorAttribute.
        "MVRP" => Some(
            ProtocolDef::new("MVRP", 8)
                .with_fields(vec![FieldDef::new("protocol_version", 0, 8, FieldType::Uint)])
                .with_repeat(RepeatGroup {
                    name: "message".into(),
                    start_bits: 8,
                    element: vec![
                        FieldDef::new("attribute_type", 0, 8, FieldType::Uint)
                            .with_default_value("1"), // VID
                        FieldDef::new("attribute_length", 8, 8, FieldType::Uint)
                            .with_default_value("2"), // VID = 2 bytes
                        // VectorHeader: 3b LeaveAllEvent | 13b NumberOfValues
                        FieldDef::new("vector_header", 16, 16, FieldType::Uint)
                            .with_endian(Endian::Big)
                            .with_default_value("1"), // NumberOfValues = 1
                        FieldDef::new("first_value", 32, 16, FieldType::Uint)
                            .with_endian(Endian::Big)
                            .with_default_value("100"), // starting VID
                        FieldDef::new("vector", 48, 8, FieldType::Uint), // packed events
                        // EndMark terminating the VectorAttribute list.
                        FieldDef::new("attr_end_mark", 56, 16, FieldType::Uint)
                            .with_endian(Endian::Big),
                    ],
                    element_size: ElementSize::Fixed(72),
                    terminator: RepeatTerm::EndMark {
                        size_bits: 16,
                        value: 0,
                    },
                    sample_count: 1,
                }),
        ),
        // ── MRP (Media Redundancy Protocol, IEC 62439-2) ── EtherType 0x88E3
        // tshark `pn_mrp`: MRP_Version (2B) followed by a chain of TLVs, each
        // MRP_TLVHeader{ Type(1), Length(1) } + value, ended by MRP_End
        // (Type=0, Length=0 == 0x0000). The representative instance carries one
        // MRP_Test TLV whose value fields (prio, SA, port role, ring state,
        // transition, timestamp) match pn_mrp's leaf fields.
        "MRP" => Some(
            ProtocolDef::new("MRP", 16)
                .with_fields(vec![FieldDef::new("version", 0, 16, FieldType::Uint)
                    .with_endian(Endian::Big)
                    .with_default_value("1")])
                .with_repeat(RepeatGroup {
                    name: "tlv".into(),
                    start_bits: 16,
                    element: vec![
                        FieldDef::new("type", 0, 8, FieldType::Uint)
                            .with_default_value("2"), // MRP_Test
                        FieldDef::new("length", 8, 8, FieldType::Uint)
                            .with_default_value("18"),
                        FieldDef::new("prio", 16, 16, FieldType::Uint)
                            .with_endian(Endian::Big),
                        FieldDef::new("sa", 32, 48, FieldType::MacAddr)
                            .with_endian(Endian::Big),
                        FieldDef::new("port_role", 80, 16, FieldType::Uint)
                            .with_endian(Endian::Big),
                        FieldDef::new("ring_state", 96, 16, FieldType::Uint)
                            .with_endian(Endian::Big),
                        FieldDef::new("transition", 112, 16, FieldType::Uint)
                            .with_endian(Endian::Big),
                        FieldDef::new("timestamp", 128, 32, FieldType::Uint)
                            .with_endian(Endian::Big),
                    ],
                    element_size: ElementSize::LengthField {
                        name: "length".into(),
                        multiplier: 1,
                    },
                    terminator: RepeatTerm::EndMark {
                        size_bits: 16,
                        value: 0,
                    },
                    sample_count: 1,
                }),
        ),
        // ── DHCP (BOOTP) ── RFC 2131, UDP 67/68
        // Fixed BOOTP header + magic cookie, then a DHCP options TLV list.
        // Field offsets/sizes mirror tshark's dhcp.* leaf fields; the options
        // are a repeat group ended by the End option (type 255).
        "DHCP" => Some(
            ProtocolDef::new("DHCP", 1920) // 240-byte fixed header (through cookie)
                .with_fields(vec![
                    FieldDef::new("type", 0, 8, FieldType::Uint).with_default_value("1"),
                    FieldDef::new("hw_type", 8, 8, FieldType::Uint).with_default_value("1"),
                    FieldDef::new("hw_len", 16, 8, FieldType::Uint).with_default_value("6"),
                    FieldDef::new("hops", 24, 8, FieldType::Uint),
                    FieldDef::new("id", 32, 32, FieldType::Uint)
                        .with_endian(Endian::Big)
                        .with_default_value("305419896"), // 0x12345678
                    FieldDef::new("secs", 64, 16, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("flags", 80, 16, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("ip_client", 96, 32, FieldType::Ipv4Addr)
                        .with_endian(Endian::Big),
                    FieldDef::new("ip_your", 128, 32, FieldType::Ipv4Addr)
                        .with_endian(Endian::Big),
                    FieldDef::new("ip_server", 160, 32, FieldType::Ipv4Addr)
                        .with_endian(Endian::Big),
                    FieldDef::new("ip_relay", 192, 32, FieldType::Ipv4Addr)
                        .with_endian(Endian::Big),
                    FieldDef::new("mac_addr", 224, 48, FieldType::MacAddr)
                        .with_endian(Endian::Big),
                    FieldDef::new("addr_padding", 272, 80, FieldType::Pad),
                    FieldDef::new("sname", 352, 512, FieldType::Bytes), // server host name
                    FieldDef::new("file", 864, 1024, FieldType::Bytes), // boot file name
                    FieldDef::new("cookie", 1888, 32, FieldType::Uint)
                        .with_endian(Endian::Big)
                        .with_default_value("1669485411"), // 0x63825363
                ])
                .with_repeat(RepeatGroup {
                    name: "option".into(),
                    start_bits: 1920,
                    element: vec![
                        FieldDef::new("option_type", 0, 8, FieldType::Uint)
                            .with_default_value("53"), // DHCP Message Type
                        FieldDef::new("option_length", 8, 8, FieldType::Uint)
                            .with_default_value("1"),
                        FieldDef::new("option_value", 16, 8, FieldType::Bytes)
                            .with_default_value("1"),
                    ],
                    element_size: ElementSize::LengthField {
                        name: "option_length".into(),
                        multiplier: 1,
                    },
                    terminator: RepeatTerm::EndMark { size_bits: 8, value: 255 },
                    sample_count: 2,
                }),
        ),
        // ── WireGuard Handshake Initiation (msg type 1, 148 bytes) ──
        // tshark dissects the wg.* leaves of the fixture as: message_type(1B),
        // reserved(3B), sender(4B), ephemeral(32B), encrypted_static(48B),
        // encrypted_timestamp(28B), mac1(16B), mac2(16B).
        "WireGuard" => Some(
            ProtocolDef::new("WireGuard", 1184)
                .with_fields(vec![
                    FieldDef::new("message_type", 0, 8, FieldType::Uint)
                        .with_default_value("1"), // Handshake Initiation
                    FieldDef::new("reserved", 8, 24, FieldType::Pad),
                    FieldDef::new("sender", 32, 32, FieldType::Uint)
                        .with_endian(Endian::Little),
                    FieldDef::new("ephemeral", 64, 256, FieldType::Bytes),
                    FieldDef::new("encrypted_static", 320, 384, FieldType::Bytes),
                    FieldDef::new("encrypted_timestamp", 704, 224, FieldType::Bytes),
                    FieldDef::new("mac1", 928, 128, FieldType::Bytes),
                    FieldDef::new("mac2", 1056, 128, FieldType::Bytes),
                ]),
        ),
        // ── NTP (RFC 5905 fixed 48-byte header) ──
        // tshark folds the first byte into ntp.flags(8b); we keep the LI/VN/mode
        // sub-fields (covered by that byte) and match the four 64-bit timestamps
        // at 128/192/256/320 — the previous extractor IR had a phantom 32-bit
        // ref_id at 128 that shifted every timestamp +32 bits.
        "NTP" => Some(
            ProtocolDef::new("NTP", 384)
                .with_fields(vec![
                    FieldDef::new("leap", 0, 2, FieldType::Uint),
                    FieldDef::new("version", 2, 3, FieldType::Uint).with_default_value("4"),
                    FieldDef::new("mode", 5, 3, FieldType::Uint).with_default_value("3"),
                    FieldDef::new("stratum", 8, 8, FieldType::Uint),
                    FieldDef::new("poll", 16, 8, FieldType::Uint),
                    FieldDef::new("precision", 24, 8, FieldType::Uint),
                    FieldDef::new("root_delay", 32, 32, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("root_dispersion", 64, 32, FieldType::Uint)
                        .with_endian(Endian::Big),
                    FieldDef::new("ref_id", 96, 32, FieldType::Uint).with_endian(Endian::Big),
                    // Each NTP timestamp is seconds(32) + fraction(32); tshark folds
                    // them into a single 64-bit field, which these halves nest under.
                    FieldDef::new("ref_ts_sec", 128, 32, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("ref_ts_frac", 160, 32, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("orig_ts_sec", 192, 32, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("orig_ts_frac", 224, 32, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("recv_ts_sec", 256, 32, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("recv_ts_frac", 288, 32, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("xmit_ts_sec", 320, 32, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("xmit_ts_frac", 352, 32, FieldType::Uint).with_endian(Endian::Big),
                ]),
        ),
        // ── NSH (Network Service Header, RFC 8300, MD-Type 1 = 24 bytes) ──
        // tshark folds ver/oam/ttl/length into nsh.version(16b); SPI is 24 bits +
        // SI 8 bits (the extractor IR wrongly had spi=32b overlapping si), and the
        // MD-Type 1 mandatory context is four 32-bit words.
        "NSH" => Some(
            ProtocolDef::new("NSH", 192)
                .with_fields(vec![
                    FieldDef::new("version", 0, 2, FieldType::Uint),
                    FieldDef::new("oam", 2, 1, FieldType::Uint),
                    FieldDef::new("unused", 3, 1, FieldType::Uint),
                    FieldDef::new("ttl", 4, 6, FieldType::Uint).with_default_value("63"),
                    FieldDef::new("length", 10, 6, FieldType::Uint).with_default_value("6"),
                    FieldDef::new("md_type", 16, 8, FieldType::Uint).with_default_value("1"),
                    FieldDef::new("next_proto", 24, 8, FieldType::Uint).with_default_value("3"),
                    FieldDef::new("spi", 32, 24, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("si", 56, 8, FieldType::Uint),
                    FieldDef::new("context_1", 64, 32, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("context_2", 96, 32, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("context_3", 128, 32, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("context_4", 160, 32, FieldType::Uint).with_endian(Endian::Big),
                ]),
        ),
        // ── IPv6 Destination Options (RFC 8200, minimal 8-byte header) ──
        // next_header(8) + hdr_ext_len(8) + one option TLV (type(8)+length(8)+data).
        "IPv6_DestOpts" => Some(
            ProtocolDef::new("IPv6_DestOpts", 64)
                .with_variable_length()
                .with_fields(vec![
                    FieldDef::new("nh", 0, 8, FieldType::Uint).with_default_value("59"),
                    FieldDef::new("len", 8, 8, FieldType::Uint),
                    FieldDef::new("opt_type", 16, 8, FieldType::Uint).with_default_value("1"),
                    FieldDef::new("opt_length", 24, 8, FieldType::Uint).with_default_value("4"),
                    FieldDef::new("opt_data", 32, 32, FieldType::Bytes),
                ]),
        ),
        // ── GLBP (Gateway Load Balancing Protocol, Cisco) ──
        // The owner-id is a 6-byte MAC; the extractor IR had it as 8 bytes.
        "GLBP" => Some(
            ProtocolDef::new("GLBP", 96)
                .with_variable_length()
                .with_fields(vec![
                    FieldDef::new("version", 0, 8, FieldType::Uint).with_default_value("1"),
                    FieldDef::new("unknown1", 8, 8, FieldType::Uint),
                    FieldDef::new("group", 16, 16, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("unknown2", 32, 16, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("ownerid", 48, 48, FieldType::MacAddr).with_endian(Endian::Big),
                ]),
        ),
        // ── RADIUS (RFC 2865): 20-byte header + attribute (AVP) TLV list ──
        "RADIUS" => Some(
            ProtocolDef::new("RADIUS", 160)
                .with_fields(vec![
                    FieldDef::new("code", 0, 8, FieldType::Uint).with_default_value("1"),
                    FieldDef::new("id", 8, 8, FieldType::Uint),
                    FieldDef::new("len", 16, 16, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("authenticator", 32, 128, FieldType::Bytes),
                ])
                .with_repeat(RepeatGroup {
                    name: "avp".into(),
                    start_bits: 160,
                    element: vec![
                        FieldDef::new("avp_type", 0, 8, FieldType::Uint).with_default_value("1"),
                        FieldDef::new("avp_length", 8, 8, FieldType::Uint)
                            .with_default_value("6"),
                        FieldDef::new("avp_value", 16, 32, FieldType::Bytes),
                    ],
                    element_size: ElementSize::LengthField {
                        name: "avp_length".into(),
                        multiplier: 1,
                    },
                    terminator: RepeatTerm::ToEnd,
                    sample_count: 2,
                }),
        ),
        // ── TFTP (RFC 1350) read/write request: opcode + filename + mode strings ──
        // Field spans mirror tshark's dissection of the request fixture.
        "TFTP" => Some(
            ProtocolDef::new("TFTP", 136)
                .with_variable_length()
                .with_fields(vec![
                    FieldDef::new("opcode", 0, 16, FieldType::Uint)
                        .with_endian(Endian::Big)
                        .with_default_value("1"), // Read Request
                    FieldDef::new("source_file", 16, 72, FieldType::Bytes),
                    FieldDef::new("mode", 88, 48, FieldType::Bytes),
                ]),
        ),
        // ── Diameter (RFC 6733): 20-byte header + AVP TLV list ──
        // The extractor IR had a 32-bit length (should be 24) which shifted
        // every subsequent field; model the real header + two AVPs.
        "Diameter" => Some(
            ProtocolDef::new("Diameter", 160)
                .with_fields(vec![
                    FieldDef::new("version", 0, 8, FieldType::Uint).with_default_value("1"),
                    FieldDef::new("length", 8, 24, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("flags", 32, 8, FieldType::Uint),
                    FieldDef::new("cmd_code", 40, 24, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("app_id", 64, 32, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("hop_by_hop", 96, 32, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("end_to_end", 128, 32, FieldType::Uint).with_endian(Endian::Big),
                ])
                .with_repeat(RepeatGroup {
                    name: "avp".into(),
                    start_bits: 160,
                    element: vec![
                        FieldDef::new("avp_code", 0, 32, FieldType::Uint).with_endian(Endian::Big),
                        FieldDef::new("avp_flags", 32, 8, FieldType::Uint),
                        FieldDef::new("avp_length", 40, 24, FieldType::Uint)
                            .with_endian(Endian::Big),
                        FieldDef::new("avp_data", 64, 96, FieldType::Bytes),
                    ],
                    element_size: ElementSize::Fixed(160),
                    terminator: RepeatTerm::ToEnd,
                    sample_count: 2,
                }),
        ),
        // ── iSCSI Basic Header Segment (48 bytes, Login Request layout) ──
        // The extractor IR was misaligned from DataSegmentLength onward
        // (32-bit DSL instead of 24, 64-bit ISID instead of 48).
        "iSCSI" => Some(
            ProtocolDef::new("iSCSI", 384)
                .with_fields(vec![
                    FieldDef::new("opcode", 0, 8, FieldType::Uint),
                    FieldDef::new("flags", 8, 8, FieldType::Uint),
                    FieldDef::new("version_max", 16, 8, FieldType::Uint),
                    FieldDef::new("version_min", 24, 8, FieldType::Uint),
                    FieldDef::new("total_ahs_length", 32, 8, FieldType::Uint),
                    FieldDef::new("data_segment_length", 40, 24, FieldType::Uint)
                        .with_endian(Endian::Big),
                    FieldDef::new("isid", 64, 48, FieldType::Bytes),
                    FieldDef::new("tsih", 112, 16, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("initiator_task_tag", 128, 32, FieldType::Uint)
                        .with_endian(Endian::Big),
                    FieldDef::new("cid", 160, 16, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("reserved1", 176, 16, FieldType::Pad),
                    FieldDef::new("cmd_sn", 192, 32, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("exp_stat_sn", 224, 32, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("reserved2", 256, 128, FieldType::Pad),
                ]),
        ),
        // ── MQTT CONNECT (fixed header + variable header + client-id) ──
        // The extractor IR stopped at the fixed header; tshark dissects the
        // whole CONNECT, so model the variable header through the client id.
        "MQTT" => Some(
            ProtocolDef::new("MQTT", 200)
                .with_variable_length()
                .with_fields(vec![
                    FieldDef::new("type", 0, 4, FieldType::Uint).with_default_value("1"), // CONNECT
                    FieldDef::new("dup", 4, 1, FieldType::Uint),
                    FieldDef::new("qos", 5, 2, FieldType::Uint),
                    FieldDef::new("retain", 7, 1, FieldType::Uint),
                    FieldDef::new("len", 8, 8, FieldType::Uint),
                    FieldDef::new("proto_len", 16, 16, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("proto_name", 32, 32, FieldType::Bytes),
                    FieldDef::new("version", 64, 8, FieldType::Uint).with_default_value("4"),
                    FieldDef::new("conn_flags", 72, 8, FieldType::Uint),
                    FieldDef::new("keep_alive", 80, 16, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("client_id_len", 96, 16, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("client_id", 112, 88, FieldType::Bytes),
                ]),
        ),
        // ── MACsec (IEEE 802.1AE SecTAG + secure data + ICV) ──
        // The extractor IR modelled the SCI as one 16-bit field and omitted the
        // trailing ICV; tshark sees a 48-bit system id + 16-bit port id and a
        // 16-byte ICV. TCI/AN sub-fields nest under tshark's macsec.TCI byte.
        "MACsec" => Some(
            ProtocolDef::new("MACsec", 400)
                .with_fields(vec![
                    FieldDef::new("version", 0, 1, FieldType::Uint),
                    FieldDef::new("end_station", 1, 1, FieldType::Uint),
                    FieldDef::new("sci_present", 2, 1, FieldType::Uint).with_default_value("1"),
                    FieldDef::new("scb", 3, 1, FieldType::Uint),
                    FieldDef::new("encryption", 4, 1, FieldType::Uint),
                    FieldDef::new("changed_text", 5, 1, FieldType::Uint),
                    FieldDef::new("association_number", 6, 2, FieldType::Uint),
                    FieldDef::new("short_length", 8, 8, FieldType::Uint),
                    FieldDef::new("packet_number", 16, 32, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("sci_system_id", 48, 48, FieldType::MacAddr)
                        .with_endian(Endian::Big),
                    FieldDef::new("sci_port_id", 96, 16, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("secure_data", 112, 160, FieldType::Bytes),
                    FieldDef::new("icv", 272, 128, FieldType::Bytes),
                ]),
        ),
        // ── SNMP v1/v2c (community-based, BER/ASN.1 encoded) ──
        // tshark reports the *value* offsets (version at bit 32, community at
        // bit 56); model the enclosing BER TLV framing so those line up.
        "SNMP" => Some(
            ProtocolDef::new("SNMP", 104)
                .with_variable_length()
                .with_fields(vec![
                    FieldDef::new("seq_tag", 0, 8, FieldType::Uint).with_default_value("48"), // 0x30 SEQUENCE
                    FieldDef::new("seq_len", 8, 8, FieldType::Uint),
                    FieldDef::new("version_tag", 16, 8, FieldType::Uint).with_default_value("2"), // INTEGER
                    FieldDef::new("version_len", 24, 8, FieldType::Uint).with_default_value("1"),
                    FieldDef::new("version", 32, 8, FieldType::Uint),
                    FieldDef::new("community_tag", 40, 8, FieldType::Uint).with_default_value("4"), // OCTET STRING
                    FieldDef::new("community_len", 48, 8, FieldType::Uint).with_default_value("6"),
                    FieldDef::new("community", 56, 48, FieldType::Bytes),
                ]),
        ),
        // ── FDDI (frame control + 48-bit dst/src MAC addresses) ──
        // FC is modelled as its C/L/FF/ZZZZ bitfields (nested under tshark's
        // fddi.fc byte) so the def out-details the misaligned extractor IR.
        "FDDI" => Some(
            ProtocolDef::new("FDDI", 104)
                .with_fields(vec![
                    FieldDef::new("fc_class", 0, 1, FieldType::Uint),
                    FieldDef::new("fc_length", 1, 1, FieldType::Uint),
                    FieldDef::new("fc_format", 2, 2, FieldType::Uint),
                    FieldDef::new("fc_control", 4, 4, FieldType::Uint),
                    FieldDef::new("dst", 8, 48, FieldType::MacAddr).with_endian(Endian::Big),
                    FieldDef::new("src", 56, 48, FieldType::MacAddr).with_endian(Endian::Big),
                ]),
        ),
        // ── S7COMM (Siemens S7, over TPKT/COTP) — 10-byte header + parameters ──
        // tshark reports s7comm.header(80b) + s7comm.param; the six header
        // sub-fields nest under the header container.
        "S7COMM" => Some(
            ProtocolDef::new("S7COMM", 80)
                .with_variable_length()
                .with_fields(vec![
                    FieldDef::new("protocol_id", 0, 8, FieldType::Uint).with_default_value("50"), // 0x32
                    FieldDef::new("rosctr", 8, 8, FieldType::Uint).with_default_value("1"),
                    FieldDef::new("redundancy_id", 16, 16, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("pdu_ref", 32, 16, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("param_length", 48, 16, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("data_length", 64, 16, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("param", 80, 144, FieldType::Bytes),
                ]),
        ),
        // ── ERSPAN Type III (12-byte header, RFC/Cisco) ──
        // The extractor IR started at the timestamp (offset 0) and was missing
        // the first 4 bytes; model the full header so ver/vlan cover tshark's
        // erspan.version(16b) field.
        "ERSPAN_V3" => Some(
            ProtocolDef::new("ERSPAN_V3", 96)
                .with_fields(vec![
                    FieldDef::new("ver", 0, 4, FieldType::Uint).with_default_value("2"),
                    FieldDef::new("vlan", 4, 12, FieldType::Uint),
                    FieldDef::new("cos", 16, 3, FieldType::Uint),
                    FieldDef::new("bso", 19, 2, FieldType::Uint),
                    FieldDef::new("t", 21, 1, FieldType::Uint),
                    FieldDef::new("session_id", 22, 10, FieldType::Uint),
                    FieldDef::new("timestamp", 32, 32, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("sgt", 64, 16, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("p", 80, 1, FieldType::Uint),
                    FieldDef::new("ft", 81, 5, FieldType::Uint),
                    FieldDef::new("hwid", 86, 6, FieldType::Uint),
                    FieldDef::new("d", 92, 1, FieldType::Uint),
                    FieldDef::new("gra", 93, 2, FieldType::Uint),
                    FieldDef::new("o", 95, 1, FieldType::Uint),
                ]),
        ),
        // ── NC-SI (Network Controller Sideband Interface) ──
        "NC_SI" => Some(ProtocolDef::new("NC_SI", 128).with_fields(vec![
            FieldDef::new("mc_id", 0, 8, FieldType::Uint),
            FieldDef::new("header_revision", 8, 8, FieldType::Uint).with_default_value("1"),
            FieldDef::new("reserved", 16, 8, FieldType::Pad),
            FieldDef::new("iid", 24, 8, FieldType::Uint).with_default_value("1"),
            FieldDef::new("command", 32, 8, FieldType::Uint).with_default_value("1"), // Clear Initial State
            FieldDef::new("channel_id", 40, 8, FieldType::Uint),
            FieldDef::new("payload_length", 48, 16, FieldType::Uint).with_endian(Endian::Big),
            FieldDef::new("reserved2", 64, 32, FieldType::Pad),
            FieldDef::new("reserved3", 96, 32, FieldType::Pad),
        ])),
        // ── LLTD (Link Layer Topology Discovery, 14 bytes min) ──
        "LLTD" => Some(
            ProtocolDef::new("LLTD", 112)
                .with_variable_length()
                .with_fields(vec![
                    FieldDef::new("version", 0, 8, FieldType::Uint).with_default_value("1"),
                    FieldDef::new("type_of_service", 8, 8, FieldType::Uint),
                    FieldDef::new("reserved", 16, 8, FieldType::Pad),
                    FieldDef::new("function", 24, 8, FieldType::Uint),
                    FieldDef::new("real_dst_mac", 32, 48, FieldType::MacAddr)
                        .with_endian(Endian::Big),
                    FieldDef::new("real_src_mac", 80, 48, FieldType::MacAddr)
                        .with_endian(Endian::Big),
                ]),
        ),
        // ── EDSA (Marvell EtherType DSA tag) ──
        // Kernel net/dsa/tag_dsa.c: [DA][SA][ETH_P_EDSA/0xDADA][0x0000][DSA
        // tag(4)][inner ethertype] — the two zero bytes follow the
        // ethertype, then the same 4-byte tag regular DSA uses (EDSA_HLEN 8
        // counts the ethertype bytes as part of the header).
        "EDSA" => Some(ProtocolDef::new("EDSA", 64).with_fields(vec![
                    FieldDef::new("rsvd", 0, 16, FieldType::Pad).with_endian(Endian::Big),
                    FieldDef::new("tag_hi", 16, 16, FieldType::Uint).with_endian(Endian::Big)
                        .with_default_value("16392"), // 0x4008: cmd=FROM_CPU, dev 0, port 1
                    FieldDef::new("tag_lo", 32, 16, FieldType::Uint).with_endian(Endian::Big)
                        .with_default_value("2"), // vid 2
                    FieldDef::new("ether_type", 48, 16, FieldType::Uint)
                        .with_endian(Endian::Big)
                        .with_default_value("2048"), // 0x0800 = IPv4
                ])),
        // ── IEC GOOSE (minimal valid BER-encoded GOOSE PDU) ──
        "IEC_GOOSE" => Some(ProtocolDef::new("IEC_GOOSE", 48).with_fields(vec![
                    FieldDef::new("appid", 0, 16, FieldType::Uint)
                        .with_endian(Endian::Big)
                        .with_default_value("1"),
                    FieldDef::new("length", 16, 16, FieldType::Uint)
                        .with_endian(Endian::Big)
                        .with_default_value("8"),
                    FieldDef::new("reserved1", 32, 8, FieldType::Pad),
                    FieldDef::new("reserved2", 40, 8, FieldType::Pad),
                ])),
        // ── IEC SV (Sampled Values) ──
        "IEC_SV" => Some(ProtocolDef::new("IEC_SV", 48).with_fields(vec![
                    FieldDef::new("appid", 0, 16, FieldType::Uint)
                        .with_endian(Endian::Big)
                        .with_default_value("16384"), // 0x4000
                    FieldDef::new("length", 16, 16, FieldType::Uint)
                        .with_endian(Endian::Big)
                        .with_default_value("8"),
                    FieldDef::new("reserved1", 32, 8, FieldType::Pad),
                    FieldDef::new("reserved2", 40, 8, FieldType::Pad),
                ])),
        // ── CAPWAP (Control And Provisioning of Wireless APs) ──
        "CAPWAP" => Some(ProtocolDef::new("CAPWAP", 32).with_fields(vec![
                    // Preamble: version(4)=0, type(4)=0
                    FieldDef::new("preamble", 0, 8, FieldType::Uint),
                    // HLEN(5)=2, RID(5)=0, WBID(5)=1, T(1), F(1), L(1)
                    FieldDef::new("header_flags", 8, 24, FieldType::Uint)
                        .with_endian(Endian::Big)
                        .with_default_value("4194304"), // HLEN=2, WBID=1 -> 0x400000
                ])),
        // ── TZSP (TaZmen Sniffer Protocol) ──
        "TZSP" => Some(ProtocolDef::new("TZSP", 32).with_fields(vec![
                    FieldDef::new("version", 0, 8, FieldType::Uint)
                        .with_default_value("1"),
                    FieldDef::new("type", 8, 8, FieldType::Uint),
                    FieldDef::new("encap", 16, 16, FieldType::Uint)
                        .with_endian(Endian::Big)
                        .with_default_value("1"), // Ethernet
                ])),
        // ── SRT (Secure Reliable Transport) ──
        "SRT" => Some(ProtocolDef::new("SRT", 128).with_fields(vec![
                    // UDT/SRT header: control bit + type + subtype
                    FieldDef::new("header", 0, 32, FieldType::Uint)
                        .with_endian(Endian::Big)
                        .with_default_value("2147483648"), // 0x80000000 = control packet
                    FieldDef::new("additional_info", 32, 32, FieldType::Uint)
                        .with_endian(Endian::Big),
                    FieldDef::new("timestamp", 64, 32, FieldType::Uint)
                        .with_endian(Endian::Big),
                    FieldDef::new("dst_socket_id", 96, 32, FieldType::Uint)
                        .with_endian(Endian::Big),
                ])),
        // ── GUE (Generic UDP Encapsulation) ── RFC 8926
        "GUE" => Some(
            ProtocolDef::new("GUE", 32)
                .with_fields(vec![
                    FieldDef::new("version", 0, 2, FieldType::Uint),
                    FieldDef::new("c_bit", 2, 1, FieldType::Uint),
                    FieldDef::new("hlen", 3, 5, FieldType::Uint),
                    FieldDef::new("proto", 8, 8, FieldType::Enum).with_default_value("4"), // IPv4 inner
                    FieldDef::new("flags", 16, 16, FieldType::Flags).with_endian(Endian::Big),
                ])
                .with_dispatch_field("proto"),
        ),
        // ── STT (Stateless Transport Tunneling) ── draft-davie-stt
        "STT" => Some(ProtocolDef::new("STT", 144).with_fields(vec![
            FieldDef::new("version", 0, 8, FieldType::Uint),
            FieldDef::new("flags", 8, 8, FieldType::Flags),
            FieldDef::new("l4_offset", 16, 8, FieldType::Uint).with_default_value("14"),
            FieldDef::new("reserved", 24, 8, FieldType::Uint),
            FieldDef::new("max_seg_size", 32, 16, FieldType::Uint).with_endian(Endian::Big),
            FieldDef::new("pcp_v_vlanid", 48, 16, FieldType::Uint).with_endian(Endian::Big),
            FieldDef::new("context_id", 64, 64, FieldType::Uint).with_endian(Endian::Big),
            FieldDef::new("padding", 128, 16, FieldType::Uint).with_endian(Endian::Big),
        ])),
        // ── BT_RFCOMM (RFCOMM frame: address + control + length + FCS) ──
        "BT_RFCOMM" => Some(ProtocolDef::new("BT_RFCOMM", 32).with_fields(vec![
            FieldDef::new("address", 0, 8, FieldType::Uint).with_default_value("3"), // DLCI=0, EA=1, CR=1
            FieldDef::new("control", 8, 8, FieldType::Uint).with_default_value("63"), // SABM (0x3F)
            FieldDef::new("length", 16, 8, FieldType::Uint).with_default_value("1"), // length=0, EA=1
            FieldDef::new("fcs", 24, 8, FieldType::Uint).with_default_value("29"), // FCS for DLCI=0 SABM
        ])),
        // ── BT_BNEP (Bluetooth Network Encapsulation Protocol) ──
        "BT_BNEP" => Some(ProtocolDef::new("BT_BNEP", 16).with_fields(vec![
            // Type(7) + extension(1): type=0 (General Ethernet)
            FieldDef::new("type_ext", 0, 8, FieldType::Uint),
            FieldDef::new("reserved", 8, 8, FieldType::Pad),
        ])),
        // ── BT_SDP (Service Discovery Protocol) ──
        "BT_SDP" => Some(ProtocolDef::new("BT_SDP", 40).with_fields(vec![
            FieldDef::new("pdu_id", 0, 8, FieldType::Uint).with_default_value("1"), // SDP_ErrorResponse
            FieldDef::new("transaction_id", 8, 16, FieldType::Uint).with_endian(Endian::Big),
            FieldDef::new("param_length", 24, 16, FieldType::Uint).with_endian(Endian::Big),
        ])),
        // ── BT_AVDTP (Audio/Video Distribution Transport Protocol) ──
        "BT_AVDTP" => Some(ProtocolDef::new("BT_AVDTP", 16).with_fields(vec![
            // Transaction label(4) + Packet type(2) + Message type(2)
            FieldDef::new("header", 0, 8, FieldType::Uint).with_default_value("48"), // trans=0, single=3, command=0
            FieldDef::new("signal_id", 8, 8, FieldType::Uint).with_default_value("1"), // AVDTP_DISCOVER
        ])),
        // ── NTLMSSP (NT LAN Manager Security Support Provider) ──
        "NTLMSSP" => Some(ProtocolDef::new("NTLMSSP", 96).with_fields(vec![
                    // Signature: "NTLMSSP\0" = 4E544C4D53535000
                    FieldDef::new("signature_lo", 0, 32, FieldType::Uint)
                        .with_endian(Endian::Little)
                        .with_default_value("1296847950"), // "NTLM" LE = 0x4D4C544E
                    FieldDef::new("signature_hi", 32, 32, FieldType::Uint)
                        .with_endian(Endian::Little)
                        .with_default_value("5264211"), // "SSP\0" LE = 0x00505353
                    FieldDef::new("message_type", 64, 32, FieldType::Uint)
                        .with_endian(Endian::Little)
                        .with_default_value("1"), // Negotiate
                ])),
        // ── MCTP (Management Component Transport Protocol) ──
        "MCTP" => Some(ProtocolDef::new("MCTP", 32).with_fields(vec![
            FieldDef::new("version", 0, 4, FieldType::Uint).with_default_value("1"),
            FieldDef::new("reserved", 4, 4, FieldType::Pad),
            FieldDef::new("dest_eid", 8, 8, FieldType::Uint),
            FieldDef::new("src_eid", 16, 8, FieldType::Uint).with_default_value("1"),
            FieldDef::new("flags_seq_tag", 24, 8, FieldType::Uint).with_default_value("200"), // SOM=1, EOM=1, seq=0, TO=0, tag=8
        ])),
        // ── X25 (X.25 Packet Layer Protocol) ──
        "X25" => Some(ProtocolDef::new("X25", 24).with_fields(vec![
            FieldDef::new("gfi_lcg", 0, 8, FieldType::Uint).with_default_value("16"), // GFI=0001 (modulo 8), LCG=0
            FieldDef::new("lcn", 8, 8, FieldType::Uint).with_default_value("1"),
            FieldDef::new("type", 16, 8, FieldType::Uint).with_default_value("11"), // Call Request (0x0B)
        ])),
        // ── DSA (Distributed Switch Architecture tag) ──
        // The 4-byte Marvell tag itself (kernel net/dsa/tag_dsa.c): the tag
        // occupies the frame's ethertype slot, so it is modeled as an
        // UpperPDU payload. tag_hi = [cmd(2)|tagged(1)|dev(5)|port(5)|
        // trunk(1)|code(1)|cfi(1)] over the first two bytes; defaults:
        // 0x5000 = cmd=FROM_CPU(1), port 1; 0x0002 = vid 2.
        "DSA" => Some(ProtocolDef::new("DSA", 32).with_fields(vec![
            FieldDef::new("tag_hi", 0, 16, FieldType::Uint).with_endian(Endian::Big)
                .with_default_value("16392"), // 0x4008: cmd=FROM_CPU, dev 0, port 1
            FieldDef::new("tag_lo", 16, 16, FieldType::Uint).with_endian(Endian::Big)
                .with_default_value("2"), // vid 2
        ])),
        // ── Teredo (IPv6 over UDP tunneling, RFC 4380) ──
        // Minimum: an encapsulated IPv6 header (version=6 in first nibble)
        "Teredo" => Some(
            ProtocolDef::new("Teredo", 320) // 40-byte IPv6 header
                .with_fields(vec![
                    FieldDef::new("version", 0, 4, FieldType::Uint).with_default_value("6"), // IPv6
                    FieldDef::new("traffic_class", 4, 8, FieldType::Uint),
                    FieldDef::new("flow_label", 12, 20, FieldType::Uint),
                    FieldDef::new("payload_length", 32, 16, FieldType::Uint)
                        .with_endian(Endian::Big),
                    FieldDef::new("next_header", 48, 8, FieldType::Uint).with_default_value("59"), // No Next Header
                    FieldDef::new("hop_limit", 56, 8, FieldType::Uint).with_default_value("64"),
                    // src: 2001:0000:... (Teredo prefix)
                    FieldDef::new("src_addr_hi", 64, 64, FieldType::Uint)
                        .with_endian(Endian::Big)
                        .with_default_value("2306124484190404608"), // 0x20010000_00000000
                    FieldDef::new("src_addr_lo", 128, 64, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("dst_addr_hi", 192, 64, FieldType::Uint)
                        .with_endian(Endian::Big)
                        .with_default_value("2306124484190404608"),
                    FieldDef::new("dst_addr_lo", 256, 64, FieldType::Uint)
                        .with_endian(Endian::Big)
                        .with_default_value("1"),
                ]),
        ),
        // ── LWAPP (Lightweight Access Point Protocol) ──
        "LWAPP" => Some(
            ProtocolDef::new("LWAPP", 48) // 6-byte LWAPP header
                .with_fields(vec![
                    // Flags: version(2)=0, RID(3)=0, C(1)=1 (control), F(1)=0, L(1)=0
                    FieldDef::new("flags", 0, 8, FieldType::Uint).with_default_value("4"), // C bit = control message
                    FieldDef::new("fragment_id", 8, 8, FieldType::Uint),
                    FieldDef::new("length", 16, 16, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("status", 32, 16, FieldType::Uint).with_endian(Endian::Big),
                ]),
        ),
        // ── MPLS_OAM (MPLS Echo / LSP Ping, RFC 4379) ──
        "MPLS_OAM" => Some(
            ProtocolDef::new("MPLS_OAM", 256) // 32-byte minimum MPLS echo
                .with_fields(vec![
                    FieldDef::new("version", 0, 16, FieldType::Uint)
                        .with_endian(Endian::Big)
                        .with_default_value("1"),
                    // msg_type: 1=request, 2=reply
                    FieldDef::new("msg_type", 16, 16, FieldType::Uint)
                        .with_endian(Endian::Big)
                        .with_default_value("1"), // Echo Request
                    FieldDef::new("reply_mode", 32, 8, FieldType::Uint).with_default_value("2"), // Reply via IPv4
                    FieldDef::new("return_code", 40, 8, FieldType::Uint),
                    FieldDef::new("return_subcode", 48, 8, FieldType::Uint),
                    FieldDef::new("sender_handle", 56, 32, FieldType::Uint)
                        .with_endian(Endian::Big),
                    FieldDef::new("seq_number", 88, 32, FieldType::Uint)
                        .with_endian(Endian::Big)
                        .with_default_value("1"),
                    // Timestamps: sender (64 bits) + receiver (64 bits)
                    FieldDef::new("ts_sent_sec", 120, 32, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("ts_sent_usec", 152, 32, FieldType::Uint)
                        .with_endian(Endian::Big),
                    FieldDef::new("ts_recv_sec", 184, 32, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("ts_recv_usec", 216, 32, FieldType::Uint)
                        .with_endian(Endian::Big),
                ]),
        ),
        // ── TPLINK_SMARTHOME (TP-Link Smart Home JSON) ──
        // tshark expects a 4-byte length prefix then XOR-encrypted JSON
        "TPLINK_SMARTHOME" => Some(
            ProtocolDef::new("TPLINK_SMARTHOME", 64) // 4-byte len + 4 bytes data
                .with_fields(vec![
                    FieldDef::new("length", 0, 32, FieldType::Uint)
                        .with_endian(Endian::Big)
                        .with_default_value("4"), // 4 bytes of encrypted data follow
                    // XOR-encrypted JSON payload (first byte XOR'd with 0xAB)
                    FieldDef::new("data", 32, 32, FieldType::Bytes),
                ]),
        ),
        // ── NFS (via ONC-RPC header, RPC program=100003) ──
        "NFS" => Some(
            ProtocolDef::new("NFS", 320) // 40-byte RPC Call header
                .with_fields(vec![
                    FieldDef::new("xid", 0, 32, FieldType::Uint)
                        .with_endian(Endian::Big)
                        .with_default_value("1"),
                    FieldDef::new("msg_type", 32, 32, FieldType::Uint).with_endian(Endian::Big), // 0=Call
                    FieldDef::new("rpc_version", 64, 32, FieldType::Uint)
                        .with_endian(Endian::Big)
                        .with_default_value("2"),
                    FieldDef::new("program", 96, 32, FieldType::Uint)
                        .with_endian(Endian::Big)
                        .with_default_value("100003"), // NFS
                    FieldDef::new("program_version", 128, 32, FieldType::Uint)
                        .with_endian(Endian::Big)
                        .with_default_value("3"), // NFSv3
                    FieldDef::new("procedure", 160, 32, FieldType::Uint).with_endian(Endian::Big), // NULL procedure
                    FieldDef::new("cred_flavor", 192, 32, FieldType::Uint).with_endian(Endian::Big), // AUTH_NULL
                    FieldDef::new("cred_length", 224, 32, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("verf_flavor", 256, 32, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("verf_length", 288, 32, FieldType::Uint).with_endian(Endian::Big),
                ]),
        ),
        // ── AMQP (Advanced Message Queuing Protocol) ──
        // AMQP 0-9-1 protocol header: "AMQP" + 0x00 + major.minor.revision
        "AMQP" => Some(ProtocolDef::new("AMQP", 64).with_fields(vec![
                    FieldDef::new("signature", 0, 32, FieldType::Uint)
                        .with_endian(Endian::Big)
                        .with_default_value("1095586645"), // "AMQP" = 0x414D5150
                    FieldDef::new("proto_id", 32, 8, FieldType::Uint), // 0 for AMQP
                    FieldDef::new("major", 40, 8, FieldType::Uint)
                        .with_default_value("0"),
                    FieldDef::new("minor", 48, 8, FieldType::Uint)
                        .with_default_value("9"),
                    FieldDef::new("revision", 56, 8, FieldType::Uint)
                        .with_default_value("1"),
                ])),
        // ── SMTP: text protocol, needs banner line ──
        // SMTP needs "220 " server greeting to trigger dissector
        "SMTP" => Some(
            ProtocolDef::new("SMTP", 96) // "220 srv\r\n" = 12 bytes (96 bits)
                .with_fields(vec![
                    // "220 " = 0x32323020
                    FieldDef::new("greeting_code", 0, 32, FieldType::Uint)
                        .with_endian(Endian::Big)
                        .with_default_value("842014752"), // "220 "
                    // "srv\r" = 0x7372760D
                    FieldDef::new("greeting_host", 32, 32, FieldType::Uint)
                        .with_endian(Endian::Big)
                        .with_default_value("1936941837"), // "srv\r"
                    // "\nOK\n" or just pad
                    FieldDef::new("greeting_end", 64, 32, FieldType::Uint)
                        .with_endian(Endian::Big)
                        .with_default_value("178257930"), // "\nOK\n" = 0x0A4F4B0A
                ]),
        ),
        // ── NATS wire protocol (text) — INFO server greeting ──
        // Line protocol "OP <args>\r\n": the fixed prefix is the 4-byte
        // operation + separator space ("INFO " = 5 bytes); the JSON body is
        // variable payload. Template: pcap_templates/nats.pcap. Custom Lua
        // dissector: lua/nats.lua (TCP 4222).
        "NATS" => Some(
            ProtocolDef::new("NATS", 40) // "INFO " = 5 bytes (40 bits)
                .with_fields(vec![
                    FieldDef::new("op", 0, 32, FieldType::Uint)
                        .with_endian(Endian::Big)
                        .with_default_value("1229866575"), // "INFO" = 0x494E464F
                    FieldDef::new("sep", 32, 8, FieldType::Uint)
                        .with_default_value("32"), // ' '
                ]),
        ),
        // ── NETCONF over SSH (RFC 6242 §5) — transport banner prefix ──
        // "SSH-2.0-" = 8 bytes: the fixed SSH banner magic + protocol
        // version (RFC 4253 §4.2); the software string is variable payload.
        // Template: pcap_templates/netconf.pcap. Custom Lua dissector:
        // lua/netconf.lua (TCP 830).
        "NETCONF" => Some(
            ProtocolDef::new("NETCONF", 64) // "SSH-2.0-" = 8 bytes (64 bits)
                .with_fields(vec![
                    FieldDef::new("ssh_magic", 0, 32, FieldType::Uint)
                        .with_endian(Endian::Big)
                        .with_default_value("1397966893"), // "SSH-" = 0x5353482D
                    FieldDef::new("ssh_version", 32, 32, FieldType::Uint)
                        .with_endian(Endian::Big)
                        .with_default_value("841887789"), // "2.0-" = 0x322E302D
                ]),
        ),
        // ── AIS (ITU-R M.1371-5, message 1: Position Report Class A) ──
        // 168 bits — the standard class-A broadcast. All 16 fields tile the
        // message exactly (6+2+30+4+8+10+1+28+27+12+9+6+2+3+1+19 = 168).
        // Template: pcap_templates/ais.pcap. Custom Lua: lua/ais.lua
        // (exported_pdu name "ais" — stock tshark has none).
        "AIS" => Some(
            ProtocolDef::new("AIS", 168).with_fields(vec![
                FieldDef::new("msg_id", 0, 6, FieldType::Uint).with_default_value("1"),
                FieldDef::new("repeat", 6, 2, FieldType::Uint),
                FieldDef::new("mmsi", 8, 30, FieldType::Uint).with_default_value("235009898"),
                FieldDef::new("nav_status", 38, 4, FieldType::Uint), // 0 = under way using engine
                FieldDef::new("rot", 42, 8, FieldType::Uint), // 128 = n/a; 0 = 0 deg/min
                FieldDef::new("sog", 50, 10, FieldType::Uint).with_default_value("51"), // 5.1 kn (x10)
                FieldDef::new("pos_acc", 60, 1, FieldType::Uint).with_default_value("1"), // DGPS
                FieldDef::new("longitude", 61, 28, FieldType::Uint), // 1/10000 min (signed)
                FieldDef::new("latitude", 89, 27, FieldType::Uint), // 1/10000 min (signed)
                FieldDef::new("cog", 116, 12, FieldType::Uint).with_default_value("1752"), // 175.2 deg (x10)
                FieldDef::new("true_heading", 128, 9, FieldType::Uint).with_default_value("175"),
                FieldDef::new("timestamp", 137, 6, FieldType::Uint).with_default_value("12"), // seconds
                FieldDef::new("special_manoeuvre", 143, 2, FieldType::Uint),
                FieldDef::new("spare", 145, 3, FieldType::Pad),
                FieldDef::new("raim", 148, 1, FieldType::Uint),
                FieldDef::new("comm_state", 149, 19, FieldType::Uint), // SOTDMA
            ]),
        ),
        // ── ACME (RFC 8555 §6.2) — flattened-JSON JWS request body ──
        // Every ACME request POST body is a flattened JSON serialization
        // of a JWS whose first member is "protected": '{"protec' 'ted":'
        // (13 bytes). Template: pcap_templates/acme.pcap. Custom Lua:
        // lua/acme.lua (exported_pdu name "acme" — stock tshark has none).
        "ACME" => Some(
            ProtocolDef::new("ACME", 104).with_fields(vec![
                FieldDef::new("preamble1", 0, 64, FieldType::Uint)
                    .with_endian(Endian::Big)
                    .with_default_value("8872777852671780195"), // '{"protec'
                FieldDef::new("preamble2", 64, 40, FieldType::Uint)
                    .with_endian(Endian::Big)
                    .with_default_value("499917267514"), // 'ted":'
            ]),
        ),
        // ── EST (RFC 7030) — CMS SignedData response prefix ──
        // EST /simpleenroll responses are DER-encoded ContentInfo of type
        // signedData (RFC 5652 §3): SEQUENCE, long-form length, OID
        // 1.2.840.113549.1.7.2 (15 bytes). Template: pcap_templates/est.pcap.
        // Custom Lua: lua/est.lua (exported_pdu name "est").
        "EST" => Some(
            ProtocolDef::new("EST", 120).with_fields(vec![
                FieldDef::new("seq_tag", 0, 8, FieldType::Uint).with_default_value("48"), // 0x30 SEQUENCE
                FieldDef::new("len_marker", 8, 8, FieldType::Uint).with_default_value("130"), // 0x82 long form
                FieldDef::new("length", 16, 16, FieldType::Uint)
                    .with_endian(Endian::Big)
                    .with_default_value("390"), // content length
                FieldDef::new("oid_tag", 32, 8, FieldType::Uint).with_default_value("6"), // 0x06 OID
                FieldDef::new("oid_len", 40, 8, FieldType::Uint).with_default_value("9"),
                FieldDef::new("oid_hi", 48, 24, FieldType::Uint)
                    .with_endian(Endian::Big)
                    .with_default_value("2786888"), // 0x2A8648 = 1.2.840.113549.1.7.2 hi
                FieldDef::new("oid_lo", 72, 48, FieldType::Uint)
                    .with_endian(Endian::Big)
                    .with_default_value("148395633215234"), // 0x86F70D010702 lo
            ]),
        ),
        // ── HTTP/3 (RFC 9114 §7.2.4) — SETTINGS frame prefix ──
        // A bare h3 payload starts with frames; the first frame on a
        // control stream is SETTINGS. 7 bytes: type 0x04, length 5,
        // setting id 6 (max header list size) + a 4-byte-form QUIC
        // varint value (RFC 9000 §16: 0x80 marker + 30-bit value).
        // The Lua dissector is namespaced "http3.frames" — a Lua
        // Proto("http3") cannot coexist with the stock dissector
        // ("there cannot be two protocols with the same name").
        // Template: pcap_templates/http3.pcap.
        "HTTP3" => Some(
            ProtocolDef::new("HTTP3", 56).with_fields(vec![
                FieldDef::new("frame_type", 0, 8, FieldType::Uint)
                    .with_default_value("4"), // SETTINGS
                FieldDef::new("frame_length", 8, 8, FieldType::Uint)
                    .with_default_value("5"),
                FieldDef::new("setting_id", 16, 8, FieldType::Uint)
                    .with_default_value("6"), // max header list size
                FieldDef::new("setting_value_marker", 24, 8, FieldType::Uint)
                    .with_default_value("128"), // 0x80 = 4-byte varint form
                FieldDef::new("setting_value", 32, 24, FieldType::Uint)
                    .with_endian(Endian::Big)
                    .with_default_value("100000"), // 0x0186A0
            ]),
        ),
        // ── OPC_DA — DCE RPC bind preamble (DCE 1.1 RPC, C706 §12.5.1) ──
        // OPC Data Access (OPC Foundation spec, license-blocked) travels
        // over DCOM = DCE RPC; every session opens with a version-5.0
        // bind request. All fields little-endian (data_rep 0x1000).
        // Template: pcap_templates/opc_da.pcap.
        "OPC_DA" => Some(
            ProtocolDef::new("OPC_DA", 112).with_fields(vec![
                FieldDef::new("version_major", 0, 8, FieldType::Uint)
                    .with_default_value("5"),
                FieldDef::new("version_minor", 8, 8, FieldType::Uint),
                FieldDef::new("packet_type", 16, 8, FieldType::Uint)
                    .with_default_value("11"), // bind
                FieldDef::new("flags", 24, 8, FieldType::Uint)
                    .with_default_value("3"), // first + last fragment
                FieldDef::new("data_rep", 32, 16, FieldType::Uint)
                    .with_endian(Endian::Big)
                    .with_default_value("4096"), // 0x1000 = LE/ASCII/IEEE (drep is itself big-endian)
                FieldDef::new("frag_length", 48, 16, FieldType::Uint)
                    .with_endian(Endian::Little)
                    .with_default_value("72"),
                FieldDef::new("auth_length", 64, 16, FieldType::Uint)
                    .with_endian(Endian::Little),
                FieldDef::new("call_id", 80, 32, FieldType::Uint)
                    .with_endian(Endian::Little)
                    .with_default_value("1"),
            ]),
        ),
        // ── RMON (RFC 2819) — event notification as an SNMPv1 trap ──
        // RMON probes are polled via SNMP; their event table raises
        // alarmNotification as SNMPv1 traps (community "public", PDU tag
        // 0xA4). The 14-byte fixed prefix models that framing.
        // Template: pcap_templates/rmon.pcap. Custom Lua: lua/rmon.lua
        // (exported_pdu name "rmon" — stock tshark has none).
        "RMON" => Some(
            ProtocolDef::new("RMON", 112).with_fields(vec![
                FieldDef::new("seq_tag", 0, 8, FieldType::Uint).with_default_value("48"), // 0x30 SEQUENCE
                FieldDef::new("seq_len", 8, 8, FieldType::Uint).with_default_value("28"),
                FieldDef::new("version_tag", 16, 8, FieldType::Uint).with_default_value("2"), // 0x02 INTEGER
                FieldDef::new("version_len", 24, 8, FieldType::Uint).with_default_value("1"),
                FieldDef::new("version", 32, 8, FieldType::Uint), // 0 = SNMPv1
                FieldDef::new("community_tag", 40, 8, FieldType::Uint).with_default_value("4"), // 0x04 OCTET STRING
                FieldDef::new("community_len", 48, 8, FieldType::Uint).with_default_value("6"),
                FieldDef::new("community", 56, 48, FieldType::Uint)
                    .with_endian(Endian::Big)
                    .with_default_value("123649464756579"), // "public" = 0x7075626C6963
                FieldDef::new("pdu_tag", 104, 8, FieldType::Uint).with_default_value("164"), // 0xA4 Trap-PDU
            ]),
        ),
        // ── OCSP (Online Certificate Status Protocol) ──
        // Minimal DER: SEQUENCE { SEQUENCE { SEQUENCE { ... } } }
        // OCSPRequest ::= SEQUENCE { tbsRequest TBSRequest }
        // TBSRequest ::= SEQUENCE { requestList SEQUENCE OF Request }
        "OCSP" => Some(
            ProtocolDef::new("OCSP", 80) // 10 bytes minimal DER
                .with_fields(vec![
                    // SEQUENCE tag + length (outer OCSPRequest)
                    FieldDef::new("seq_tag", 0, 8, FieldType::Uint).with_default_value("48"), // 0x30 = SEQUENCE
                    FieldDef::new("seq_len", 8, 8, FieldType::Uint).with_default_value("8"),
                    // Inner SEQUENCE (TBSRequest)
                    FieldDef::new("tbs_tag", 16, 8, FieldType::Uint).with_default_value("48"), // 0x30
                    FieldDef::new("tbs_len", 24, 8, FieldType::Uint).with_default_value("6"),
                    // requestList SEQUENCE OF
                    FieldDef::new("reqlist_tag", 32, 8, FieldType::Uint).with_default_value("48"), // 0x30
                    FieldDef::new("reqlist_len", 40, 8, FieldType::Uint).with_default_value("4"),
                    // Single Request: SEQUENCE { reqCert CertID }
                    FieldDef::new("req_tag", 48, 8, FieldType::Uint).with_default_value("48"), // 0x30
                    FieldDef::new("req_len", 56, 8, FieldType::Uint).with_default_value("2"),
                    // CertID: SEQUENCE {}
                    FieldDef::new("certid_tag", 64, 8, FieldType::Uint).with_default_value("48"), // 0x30
                    FieldDef::new("certid_len", 72, 8, FieldType::Uint).with_default_value("0"),
                ]),
        ),
        // ══════════════════════════════════════════════════════════════
        // Bucket 1 — Batch 1: 15 simple RFC-based protocols
        // ══════════════════════════════════════════════════════════════

        // ── DCCP (Datagram Congestion Control Protocol) ── RFC 4340
        // 12-byte generic header (before type-specific fields)
        "DCCP" => Some(ProtocolDef::new("DCCP", 96).with_fields(vec![
            FieldDef::new("src_port", 0, 16, FieldType::Uint).with_endian(Endian::Big),
            FieldDef::new("dst_port", 16, 16, FieldType::Uint).with_endian(Endian::Big),
            FieldDef::new("data_offset", 32, 8, FieldType::Uint).with_default_value("3"), // 3 × 32-bit words = 12 bytes
            FieldDef::new("ccval", 40, 4, FieldType::Uint),
            FieldDef::new("cscov", 44, 4, FieldType::Uint),
            FieldDef::new("checksum", 48, 16, FieldType::Uint).with_endian(Endian::Big),
            FieldDef::new("res", 64, 3, FieldType::Uint),
            FieldDef::new("type", 67, 4, FieldType::Uint), // 0=Request
            FieldDef::new("x", 71, 1, FieldType::Uint),    // extended seq
            FieldDef::new("seq_high", 72, 8, FieldType::Uint),
            FieldDef::new("seq_low", 80, 16, FieldType::Uint).with_endian(Endian::Big),
        ])),
        // ── UDPLite ── RFC 3828
        "UDPLite" => Some(ProtocolDef::new("UDPLite", 64).with_fields(vec![
                    FieldDef::new("src_port", 0, 16, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("dst_port", 16, 16, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("checksum_coverage", 32, 16, FieldType::Uint)
                        .with_endian(Endian::Big)
                        .with_default_value("8"), // cover header only
                    FieldDef::new("checksum", 48, 16, FieldType::Uint).with_endian(Endian::Big),
                ])),
        // ── IPComp (IP Payload Compression) ── RFC 3173
        "IPComp" => Some(
            ProtocolDef::new("IPComp", 32)
                .with_fields(vec![
                    FieldDef::new("next_header", 0, 8, FieldType::Enum),
                    FieldDef::new("flags", 8, 8, FieldType::Uint),
                    FieldDef::new("cpi", 16, 16, FieldType::Uint)
                        .with_endian(Endian::Big)
                        .with_default_value("1"), // DEFLATE
                ])
                .with_dispatch_field("next_header"),
        ),
        // ── NVGRE (Network Virtualization using GRE) ── RFC 7637
        // GRE header with Key bit set, protocol_type=0x6558 (TransEther)
        "NVGRE" => Some(ProtocolDef::new("NVGRE", 64).with_fields(vec![
                    FieldDef::new("flags", 0, 4, FieldType::Flags)
                        .with_default_value("2"), // K bit set
                    FieldDef::new("version", 4, 3, FieldType::Uint),
                    FieldDef::new("reserved0", 7, 9, FieldType::Uint),
                    FieldDef::new("protocol_type", 16, 16, FieldType::Uint)
                        .with_endian(Endian::Big)
                        .with_default_value("25944"), // 0x6558 TransEther
                    FieldDef::new("vsid", 32, 24, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("flow_id", 56, 8, FieldType::Uint),
                ])),
        // ── EtherIP ── RFC 3378
        "EtherIP" => Some(ProtocolDef::new("EtherIP", 16).with_fields(vec![
            FieldDef::new("version", 0, 4, FieldType::Uint).with_default_value("3"), // version 3
            FieldDef::new("reserved", 4, 12, FieldType::Uint),
        ])),
        // ── VXLAN_GPE (VXLAN Generic Protocol Extension) ── draft-ietf-nvo3
        "VXLAN_GPE" => Some(
            ProtocolDef::new("VXLAN_GPE", 64)
                .with_fields(vec![
                    FieldDef::new("flags", 0, 8, FieldType::Flags).with_default_value("12"), // I+P bits (0x0C)
                    FieldDef::new("reserved0", 8, 16, FieldType::Uint),
                    FieldDef::new("next_protocol", 24, 8, FieldType::Enum).with_default_value("1"), // IPv4
                    FieldDef::new("vni", 32, 24, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("reserved1", 56, 8, FieldType::Uint),
                ])
                .with_dispatch_field("next_protocol"),
        ),
        // ── OSPFv3 ── RFC 5340
        "OSPFv3" => Some(
            ProtocolDef::new("OSPFv3", 128) // 16 bytes
                .with_fields(vec![
                    FieldDef::new("version", 0, 8, FieldType::Uint).with_default_value("3"),
                    FieldDef::new("type", 8, 8, FieldType::Uint).with_default_value("1"), // Hello
                    FieldDef::new("length", 16, 16, FieldType::Uint)
                        .with_endian(Endian::Big)
                        .with_default_value("16"),
                    FieldDef::new("router_id", 32, 32, FieldType::Uint)
                        .with_endian(Endian::Big)
                        .with_default_value("16843009"), // 1.1.1.1
                    FieldDef::new("area_id", 64, 32, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("checksum", 96, 16, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("instance_id", 112, 8, FieldType::Uint),
                    FieldDef::new("reserved", 120, 8, FieldType::Uint),
                ]),
        ),
        // ── RIPng ── RFC 2080
        "RIPng" => Some(
            ProtocolDef::new("RIPng", 32) // 4-byte header
                .with_fields(vec![
                    FieldDef::new("command", 0, 8, FieldType::Uint).with_default_value("2"), // Response
                    FieldDef::new("version", 8, 8, FieldType::Uint).with_default_value("1"),
                    FieldDef::new("reserved", 16, 16, FieldType::Uint),
                ]),
        ),
        // ── PIM (Protocol Independent Multicast) ── RFC 4601
        "PIM" => Some(
            ProtocolDef::new("PIM", 32) // 4-byte header
                .with_fields(vec![
                    FieldDef::new("version", 0, 4, FieldType::Uint).with_default_value("2"),
                    FieldDef::new("type", 4, 4, FieldType::Uint), // 0=Hello
                    FieldDef::new("reserved", 8, 8, FieldType::Uint),
                    FieldDef::new("checksum", 16, 16, FieldType::Uint).with_endian(Endian::Big),
                ]),
        ),
        // ── MSDP (Multicast Source Discovery Protocol) ── RFC 3618
        "MSDP" => Some(
            ProtocolDef::new("MSDP", 24) // 3-byte TLV header
                .with_fields(vec![
                    FieldDef::new("type", 0, 8, FieldType::Uint).with_default_value("4"), // KeepAlive
                    FieldDef::new("length", 8, 16, FieldType::Uint)
                        .with_endian(Endian::Big)
                        .with_default_value("3"), // 3 bytes (header only)
                ]),
        ),
        // ── CARP (Common Address Redundancy Protocol) ── RFC 5798 variant
        "CARP" => Some(
            ProtocolDef::new("CARP", 160) // 20 bytes
                .with_fields(vec![
                    FieldDef::new("version", 0, 4, FieldType::Uint).with_default_value("2"),
                    FieldDef::new("type", 4, 4, FieldType::Uint).with_default_value("1"), // Advertisement
                    FieldDef::new("vhid", 8, 8, FieldType::Uint).with_default_value("1"),
                    FieldDef::new("advskew", 16, 8, FieldType::Uint),
                    FieldDef::new("authlen", 24, 8, FieldType::Uint),
                    FieldDef::new("demotion", 32, 8, FieldType::Uint),
                    FieldDef::new("advbase", 40, 8, FieldType::Uint).with_default_value("1"),
                    FieldDef::new("checksum", 48, 16, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("counter0", 64, 32, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("counter1", 96, 32, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("hmac", 128, 32, FieldType::Uint).with_endian(Endian::Big),
                ]),
        ),
        // ── HSRP (Hot Standby Router Protocol) ── RFC 2281
        "HSRP" => Some(
            ProtocolDef::new("HSRP", 160) // 20 bytes
                .with_fields(vec![
                    FieldDef::new("version", 0, 8, FieldType::Uint),
                    FieldDef::new("opcode", 8, 8, FieldType::Uint), // 0=Hello
                    FieldDef::new("state", 16, 8, FieldType::Uint).with_default_value("16"), // Active
                    FieldDef::new("hellotime", 24, 8, FieldType::Uint).with_default_value("3"),
                    FieldDef::new("holdtime", 32, 8, FieldType::Uint).with_default_value("10"),
                    FieldDef::new("priority", 40, 8, FieldType::Uint).with_default_value("100"),
                    FieldDef::new("group", 48, 8, FieldType::Uint),
                    FieldDef::new("reserved", 56, 8, FieldType::Uint),
                    FieldDef::new("auth", 64, 64, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("vip", 128, 32, FieldType::Ipv4Addr).with_endian(Endian::Big),
                ]),
        ),
        // ── TWAMP (Two-Way Active Measurement Protocol) ── RFC 5357
        // Sender test packet (unauthenticated mode)
        "TWAMP" => Some(
            ProtocolDef::new("TWAMP", 112) // 14 bytes
                .with_fields(vec![
                    FieldDef::new("seq_number", 0, 32, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("timestamp_sec", 32, 32, FieldType::Uint)
                        .with_endian(Endian::Big),
                    FieldDef::new("timestamp_frac", 64, 32, FieldType::Uint)
                        .with_endian(Endian::Big),
                    FieldDef::new("error_estimate", 96, 16, FieldType::Uint)
                        .with_endian(Endian::Big)
                        .with_default_value("32769"), // S=1, scale=0, multiplier=1
                ]),
        ),

        // ══════════════════════════════════════════════════════════════
        // Bucket 1 — Batch 2: remaining simple RFC protocols
        // ══════════════════════════════════════════════════════════════

        // ── IPv6_HopByHop (Hop-by-Hop Options) ── RFC 2460
        "IPv6_HopByHop" => Some(
            ProtocolDef::new("IPv6_HopByHop", 64) // 8 bytes minimum
                .with_variable_length()
                .with_fields(vec![
                    FieldDef::new("next_header", 0, 8, FieldType::Enum),
                    FieldDef::new("hdr_ext_len", 8, 8, FieldType::Uint), // in 8-octet units, minus 1
                    FieldDef::new("opt_type", 16, 8, FieldType::Uint).with_default_value("1"), // PadN
                    FieldDef::new("opt_len", 24, 8, FieldType::Uint).with_default_value("4"),
                    FieldDef::new("opt_data", 32, 32, FieldType::Uint),
                ])
                .with_dispatch_field("next_header"),
        ),
        // ── IPv6_MobileIP (Mobility Header) ── RFC 6275
        "IPv6_MobileIP" => Some(
            ProtocolDef::new("IPv6_MobileIP", 64) // 8 bytes minimum
                .with_variable_length()
                .with_fields(vec![
                    FieldDef::new("payload_proto", 0, 8, FieldType::Enum),
                    FieldDef::new("hdr_len", 8, 8, FieldType::Uint),
                    FieldDef::new("mh_type", 16, 8, FieldType::Uint), // 0=BRR
                    FieldDef::new("reserved", 24, 8, FieldType::Uint),
                    FieldDef::new("checksum", 32, 16, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("message_data", 48, 16, FieldType::Uint),
                ]),
        ),
        // ── SixInFour (IPv6-in-IPv4 tunneling) ── RFC 4213
        // No extra header — just IPv4(proto=41) → IPv6, minimal encap
        "SixInFour" => Some(
            ProtocolDef::new("SixInFour", 0), // zero-header tunnel (IPv4 proto 41 = IPv6)
        ),
        // ── PIM_Assert ── RFC 4601 (PIM Assert message, type=5)
        "PIM_Assert" => Some(
            ProtocolDef::new("PIM_Assert", 64) // 8 bytes PIM header + payload
                .with_fields(vec![
                    FieldDef::new("version", 0, 4, FieldType::Uint).with_default_value("2"),
                    FieldDef::new("type", 4, 4, FieldType::Uint).with_default_value("5"), // Assert
                    FieldDef::new("reserved", 8, 8, FieldType::Uint),
                    FieldDef::new("checksum", 16, 16, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("group_addr", 32, 32, FieldType::Ipv4Addr)
                        .with_endian(Endian::Big),
                ]),
        ),
        // ── PIM_BSR (Bootstrap Router) ── RFC 4601 (type=4)
        "PIM_BSR" => Some(ProtocolDef::new("PIM_BSR", 64).with_fields(vec![
            FieldDef::new("version", 0, 4, FieldType::Uint).with_default_value("2"),
            FieldDef::new("type", 4, 4, FieldType::Uint).with_default_value("4"), // Bootstrap
            FieldDef::new("reserved", 8, 8, FieldType::Uint),
            FieldDef::new("checksum", 16, 16, FieldType::Uint).with_endian(Endian::Big),
            FieldDef::new("fragment_tag", 32, 16, FieldType::Uint).with_endian(Endian::Big),
            FieldDef::new("hash_mask_len", 48, 8, FieldType::Uint),
            FieldDef::new("bsr_priority", 56, 8, FieldType::Uint),
        ])),
        // ── PIMv6 ── RFC 3973 (PIM over IPv6, same header as PIM)
        "PIMv6" => Some(ProtocolDef::new("PIMv6", 32).with_fields(vec![
            FieldDef::new("version", 0, 4, FieldType::Uint).with_default_value("2"),
            FieldDef::new("type", 4, 4, FieldType::Uint),
            FieldDef::new("reserved", 8, 8, FieldType::Uint),
            FieldDef::new("checksum", 16, 16, FieldType::Uint).with_endian(Endian::Big),
        ])),
        // ── PCP (Port Control Protocol) ── RFC 6887
        "PCP" => Some(
            ProtocolDef::new("PCP", 192) // 24 bytes
                .with_fields(vec![
                    FieldDef::new("version", 0, 8, FieldType::Uint).with_default_value("2"),
                    FieldDef::new("opcode", 8, 8, FieldType::Uint).with_default_value("1"), // MAP request (R=0)
                    FieldDef::new("reserved", 16, 16, FieldType::Uint),
                    FieldDef::new("lifetime", 32, 32, FieldType::Uint)
                        .with_endian(Endian::Big)
                        .with_default_value("3600"),
                    FieldDef::new("client_ip", 64, 128, FieldType::Ipv6Addr)
                        .with_endian(Endian::Big),
                ]),
        ),
        // ── PFCP (Packet Forwarding Control Protocol) ── 3GPP TS 29.244
        "PFCP" => Some(
            ProtocolDef::new("PFCP", 64) // 8-byte base header (no SEID)
                .with_fields(vec![
                    FieldDef::new("flags", 0, 8, FieldType::Flags).with_default_value("32"), // version=1 (0x20)
                    FieldDef::new("message_type", 8, 8, FieldType::Uint).with_default_value("1"), // Heartbeat Request
                    FieldDef::new("length", 16, 16, FieldType::Uint)
                        .with_endian(Endian::Big)
                        .with_default_value("4"),
                    FieldDef::new("seq_number", 32, 24, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("spare", 56, 8, FieldType::Uint),
                ]),
        ),
        // ── GTPv2_C (GTP v2 Control) ── 3GPP TS 29.274
        "GTPv2_C" => Some(
            ProtocolDef::new("GTPv2_C", 96) // 12 bytes with TEID
                .with_fields(vec![
                    FieldDef::new("version", 0, 3, FieldType::Uint).with_default_value("2"),
                    FieldDef::new("p_flag", 3, 1, FieldType::Uint),
                    FieldDef::new("t_flag", 4, 1, FieldType::Uint).with_default_value("1"), // TEID present
                    FieldDef::new("spare", 5, 3, FieldType::Uint),
                    FieldDef::new("message_type", 8, 8, FieldType::Uint).with_default_value("1"), // Echo Request
                    FieldDef::new("length", 16, 16, FieldType::Uint)
                        .with_endian(Endian::Big)
                        .with_default_value("8"),
                    FieldDef::new("teid", 32, 32, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("seq_number", 64, 24, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("spare2", 88, 8, FieldType::Uint),
                ]),
        ),
        // ── GTP_V0 (GTP v0) ── 3GPP TS 09.60
        "GTP_V0" => Some(
            ProtocolDef::new("GTP_V0", 160) // 20 bytes
                .with_fields(vec![
                    FieldDef::new("flags", 0, 8, FieldType::Flags).with_default_value("30"), // version=0, PT=1, SNN=1, N-PDU=1 → 0x1E
                    FieldDef::new("message_type", 8, 8, FieldType::Uint).with_default_value("1"), // Echo Request
                    FieldDef::new("length", 16, 16, FieldType::Uint)
                        .with_endian(Endian::Big)
                        .with_default_value("12"),
                    FieldDef::new("seq_number", 32, 16, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("flow_label", 48, 16, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("sndcp_n_pdu", 64, 8, FieldType::Uint),
                    FieldDef::new("spare", 72, 24, FieldType::Uint),
                    FieldDef::new("tid", 96, 64, FieldType::Uint).with_endian(Endian::Big),
                ]),
        ),
        // ── OWAMP (One-Way Active Measurement) ── RFC 4656
        "OWAMP" => Some(
            ProtocolDef::new("OWAMP", 112) // 14 bytes sender test packet
                .with_fields(vec![
                    FieldDef::new("seq_number", 0, 32, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("timestamp_sec", 32, 32, FieldType::Uint)
                        .with_endian(Endian::Big),
                    FieldDef::new("timestamp_frac", 64, 32, FieldType::Uint)
                        .with_endian(Endian::Big),
                    FieldDef::new("error_estimate", 96, 16, FieldType::Uint)
                        .with_endian(Endian::Big)
                        .with_default_value("32769"),
                ]),
        ),
        // ── MPLS_Echo (MPLS Ping/Traceroute) ── RFC 4379
        "MPLS_Echo" => Some(
            ProtocolDef::new("MPLS_Echo", 256) // 32 bytes
                .with_fields(vec![
                    FieldDef::new("version", 0, 16, FieldType::Uint)
                        .with_endian(Endian::Big)
                        .with_default_value("1"),
                    FieldDef::new("global_flags", 16, 16, FieldType::Flags)
                        .with_endian(Endian::Big),
                    FieldDef::new("msg_type", 32, 8, FieldType::Uint).with_default_value("1"), // Echo Request
                    FieldDef::new("reply_mode", 40, 8, FieldType::Uint).with_default_value("2"), // Reply via IPv4/IPv6 UDP
                    FieldDef::new("return_code", 48, 8, FieldType::Uint),
                    FieldDef::new("return_subcode", 56, 8, FieldType::Uint),
                    FieldDef::new("sender_handle", 64, 32, FieldType::Uint)
                        .with_endian(Endian::Big),
                    FieldDef::new("seq_number", 96, 32, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("ts_sent_sec", 128, 32, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("ts_sent_frac", 160, 32, FieldType::Uint)
                        .with_endian(Endian::Big),
                    FieldDef::new("ts_recv_sec", 192, 32, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("ts_recv_frac", 224, 32, FieldType::Uint)
                        .with_endian(Endian::Big),
                ]),
        ),
        // ── DoIP (Diagnostics over IP) ── ISO 13400-2
        "DoIP" => Some(
            ProtocolDef::new("DoIP", 64) // 8 bytes
                .with_fields(vec![
                    FieldDef::new("version", 0, 8, FieldType::Uint).with_default_value("2"),
                    FieldDef::new("inv_version", 8, 8, FieldType::Uint).with_default_value("253"), // 0xFD = ~0x02
                    FieldDef::new("type", 16, 16, FieldType::Uint)
                        .with_endian(Endian::Big)
                        .with_default_value("1"), // Vehicle identification request
                    FieldDef::new("length", 32, 32, FieldType::Uint).with_endian(Endian::Big),
                ]),
        ),
        // ── DNS_TCP (DNS over TCP with 2-byte length prefix) ── RFC 1035
        "DNS_TCP" => Some(
            ProtocolDef::new("DNS_TCP", 112) // 2-byte length + 12-byte DNS header
                .with_fields(vec![
                    FieldDef::new("length", 0, 16, FieldType::Uint)
                        .with_endian(Endian::Big)
                        .with_default_value("12"),
                    FieldDef::new("transaction_id", 16, 16, FieldType::Uint)
                        .with_endian(Endian::Big),
                    FieldDef::new("flags", 32, 16, FieldType::Flags)
                        .with_endian(Endian::Big)
                        .with_default_value("256"), // 0x0100 = standard query
                    FieldDef::new("questions", 48, 16, FieldType::Uint)
                        .with_endian(Endian::Big)
                        .with_default_value("1"),
                    FieldDef::new("answer_rrs", 64, 16, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("authority_rrs", 80, 16, FieldType::Uint)
                        .with_endian(Endian::Big),
                    FieldDef::new("additional_rrs", 96, 16, FieldType::Uint)
                        .with_endian(Endian::Big),
                ]),
        ),
        // ── ECHO (Echo Protocol) ── RFC 862
        "ECHO" => Some(
            ProtocolDef::new("ECHO", 32) // 4 bytes of echo data
                .with_fields(vec![FieldDef::new("data", 0, 32, FieldType::Uint)
                    .with_endian(Endian::Big)
                    .with_default_value("1")]),
        ),
        // ── DISCARD (Discard Protocol) ── RFC 863
        "DISCARD" => Some(ProtocolDef::new("DISCARD", 32).with_fields(vec![
            FieldDef::new("data", 0, 32, FieldType::Uint).with_endian(Endian::Big),
        ])),
        // ── CHARGEN (Character Generator) ── RFC 864
        "CHARGEN" => Some(ProtocolDef::new("CHARGEN", 32).with_fields(vec![
                    FieldDef::new("data", 0, 32, FieldType::Uint)
                        .with_endian(Endian::Big)
                        .with_default_value("538976288"), // " 0 " = 0x20203020
                ])),
        // ── DAYTIME (Daytime Protocol) ── RFC 867
        "DAYTIME" => Some(ProtocolDef::new("DAYTIME", 32).with_fields(vec![
            FieldDef::new("data", 0, 32, FieldType::Uint).with_endian(Endian::Big),
        ])),
        // ── IPX (Internetwork Packet Exchange) ── Novell
        "IPX" => Some(
            ProtocolDef::new("IPX", 240) // 30 bytes
                .with_fields(vec![
                    FieldDef::new("checksum", 0, 16, FieldType::Uint)
                        .with_endian(Endian::Big)
                        .with_default_value("65535"), // 0xFFFF = no checksum
                    FieldDef::new("length", 16, 16, FieldType::Uint)
                        .with_endian(Endian::Big)
                        .with_default_value("30"),
                    FieldDef::new("transport_control", 32, 8, FieldType::Uint),
                    FieldDef::new("packet_type", 40, 8, FieldType::Uint),
                    FieldDef::new("dst_network", 48, 32, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("dst_node", 80, 48, FieldType::MacAddr).with_endian(Endian::Big),
                    FieldDef::new("dst_socket", 128, 16, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("src_network", 144, 32, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("src_node", 176, 48, FieldType::MacAddr).with_endian(Endian::Big),
                    FieldDef::new("src_socket", 224, 16, FieldType::Uint).with_endian(Endian::Big),
                ]),
        ),
        // ── LLAP (LocalTalk Link Access Protocol) ── 3-byte bridging header
        // tshark inserts an LLAP layer between Ethernet (0x809B) and DDP.
        // Modelled as its own layer so the AppleTalk/DDP header aligns with
        // tshark's `ddp` PDML proto during round-trip validation.
        "LLAP" => Some(
            ProtocolDef::new("LLAP", 24)
                .with_fields(vec![
                    FieldDef::new("dst", 0, 8, FieldType::Uint)
                        .with_default_value("1"),
                    FieldDef::new("src", 8, 8, FieldType::Uint)
                        .with_default_value("2"),
                    FieldDef::new("type", 16, 8, FieldType::Enum)
                        .with_default_value("2"), // 2 = DDP
                ]),
        ),
        // ── AppleTalk (long-form DDP) ── carried under LLAP (EtherType 0x809B)
        // Datagram Delivery Protocol long header, 13 bytes = 104 bits. Field
        // offsets/sizes mirror tshark's ddp.* leaf fields.
        "AppleTalk" => Some(
            ProtocolDef::new("AppleTalk", 104)
                .with_fields(vec![
                    // 2b unused | 4b hop count | 10b datagram length
                    FieldDef::new("unused", 0, 2, FieldType::Pad),
                    FieldDef::new("hop_count", 2, 4, FieldType::Uint),
                    FieldDef::new("length", 6, 10, FieldType::Uint)
                        .with_endian(Endian::Big)
                        .with_default_value("21"),
                    FieldDef::new("checksum", 16, 16, FieldType::Uint)
                        .with_endian(Endian::Big),
                    FieldDef::new("dst_net", 32, 16, FieldType::Uint)
                        .with_endian(Endian::Big)
                        .with_default_value("100"),
                    FieldDef::new("src_net", 48, 16, FieldType::Uint)
                        .with_endian(Endian::Big)
                        .with_default_value("200"),
                    FieldDef::new("dst_node", 64, 8, FieldType::Uint)
                        .with_default_value("1"),
                    FieldDef::new("src_node", 72, 8, FieldType::Uint)
                        .with_default_value("2"),
                    FieldDef::new("dst_socket", 80, 8, FieldType::Uint)
                        .with_default_value("2"),
                    FieldDef::new("src_socket", 88, 8, FieldType::Uint)
                        .with_default_value("1"),
                    FieldDef::new("ddp_type", 96, 8, FieldType::Enum)
                        .with_default_value("2"), // 2 = NBP
                ]),
        ),
        // ── FCoE (Fibre Channel over Ethernet) ── FC-BB-5
        "FCoE" => Some(
            ProtocolDef::new("FCoE", 112) // 14-byte FCoE header
                .with_fields(vec![
                    FieldDef::new("version", 0, 4, FieldType::Uint),
                    FieldDef::new("reserved", 4, 100, FieldType::Uint),
                    FieldDef::new("sof", 104, 8, FieldType::Uint).with_default_value("46"), // 0x2E = SOFi3
                ]),
        ),
        // ── AVTP (Audio Video Transport Protocol) ── IEEE 1722
        "AVTP" => Some(
            ProtocolDef::new("AVTP", 96) // 12-byte common header
                .with_fields(vec![
                    FieldDef::new("subtype", 0, 8, FieldType::Uint),
                    FieldDef::new("sv_ver_mr_tv", 8, 8, FieldType::Flags),
                    FieldDef::new("sequence_num", 16, 8, FieldType::Uint),
                    FieldDef::new("reserved_tu", 24, 8, FieldType::Uint),
                    FieldDef::new("stream_id", 32, 64, FieldType::Uint).with_endian(Endian::Big),
                ]),
        ),
        // ── L2TPv3 (Layer 2 Tunneling Protocol v3) ── RFC 3931
        "L2TPv3" => Some(
            ProtocolDef::new("L2TPv3", 96) // 12-byte header (IP encap)
                .with_fields(vec![
                    FieldDef::new("session_id", 0, 32, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("cookie", 32, 64, FieldType::Uint).with_endian(Endian::Big),
                ]),
        ),
        // ── Y1731 (Ethernet OAM) ── IEEE 802.1ag / ITU-T Y.1731
        "Y1731" => Some(
            ProtocolDef::new("Y1731", 32) // 4-byte common OAM header
                .with_fields(vec![
                    FieldDef::new("md_level", 0, 3, FieldType::Uint),
                    FieldDef::new("version", 3, 5, FieldType::Uint),
                    FieldDef::new("opcode", 8, 8, FieldType::Uint).with_default_value("1"), // CCM
                    FieldDef::new("flags", 16, 8, FieldType::Flags),
                    FieldDef::new("first_tlv_offset", 24, 8, FieldType::Uint)
                        .with_default_value("70"),
                ]),
        ),
        // ── GRE6 (GRE over IPv6) ── same GRE header, routed via IPv6
        "GRE6" => Some(
            ProtocolDef::new("GRE6", 32) // 4-byte minimal GRE
                .with_fields(vec![
                    FieldDef::new("flags", 0, 16, FieldType::Flags).with_endian(Endian::Big),
                    FieldDef::new("protocol_type", 16, 16, FieldType::Enum)
                        .with_endian(Endian::Big)
                        .with_default_value("2048"), // 0x0800 = IPv4
                ])
                .with_dispatch_field("protocol_type"),
        ),
        // ── DNP3 (Distributed Network Protocol 3.0) ── IEEE 1815
        "DNP3" => Some(
            ProtocolDef::new("DNP3", 80) // 10-byte data link header
                .with_fields(vec![
                    FieldDef::new("start", 0, 16, FieldType::Uint)
                        .with_endian(Endian::Big)
                        .with_default_value("1478"), // 0x0564
                    FieldDef::new("length", 16, 8, FieldType::Uint).with_default_value("5"),
                    FieldDef::new("control", 24, 8, FieldType::Uint).with_default_value("196"), // 0xC4 = DIR=1, PRM=1, FCV=0, FC=4
                    FieldDef::new("destination", 32, 16, FieldType::Uint)
                        .with_endian(Endian::Little), // DNP3 uses little-endian!
                    FieldDef::new("source", 48, 16, FieldType::Uint).with_endian(Endian::Little),
                    FieldDef::new("crc", 64, 16, FieldType::Uint).with_endian(Endian::Little),
                ]),
        ),

        // ═══════════════════════════════════════════════════════════
        //  Bucket 3: Sub-protocols inheriting parent structure
        // ═══════════════════════════════════════════════════════════

        // ── HCI_CMD (HCI Command packet, child of HCI type=0x01) ──
        "HCI_CMD" => Some(
            ProtocolDef::new("HCI_CMD", 24) // 3-byte header
                .with_fields(vec![
                    FieldDef::new("opcode", 0, 16, FieldType::Uint).with_endian(Endian::Little),
                    FieldDef::new("param_len", 16, 8, FieldType::Uint),
                ]),
        ),
        // ── HCI_SCO (HCI Synchronous data, child of HCI type=0x03) ──
        "HCI_SCO" => Some(
            ProtocolDef::new("HCI_SCO", 24) // 3-byte header
                .with_fields(vec![
                    FieldDef::new("handle", 0, 12, FieldType::Uint).with_endian(Endian::Little),
                    FieldDef::new("status", 12, 4, FieldType::Uint),
                    FieldDef::new("dlen", 16, 8, FieldType::Uint),
                ]),
        ),
        // ── HCI_Event (HCI Event packet, child of HCI type=0x04) ──
        "HCI_Event" => Some(
            ProtocolDef::new("HCI_Event", 16) // 2-byte header
                .with_fields(vec![
                    FieldDef::new("event_code", 0, 8, FieldType::Uint).with_default_value("14"), // Command Complete (0x0E)
                    FieldDef::new("param_len", 8, 8, FieldType::Uint),
                ]),
        ),
        // ── HCI_ISO (HCI ISO data, child of HCI type=0x05) ──
        "HCI_ISO" => Some(
            ProtocolDef::new("HCI_ISO", 32) // 4-byte header
                .with_fields(vec![
                    FieldDef::new("handle_flags", 0, 16, FieldType::Uint)
                        .with_endian(Endian::Little),
                    FieldDef::new("dlen", 16, 16, FieldType::Uint).with_endian(Endian::Little),
                ]),
        ),
        // ── BT_ATT (Attribute Protocol, child of L2CAP cid=0x0004) ──
        "BT_ATT" => Some(ProtocolDef::new("BT_ATT", 8).with_fields(vec![
            FieldDef::new("opcode", 0, 8, FieldType::Uint).with_default_value("2"), // Exchange MTU Request
        ])),
        // ── BT_SMP (Security Manager Protocol, child of L2CAP cid=0x0006) ──
        "BT_SMP" => Some(
            ProtocolDef::new("BT_SMP", 56) // 7 bytes for Pairing Request
                .with_fields(vec![
                    FieldDef::new("code", 0, 8, FieldType::Uint).with_default_value("1"), // Pairing Request
                    FieldDef::new("io_capability", 8, 8, FieldType::Uint),
                    FieldDef::new("oob_flag", 16, 8, FieldType::Uint),
                    FieldDef::new("auth_req", 24, 8, FieldType::Uint),
                    FieldDef::new("max_key_size", 32, 8, FieldType::Uint).with_default_value("16"),
                    FieldDef::new("init_key_dist", 40, 8, FieldType::Uint),
                    FieldDef::new("resp_key_dist", 48, 8, FieldType::Uint),
                ]),
        ),
        // ── LMP (Link Manager Protocol, Bluetooth) ──
        "LMP" => Some(ProtocolDef::new("LMP", 16).with_fields(vec![
            FieldDef::new("tid_opcode", 0, 8, FieldType::Uint).with_default_value("3"), // TID=0, opcode=3 (LMP_accepted)
            FieldDef::new("content", 8, 8, FieldType::Uint),
        ])),
        // ── PPP_LCP (Link Control Protocol, PPP 0xC021) ──
        "PPP_LCP" => Some(ProtocolDef::new("PPP_LCP", 32).with_fields(vec![
                    FieldDef::new("code", 0, 8, FieldType::Uint)
                        .with_default_value("1"), // Configure-Request
                    FieldDef::new("identifier", 8, 8, FieldType::Uint)
                        .with_default_value("1"),
                    FieldDef::new("length", 16, 16, FieldType::Uint).with_endian(Endian::Big)
                        .with_default_value("4"),
                ])),
        // ── PPP_IPCP (IP Control Protocol, PPP 0x8021) ──
        "PPP_IPCP" => Some(ProtocolDef::new("PPP_IPCP", 32).with_fields(vec![
                    FieldDef::new("code", 0, 8, FieldType::Uint)
                        .with_default_value("1"), // Configure-Request
                    FieldDef::new("identifier", 8, 8, FieldType::Uint)
                        .with_default_value("1"),
                    FieldDef::new("length", 16, 16, FieldType::Uint).with_endian(Endian::Big)
                        .with_default_value("4"),
                ])),
        // ── PPP_IPv6CP (IPv6 Control Protocol, PPP 0x8057) ──
        "PPP_IPv6CP" => Some(ProtocolDef::new("PPP_IPv6CP", 32).with_fields(vec![
                    FieldDef::new("code", 0, 8, FieldType::Uint)
                        .with_default_value("1"),
                    FieldDef::new("identifier", 8, 8, FieldType::Uint)
                        .with_default_value("1"),
                    FieldDef::new("length", 16, 16, FieldType::Uint).with_endian(Endian::Big)
                        .with_default_value("4"),
                ])),
        // ── PPP_CCP (Compression Control Protocol, PPP 0x80FD) ──
        "PPP_CCP" => Some(ProtocolDef::new("PPP_CCP", 32).with_fields(vec![
                    FieldDef::new("code", 0, 8, FieldType::Uint)
                        .with_default_value("1"),
                    FieldDef::new("identifier", 8, 8, FieldType::Uint)
                        .with_default_value("1"),
                    FieldDef::new("length", 16, 16, FieldType::Uint).with_endian(Endian::Big)
                        .with_default_value("4"),
                ])),
        // ── PPP_CHAP (Challenge Handshake Auth, PPP 0xC223) ──
        "PPP_CHAP" => Some(ProtocolDef::new("PPP_CHAP", 32).with_fields(vec![
                    FieldDef::new("code", 0, 8, FieldType::Uint)
                        .with_default_value("1"), // Challenge
                    FieldDef::new("identifier", 8, 8, FieldType::Uint)
                        .with_default_value("1"),
                    FieldDef::new("length", 16, 16, FieldType::Uint).with_endian(Endian::Big)
                        .with_default_value("4"),
                ])),
        // ── InfiniBand sub-protocols (children of IB_BTH via opcode) ──
        "IB_DETH" => Some(
            ProtocolDef::new("IB_DETH", 64) // 8 bytes
                .with_fields(vec![
                    FieldDef::new("qkey", 0, 32, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("src_qp", 32, 32, FieldType::Uint).with_endian(Endian::Big),
                ]),
        ),
        "IB_RETH" => Some(
            ProtocolDef::new("IB_RETH", 128) // 16 bytes
                .with_fields(vec![
                    FieldDef::new("va", 0, 64, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("r_key", 64, 32, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("dma_len", 96, 32, FieldType::Uint).with_endian(Endian::Big),
                ]),
        ),
        "IB_AETH" => Some(
            ProtocolDef::new("IB_AETH", 32) // 4 bytes
                .with_fields(vec![
                    FieldDef::new("syndrome", 0, 8, FieldType::Uint),
                    FieldDef::new("msn", 8, 24, FieldType::Uint).with_endian(Endian::Big),
                ]),
        ),
        "IB_RDETH" => Some(
            ProtocolDef::new("IB_RDETH", 32) // 4 bytes
                .with_fields(vec![
                    FieldDef::new("reserved", 0, 8, FieldType::Pad),
                    FieldDef::new("ee_context", 8, 24, FieldType::Uint).with_endian(Endian::Big),
                ]),
        ),
        "IB_AtomicETH" => Some(
            ProtocolDef::new("IB_AtomicETH", 224) // 28 bytes
                .with_fields(vec![
                    FieldDef::new("va", 0, 64, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("r_key", 64, 32, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("swap_or_add", 96, 64, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("compare", 160, 64, FieldType::Uint).with_endian(Endian::Big),
                ]),
        ),
        "IB_ImmDt" => Some(
            ProtocolDef::new("IB_ImmDt", 32) // 4 bytes
                .with_fields(vec![
                    FieldDef::new("data", 0, 32, FieldType::Uint).with_endian(Endian::Big)
                ]),
        ),
        "IB_MAD" => Some(
            ProtocolDef::new("IB_MAD", 192) // 24-byte common MAD header
                .with_fields(vec![
                    FieldDef::new("base_version", 0, 8, FieldType::Uint).with_default_value("1"),
                    FieldDef::new("mgmt_class", 8, 8, FieldType::Uint).with_default_value("1"), // Subnet Management
                    FieldDef::new("class_version", 16, 8, FieldType::Uint).with_default_value("1"),
                    FieldDef::new("method", 24, 8, FieldType::Uint).with_default_value("1"), // Get
                    FieldDef::new("status", 32, 16, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("class_specific", 48, 16, FieldType::Uint)
                        .with_endian(Endian::Big),
                    FieldDef::new("transaction_id", 64, 64, FieldType::Uint)
                        .with_endian(Endian::Big),
                    FieldDef::new("attr_id", 128, 16, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("reserved", 144, 16, FieldType::Pad),
                    FieldDef::new("attr_mod", 160, 32, FieldType::Uint).with_endian(Endian::Big),
                ]),
        ),
        // ── CAN sub-protocols ──
        "CAN_J1939" => Some(
            ProtocolDef::new("CAN_J1939", 128) // same frame as CAN
                .with_fields(vec![
                    FieldDef::new("can_id", 0, 32, FieldType::Uint)
                        .with_endian(Endian::Little)
                        .with_default_value("2566914048"), // PGN 0xFECA (Address Claimed) with EFF
                    FieldDef::new("len", 32, 8, FieldType::Uint).with_default_value("8"),
                    FieldDef::new("pad", 40, 8, FieldType::Pad),
                    FieldDef::new("res", 48, 16, FieldType::Pad),
                    FieldDef::new("data", 64, 64, FieldType::Bytes),
                ]),
        ),
        "CAN_OBD2" => Some(ProtocolDef::new("CAN_OBD2", 128).with_fields(vec![
                    FieldDef::new("can_id", 0, 32, FieldType::Uint).with_endian(Endian::Little)
                        .with_default_value("2024"), // 0x7E8 = OBD-II response
                    FieldDef::new("len", 32, 8, FieldType::Uint).with_default_value("8"),
                    FieldDef::new("pad", 40, 8, FieldType::Pad),
                    FieldDef::new("res", 48, 16, FieldType::Pad),
                    FieldDef::new("data", 64, 64, FieldType::Bytes),
                ])),
        "CAN_TP" => Some(ProtocolDef::new("CAN_TP", 128).with_fields(vec![
            FieldDef::new("can_id", 0, 32, FieldType::Uint).with_endian(Endian::Little),
            FieldDef::new("len", 32, 8, FieldType::Uint).with_default_value("8"),
            FieldDef::new("pad", 40, 8, FieldType::Pad),
            FieldDef::new("res", 48, 16, FieldType::Pad),
            FieldDef::new("data", 64, 64, FieldType::Bytes),
        ])),

        // ═══════════════════════════════════════════════════════════
        //  Bucket 5: Protocols with tshark dissectors (mapping fixes)
        // ═══════════════════════════════════════════════════════════

        // ── ERSPAN (Encapsulated Remote SPAN, via GRE) ──
        "ERSPAN" => Some(
            ProtocolDef::new("ERSPAN", 64) // Type II header (8 bytes)
                .with_fields(vec![
                    FieldDef::new("ver_vlan", 0, 16, FieldType::Uint)
                        .with_endian(Endian::Big)
                        .with_default_value("4096"), // version=1, vlan=0
                    FieldDef::new("cos_en_t_session", 16, 16, FieldType::Uint)
                        .with_endian(Endian::Big),
                    FieldDef::new("reserved", 32, 12, FieldType::Pad),
                    FieldDef::new("index", 44, 20, FieldType::Uint).with_endian(Endian::Big),
                ]),
        ),
        // ── VXLAN_GBP (VXLAN with Group Based Policy) ──
        "VXLAN_GBP" => Some(
            ProtocolDef::new("VXLAN_GBP", 64) // 8-byte VXLAN header with GBP flag
                .with_fields(vec![
                    FieldDef::new("flags", 0, 8, FieldType::Flags).with_default_value("136"), // 0x88: I=1, G=1 (GBP flag)
                    FieldDef::new("reserved1", 8, 8, FieldType::Pad),
                    FieldDef::new("group_policy_id", 16, 16, FieldType::Uint)
                        .with_endian(Endian::Big),
                    FieldDef::new("vni", 32, 24, FieldType::Uint)
                        .with_endian(Endian::Big)
                        .with_default_value("100"),
                    FieldDef::new("reserved2", 56, 8, FieldType::Pad),
                ]),
        ),
        // ── SDP (Session Description Protocol, text but has PDML fields) ──
        "SDP" => Some(
            ProtocolDef::new("SDP", 0) // text protocol, minimal stub
                .with_fields(vec![FieldDef::new("version", 0, 0, FieldType::Uint)]),
        ),
        // ── GVRP (GARP VLAN Registration Protocol) ── 802.1Q
        "GVRP" => Some(
            ProtocolDef::new("GVRP", 16) // GARP PDU header
                .with_fields(vec![
                    FieldDef::new("attribute_type", 0, 8, FieldType::Uint).with_default_value("1"), // VLAN attribute
                    FieldDef::new("attribute_length", 8, 8, FieldType::Uint),
                ]),
        ),
        // ── MSTP (Multiple Spanning Tree Protocol) ── 802.1s
        // ── STP variants (all share BPDU structure, differ by version/flags) ──
        "RSTP" => Some(
            ProtocolDef::new("RSTP", 280) // 35-byte BPDU
                .with_fields(vec![
                    FieldDef::new("protocol_id", 0, 16, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("version", 16, 8, FieldType::Uint).with_default_value("2"), // RSTP
                    FieldDef::new("type", 24, 8, FieldType::Uint).with_default_value("2"), // RST BPDU
                    FieldDef::new("flags", 32, 8, FieldType::Flags),
                    FieldDef::new("root_id", 40, 64, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("root_path_cost", 104, 32, FieldType::Uint)
                        .with_endian(Endian::Big),
                    FieldDef::new("bridge_id", 136, 64, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("port_id", 200, 16, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("message_age", 216, 16, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("max_age", 232, 16, FieldType::Uint)
                        .with_endian(Endian::Big)
                        .with_default_value("5120"), // 20 seconds (in 1/256ths)
                    FieldDef::new("hello_time", 248, 16, FieldType::Uint)
                        .with_endian(Endian::Big)
                        .with_default_value("512"), // 2 seconds
                    FieldDef::new("forward_delay", 264, 16, FieldType::Uint)
                        .with_endian(Endian::Big)
                        .with_default_value("3840"), // 15 seconds
                ]),
        ),
        "PVST" => Some(
            ProtocolDef::new("PVST", 280) // same BPDU as STP, different encapsulation
                .with_fields(vec![
                    FieldDef::new("protocol_id", 0, 16, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("version", 16, 8, FieldType::Uint),
                    FieldDef::new("type", 24, 8, FieldType::Uint),
                    FieldDef::new("flags", 32, 8, FieldType::Flags),
                    FieldDef::new("root_id", 40, 64, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("root_path_cost", 104, 32, FieldType::Uint)
                        .with_endian(Endian::Big),
                    FieldDef::new("bridge_id", 136, 64, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("port_id", 200, 16, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("message_age", 216, 16, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("max_age", 232, 16, FieldType::Uint)
                        .with_endian(Endian::Big)
                        .with_default_value("5120"),
                    FieldDef::new("hello_time", 248, 16, FieldType::Uint)
                        .with_endian(Endian::Big)
                        .with_default_value("512"),
                    FieldDef::new("forward_delay", 264, 16, FieldType::Uint)
                        .with_endian(Endian::Big)
                        .with_default_value("3840"),
                ]),
        ),
        "MSTP" => Some(
            ProtocolDef::new("MSTP", 280) // BPDU with version=3
                .with_fields(vec![
                    FieldDef::new("protocol_id", 0, 16, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("version", 16, 8, FieldType::Uint).with_default_value("3"), // MSTP
                    FieldDef::new("type", 24, 8, FieldType::Uint).with_default_value("2"),
                    FieldDef::new("flags", 32, 8, FieldType::Flags),
                    FieldDef::new("root_id", 40, 64, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("root_path_cost", 104, 32, FieldType::Uint)
                        .with_endian(Endian::Big),
                    FieldDef::new("bridge_id", 136, 64, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("port_id", 200, 16, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("message_age", 216, 16, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("max_age", 232, 16, FieldType::Uint)
                        .with_endian(Endian::Big)
                        .with_default_value("5120"),
                    FieldDef::new("hello_time", 248, 16, FieldType::Uint)
                        .with_endian(Endian::Big)
                        .with_default_value("512"),
                    FieldDef::new("forward_delay", 264, 16, FieldType::Uint)
                        .with_endian(Endian::Big)
                        .with_default_value("3840"),
                ]),
        ),
        // ── sFlow (sampled flow) ──
        "sFlow" => Some(
            ProtocolDef::new("sFlow", 224) // 28-byte v5 header
                .with_fields(vec![
                    FieldDef::new("version", 0, 32, FieldType::Uint)
                        .with_endian(Endian::Big)
                        .with_default_value("5"),
                    FieldDef::new("agent_address_type", 32, 32, FieldType::Uint)
                        .with_endian(Endian::Big)
                        .with_default_value("1"), // IPv4
                    FieldDef::new("agent_address", 64, 32, FieldType::Uint)
                        .with_endian(Endian::Big),
                    FieldDef::new("sub_agent_id", 96, 32, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("sequence_number", 128, 32, FieldType::Uint)
                        .with_endian(Endian::Big),
                    FieldDef::new("uptime", 160, 32, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("num_samples", 192, 32, FieldType::Uint).with_endian(Endian::Big),
                ]),
        ),

        // ── SOCKS (SOCKSv5 handshake) ──
        "SOCKS" => Some(
            ProtocolDef::new("SOCKS", 24) // 3-byte v5 greeting
                .with_fields(vec![
                    FieldDef::new("version", 0, 8, FieldType::Uint).with_default_value("5"),
                    FieldDef::new("nmethods", 8, 8, FieldType::Uint).with_default_value("1"),
                    FieldDef::new("methods", 16, 8, FieldType::Uint), // 0x00 = no auth
                ]),
        ),
        // ── IRC (Internet Relay Chat) ──
        "IRC" => Some(ProtocolDef::new("IRC", 0).with_fields(vec![FieldDef::new(
            "command",
            0,
            0,
            FieldType::Uint,
        )])),
        // ── TACACS (Terminal Access Controller, RFC 8907) ──
        "TACACS" => Some(
            ProtocolDef::new("TACACS", 96) // 12-byte header
                .with_fields(vec![
                    FieldDef::new("major_version", 0, 4, FieldType::Uint).with_default_value("12"), // major=0xC
                    FieldDef::new("minor_version", 4, 4, FieldType::Uint),
                    FieldDef::new("type", 8, 8, FieldType::Uint).with_default_value("1"), // Authentication
                    FieldDef::new("seq_no", 16, 8, FieldType::Uint).with_default_value("1"),
                    FieldDef::new("flags", 24, 8, FieldType::Flags).with_default_value("1"), // TAC_PLUS_UNENCRYPTED_FLAG
                    FieldDef::new("session_id", 32, 32, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("length", 64, 32, FieldType::Uint).with_endian(Endian::Big),
                ]),
        ),
        // ── MMRP (Multiple MAC Registration Protocol, IEEE 802.1ak) ── 0x88F6
        // Same MRPDU framing as MVRP; the representative message carries a MAC
        // Address attribute (6-byte value) with one VectorAttribute.
        "MMRP" => Some(
            ProtocolDef::new("MMRP", 8)
                .with_fields(vec![FieldDef::new("protocol_version", 0, 8, FieldType::Uint)])
                .with_repeat(RepeatGroup {
                    name: "message".into(),
                    start_bits: 8,
                    element: vec![
                        FieldDef::new("attribute_type", 0, 8, FieldType::Uint)
                            .with_default_value("2"), // MAC Address
                        FieldDef::new("attribute_length", 8, 8, FieldType::Uint)
                            .with_default_value("6"), // MAC = 6 bytes
                        FieldDef::new("vector_header", 16, 16, FieldType::Uint)
                            .with_endian(Endian::Big)
                            .with_default_value("1"),
                        FieldDef::new("first_value", 32, 48, FieldType::MacAddr)
                            .with_endian(Endian::Big),
                        FieldDef::new("vector", 80, 8, FieldType::Uint),
                        FieldDef::new("attr_end_mark", 88, 16, FieldType::Uint)
                            .with_endian(Endian::Big),
                    ],
                    element_size: ElementSize::Fixed(104),
                    terminator: RepeatTerm::EndMark {
                        size_bits: 16,
                        value: 0,
                    },
                    sample_count: 1,
                }),
        ),

        // ── UpperPDU (virtual, 0 bits, root DLT=252) ──
        "UpperPDU" => Some(ProtocolDef::new("UpperPDU", 0)),

        // ── Netlink SkMemInfo (kernel SK_MEMINFO_* enum, __u32[9]) ──
        "NL_Diag_SkMemInfo" => Some(ProtocolDef::new("NL_Diag_SkMemInfo", 288).with_fields(vec![
            FieldDef::new("rmem_alloc", 0, 32, FieldType::Uint).with_endian(Endian::Little),
            FieldDef::new("rcv_buf", 32, 32, FieldType::Uint).with_endian(Endian::Little),
            FieldDef::new("wmem_alloc", 64, 32, FieldType::Uint).with_endian(Endian::Little),
            FieldDef::new("snd_buf", 96, 32, FieldType::Uint).with_endian(Endian::Little),
            FieldDef::new("fwd_alloc", 128, 32, FieldType::Uint).with_endian(Endian::Little),
            FieldDef::new("wmem_queued", 160, 32, FieldType::Uint).with_endian(Endian::Little),
            FieldDef::new("optmem", 192, 32, FieldType::Uint).with_endian(Endian::Little),
            FieldDef::new("backlog", 224, 32, FieldType::Uint).with_endian(Endian::Little),
            FieldDef::new("drops", 256, 32, FieldType::Uint).with_endian(Endian::Little),
        ])),

        // ── iSCSI BHS (384 bits = 48 bytes, dispatch on opcode) ──
        "iSCSI" => Some(
            ProtocolDef::new("iSCSI", 384)
                .with_fields(vec![
                    FieldDef::new("opcode", 0, 8, FieldType::Enum).with_dispatch(),
                    FieldDef::new("flags", 8, 8, FieldType::Uint),
                    FieldDef::new("rsvd2", 16, 16, FieldType::Pad),
                    FieldDef::new("hlength", 32, 8, FieldType::Uint),
                    FieldDef::new("dlength", 40, 24, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("lun", 64, 64, FieldType::Bytes),
                    FieldDef::new("itt", 128, 32, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("other", 160, 224, FieldType::Bytes),
                ])
                .with_dispatch_field("opcode"),
        ),
        // ── RoCEv2: BTH over UDP:4791 (96 bits, dispatch on opcode) ──
        "RoCEv2" => Some(
            ProtocolDef::new("RoCEv2", 96)
                .with_fields(vec![
                    FieldDef::new("opcode", 0, 8, FieldType::Enum).with_dispatch(),
                    FieldDef::new("se_m_flags", 8, 8, FieldType::Uint),
                    FieldDef::new("pkey", 16, 16, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("dest_qp", 32, 32, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("ack_psn", 64, 32, FieldType::Uint).with_endian(Endian::Big),
                ])
                .with_dispatch_field("opcode"),
        ),
        // ── NVMe/TCP common PDU header (64 bits, dispatch on type) ──
        "NVMe_TCP" => Some(
            ProtocolDef::new("NVMe_TCP", 64)
                .with_fields(vec![
                    FieldDef::new("type", 0, 8, FieldType::Enum).with_dispatch(),
                    FieldDef::new("flags", 8, 8, FieldType::Uint),
                    FieldDef::new("hlen", 16, 8, FieldType::Uint),
                    FieldDef::new("pdo", 24, 8, FieldType::Uint),
                    FieldDef::new("plen", 32, 32, FieldType::Uint).with_endian(Endian::Little),
                ])
                .with_dispatch_field("type"),
        ),
        // ── NVMe/TCP PDU overlays: each specific PDU re-describes the common
        //    header's own bytes (the generic header *is* the specific PDU's
        //    first 8 bytes — flattened from linux/nvme-tcp.h) ──
        "NVMe_TCP_ICReq" => Some(
            ProtocolDef::new("NVMe_TCP_ICReq", 128)
                .with_fields(vec![
                    FieldDef::new("type", 0, 8, FieldType::Enum).with_dispatch(),
                    FieldDef::new("flags", 8, 8, FieldType::Uint),
                    FieldDef::new("hlen", 16, 8, FieldType::Uint),
                    FieldDef::new("pdo", 24, 8, FieldType::Uint),
                    FieldDef::new("plen", 32, 32, FieldType::Uint).with_endian(Endian::Little),
                    FieldDef::new("pfv", 64, 16, FieldType::Uint).with_endian(Endian::Little),
                    FieldDef::new("hpda", 80, 8, FieldType::Uint),
                    FieldDef::new("digest", 88, 8, FieldType::Uint),
                    FieldDef::new("maxr2t", 96, 32, FieldType::Uint).with_endian(Endian::Little),
                ])
                .with_dispatch_field("type"),
        ),
        "NVMe_TCP_ICResp" => Some(
            ProtocolDef::new("NVMe_TCP_ICResp", 128)
                .with_fields(vec![
                    FieldDef::new("type", 0, 8, FieldType::Enum).with_dispatch(),
                    FieldDef::new("flags", 8, 8, FieldType::Uint),
                    FieldDef::new("hlen", 16, 8, FieldType::Uint),
                    FieldDef::new("pdo", 24, 8, FieldType::Uint),
                    FieldDef::new("plen", 32, 32, FieldType::Uint).with_endian(Endian::Little),
                    FieldDef::new("pfv", 64, 16, FieldType::Uint).with_endian(Endian::Little),
                    FieldDef::new("cpda", 80, 8, FieldType::Uint),
                    FieldDef::new("digest", 88, 8, FieldType::Uint),
                    FieldDef::new("maxdata", 96, 32, FieldType::Uint).with_endian(Endian::Little),
                ])
                .with_dispatch_field("type"),
        ),
        "NVMe_TCP_R2T" => Some(
            ProtocolDef::new("NVMe_TCP_R2T", 192)
                .with_fields(vec![
                    FieldDef::new("type", 0, 8, FieldType::Enum).with_dispatch(),
                    FieldDef::new("flags", 8, 8, FieldType::Uint),
                    FieldDef::new("hlen", 16, 8, FieldType::Uint),
                    FieldDef::new("pdo", 24, 8, FieldType::Uint),
                    FieldDef::new("plen", 32, 32, FieldType::Uint).with_endian(Endian::Little),
                    FieldDef::new("command_id", 64, 16, FieldType::Uint),
                    FieldDef::new("ttag", 80, 16, FieldType::Uint),
                    FieldDef::new("r2t_offset", 96, 32, FieldType::Uint)
                        .with_endian(Endian::Little),
                    FieldDef::new("r2t_length", 128, 32, FieldType::Uint)
                        .with_endian(Endian::Little),
                ])
                .with_dispatch_field("type"),
        ),
        "NVMe_TCP_Data" => Some(
            ProtocolDef::new("NVMe_TCP_Data", 192)
                .with_fields(vec![
                    FieldDef::new("type", 0, 8, FieldType::Enum).with_dispatch(),
                    FieldDef::new("flags", 8, 8, FieldType::Uint),
                    FieldDef::new("hlen", 16, 8, FieldType::Uint),
                    FieldDef::new("pdo", 24, 8, FieldType::Uint),
                    FieldDef::new("plen", 32, 32, FieldType::Uint).with_endian(Endian::Little),
                    FieldDef::new("command_id", 64, 16, FieldType::Uint),
                    FieldDef::new("ttag", 80, 16, FieldType::Uint),
                    FieldDef::new("data_offset", 96, 32, FieldType::Uint)
                        .with_endian(Endian::Little),
                    FieldDef::new("data_length", 128, 32, FieldType::Uint)
                        .with_endian(Endian::Little),
                ])
                .with_dispatch_field("type"),
        ),
        "NVMe_TCP_Rsp" => Some(
            ProtocolDef::new("NVMe_TCP_Rsp", 192)
                .with_fields(vec![
                    FieldDef::new("type", 0, 8, FieldType::Enum).with_dispatch(),
                    FieldDef::new("flags", 8, 8, FieldType::Uint),
                    FieldDef::new("hlen", 16, 8, FieldType::Uint),
                    FieldDef::new("pdo", 24, 8, FieldType::Uint),
                    FieldDef::new("plen", 32, 32, FieldType::Uint).with_endian(Endian::Little),
                    FieldDef::new("result", 64, 64, FieldType::Uint).with_endian(Endian::Little),
                    FieldDef::new("sq_head", 128, 16, FieldType::Uint).with_endian(Endian::Little),
                    FieldDef::new("sq_id", 144, 16, FieldType::Uint).with_endian(Endian::Little),
                    FieldDef::new("command_id", 160, 16, FieldType::Uint),
                    FieldDef::new("status", 176, 16, FieldType::Uint).with_endian(Endian::Little),
                ])
                .with_dispatch_field("type"),
        ),
        // ── CIP (EtherNet/IP Common Industrial Protocol message: service
        // byte + request path; only the unconnected-message header is
        // fixed — IEs and the path itself are out of scope) ──
        "CIP" => Some(ProtocolDef::new("CIP", 16).with_fields(vec![
            FieldDef::new("service", 0, 8, FieldType::Enum)
                .with_endian(Endian::Big)
                .with_default_value("1"), // Get Attributes All
            FieldDef::new("request_path_size", 8, 8, FieldType::Uint)
                .with_endian(Endian::Big)
                .with_default_value("0"),
        ])),
        // ── E-LMI (MEF 16): version + message type + first IE header ──
        // ── RDMA_CM (iWARP MPA Request frame, RFC 5044) ──
        // Matches tshark's iwarp_mpa oracle field-for-field: the 16-byte
        // key-request identifier, the flags nibble (marker/crc/reject/
        // enhanced + reserved), revision, and the private-data length.
        "RDMA_CM" => Some(
            ProtocolDef::new("RDMA_CM", 160) // 20-byte MPA request frame
                .with_fields(vec![
                    FieldDef::new("key_req_hi", 0, 64, FieldType::Uint)
                        .with_endian(Endian::Big)
                        .with_default_value("5583238258176794450"), // "MPA ID Re"
                    FieldDef::new("key_req_lo", 64, 64, FieldType::Uint)
                        .with_endian(Endian::Big)
                        .with_default_value("5943164370211103021"), // "q Frame"
                    FieldDef::new("marker_flag", 128, 1, FieldType::Uint)
                        .with_default_value("0"),
                    FieldDef::new("crc_flag", 129, 1, FieldType::Uint).with_default_value("0"),
                    FieldDef::new("rej_flag", 130, 1, FieldType::Uint).with_default_value("0"),
                    FieldDef::new("enhanced_flag", 131, 1, FieldType::Uint)
                        .with_default_value("0"),
                    FieldDef::new("res", 132, 4, FieldType::Uint).with_default_value("0"),
                    FieldDef::new("rev", 136, 8, FieldType::Uint).with_default_value("1"),
                    FieldDef::new("pdlength", 144, 16, FieldType::Uint)
                        .with_endian(Endian::Big)
                        .with_default_value("0"),
                ]),
        ),
        "ELMI" => Some(ProtocolDef::new("ELMI", 32).with_fields(vec![
            FieldDef::new("version", 0, 8, FieldType::Enum)
                .with_endian(Endian::Big)
                .with_default_value("1"),
            FieldDef::new("message_type", 8, 8, FieldType::Enum)
                .with_endian(Endian::Big)
                .with_default_value("117"), // 0x75 STATUS
            FieldDef::new("tag", 16, 8, FieldType::Uint)
                .with_endian(Endian::Big)
                .with_default_value("0"),
            FieldDef::new("length", 24, 8, FieldType::Uint)
                .with_endian(Endian::Big)
                .with_default_value("0"),
        ])),
        // ── G.8032 R-APS PDU (first 4 bytes of the R-APS specific
        // information; tshark 4.6 has no g8032 dissector — field names
        // deliberately distinct from the wrongly-mapped elmi oracle) ──
        "G8032" => Some(ProtocolDef::new("G8032", 32).with_fields(vec![
            FieldDef::new("rap_info", 0, 8, FieldType::Enum)
                .with_endian(Endian::Big)
                .with_default_value("0"),
            FieldDef::new("request_state", 8, 8, FieldType::Enum)
                .with_endian(Endian::Big)
                .with_default_value("0"),
            FieldDef::new("node_id", 16, 16, FieldType::Uint)
                .with_endian(Endian::Big)
                .with_default_value("0"),
        ])),
        // ── FCOE_FIP: no embedded def — tshark's FIP oracle dissects with
        // masked/overlapping spans (fip.ver[0:8] and fip.reserved[0:16])
        // that bit-clean IR fields cannot reproduce; the 0-field metadata
        // def validates trivially Gold and stays an exception for roundtrip ──
        // ── LoRaWAN join-request (fixed 23-byte layout: MHDR + JoinEUI +
        // DevEUI + DevNonce + MIC — the data-up frame's variable FOpts/port
        // make it a bad template target) ──
        "LoRaWAN" => Some(ProtocolDef::new("LoRaWAN", 184).with_fields(vec![
            FieldDef::new("mhdr", 0, 8, FieldType::Enum)
                .with_endian(Endian::Big)
                .with_default_value("160"), // 0xA0 = MType 5 join-request
            FieldDef::new("join_eui", 8, 64, FieldType::Uint)
                .with_endian(Endian::Little)
                .with_default_value("4700000000000000"),
            FieldDef::new("dev_eui", 72, 64, FieldType::Uint)
                .with_endian(Endian::Little)
                .with_default_value("1122334455667788"),
            FieldDef::new("dev_nonce", 136, 16, FieldType::Uint)
                .with_endian(Endian::Little)
                .with_default_value("1"),
            FieldDef::new("mic", 152, 32, FieldType::Uint)
                .with_endian(Endian::Little)
                .with_default_value("0"),
        ])),
        // ── L2TPv3 AVP header (RFC 3931 §4.1: M|H + 14-bit length,
        // vendor id, attribute type — the value follows and is out of
        // scope) ──
        "L2TP_AVP" => Some(ProtocolDef::new("L2TP_AVP", 48).with_fields(vec![
            FieldDef::new("mandatory", 0, 1, FieldType::Uint)
                .with_endian(Endian::Big)
                .with_default_value("1"),
            FieldDef::new("hidden", 1, 1, FieldType::Uint)
                .with_endian(Endian::Big)
                .with_default_value("0"),
            FieldDef::new("length", 2, 14, FieldType::Uint)
                .with_endian(Endian::Big)
                .with_default_value("6"),
            FieldDef::new("vendor_id", 16, 16, FieldType::Uint)
                .with_endian(Endian::Big)
                .with_default_value("0"),
            FieldDef::new("attribute_type", 32, 16, FieldType::Enum)
                .with_endian(Endian::Big)
                .with_default_value("0"),
        ])),
        // ── LLDPDU fixed-form overlays (IEEE 802.1AB §9): each canonical
        // describes one concrete minimal frame — the mandatory-IE order is
        // not enforced by any dissector, so a single org-specific TLV
        // before the End TLV is a valid instance. tlv_type/tlv_len are the
        // 7+9-bit TLV header; the org TLVs carry OUI + subtype + payload.
        // 802.1AB itself: the empty LLDPDU (End TLV only) — 2 bytes.
        "LLDP_802_1AB" => Some(ProtocolDef::new("LLDP_802_1AB", 16).with_fields(vec![
            FieldDef::new("tlv_type", 0, 7, FieldType::Enum)
                .with_endian(Endian::Big)
                .with_default_value("0"), // 0 = End of LLDPDU
            FieldDef::new("tlv_length", 7, 9, FieldType::Uint)
                .with_endian(Endian::Big)
                .with_default_value("0"),
        ])),
        // 802.1 Port VLAN ID TLV (OUI 00-12-0F, subtype 1)
        "LLDP_EXT_DOT1" => Some(ProtocolDef::new("LLDP_EXT_DOT1", 80).with_fields(vec![
            FieldDef::new("tlv_type", 0, 7, FieldType::Enum)
                .with_endian(Endian::Big)
                .with_default_value("127"), // 127 = org-specific
            FieldDef::new("tlv_length", 7, 9, FieldType::Uint)
                .with_endian(Endian::Big)
                .with_default_value("6"),
            FieldDef::new("oui", 16, 24, FieldType::Uint)
                .with_endian(Endian::Big)
                .with_default_value("46223"), // 0x00120F
            FieldDef::new("subtype", 40, 8, FieldType::Enum)
                .with_endian(Endian::Big)
                .with_default_value("1"), // Port VLAN ID
            FieldDef::new("vlan_id", 48, 16, FieldType::Uint)
                .with_endian(Endian::Big)
                .with_default_value("100"),
            FieldDef::new("end_type", 64, 7, FieldType::Enum)
                .with_endian(Endian::Big)
                .with_default_value("0"),
            FieldDef::new("end_length", 71, 9, FieldType::Uint)
                .with_endian(Endian::Big)
                .with_default_value("0"),
        ])),
        // 802.3 MTU TLV (OUI 00-12-0F, subtype 4)
        "LLDP_EXT_DOT3" => Some(ProtocolDef::new("LLDP_EXT_DOT3", 80).with_fields(vec![
            FieldDef::new("tlv_type", 0, 7, FieldType::Enum)
                .with_endian(Endian::Big)
                .with_default_value("127"),
            FieldDef::new("tlv_length", 7, 9, FieldType::Uint)
                .with_endian(Endian::Big)
                .with_default_value("6"),
            FieldDef::new("oui", 16, 24, FieldType::Uint)
                .with_endian(Endian::Big)
                .with_default_value("46223"), // 0x00120F
            FieldDef::new("subtype", 40, 8, FieldType::Enum)
                .with_endian(Endian::Big)
                .with_default_value("4"), // MTU
            FieldDef::new("mtu", 48, 16, FieldType::Uint)
                .with_endian(Endian::Big)
                .with_default_value("1500"),
            FieldDef::new("end_type", 64, 7, FieldType::Enum)
                .with_endian(Endian::Big)
                .with_default_value("0"),
            FieldDef::new("end_length", 71, 9, FieldType::Uint)
                .with_endian(Endian::Big)
                .with_default_value("0"),
        ])),
        // LLDP-MED Capabilities TLV (OUI 00-12-BB, subtype 1).
        // Both spellings: build_rich_ir passes the raw canonical (hyphen —
        // "LLDP-MED") while routing normalizes to "lldp_med"; a lone
        // underscore key never fired for the canonical (LLDP-MED stayed
        // no-IR) — the OPC-UA arm pattern applies.
        "LLDP-MED" | "LLDP_MED" => Some(ProtocolDef::new("LLDP_MED", 88).with_fields(vec![
            FieldDef::new("tlv_type", 0, 7, FieldType::Enum)
                .with_endian(Endian::Big)
                .with_default_value("127"),
            FieldDef::new("tlv_length", 7, 9, FieldType::Uint)
                .with_endian(Endian::Big)
                .with_default_value("7"),
            FieldDef::new("oui", 16, 24, FieldType::Uint)
                .with_endian(Endian::Big)
                .with_default_value("48059"), // 0x0012BB
            FieldDef::new("subtype", 40, 8, FieldType::Enum)
                .with_endian(Endian::Big)
                .with_default_value("1"), // LLDP-MED Capabilities
            FieldDef::new("capabilities", 48, 16, FieldType::Uint)
                .with_endian(Endian::Big)
                .with_default_value("20"),
            FieldDef::new("device_type", 64, 8, FieldType::Enum)
                .with_endian(Endian::Big)
                .with_default_value("1"), // Endpoint Class I
            FieldDef::new("end_type", 72, 7, FieldType::Enum)
                .with_endian(Endian::Big)
                .with_default_value("0"),
            FieldDef::new("end_length", 79, 9, FieldType::Uint)
                .with_endian(Endian::Big)
                .with_default_value("0"),
        ])),
        // IEEE 802.1Qaz DCBX ETS Configuration TLV (OUI 00-80-C2, subtype 1):
        // flags + the three 8-byte assignment tables, then End
        "DCBX" => Some(ProtocolDef::new("DCBX", 264).with_fields(vec![
            FieldDef::new("tlv_type", 0, 7, FieldType::Enum)
                .with_endian(Endian::Big)
                .with_default_value("127"),
            FieldDef::new("tlv_length", 7, 9, FieldType::Uint)
                .with_endian(Endian::Big)
                .with_default_value("29"),
            FieldDef::new("oui", 16, 24, FieldType::Uint)
                .with_endian(Endian::Big)
                .with_default_value("32994"), // 0x0080C2
            FieldDef::new("subtype", 40, 8, FieldType::Enum)
                .with_endian(Endian::Big)
                .with_default_value("1"), // ETS Configuration
            FieldDef::new("willing", 48, 8, FieldType::Uint)
                .with_endian(Endian::Big)
                .with_default_value("0"),
            FieldDef::new("prio_tc_table", 56, 64, FieldType::Uint)
                .with_endian(Endian::Big)
                .with_default_value("0"),
            FieldDef::new("tc_bw_table", 120, 64, FieldType::Uint)
                .with_endian(Endian::Big)
                .with_default_value("0"),
            FieldDef::new("tsa_table", 184, 64, FieldType::Uint)
                .with_endian(Endian::Big)
                .with_default_value("0"),
            FieldDef::new("end_type", 248, 7, FieldType::Enum)
                .with_endian(Endian::Big)
                .with_default_value("0"),
            FieldDef::new("end_length", 255, 9, FieldType::Uint)
                .with_endian(Endian::Big)
                .with_default_value("0"),
        ])),
        // ── IEC 61850-8-1 GOOSE fixed-form overlay: the 8-byte PDU header +
        // a minimal APDU with fixed-length BER TLVs (gocbRef/datSet/t/stNum/
        // sqNum — timeQuality and the variable IEVs are out of scope). The
        // tshark oracle exposes no goose fields (registry count 0), so the
        // overlay is IR-side only and cannot break the validate gate. ──
        "GOOSE" => Some(ProtocolDef::new("GOOSE", 256).with_fields(vec![
            FieldDef::new("appid", 0, 16, FieldType::Uint)
                .with_endian(Endian::Big)
                .with_default_value("1"),
            FieldDef::new("length", 16, 16, FieldType::Uint)
                .with_endian(Endian::Big)
                .with_default_value("24"),
            FieldDef::new("reserved1", 32, 16, FieldType::Uint)
                .with_endian(Endian::Big)
                .with_default_value("0"),
            FieldDef::new("reserved2", 48, 16, FieldType::Uint)
                .with_endian(Endian::Big)
                .with_default_value("0"),
            FieldDef::new("apdu_tag", 64, 8, FieldType::Uint)
                .with_endian(Endian::Big)
                .with_default_value("97"), // 0x61
            FieldDef::new("apdu_len", 72, 8, FieldType::Uint)
                .with_endian(Endian::Big)
                .with_default_value("22"),
            FieldDef::new("gocbref_tag", 80, 8, FieldType::Uint)
                .with_endian(Endian::Big)
                .with_default_value("129"), // 0x81
            FieldDef::new("gocbref_len", 88, 8, FieldType::Uint)
                .with_endian(Endian::Big)
                .with_default_value("1"),
            FieldDef::new("gocbref", 96, 8, FieldType::Uint)
                .with_endian(Endian::Big)
                .with_default_value("65"), // 'A'
            FieldDef::new("datset_tag", 104, 8, FieldType::Uint)
                .with_endian(Endian::Big)
                .with_default_value("130"), // 0x82
            FieldDef::new("datset_len", 112, 8, FieldType::Uint)
                .with_endian(Endian::Big)
                .with_default_value("1"),
            FieldDef::new("datset", 120, 8, FieldType::Uint)
                .with_endian(Endian::Big)
                .with_default_value("66"), // 'B'
            FieldDef::new("t_tag", 128, 8, FieldType::Uint)
                .with_endian(Endian::Big)
                .with_default_value("132"), // 0x84
            FieldDef::new("t_len", 136, 8, FieldType::Uint)
                .with_endian(Endian::Big)
                .with_default_value("8"),
            FieldDef::new("t", 144, 64, FieldType::Uint)
                .with_endian(Endian::Big)
                .with_default_value("0"),
            FieldDef::new("stnum_tag", 208, 8, FieldType::Uint)
                .with_endian(Endian::Big)
                .with_default_value("133"), // 0x85
            FieldDef::new("stnum_len", 216, 8, FieldType::Uint)
                .with_endian(Endian::Big)
                .with_default_value("1"),
            FieldDef::new("stnum", 224, 8, FieldType::Uint)
                .with_endian(Endian::Big)
                .with_default_value("1"),
            FieldDef::new("sqnum_tag", 232, 8, FieldType::Uint)
                .with_endian(Endian::Big)
                .with_default_value("134"), // 0x86
            FieldDef::new("sqnum_len", 240, 8, FieldType::Uint)
                .with_endian(Endian::Big)
                .with_default_value("1"),
            FieldDef::new("sqnum", 248, 8, FieldType::Uint)
                .with_endian(Endian::Big)
                .with_default_value("1"),
        ])),
        // ── Teredo origin indicator (RFC 4380 §5.2.2: 2 zero bytes +
        // mapped port + mapped address; the encapsulated IPv6 packet
        // follows as payload) ──
        "Teredo" => Some(ProtocolDef::new("Teredo", 64).with_fields(vec![
            FieldDef::new("indicator", 0, 16, FieldType::Uint)
                .with_endian(Endian::Big)
                .with_default_value("0"),
            FieldDef::new("port", 16, 16, FieldType::Uint)
                .with_endian(Endian::Big)
                .with_default_value("3544"),
            FieldDef::new("addr", 32, 32, FieldType::Ipv4Addr)
                .with_endian(Endian::Big)
                .with_default_value("192.0.2.1"),
        ])),
        // ── PW Ethernet control word (RFC 4448 §4.1: 16 reserved bits +
        // 16-bit sequence number; rides MPLS with the _always route) ──
        "MPLS_PW_ETH" => Some(ProtocolDef::new("MPLS_PW_ETH", 32).with_fields(vec![
            FieldDef::new("reserved", 0, 16, FieldType::Uint)
                .with_endian(Endian::Big)
                .with_default_value("0"),
            FieldDef::new("sequence", 16, 16, FieldType::Uint)
                .with_endian(Endian::Big)
                .with_default_value("1"),
        ])),
        // ── NAS (3GPP TS 24.301/24.401 plain-message headers) ──
        // Hand-flattened: the extracted sources carry only metadata (2-byte
        // minimums), and the message header is fixed only in its plain form.
        // Only the shared-header fields are described — the optional body
        // IEs are out of scope. Values default to a plain registration
        // request so tshark dissects real fields.
        // 5GS: EPD (0x7E = 5GS mobility management) + message type.
        "NAS_5GS" => Some(ProtocolDef::new("NAS_5GS", 16).with_fields(vec![
            FieldDef::new("epd", 0, 8, FieldType::Enum)
                .with_endian(Endian::Big)
                .with_default_value("126"), // 0x7E
            FieldDef::new("message_type", 8, 8, FieldType::Enum)
                .with_endian(Endian::Big)
                .with_default_value("65"), // Registration request
        ])),
        // EPS EMM: protocol discriminator (7 = EMM) + security header type
        // (0 = plain) in byte 0, message type in byte 1.
        "NAS_EPS" => Some(ProtocolDef::new("NAS_EPS", 16).with_fields(vec![
            FieldDef::new("protocol_discriminator", 0, 4, FieldType::Enum)
                .with_endian(Endian::Big)
                .with_default_value("7"), // EMM
            FieldDef::new("security_header_type", 4, 4, FieldType::Enum)
                .with_endian(Endian::Big)
                .with_default_value("0"), // plain
            FieldDef::new("nas_msg_emm_type", 8, 8, FieldType::Enum)
                .with_endian(Endian::Big)
                .with_default_value("66"), // Attach request
        ])),
        // ── ICMPv6 subtype overlays (RFC 2710 / 3810 / 4861) ──
        // Every ICMPv6-message def from the extracted sources buries or
        // misnames the type byte (kernel `struct mld_msg` shows the embedded
        // `struct icmp6hdr mld_hdr` as one opaque 64-bit field; etherparse's
        // MLD/IPv6_ND defs start at `code` and never restate it), so the
        // overlay restate check cannot fire. Hand-flattened, mirroring the
        // kernel layouts: the first 4 bytes are the ICMPv6 common header,
        // the subtype PDU re-describes it.
        "MLD" => Some(
            ProtocolDef::new("MLD", 192)
                .with_fields(vec![
                    FieldDef::new("type", 0, 8, FieldType::Enum).with_dispatch(),
                    FieldDef::new("code", 8, 8, FieldType::Uint),
                    FieldDef::new("cksum", 16, 16, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("max_resp_delay", 32, 16, FieldType::Uint)
                        .with_endian(Endian::Big),
                    FieldDef::new("reserved", 48, 16, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("mcast_addr", 64, 128, FieldType::Ipv6Addr)
                        .with_endian(Endian::Big),
                ])
                .with_dispatch_field("type"),
        ),
        "MLD_Report_v1" => Some(
            ProtocolDef::new("MLD_Report_v1", 192)
                .with_fields(vec![
                    FieldDef::new("type", 0, 8, FieldType::Enum).with_dispatch(),
                    FieldDef::new("code", 8, 8, FieldType::Uint),
                    FieldDef::new("cksum", 16, 16, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("unused", 32, 16, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("reserved", 48, 16, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("mcast_addr", 64, 128, FieldType::Ipv6Addr)
                        .with_endian(Endian::Big),
                ])
                .with_dispatch_field("type"),
        ),
        "IPv6_ND" => Some(
            ProtocolDef::new("IPv6_ND", 192)
                .with_fields(vec![
                    FieldDef::new("type", 0, 8, FieldType::Enum).with_dispatch(),
                    FieldDef::new("code", 8, 8, FieldType::Uint),
                    FieldDef::new("cksum", 16, 16, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("reserved", 32, 32, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("target_addr", 64, 128, FieldType::Ipv6Addr)
                        .with_endian(Endian::Big),
                ])
                .with_dispatch_field("type"),
        ),
        "MLDv2_Query" => Some(
            ProtocolDef::new("MLDv2_Query", 208)
                .with_fields(vec![
                    FieldDef::new("type", 0, 8, FieldType::Enum).with_dispatch(),
                    FieldDef::new("code", 8, 8, FieldType::Uint),
                    FieldDef::new("cksum", 16, 16, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("max_resp_code", 32, 8, FieldType::Uint),
                    FieldDef::new("reserved", 40, 8, FieldType::Uint),
                    FieldDef::new("sqrv", 48, 8, FieldType::Uint),
                    FieldDef::new("qqic", 56, 8, FieldType::Uint),
                    FieldDef::new("num_sources", 64, 16, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("mcast_addr", 80, 128, FieldType::Ipv6Addr)
                        .with_endian(Endian::Big),
                ])
                .with_dispatch_field("type"),
        ),
        "MLDv2_Report" => Some(
            ProtocolDef::new("MLDv2_Report", 64)
                .with_fields(vec![
                    FieldDef::new("type", 0, 8, FieldType::Enum).with_dispatch(),
                    FieldDef::new("code", 8, 8, FieldType::Uint),
                    FieldDef::new("cksum", 16, 16, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("reserved", 32, 16, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("num_records", 48, 16, FieldType::Uint).with_endian(Endian::Big),
                ])
                .with_dispatch_field("type"),
        ),
        // ── Falcon Transport Protocol (OCP-NET, UDP 7777) ──
        //
        // Wire layout per src/include/falcon/falcon.h (BSD-2, the same
        // header the xdp2_headers extractor parses) and the repo's own
        // sample builder src/tools/packets/falcon/falcon.py (verified
        // against src/tools/packets/falcon/falcon.pcap): MSB-first bit
        // stream — byte 0 = version(4) | rsvd(4), bytes 1-3 = dest_cid,
        // bytes 4-6 = dest_function, byte 7 = protocol_type(3) |
        // packet_type(4) | ack_req(1), then big-endian 32-bit PSN fields.
        // Curated reference: specs/falcon.md; OCP spec Rev 0.9.
        //
        // The two switch headers are dispatch overlays: they re-describe
        // the message's own bytes (version nibble, packet_type at byte 7),
        // so the stack [UDP → version-OV → packet-type-OV → message]
        // collapses to the bare message via the overlay path in
        // serialize.rs/packet_parser.rs — exactly the real falcon.pcap
        // format (no dispatch preamble on the wire).
        //
        // The previous defs followed falcon.h's big-endian
        // falcon_packet_type_switch_header branch verbatim, which placed
        // packet_type at byte 4 (MSB-first bit 33) — a header bug (the LE
        // branch and falcon.py both put it at byte 7 bits 4-1); fixed in
        // falcon.h so every source agrees on byte 7.
        "Falcon-Version-OV" => Some(
            ProtocolDef::new("Falcon-Version-OV", 8)
                .with_fields(vec![
                    FieldDef::new("version", 0, 4, FieldType::Enum)
                        .with_dispatch()
                        .with_default_value("1"),
                    FieldDef::new("rsvd", 4, 4, FieldType::Pad),
                ])
                .with_dispatch_field("version"),
        ),
        "Falcon-Packet-Type-OV" => Some(
            ProtocolDef::new("Falcon-Packet-Type-OV", 64)
                .with_fields(vec![
                    // restates Falcon-Version-OV's dispatch field at the
                    // parent's offset, so this layer overlays byte 0
                    FieldDef::new("version", 0, 4, FieldType::Enum)
                        .with_dispatch()
                        .with_default_value("1"),
                    FieldDef::new("rsvd1", 4, 28, FieldType::Pad),
                    // bytes 4-6 of the overlaid base header (dest_function)
                    FieldDef::new("rsvd2", 32, 24, FieldType::Pad),
                    // byte 7 of the overlaid base header: protocol_type |
                    // packet_type | ack_req
                    FieldDef::new("rsvd3", 56, 3, FieldType::Pad),
                    FieldDef::new("packet_type", 59, 4, FieldType::Enum).with_dispatch(),
                    FieldDef::new("rsvd4", 63, 1, FieldType::Pad),
                ])
                .with_dispatch_field("packet_type"),
        ),
        // falcon_base_hdr + pull-request tail (falcon_pull_req_pkt)
        "Falcon-Pull-Request" => Some(falcon_base_hdr_def(
            "Falcon-Pull-Request",
            256,
            vec![
                FieldDef::new("psn", 128, 32, FieldType::Uint).with_endian(Endian::Big),
                FieldDef::new("req_seqno", 160, 32, FieldType::Uint).with_endian(Endian::Big),
                FieldDef::new("rsvd1", 192, 16, FieldType::Uint).with_endian(Endian::Big),
                FieldDef::new("req_length", 208, 16, FieldType::Uint).with_endian(Endian::Big),
                FieldDef::new("rsvd2", 224, 32, FieldType::Uint).with_endian(Endian::Big),
            ],
        )),
        // falcon_pull_data_pkt: bare base header (payload[] is variable)
        "Falcon-Pull-Data" => Some(falcon_base_hdr_def(
            "Falcon-Pull-Data",
            192,
            vec![
                FieldDef::new("psn", 128, 32, FieldType::Uint).with_endian(Endian::Big),
                FieldDef::new("req_seqno", 160, 32, FieldType::Uint).with_endian(Endian::Big),
            ],
        )),
        // falcon_push_data_pkt: base header + rsvd + req_length
        "Falcon-Push-Data" => Some(falcon_base_hdr_def(
            "Falcon-Push-Data",
            224,
            vec![
                FieldDef::new("psn", 128, 32, FieldType::Uint).with_endian(Endian::Big),
                FieldDef::new("req_seqno", 160, 32, FieldType::Uint).with_endian(Endian::Big),
                FieldDef::new("rsvd", 192, 16, FieldType::Uint).with_endian(Endian::Big),
                FieldDef::new("req_length", 208, 16, FieldType::Uint).with_endian(Endian::Big),
            ],
        )),
        // falcon_resync_pkt: base header + resync code word + vendor field
        "Falcon-Resync" => Some(falcon_base_hdr_def(
            "Falcon-Resync",
            256,
            vec![
                FieldDef::new("psn", 128, 32, FieldType::Uint).with_endian(Endian::Big),
                FieldDef::new("req_seqno", 160, 32, FieldType::Uint).with_endian(Endian::Big),
                FieldDef::new("resync_code", 192, 8, FieldType::Enum),
                FieldDef::new("resync_pkt_type", 200, 4, FieldType::Uint),
                FieldDef::new("rsvd1", 204, 4, FieldType::Pad),
                FieldDef::new("rsvd2", 208, 16, FieldType::Uint),
                FieldDef::new("vendor_defined", 224, 32, FieldType::Uint).with_endian(Endian::Big),
            ],
        )),
        // falcon_base_ack_pkt tail (shared by Base-ACK and Ext-ACK; rue_info
        // follows the spec's contiguous MSB-first reading — falcon.h's LE
        // branch splits it around reserved bits, its BE branch and the OCP
        // spec keep it contiguous)
        "Falcon-Base-ACK" => Some(falcon_base_hdr_def(
            "Falcon-Base-ACK",
            256,
            vec![
                FieldDef::new("timestamp_t1", 128, 32, FieldType::Uint).with_endian(Endian::Big),
                FieldDef::new("timestamp_t2", 160, 32, FieldType::Uint).with_endian(Endian::Big),
                FieldDef::new("hop_count", 192, 4, FieldType::Uint),
                FieldDef::new("rx_buffer_occ", 196, 5, FieldType::Uint),
                FieldDef::new("ecn_rx_pkt_cnt", 201, 14, FieldType::Uint),
                FieldDef::new("rsvd5", 215, 1, FieldType::Pad),
                FieldDef::new("rsvd6", 216, 8, FieldType::Pad),
                FieldDef::new("rsvd7", 224, 8, FieldType::Pad),
                FieldDef::new("rsvd8", 232, 1, FieldType::Pad),
                FieldDef::new("rue_info", 233, 21, FieldType::Uint),
                FieldDef::new("oo_wind_notify", 254, 2, FieldType::Uint),
            ],
        )),
        // falcon_ext_ack_pkt: base-ACK fields + three ack bitmaps
        "Falcon-Ext-ACK" => Some(falcon_base_hdr_def(
            "Falcon-Ext-ACK",
            576,
            vec![
                FieldDef::new("timestamp_t1", 128, 32, FieldType::Uint).with_endian(Endian::Big),
                FieldDef::new("timestamp_t2", 160, 32, FieldType::Uint).with_endian(Endian::Big),
                FieldDef::new("hop_count", 192, 4, FieldType::Uint),
                FieldDef::new("rx_buffer_occ", 196, 5, FieldType::Uint),
                FieldDef::new("ecn_rx_pkt_cnt", 201, 14, FieldType::Uint),
                FieldDef::new("rsvd5", 215, 1, FieldType::Pad),
                FieldDef::new("rsvd6", 216, 8, FieldType::Pad),
                FieldDef::new("rsvd7", 224, 8, FieldType::Pad),
                FieldDef::new("rsvd8", 232, 1, FieldType::Pad),
                FieldDef::new("rue_info", 233, 21, FieldType::Uint),
                FieldDef::new("oo_wind_notify", 254, 2, FieldType::Uint),
                FieldDef::new("data_ack_bitmap", 256, 128, FieldType::Uint).with_endian(Endian::Big),
                FieldDef::new("data_rx_bitmap", 384, 128, FieldType::Uint).with_endian(Endian::Big),
                FieldDef::new("req_ack_bitmap", 512, 64, FieldType::Uint).with_endian(Endian::Big),
            ],
        )),
        // falcon_nack_pkt tail (rue_info here is 23 bits — falcon.h's nack
        // BE branch declares rsvd8:1 + rue_info:23, no oo_wind_notify)
        "Falcon-NACK" => Some(falcon_base_hdr_def(
            "Falcon-NACK",
            320,
            vec![
                FieldDef::new("timestamp_t1", 128, 32, FieldType::Uint).with_endian(Endian::Big),
                FieldDef::new("timestamp_t2", 160, 32, FieldType::Uint).with_endian(Endian::Big),
                FieldDef::new("hop_count", 192, 4, FieldType::Uint),
                FieldDef::new("rx_buffer_occ", 196, 5, FieldType::Uint),
                FieldDef::new("ecn_rx_pkt_cnt", 201, 14, FieldType::Uint),
                FieldDef::new("rsvd5", 215, 1, FieldType::Pad),
                FieldDef::new("rsvd6", 216, 8, FieldType::Pad),
                FieldDef::new("rsvd7", 224, 8, FieldType::Pad),
                FieldDef::new("rsvd8", 232, 1, FieldType::Pad),
                FieldDef::new("rue_info", 233, 23, FieldType::Uint),
                FieldDef::new("nack_psn", 256, 32, FieldType::Uint).with_endian(Endian::Big),
                FieldDef::new("nack_code", 288, 8, FieldType::Enum),
                FieldDef::new("rsvd10", 296, 3, FieldType::Pad),
                FieldDef::new("rnr_nack_timeout", 299, 5, FieldType::Uint),
                FieldDef::new("window", 304, 1, FieldType::Uint),
                FieldDef::new("rsvd11", 305, 7, FieldType::Pad),
                FieldDef::new("ulp_nack_code", 312, 8, FieldType::Enum),
            ],
        )),

        // RoCEv2 Congestion Notification Packet — the 12-byte BTH with
        // opcode 0x81 (IBA vol.1 A10.4; Wireshark packet-infiniband.c
        // dissect_infiniband BTH fields, one-for-one).
        "CNP" => Some(
            ProtocolDef::new("CNP", 96)
                .with_fields(vec![
                    FieldDef::new("opcode", 0, 8, FieldType::Enum)
                        .with_default_value("129"),
                    FieldDef::new("se", 8, 1, FieldType::Uint),
                    FieldDef::new("mig", 9, 1, FieldType::Uint),
                    FieldDef::new("pad_cnt", 10, 2, FieldType::Uint),
                    FieldDef::new("tver", 12, 4, FieldType::Uint),
                    FieldDef::new("p_key", 16, 16, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("reserved", 32, 8, FieldType::Pad),
                    FieldDef::new("dest_qp", 40, 24, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("a", 64, 1, FieldType::Uint),
                    FieldDef::new("reserved7", 65, 7, FieldType::Pad),
                    FieldDef::new("psn", 72, 24, FieldType::Uint).with_endian(Endian::Big),
                ]),
        ),
        // PTPv1 common header (IEEE 1588-2002; Wireshark
        // dissect_ptp_v1 field order and offsets). v1 rides UDP 319/320,
        // not the 0x88F7 ethertype (that one is v2-only per tshark).
        "PTP_V1" => Some(
            ProtocolDef::new("PTP_V1", 288)
                .with_fields(vec![
                    FieldDef::new("version_ptp", 0, 16, FieldType::Uint)
                        .with_endian(Endian::Big)
                        .with_default_value("1"),
                    FieldDef::new("version_network", 16, 16, FieldType::Uint)
                        .with_endian(Endian::Big)
                        .with_default_value("1"),
                    FieldDef::new("subdomain", 32, 128, FieldType::Bytes),
                    FieldDef::new("message_type", 160, 8, FieldType::Enum)
                        .with_default_value("1"),
                    FieldDef::new("source_communication_technology", 168, 8, FieldType::Uint),
                    FieldDef::new("source_uuid", 176, 48, FieldType::Bytes),
                    FieldDef::new("source_port_id", 224, 16, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("sequence_id", 240, 16, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("control_field", 256, 8, FieldType::Enum)
                        .with_default_value("1"),
                    FieldDef::new("reserved", 264, 8, FieldType::Pad),
                    FieldDef::new("flags", 272, 16, FieldType::Flags).with_endian(Endian::Big),
                ]),
        ),
        // OPC-UA binary transport HEL (OPC 10000-6 §7; packet-opcua.c
        // transport fields). Little-endian u32s; the endpoint URL rides
        // as payload.
        "OPC-UA" | "OPC_UA" => Some(
            ProtocolDef::new("OPC-UA", 256)
                .with_variable_length()
                .with_fields(vec![
                    FieldDef::new("message_type", 0, 24, FieldType::Bytes)
                        .with_default_value("0x48454c"), // "HEL"
                    FieldDef::new("chunk_type", 24, 8, FieldType::Bytes)
                        .with_default_value("0x46"), // 'F'
                    FieldDef::new("packet_size", 32, 32, FieldType::Uint)
                        .with_endian(Endian::Little)
                        .with_default_value("58"),
                    FieldDef::new("protocol_version", 64, 32, FieldType::Uint)
                        .with_endian(Endian::Little),
                    FieldDef::new("receive_buffer_size", 96, 32, FieldType::Uint)
                        .with_endian(Endian::Little)
                        .with_default_value("65535"),
                    FieldDef::new("send_buffer_size", 128, 32, FieldType::Uint)
                        .with_endian(Endian::Little)
                        .with_default_value("65535"),
                    FieldDef::new("max_message_size", 160, 32, FieldType::Uint)
                        .with_endian(Endian::Little),
                    FieldDef::new("max_chunk_count", 192, 32, FieldType::Uint)
                        .with_endian(Endian::Little),
                    FieldDef::new("endpoint_url_length", 224, 32, FieldType::Uint)
                        .with_endian(Endian::Little)
                        .with_default_value("26"),
                ]),
        ),
        // QUIC v1 Retry long header — the fixed prefix through the
        // destination connection ID length (RFC 9000 §17.2.4; the
        // CIDs, ODCID and retry integrity tag are variable-length and
        // ride as payload).
        "QUIC_Retry" => Some(
            ProtocolDef::new("QUIC_Retry", 48)
                .with_variable_length()
                .with_fields(vec![
                    FieldDef::new("header_form", 0, 1, FieldType::Uint)
                        .with_default_value("1"),
                    FieldDef::new("fixed_bit", 1, 1, FieldType::Uint)
                        .with_default_value("1"),
                    FieldDef::new("long_packet_type", 4, 2, FieldType::Enum)
                        .with_default_value("3"),
                    FieldDef::new("reserved", 6, 2, FieldType::Pad),
                    FieldDef::new("version", 8, 32, FieldType::Uint)
                        .with_endian(Endian::Big)
                        .with_default_value("1"),
                    FieldDef::new("dcid_len", 40, 8, FieldType::Uint)
                        .with_default_value("8"),
                ]),
        ),
        // EAPOL-Key (RSN, descriptor type 2; 802.11i / packet-eapol.c
        // eapol.keydes.* fields) — the fixed 95-byte body that follows
        // the 4-byte EAPOL header; Key Data rides as payload.
        "WPA_EAPOL_Key" => Some(
            ProtocolDef::new("WPA_EAPOL_Key", 760)
                .with_variable_length()
                .with_fields(vec![
                    FieldDef::new("key_descriptor_type", 0, 8, FieldType::Enum)
                        .with_default_value("2"),
                    FieldDef::new("key_information", 8, 16, FieldType::Flags)
                        .with_endian(Endian::Big)
                        .with_default_value("138"),
                    FieldDef::new("key_length", 24, 16, FieldType::Uint)
                        .with_endian(Endian::Big)
                        .with_default_value("0"),
                    FieldDef::new("replay_counter", 40, 64, FieldType::Uint)
                        .with_endian(Endian::Big),
                    FieldDef::new("key_nonce", 104, 256, FieldType::Bytes),
                    FieldDef::new("key_iv", 360, 128, FieldType::Bytes),
                    FieldDef::new("key_rsc", 488, 64, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("key_id", 552, 64, FieldType::Uint).with_endian(Endian::Big),
                    FieldDef::new("key_mic", 616, 128, FieldType::Bytes),
                    FieldDef::new("key_data_length", 744, 16, FieldType::Uint)
                        .with_endian(Endian::Big)
                        .with_default_value("0"),
                ]),
        ),
        _ => None,
    }
}

fn falcon_base_hdr_def(name: &str, min_bits: u32, tail_fields: Vec<FieldDef>) -> ProtocolDef {
    // Bytes 0-15 are common to every falcon message; bytes 16-23 are
    // psn + req_seqno for data-bearing packets (falcon_base_hdr) but
    // timestamp_t1 + timestamp_t2 for the ACK/NACK family (their structs
    // restate the first 16 bytes inline and replace the last two words).
    let mut fields = vec![
        FieldDef::new("version", 0, 4, FieldType::Enum).with_default_value("1"),
        FieldDef::new("rsvd", 4, 4, FieldType::Pad),
        FieldDef::new("dest_cid", 8, 24, FieldType::Uint),
        FieldDef::new("dest_function", 32, 24, FieldType::Uint),
        FieldDef::new("protocol_type", 56, 3, FieldType::Enum),
        FieldDef::new("packet_type", 59, 4, FieldType::Enum).with_dispatch(),
        FieldDef::new("ack_req", 63, 1, FieldType::Uint),
        FieldDef::new("ack_data_psn", 64, 32, FieldType::Uint).with_endian(Endian::Big),
        FieldDef::new("ack_req_psn", 96, 32, FieldType::Uint).with_endian(Endian::Big),
    ];
    fields.extend(tail_fields);
    let mut def = ProtocolDef::new(name, min_bits).with_fields(fields);
    def.dispatch_field = Some("packet_type".to_string());
    def
}
