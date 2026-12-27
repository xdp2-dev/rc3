# Protocol specification library

Reference texts for the curated protocols that stock Wireshark 4.6 has
no dissector for — the 39 remaining `validate --proto all` fails. The
increment plan (see `docs/dissectors.md`): for each family, save the
authoritative specification here, write a Lua dissector under `lua/`
loaded by every tshark invocation (`PROTO_AUDIT_LUA_DIR`), and flip the
family to validation Gold.

## What may be vendored

- **IETF RFCs and Internet-Drafts** — redistributable verbatim with
  their copyright notice intact (kept as fetched from rfc-editor.org).
- **BSD/Apache-licensed protocol docs** — vendored with attribution.
- **T10 / T13 / ITU / OPC Foundation specs** — *not* redistributable;
  for those this directory carries our own BSD-licensed curated field
  summaries (built from the Linux kernel headers proto-audit extracts
  its IR from) plus the canonical URL.

## Index

| Family | Protocols | Spec | File / link | Dissector |
|--------|-----------|------|-------------|-----------|
| SRP | SRP_Login_Req/Rsp/Rej, SRP_Cmd, SRP_Rsp, SRP_TSK_Mgmt, SRP_I/T_Logout, SRP_Cred_Req/Rsp (10) | T10 SRP r16a | [srp.md](srp.md) | `lua/scsi_srp.lua` — done |
| SSP | SSP_Frame_Hdr, SSP_Command_IU, SSP_TMF_IU, SSP_XFER_RDY, SSP_Response_IU (5) | T10 SAS-3 SSP | [sas.md](sas.md) | `lua/sas_ssp.lua` — done |
| SAS | SAS_Identify (1) | T10 SAS-3 | [sas.md](sas.md) | `lua/sas_ssp.lua` — done |
| ATA FIS | ATA_H2D_FIS, ATA_D2H_FIS (2) | T13 Serial ATA 3.x | [sas.md](sas.md) | `lua/ata_fis.lua` — done |
| Falcon | Falcon-Base-ACK, Falcon-Ext-ACK, Falcon-NACK, Falcon-Packet-Type-OV, Falcon-Pull-Data, Falcon-Pull-Request, Falcon-Push-Data, Falcon-Resync, Falcon-Version-OV (9) | OCP-NET Falcon Transport Rev 0.9 + our `src/include/falcon/falcon.h` (BSD-2) | [falcon.md](falcon.md) | done — `lua/falcon.lua` (UDP 7777, overlay-chain dispatch) |
| GUE | GUE (1) | RFC 8926 (draft-ietf-intarea-gue) | [draft-ietf-intarea-gue.txt](draft-ietf-intarea-gue.txt) | `lua/gue.lua` — done |
| NATS | NATS (1) | NATS wire protocol | [nats.md](nats.md) | `lua/nats.lua` — done |
| NETCONF | NETCONF (1) | RFC 6241 + RFC 6242 (chunk framing) | [rfc6241.txt](rfc6241.txt), [rfc6242.txt](rfc6242.txt) | `lua/netconf.lua` — done |
| DSA/EDSA | DSA, EDSA (2) | Linux net/dsa/tag_dsa.c (GPL-2.0 kernel) | [dsa.md](dsa.md) | done — lua/dsa_edsa.lua (dsa: exported_pdu name; edsa: ethertype 0xDADA) |
| Phonet | Phonet (1) | kernel uapi/linux/phonet.h (GPL-2.0) | [phonet.md](phonet.md) | done — lua/phonet.lua (exported_pdu name) |
| RMON | RMON (1) | RFC 2819 | [rfc2819.txt](rfc2819.txt) + [rmon.md](rmon.md) | done — lua/rmon.lua (exported_pdu name) |
| ACME | ACME (1) | RFC 8555 | [rfc8555.txt](rfc8555.txt) + [acme.md](acme.md) | done — lua/acme.lua (exported_pdu name) |
| EST | EST (1) | RFC 7030 | [rfc7030.txt](rfc7030.txt) + [est.md](est.md) | done — lua/est.lua (exported_pdu name) |
| AIS | AIS (1) | ITU-R M.1371-5 | to write (link only — ITU copyright) + [ais.md](ais.md) | done — lua/ais.lua (exported_pdu name) |
| OPC_DA | OPC_DA (1) | DCE 1.1 RPC C706 §12.5.1 (OPC Foundation spec license-blocked) | [opc_da.md](opc_da.md) | done — lua/opc_da.lua (exported_pdu name "opc-da") |
| HTTP3 | HTTP3 (1) | RFC 9114 + RFC 9000 §16 varints | [rfc9114.txt](rfc9114.txt) + [http3.md](http3.md) | done — lua/http3.lua (exported_pdu name "http3.frames"; a same-name Proto collides with the stock dissector) |

## Vendored IETF specs — the IR def-quality queue (ir-def-quality-plan.md)

Vendored verbatim for the P1/P2 crosscheck def work (the restricted
families below carry curated summaries instead — `to write` rows are the
pending Phase 2/3 work):

| Family / protocol | Spec | File | Def work |
|---|---|---|---|
| DNS, DoH | RFC 1035 / RFC 8484 | [rfc1035.txt](rfc1035.txt), [rfc8484.txt](rfc8484.txt) | bucket B (nested DNS fields) |
| SIP | RFC 3261 | [rfc3261.txt](rfc3261.txt) | bucket A, 31 fields |
| IPFIX | RFC 7011 | [rfc7011.txt](rfc7011.txt) | bucket A, 28 fields |
| PGM | RFC 3208 | [rfc3208.txt](rfc3208.txt) | bucket A, 20 fields |
| SixToFour | RFC 3056 | [rfc3056.txt](rfc3056.txt) | bucket A, 49 fields |
| LISP / LISP_Control | RFC 6830 | [rfc6830.txt](rfc6830.txt) | bucket A |
| MPLS-OAM | RFC 4379 (LSP ping) | [rfc4379.txt](rfc4379.txt) | bucket A |
| RADIUS + ACCT + CoA | RFC 2865 / 2866 / 5176 | [rfc2865.txt](rfc2865.txt), [rfc2866.txt](rfc2866.txt), [rfc5176.txt](rfc5176.txt) | bucket A/C |
| RTCP | RFC 3550 | [rfc3550.txt](rfc3550.txt) | bucket A |
| VXLAN | RFC 7348 | [rfc7348.txt](rfc7348.txt) | bucket A |
| Syslog | RFC 5424 | [rfc5424.txt](rfc5424.txt) | bucket A |
| IRC | RFC 2812 | [rfc2812.txt](rfc2812.txt) | bucket A |
| HTTP | RFC 9110 + 9112 | [rfc9110.txt](rfc9110.txt), [rfc9112.txt](rfc9112.txt) | bucket A |
| OSPF | RFC 2328 | [rfc2328.txt](rfc2328.txt) | bucket C, 14 gaps |
| PCEP | RFC 5440 | [rfc5440.txt](rfc5440.txt) | bucket C, 13 gaps |
| DHCP + DHCPv6 | RFC 2131 / 2132 / 8415 | [rfc2131.txt](rfc2131.txt), [rfc2132.txt](rfc2132.txt), [rfc8415.txt](rfc8415.txt) | bucket C |
| iSER | RFC 5046 | [rfc5046.txt](rfc5046.txt) | bucket C, 11/12 |
| mDNS / LLMNR | RFC 6762 / 4795 | [rfc6762.txt](rfc6762.txt), [rfc4795.txt](rfc4795.txt) | bucket C |
| SUA / M3UA / M2PA | RFC 3868 / 3332 / 4165 | [rfc3868.txt](rfc3868.txt), [rfc3332.txt](rfc3332.txt), [rfc4165.txt](rfc4165.txt) | buckets C/D (mismatch adjudication) |
| Diameter | RFC 6733 | [rfc6733.txt](rfc6733.txt) | bucket C |
| VRRP_IPv6 | RFC 5798 | [rfc5798.txt](rfc5798.txt) | bucket B |
| MGCP | RFC 3435 | [rfc3435.txt](rfc3435.txt) | bucket A |
| Teredo | RFC 4380 | [rfc4380.txt](rfc4380.txt) | bucket A |
| Mobile IPv6 | RFC 6275 | [rfc6275.txt](rfc6275.txt) | bucket A |
| ONC-RPC | RFC 5531 | [rfc5531.txt](rfc5531.txt) | bucket A |
| TCP | RFC 9293 | [rfc9293.txt](rfc9293.txt) | bucket C (8 gaps) |

Restricted (curated summaries, not vendored — canonical sources):

| Family / protocol | Authority | Curated summary |
|---|---|---|
| IB ×10 (AETH/BTH/DETH/ImmDt/RDETH/RETH/…) | IBTA InfiniBand Architecture Vol. 1 | to write (87 gaps — highest-value single summary) |
| IEEE802_11_Data / Beacon | IEEE 802.11-2020 | to write (82 fields) |
| H225 / H245 / T38 | ITU-T H.225.0 / H.245 / T.38 | to write (H225 32) |
| GTP-C / GTP-U / GTP_Prime | 3GPP TS 29.060 / 32.295 | to write |
| S1AP / NGAP | 3GPP TS 36.413 / 38.413 | to write (D-bucket mismatches too) |
| BACnet | ASHRAE 135 | to write (A 13 + D 5) |
| SMB | MS-SMB2 | to write (C 19 + D 9 — largest single adjudication) |
| FC_ELS_FLOGI | T11 FC-LS | to write (C 23) |
| SOME/IP | AUTOSAR PRS | to write |
| BLE_LL | Bluetooth Core | to write |
| LoRaWAN | LoRa Alliance | to write |
| NC-SI | DMTF NC-SI | to write |
| ERSPAN / ERSPAN_V3 / NetFlow v5 | Cisco white papers | to write |
| IEEE 802.3 SNAP | IEEE 802 | to write (tiny — 9 fields) |
| TIPC | tipc.io 2.0 spec | to write |
| Thread | Thread Group | to write |

## Sources

- IETF: fetched from <https://www.rfc-editor.org/rfc/N.txt> (RFCs) and
  <https://www.ietf.org/archive/id/> (drafts)
- Kernel headers: `$PROTO_AUDIT_KERNEL_SRC` (see `nix/proto-audit-sources.nix`)
- T10 drafts: <https://www.t10.org/drafts.htm> (guest access form required)
