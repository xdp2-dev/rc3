/* SPDX-License-Identifier: BSD-2-Clause-FreeBSD
 *
 * Copyright (c) 2025 Tom Herbert
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */

#ifndef __XDP2_PROTO_SMB_H__
#define __XDP2_PROTO_SMB_H__

#include "xdp2/parser.h"

/* SMB/CIFS (Server Message Block).
 * Windows file sharing protocol (SMB1).
 * Leaf protocol — no further dispatch.
 *
 * Header layout per MS-CIFS 2.2.3.1, cross-checked against the kernel's
 * struct smb_hdr (fs/smb/common/smb1pdu.h — the kernel's unions
 * (DosError|CifsError, Sequence|SecuritySignature) flatten to the
 * 4-byte status and the 8-byte signature views tshark dissects).
 */

struct smb_hdr {
	__u8 magic[4];		/* 0xFF, 'S', 'M', 'B' */
	__u8 command;
	__le32 status;		/* NT status */
	__u8 flags;
	__le16 flags2;
	__le16 pid_high;
	__u8 security_signature[8];
	__le16 reserved;
	__le16 tid;
	__le16 pid;
	__le16 uid;
	__le16 mid;
};

#endif /* __XDP2_PROTO_SMB_H__ */

#ifdef XDP2_DEFINE_PARSE_NODE

/* xdp2_parse_smb protocol definition
 *
 * Parse SMB header (leaf)
 */
static const struct xdp2_proto_def xdp2_parse_smb __unused() = {
	.name = "SMB",
	.min_len = 32,
};

#endif /* XDP2_DEFINE_PARSE_NODE */
