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

#ifndef __XDP2_PROTO_SMB2_H__
#define __XDP2_PROTO_SMB2_H__

#include "xdp2/parser.h"

/* SMB2 (Server Message Block version 2/3).
 * Modern Windows file sharing protocol.
 * Leaf protocol — no further dispatch.
 *
 * Header layout per MS-SMB2 2.2.1.1, cross-checked against the kernel's
 * struct smb2_hdr (fs/smb/common/smb2pdu.h — the kernel's Id union
 * (SyncId{ProcessId,TreeId} | AsyncId) flattens to the sync view
 * tshark dissects: smb2.pid + smb2.tid).
 */

struct smb2_hdr {
	__u8 magic[4];		/* 0xFE, 'S', 'M', 'B' */
	__le16 header_length;	/* 64 */
	__le16 credit_charge;
	__le32 status;		/* NT status */
	__le16 command;
	__le16 credit_request;
	__le32 flags;
	__le32 next_command;
	__le64 message_id;
	__le32 process_id;
	__le32 tree_id;
	__le64 session_id;
	__u8 signature[16];
};

#endif /* __XDP2_PROTO_SMB2_H__ */

#ifdef XDP2_DEFINE_PARSE_NODE

/* xdp2_parse_smb2 protocol definition
 *
 * Parse SMB2 header (leaf)
 */
static const struct xdp2_proto_def xdp2_parse_smb2 __unused() = {
	.name = "SMB2",
	.min_len = 64,
};

#endif /* XDP2_DEFINE_PARSE_NODE */
