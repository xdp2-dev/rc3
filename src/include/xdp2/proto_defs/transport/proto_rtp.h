/* SPDX-License-Identifier: BSD-2-Clause-FreeBSD
 *
 * Copyright (c) 2026 XDP2 contributors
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

#ifndef __XDP2_PROTO_RTP_H__
#define __XDP2_PROTO_RTP_H__

/* Real-time Transport Protocol (RFC 3550 §5.1).
 * 12-byte fixed header; the CSRC list (CC entries) and the extension
 * block (X bit) follow before the payload.
 * Chainable — the payload_type field (7 bits, RFC 3551 static table +
 * dynamic range 96-127) selects the codec layer; the marker bit frames
 * the profile's on-wire meaning.
 */

struct rtp_header {
	__u8 version:2, padding:1, extension:1, csrc_count:4;	/* V(2)+P(1)+X(1)+CC(4) */
	__u8 marker:1, payload_type:7;				/* M(1)+PT(7) */
	__be16 sequence;
	__be32 timestamp;
	__be32 ssrc;
};

#endif /* __XDP2_PROTO_RTP_H__ */

#ifdef XDP2_DEFINE_PARSE_NODE

/* xdp2_parse_rtp protocol definition
 *
 * Parse the RTP fixed header (RFC 3550 §5.1) — the 12-byte prefix
 * before the CSRC list, extension block and payload.
 */
static const struct xdp2_proto_def xdp2_parse_rtp __unused() = {
	.name = "RTP",
	.min_len = sizeof(struct rtp_header),
};

#endif /* XDP2_DEFINE_PARSE_NODE */
