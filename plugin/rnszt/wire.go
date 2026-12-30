// Package rnszt resolves .zt, .rns.zt, and federated org (.hanzo.zt, .lux.zt,
// .zoo.zt) DNS names directly over Pure-PQ ZAP (:9182, ZAP_OP_MESH_RESOLVE = 0x56)
// from hanzod's RNS-verified ML-DSA-65 path table.
package rnszt

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// Native Pure-PQ ZAP v2 wire constants matching hanzoai/node
// daemon/src/ha/quasar_zap.rs and daemon/src/mesh_rns.rs byte-for-byte.
const (
	zapWireVersion1      uint16 = 1
	zapWireVersion2      uint16 = 2
	zapHeaderSize               = 16
	zapMaxNodeIDLen             = 60
	zapHandshakeSize            = zapHeaderSize + 64 // 80 bytes
	zapCorrelatedHdrSize        = 8
	zapReqFlagReq        uint32 = 1
	zapReqFlagResp       uint32 = 2

	// ZAP_OP_MESH_RESOLVE (0x56) queries hanzod's ML-DSA-65 verified RNS path
	// table for a .zt / .rns.zt / federated org name. hanzod echoes 0x56 on reply.
	zapOpMeshResolve uint16 = 0x56

	// Defensive frame limit for DNS resolution frames (4 MiB).
	zapMaxFrameSize = 4 * 1024 * 1024

	// Maximum DNS name length per RFC 1035.
	maxQueryNameLen = 253
)

var zapMagic = [4]byte{'Z', 'A', 'P', 0}

var (
	errInvalidFrame    = errors.New("rnszt: invalid ZAP frame")
	errInvalidResponse = errors.New("rnszt: invalid mesh resolve response")
	errInvalidQuery    = errors.New("rnszt: invalid query name")
)

// ZtRecord matches hanzoai/node daemon/src/mesh_rns.rs::ZtRecord byte-for-byte.
// Each record represents an ML-DSA-65 verified RNS path-table entry ordered by
// lowest hops, lowest RTT, and newest timestamp.
type ZtRecord struct {
	DestHash    string   `json:"dest_hash"`
	RnsFQDN     string   `json:"rns_fqdn"`
	NodeName    string   `json:"node_name"`
	IPs         []string `json:"ips"`
	Ports       []uint16 `json:"ports"`
	Endpoints   []string `json:"endpoints"`
	Services    []string `json:"services"`
	Hops        uint8    `json:"hops"`
	TTLSecs     uint32   `json:"ttl_secs"`
	TimestampMs uint64   `json:"timestamp_ms"`
	RTTMs       *float64 `json:"rtt_ms,omitempty"`
	ViaPeer     *string  `json:"via_peer,omitempty"`
}

// RnsResolveResponse matches hanzoai/node daemon/src/mesh_rns.rs::RnsResolveResponse
// returned inside correlated ZAP_OP_MESH_RESOLVE (0x56) response frames.
type RnsResolveResponse struct {
	OK      bool       `json:"ok"`
	QName   string     `json:"qname"`
	Records []ZtRecord `json:"records"`
	Err     string     `json:"err,omitempty"`
}

// writeLEFrame writes [u32 LE len][frame] in one buffer matching
// quasar_zap.rs::write_le_frame.
func writeLEFrame(w io.Writer, frame []byte) error {
	if len(frame) == 0 || len(frame) > zapMaxFrameSize {
		return fmt.Errorf("%w: frame length %d out of range", errInvalidFrame, len(frame))
	}
	buf := make([]byte, 4+len(frame))
	binary.LittleEndian.PutUint32(buf[:4], uint32(len(frame)))
	copy(buf[4:], frame)
	_, err := w.Write(buf)
	return err
}

// readLEFrame reads [u32 LE len][frame] matching quasar_zap.rs::read_le_frame_into.
func readLEFrame(r io.Reader) ([]byte, error) {
	var lenBuf [4]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return nil, err
	}
	flen := binary.LittleEndian.Uint32(lenBuf[:])
	if flen == 0 || flen > zapMaxFrameSize {
		return nil, fmt.Errorf("%w: frame length %d out of range", errInvalidFrame, flen)
	}
	buf := make([]byte, flen)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

// encodeNodeIDHandshake encodes the 80-byte ZAP v2 NodeID handshake frame
// matching quasar_zap.rs::encode_zap_node_id_handshake.
func encodeNodeIDHandshake(nodeID string) []byte {
	b := []byte(nodeID)
	if len(b) > zapMaxNodeIDLen {
		b = b[:zapMaxNodeIDLen]
	}
	buf := make([]byte, zapHandshakeSize)
	copy(buf[0:4], zapMagic[:])
	binary.LittleEndian.PutUint16(buf[4:6], zapWireVersion2)
	binary.LittleEndian.PutUint16(buf[6:8], 0)
	binary.LittleEndian.PutUint32(buf[8:12], zapHeaderSize)
	binary.LittleEndian.PutUint32(buf[12:16], zapHandshakeSize)
	copy(buf[zapHeaderSize:zapHeaderSize+len(b)], b)
	binary.LittleEndian.PutUint32(buf[zapHeaderSize+zapMaxNodeIDLen:zapHandshakeSize], uint32(len(b)))
	return buf
}

// decodeNodeIDHandshake validates and decodes an 80-byte ZAP v1/v2 NodeID
// handshake frame matching quasar_zap.rs::decode_zap_node_id_handshake.
func decodeNodeIDHandshake(raw []byte) (string, bool) {
	if len(raw) < zapHandshakeSize {
		return "", false
	}
	if raw[0] != zapMagic[0] || raw[1] != zapMagic[1] || raw[2] != zapMagic[2] || raw[3] != zapMagic[3] {
		return "", false
	}
	ver := binary.LittleEndian.Uint16(raw[4:6])
	if ver != zapWireVersion1 && ver != zapWireVersion2 {
		return "", false
	}
	rootOff := int(binary.LittleEndian.Uint32(raw[8:12]))
	totalSz := int(binary.LittleEndian.Uint32(raw[12:16]))
	if totalSz < zapHeaderSize || totalSz > len(raw) || rootOff < zapHeaderSize || rootOff+64 > totalSz {
		return "", false
	}
	idLen := int(binary.LittleEndian.Uint32(raw[rootOff+zapMaxNodeIDLen : rootOff+64]))
	if idLen == 0 || idLen > zapMaxNodeIDLen {
		return "", false
	}
	return string(raw[rootOff : rootOff+idLen]), true
}

// encodeCorrelatedFrame encodes `[corr_id:4][flag:4][ZAP v2 hdr:16][root slot:8][payload]`
// matching quasar_zap.rs::encode_correlated_zap_raw byte-for-byte.
func encodeCorrelatedFrame(corrID, flag uint32, op uint16, payload []byte) []byte {
	zapTotal := zapHeaderSize + 8 + len(payload)
	out := make([]byte, zapCorrelatedHdrSize+zapTotal)
	binary.LittleEndian.PutUint32(out[0:4], corrID)
	binary.LittleEndian.PutUint32(out[4:8], flag)

	z := out[zapCorrelatedHdrSize:]
	copy(z[0:4], zapMagic[:])
	binary.LittleEndian.PutUint16(z[4:6], zapWireVersion2)
	binary.LittleEndian.PutUint16(z[6:8], op<<8)
	binary.LittleEndian.PutUint32(z[8:12], zapHeaderSize)
	binary.LittleEndian.PutUint32(z[12:16], uint32(zapTotal))
	if len(payload) > 0 {
		binary.LittleEndian.PutUint32(z[zapHeaderSize:zapHeaderSize+4], 8)
		binary.LittleEndian.PutUint32(z[zapHeaderSize+4:zapHeaderSize+8], uint32(len(payload)))
		copy(z[zapHeaderSize+8:], payload)
	}
	return out
}

// decodeCorrelatedFrame decodes a correlated ZAP v1/v2 frame matching
// quasar_zap.rs::unwrap_zap_correlated + decode_zap_raw_view.
func decodeCorrelatedFrame(frame []byte) (corrID, flag uint32, op uint16, payload []byte, ok bool) {
	if len(frame) < zapCorrelatedHdrSize+zapHeaderSize+8 {
		return 0, 0, 0, nil, false
	}
	corrID = binary.LittleEndian.Uint32(frame[0:4])
	flag = binary.LittleEndian.Uint32(frame[4:8])
	if flag != zapReqFlagReq && flag != zapReqFlagResp {
		return 0, 0, 0, nil, false
	}

	z := frame[zapCorrelatedHdrSize:]
	if z[0] != zapMagic[0] || z[1] != zapMagic[1] || z[2] != zapMagic[2] || z[3] != zapMagic[3] {
		return 0, 0, 0, nil, false
	}
	ver := binary.LittleEndian.Uint16(z[4:6])
	if ver != zapWireVersion1 && ver != zapWireVersion2 {
		return 0, 0, 0, nil, false
	}
	flags := binary.LittleEndian.Uint16(z[6:8])
	op = flags >> 8

	rootOff := int(binary.LittleEndian.Uint32(z[8:12]))
	totalSz := int(binary.LittleEndian.Uint32(z[12:16]))
	if totalSz < zapHeaderSize+8 || totalSz > len(z) || rootOff < zapHeaderSize || rootOff+8 > totalSz {
		return 0, 0, 0, nil, false
	}

	relOff := int64(int32(binary.LittleEndian.Uint32(z[rootOff : rootOff+4])))
	pLen := int(binary.LittleEndian.Uint32(z[rootOff+4 : rootOff+8]))
	if pLen == 0 {
		return corrID, flag, op, nil, true
	}
	dataPos := int64(rootOff) + relOff
	if dataPos < zapHeaderSize || dataPos > int64(totalSz) {
		return 0, 0, 0, nil, false
	}
	start := int(dataPos)
	if pLen < 0 || start+pLen > totalSz {
		return 0, 0, 0, nil, false
	}
	return corrID, flag, op, z[start : start+pLen], true
}

// encodeMeshResolveReq encodes a ZAP_OP_MESH_RESOLVE (0x56) request payload.
// Unauthenticated requests emit `[qname_len: u16 LE][qname UTF-8]` matching
// mesh_rns.rs::encode_rns_resolve_req byte-for-byte; authenticated requests
// append `[org_len: u16 LE][org UTF-8][sub_len: u16 LE][sub UTF-8]` so hanzod
// enforces strict IAM tenant isolation server-side as well.
func encodeMeshResolveReq(name string, scope CallerScope) ([]byte, error) {
	if len(name) == 0 || len(name) > maxQueryNameLen {
		return nil, fmt.Errorf("%w: length %d", errInvalidQuery, len(name))
	}
	s := scope.Normalized()
	if s.IsEmpty() {
		out := make([]byte, 2+len(name))
		binary.LittleEndian.PutUint16(out[0:2], uint16(len(name)))
		copy(out[2:], name)
		return out, nil
	}
	if len(s.Org) > maxQueryNameLen || len(s.Sub) > maxQueryNameLen {
		return nil, fmt.Errorf("%w: caller scope too long", errInvalidQuery)
	}
	out := make([]byte, 0, 2+len(name)+2+len(s.Org)+2+len(s.Sub))
	out = binary.LittleEndian.AppendUint16(out, uint16(len(name)))
	out = append(out, name...)
	out = binary.LittleEndian.AppendUint16(out, uint16(len(s.Org)))
	out = append(out, s.Org...)
	out = binary.LittleEndian.AppendUint16(out, uint16(len(s.Sub)))
	out = append(out, s.Sub...)
	return out, nil
}

// decodeMeshResolveReq decodes a ZAP_OP_MESH_RESOLVE (0x56) request payload,
// supporting both base `[qname]` and authenticated `[qname][org][sub]` frames.
func decodeMeshResolveReq(raw []byte) (string, CallerScope, error) {
	if len(raw) < 2 {
		return "", CallerScope{}, fmt.Errorf("%w: truncated request", errInvalidQuery)
	}
	n := int(binary.LittleEndian.Uint16(raw[0:2]))
	if n == 0 || n > maxQueryNameLen || len(raw) < 2+n {
		return "", CallerScope{}, fmt.Errorf("%w: invalid name length %d", errInvalidQuery, n)
	}
	name := string(raw[2 : 2+n])
	pos := 2 + n
	if pos == len(raw) {
		return name, CallerScope{}, nil
	}
	if pos+2 > len(raw) {
		return "", CallerScope{}, fmt.Errorf("%w: truncated caller org", errInvalidQuery)
	}
	orgLen := int(binary.LittleEndian.Uint16(raw[pos : pos+2]))
	pos += 2
	if orgLen > maxQueryNameLen || pos+orgLen+2 > len(raw) {
		return "", CallerScope{}, fmt.Errorf("%w: invalid caller org length %d", errInvalidQuery, orgLen)
	}
	org := string(raw[pos : pos+orgLen])
	pos += orgLen

	subLen := int(binary.LittleEndian.Uint16(raw[pos : pos+2]))
	pos += 2
	if subLen > maxQueryNameLen || pos+subLen != len(raw) {
		return "", CallerScope{}, fmt.Errorf("%w: invalid caller sub length %d", errInvalidQuery, subLen)
	}
	sub := string(raw[pos : pos+subLen])
	return name, CallerScope{Org: org, Sub: sub}.Normalized(), nil
}

// encodeMeshResolveResp encodes an RnsResolveResponse payload matching
// mesh_rns.rs::RnsResolveResponse.
func encodeMeshResolveResp(resp RnsResolveResponse) ([]byte, error) {
	b, err := json.Marshal(resp)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errInvalidResponse, err)
	}
	return b, nil
}

// decodeMeshResolveResp decodes an RnsResolveResponse payload matching
// mesh_rns.rs::RnsResolveResponse.
func decodeMeshResolveResp(raw []byte) (RnsResolveResponse, error) {
	var resp RnsResolveResponse
	if len(raw) == 0 {
		return resp, fmt.Errorf("%w: empty payload", errInvalidResponse)
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return resp, fmt.Errorf("%w: %v", errInvalidResponse, err)
	}
	return resp, nil
}
