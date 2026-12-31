package transport

import (
	"encoding/binary"
	"errors"
)

// ZAPControlWireVersion is the binary framing version for DNS control-plane
// requests and responses carried over Pure-PQ ZAP (default :9999).
const ZAPControlWireVersion byte = 1

// MaxZAPControlBody caps control-plane request/response payloads (4 MiB).
const MaxZAPControlBody = 4 << 20

// ErrMalformedControlFrame indicates an invalid binary control-plane payload.
var ErrMalformedControlFrame = errors.New("zap: malformed control-plane frame")

// ControlRequest is one DNS control-plane operation framed in compact little-endian
// binary (zero protobuf, zero JSON envelope overhead). The caller's bearer token
// travels separately in rpc.Call.Cap.
type ControlRequest struct {
	Method      string
	Path        string
	Query       string
	Org         string
	ContentType string
	Body        []byte
}

// ControlResponse is the verbatim control-plane response framed in compact
// little-endian binary. The status code rides in rpc.Response.Status.
type ControlResponse struct {
	ContentType string
	Location    string
	Body        []byte
}

// EncodeControlRequest encodes r into:
// [u8 ver=1][u16 method][u16 path][u16 query][u16 org][u16 contentType][u32 body].
func EncodeControlRequest(r ControlRequest) ([]byte, error) {
	if len(r.Method) > 0xFFFF || len(r.Path) > 0xFFFF || len(r.Query) > 0xFFFF ||
		len(r.Org) > 0xFFFF || len(r.ContentType) > 0xFFFF || len(r.Body) > MaxZAPControlBody {
		return nil, ErrMalformedControlFrame
	}
	n := 1 + 2 + len(r.Method) + 2 + len(r.Path) + 2 + len(r.Query) + 2 + len(r.Org) + 2 + len(r.ContentType) + 4 + len(r.Body)
	buf := make([]byte, n)
	buf[0] = ZAPControlWireVersion
	off := 1
	off = putStr16(buf, off, r.Method)
	off = putStr16(buf, off, r.Path)
	off = putStr16(buf, off, r.Query)
	off = putStr16(buf, off, r.Org)
	off = putStr16(buf, off, r.ContentType)
	binary.LittleEndian.PutUint32(buf[off:off+4], uint32(len(r.Body)))
	off += 4
	copy(buf[off:], r.Body)
	return buf, nil
}

// DecodeControlRequest decodes a binary ControlRequest frame.
func DecodeControlRequest(raw []byte) (ControlRequest, error) {
	if len(raw) < 1+2+2+2+2+2+4 || raw[0] != ZAPControlWireVersion {
		return ControlRequest{}, ErrMalformedControlFrame
	}
	var (
		r   ControlRequest
		err error
		off = 1
	)
	if r.Method, off, err = getStr16(raw, off); err != nil {
		return ControlRequest{}, err
	}
	if r.Path, off, err = getStr16(raw, off); err != nil {
		return ControlRequest{}, err
	}
	if r.Query, off, err = getStr16(raw, off); err != nil {
		return ControlRequest{}, err
	}
	if r.Org, off, err = getStr16(raw, off); err != nil {
		return ControlRequest{}, err
	}
	if r.ContentType, off, err = getStr16(raw, off); err != nil {
		return ControlRequest{}, err
	}
	if off+4 > len(raw) {
		return ControlRequest{}, ErrMalformedControlFrame
	}
	blen := int(binary.LittleEndian.Uint32(raw[off : off+4]))
	off += 4
	if blen < 0 || blen > MaxZAPControlBody || off+blen != len(raw) {
		return ControlRequest{}, ErrMalformedControlFrame
	}
	if blen > 0 {
		r.Body = make([]byte, blen)
		copy(r.Body, raw[off:off+blen])
	}
	return r, nil
}

// EncodeControlResponse encodes r into:
// [u8 ver=1][u16 contentType][u16 location][u32 body].
func EncodeControlResponse(r ControlResponse) ([]byte, error) {
	if len(r.ContentType) > 0xFFFF || len(r.Location) > 0xFFFF || len(r.Body) > MaxZAPControlBody {
		return nil, ErrMalformedControlFrame
	}
	n := 1 + 2 + len(r.ContentType) + 2 + len(r.Location) + 4 + len(r.Body)
	buf := make([]byte, n)
	buf[0] = ZAPControlWireVersion
	off := 1
	off = putStr16(buf, off, r.ContentType)
	off = putStr16(buf, off, r.Location)
	binary.LittleEndian.PutUint32(buf[off:off+4], uint32(len(r.Body)))
	off += 4
	copy(buf[off:], r.Body)
	return buf, nil
}

// DecodeControlResponse decodes a binary ControlResponse frame.
func DecodeControlResponse(raw []byte) (ControlResponse, error) {
	if len(raw) < 1+2+2+4 || raw[0] != ZAPControlWireVersion {
		return ControlResponse{}, ErrMalformedControlFrame
	}
	var (
		r   ControlResponse
		err error
		off = 1
	)
	if r.ContentType, off, err = getStr16(raw, off); err != nil {
		return ControlResponse{}, err
	}
	if r.Location, off, err = getStr16(raw, off); err != nil {
		return ControlResponse{}, err
	}
	if off+4 > len(raw) {
		return ControlResponse{}, ErrMalformedControlFrame
	}
	blen := int(binary.LittleEndian.Uint32(raw[off : off+4]))
	off += 4
	if blen < 0 || blen > MaxZAPControlBody || off+blen != len(raw) {
		return ControlResponse{}, ErrMalformedControlFrame
	}
	if blen > 0 {
		r.Body = make([]byte, blen)
		copy(r.Body, raw[off:off+blen])
	}
	return r, nil
}

func putStr16(dst []byte, off int, s string) int {
	binary.LittleEndian.PutUint16(dst[off:off+2], uint16(len(s)))
	off += 2
	copy(dst[off:off+len(s)], s)
	return off + len(s)
}

func getStr16(src []byte, off int) (string, int, error) {
	if off+2 > len(src) {
		return "", 0, ErrMalformedControlFrame
	}
	n := int(binary.LittleEndian.Uint16(src[off : off+2]))
	off += 2
	if off+n > len(src) {
		return "", 0, ErrMalformedControlFrame
	}
	return string(src[off : off+n]), off + n, nil
}
