package transport

import (
	"bytes"
	"errors"
	"testing"
)

func TestControlFrameRoundTrip(t *testing.T) {
	req := ControlRequest{
		Method:      "POST",
		Path:        "/v1/dns/zones/example.com/records",
		Query:       "type=A",
		Org:         "hanzo",
		ContentType: "application/json",
		Body:        []byte(`{"name":"api","type":"A","content":"192.0.2.1"}`),
	}
	raw, err := EncodeControlRequest(req)
	if err != nil {
		t.Fatalf("EncodeControlRequest: %v", err)
	}
	got, err := DecodeControlRequest(raw)
	if err != nil {
		t.Fatalf("DecodeControlRequest: %v", err)
	}
	if got.Method != req.Method || got.Path != req.Path || got.Query != req.Query ||
		got.Org != req.Org || got.ContentType != req.ContentType || !bytes.Equal(got.Body, req.Body) {
		t.Fatalf("roundtrip mismatch: got %+v want %+v", got, req)
	}

	resp := ControlResponse{
		ContentType: "application/json",
		Location:    "/v1/dns/zones/example.com",
		Body:        []byte(`{"status":"ok"}`),
	}
	rawResp, err := EncodeControlResponse(resp)
	if err != nil {
		t.Fatalf("EncodeControlResponse: %v", err)
	}
	gotResp, err := DecodeControlResponse(rawResp)
	if err != nil {
		t.Fatalf("DecodeControlResponse: %v", err)
	}
	if gotResp.ContentType != resp.ContentType || gotResp.Location != resp.Location || !bytes.Equal(gotResp.Body, resp.Body) {
		t.Fatalf("response roundtrip mismatch: got %+v want %+v", gotResp, resp)
	}
}

func TestControlFrameMalformed(t *testing.T) {
	for _, bad := range [][]byte{
		nil,
		{},
		{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
		{ZAPControlWireVersion, 0xFF, 0xFF, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
	} {
		if _, err := DecodeControlRequest(bad); !errors.Is(err, ErrMalformedControlFrame) {
			t.Errorf("DecodeControlRequest(%x): err=%v, want ErrMalformedControlFrame", bad, err)
		}
		if _, err := DecodeControlResponse(bad); !errors.Is(err, ErrMalformedControlFrame) {
			t.Errorf("DecodeControlResponse(%x): err=%v, want ErrMalformedControlFrame", bad, err)
		}
	}
}
