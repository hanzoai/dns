package doh

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"

	"github.com/miekg/dns"
)

// MimeType is the DoH mimetype that should be used.
const MimeType = "application/dns-message"

// Path is the URL path that should be used.
const Path = "/dns-query"

// NewRequest returns a new DoH request given a HTTP method, URL and dns.Msg.
//
// The URL should not have a path, so please exclude /dns-query. The URL will
// be prefixed with https:// by default, unless it's already prefixed with
// either http:// or https://.
func NewRequest(method, url string, m *dns.Msg) (*http.Request, error) {
	buf, err := m.Pack()
	if err != nil {
		return nil, err
	}

	if !strings.HasPrefix(url, "http://") && !strings.HasPrefix(url, "https://") {
		url = "https://" + url
	}

	switch method {
	case http.MethodGet:
		b64 := base64.RawURLEncoding.EncodeToString(buf)

		req, err := http.NewRequest(
			http.MethodGet,
			fmt.Sprintf("%s%s?dns=%s", url, Path, b64),
			nil,
		)
		if err != nil {
			return req, err
		}

		req.Header.Set("Content-Type", MimeType)
		req.Header.Set("Accept", MimeType)
		return req, nil

	case http.MethodPost:
		req, err := http.NewRequest(
			http.MethodPost,
			fmt.Sprintf("%s%s", url, Path),
			bytes.NewReader(buf),
		)
		if err != nil {
			return req, err
		}

		req.Header.Set("Content-Type", MimeType)
		req.Header.Set("Accept", MimeType)
		return req, nil

	default:
		return nil, fmt.Errorf("method not allowed: %s", method)
	}
}

// ResponseToMsg converts a http.Response to a dns message.
func ResponseToMsg(resp *http.Response) (*dns.Msg, error) {
	defer resp.Body.Close()

	return toMsg(resp.Body)
}

// RequestToMsg converts a http.Request to a dns message.
func RequestToMsg(req *http.Request) (*dns.Msg, error) {
	msg, _, err := RequestToMsgWire(req)
	return msg, err
}

// RequestToMsgWire converts a http.Request to a dns message and returns the
// original DNS wire bytes from the request.
func RequestToMsgWire(req *http.Request) (*dns.Msg, []byte, error) {
	switch req.Method {
	case http.MethodGet:
		return requestToMsgGet(req)

	case http.MethodPost:
		return requestToMsgPost(req)

	default:
		return nil, nil, fmt.Errorf("method not allowed: %s", req.Method)
	}
}

// requestToMsgPost extracts the dns message from the request body.
func requestToMsgPost(req *http.Request) (*dns.Msg, []byte, error) {
	defer req.Body.Close()
	return toMsgWire(req.Body, req.ContentLength)
}

const maxDNSQuerySize = 65536
const maxBase64Len = (maxDNSQuerySize*8 + 5) / 6

// requestToMsgGet extract the dns message from the GET request.
func requestToMsgGet(req *http.Request) (*dns.Msg, []byte, error) {
	b64, ok, err := extractDNSQueryParam(req.URL.RawQuery)
	if err != nil {
		return nil, nil, err
	}
	if !ok {
		values := req.URL.Query()
		vals, exists := values["dns"]
		if !exists {
			return nil, nil, fmt.Errorf("no 'dns' query parameter found")
		}
		if len(vals) != 1 {
			return nil, nil, fmt.Errorf("multiple 'dns' query values found")
		}
		b64 = vals[0]
	}
	if len(b64) > maxBase64Len {
		return nil, nil, fmt.Errorf("dns query too large")
	}
	return base64ToMsgWire(b64)
}

// extractDNSQueryParam extracts the single "dns" query value from rawQuery without
// allocating a url.Values map when rawQuery contains no percent/plus/semicolon escapes.
// Returns (val, true, nil) on fast-path hit, ("", false, nil) to fall back to URL.Query().
func extractDNSQueryParam(rawQuery string) (string, bool, error) {
	if rawQuery == "" {
		return "", true, fmt.Errorf("no 'dns' query parameter found")
	}
	for i := range len(rawQuery) {
		switch rawQuery[i] {
		case '%', '+', ';':
			return "", false, nil
		}
	}
	var val string
	found := false
	q := rawQuery
	for q != "" {
		part := q
		if amp := strings.IndexByte(q, '&'); amp >= 0 {
			part = q[:amp]
			q = q[amp+1:]
		} else {
			q = ""
		}
		if part == "" {
			continue
		}
		key := part
		v := ""
		if eq := strings.IndexByte(part, '='); eq >= 0 {
			key = part[:eq]
			v = part[eq+1:]
		}
		if key == "dns" {
			if found {
				return "", true, fmt.Errorf("multiple 'dns' query values found")
			}
			val = v
			found = true
		}
	}
	if !found {
		return "", true, fmt.Errorf("no 'dns' query parameter found")
	}
	return val, true, nil
}

var readBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 4096)
		return &b
	},
}

func toMsg(r io.ReadCloser) (*dns.Msg, error) {
	m, _, err := toMsgWire(r, -1)
	return m, err
}

func toMsgWire(r io.ReadCloser, contentLength int64) (*dns.Msg, []byte, error) {
	var buf []byte
	if contentLength > 0 && contentLength <= maxDNSQuerySize {
		buf = make([]byte, contentLength)
		n, err := io.ReadFull(r, buf)
		if err != nil {
			if err != io.ErrUnexpectedEOF {
				return nil, nil, err
			}
			buf = buf[:n]
		} else {
			// Ensure body does not exceed maxDNSQuerySize if client lied about Content-Length.
			var extra [1]byte
			if m, _ := r.Read(extra[:]); m > 0 {
				rest, err := io.ReadAll(http.MaxBytesReader(nil, r, maxDNSQuerySize-int64(len(buf))-1))
				if err != nil {
					return nil, nil, err
				}
				buf = append(buf, extra[0])
				buf = append(buf, rest...)
			}
		}
	} else {
		bp := readBufPool.Get().(*[]byte)
		scratch := *bp
		n, err := io.ReadFull(r, scratch)
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			buf = make([]byte, n)
			copy(buf, scratch[:n])
			readBufPool.Put(bp)
		} else if err != nil {
			readBufPool.Put(bp)
			return nil, nil, err
		} else {
			// Message >= 4096 bytes; read remainder with maxDNSQuerySize cap.
			rest, err := io.ReadAll(http.MaxBytesReader(nil, r, maxDNSQuerySize-int64(n)))
			if err != nil {
				readBufPool.Put(bp)
				return nil, nil, err
			}
			buf = make([]byte, n+len(rest))
			copy(buf, scratch[:n])
			copy(buf[n:], rest)
			readBufPool.Put(bp)
		}
	}
	m := new(dns.Msg)
	err := m.Unpack(buf)
	return m, buf, err
}

func base64ToMsgWire(b64 string) (*dns.Msg, []byte, error) {
	buf, err := b64Enc.DecodeString(b64)
	if err != nil {
		return nil, nil, err
	}

	m := new(dns.Msg)
	err = m.Unpack(buf)

	return m, buf, err
}

var b64Enc = base64.RawURLEncoding
