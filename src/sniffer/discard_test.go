package sniffer

import "testing"

func TestIsResponseToMethod(t *testing.T) {
	cases := []struct {
		name    string
		payload string
		method  string
		want    bool
	}{
		{"plain 200 OK", "SIP/2.0 200 OK\r\nVia: SIP/2.0/UDP h\r\nCSeq: 1 OPTIONS\r\n\r\n", "OPTIONS", true},
		{"lowercase header name", "SIP/2.0 200 OK\r\ncseq: 9 NOTIFY\r\n", "NOTIFY", true},
		{"method case must match", "SIP/2.0 200 OK\r\nCSeq: 9 notify\r\n", "NOTIFY", false},
		{"HCOLON whitespace", "SIP/2.0 200 OK\r\nCSeq : 1 OPTIONS\r\n", "OPTIONS", true},
		{"no CRLF (LF only)", "SIP/2.0 200 OK\nCSeq: 7 OPTIONS\n", "OPTIONS", true},
		{"other method untouched", "SIP/2.0 200 OK\r\nCSeq: 1 INVITE\r\n", "OPTIONS", false},
		{"request not matched here", "OPTIONS sip:h SIP/2.0\r\nCSeq: 1 OPTIONS\r\n", "OPTIONS", false},
		{"Allow header ignored", "SIP/2.0 200 OK\r\nAllow: INVITE, OPTIONS\r\nCSeq: 2 BYE\r\n", "OPTIONS", false},
		{"body CSeq ignored", "SIP/2.0 200 OK\r\nCSeq: 1 BYE\r\n\r\nCSeq: 3 OPTIONS\r\n", "OPTIONS", false},
		{"garbage payload", "not sip at all", "OPTIONS", false},
		{"empty CSeq value", "SIP/2.0 200 OK\r\nCSeq: OPTIONS\r\n", "OPTIONS", false},
		{"481 to OPTIONS", "SIP/2.0 481 Call Leg/Transaction Does Not Exist\r\nCSeq: 42 OPTIONS\r\n", "OPTIONS", true},
	}
	for _, c := range cases {
		if got := isResponseToMethod([]byte(c.payload), c.method); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

func TestParseCSeqMethod(t *testing.T) {
	cases := []struct {
		name    string
		payload string
		want    string
	}{
		{"CRLF message", "SIP/2.0 200 OK\r\nCSeq: 1 OPTIONS\r\n\r\n", "OPTIONS"},
		{"LF only", "SIP/2.0 200 OK\nCSeq: 7 INVITE\n\n", "INVITE"},
		{"lowercase method normalized", "SIP/2.0 200 OK\r\nCSeq: 9 invite\r\n\r\n", "INVITE"},
		{"missing CSeq", "SIP/2.0 200 OK\r\nVia: SIP/2.0/UDP h\r\n\r\n", "UNKNOWN"},
		{"CSeq only in body", "SIP/2.0 200 OK\r\nVia: SIP/2.0/UDP h\r\n\r\nCSeq: 3 OPTIONS\r\n", "UNKNOWN"},
	}
	for _, c := range cases {
		if got := parseCSeqMethod([]byte(c.payload), knownSIPMethods); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}
