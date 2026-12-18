package sniffer

import (
	"bytes"
	"net"
	"strings"

	"github.com/sipcapture/heplify/src/config"
)

const defaultCarrier = "other"

type sipMethodSet map[string]struct{}

var knownSIPMethods = sipMethodSet{
	"ACK":       {},
	"BYE":       {},
	"CANCEL":    {},
	"INFO":      {},
	"INVITE":    {},
	"MESSAGE":   {},
	"NOTIFY":    {},
	"OPTIONS":   {},
	"PRACK":     {},
	"PUBLISH":   {},
	"REFER":     {},
	"REGISTER":  {},
	"SUBSCRIBE": {},
	"UPDATE":    {},
}

type sipMetric struct {
	Method      string
	IsResponse  bool
	StatusCode  string
	StatusClass string
}

func parseSIPMetric(payload []byte) (sipMetric, bool) {
	return parseSIPMetricWithMethods(payload, knownSIPMethods)
}

func parseSIPMetricWithMethods(payload []byte, methods sipMethodSet) (sipMetric, bool) {
	line, _, _ := bytes.Cut(payload, []byte("\r\n"))
	if len(line) == 0 {
		return sipMetric{}, false
	}

	if bytes.HasPrefix(line, []byte("SIP/2.0 ")) {
		fields := bytes.Fields(line)
		if len(fields) < 2 || len(fields[1]) != 3 {
			return sipMetric{}, false
		}
		code := string(fields[1])
		for i := 0; i < len(code); i++ {
			if code[i] < '0' || code[i] > '9' {
				return sipMetric{}, false
			}
		}
		return sipMetric{
			Method:      parseCSeqMethod(payload, methods),
			IsResponse:  true,
			StatusCode:  code,
			StatusClass: code[:1] + "xx",
		}, true
	}

	fields := bytes.Fields(line)
	if len(fields) < 3 || !bytes.Equal(fields[len(fields)-1], []byte("SIP/2.0")) {
		return sipMetric{}, false
	}
	return sipMetric{Method: normalizeSIPMethod(string(fields[0]), methods)}, true
}

// cseqMethod returns the raw CSeq method token from a SIP message (no case
// change). Header names are matched case-insensitively and HCOLON whitespace
// before the colon is tolerated. Scanning stops at the first empty line so
// message bodies are never inspected; LF-only line endings are accepted.
func cseqMethod(payload []byte) []byte {
	for len(payload) > 0 {
		var line []byte
		if i := bytes.IndexByte(payload, '\n'); i >= 0 {
			line, payload = payload[:i], payload[i+1:]
		} else {
			line, payload = payload, nil
		}
		line = bytes.TrimRight(line, "\r")
		if len(line) == 0 {
			break // end of headers
		}
		name, value, ok := bytes.Cut(line, []byte(":"))
		if !ok || !bytes.EqualFold(bytes.TrimSpace(name), []byte("CSeq")) {
			continue
		}
		fields := bytes.Fields(value)
		if len(fields) < 2 {
			return nil
		}
		return fields[1]
	}
	return nil
}

func parseCSeqMethod(payload []byte, methods sipMethodSet) string {
	if m := cseqMethod(payload); m != nil {
		return normalizeSIPMethod(string(m), methods)
	}
	return "UNKNOWN"
}

func newSIPMethodSet(extra []string) sipMethodSet {
	methods := make(sipMethodSet, len(knownSIPMethods)+len(extra))
	for method := range knownSIPMethods {
		methods[method] = struct{}{}
	}
	for _, method := range extra {
		method = strings.ToUpper(strings.TrimSpace(method))
		if method == "" || strings.ContainsAny(method, " \t\r\n") {
			continue
		}
		methods[method] = struct{}{}
	}
	return methods
}

func normalizeSIPMethod(method string, methods sipMethodSet) string {
	method = strings.ToUpper(strings.TrimSpace(method))
	if methods == nil {
		methods = knownSIPMethods
	}
	if _, ok := methods[method]; ok {
		return method
	}
	return "UNKNOWN"
}

type carrierResolver struct {
	entries []carrierEntry
}

type carrierEntry struct {
	name string
	nets []*net.IPNet
}

func newCarrierResolver(settings []config.CarrierSettings) *carrierResolver {
	resolver := &carrierResolver{}
	for _, setting := range settings {
		name := strings.TrimSpace(setting.Name)
		if name == "" {
			continue
		}
		entry := carrierEntry{name: name}
		for _, cidr := range setting.CIDRs {
			_, network, err := net.ParseCIDR(strings.TrimSpace(cidr))
			if err != nil {
				continue
			}
			entry.nets = append(entry.nets, network)
		}
		if len(entry.nets) > 0 {
			resolver.entries = append(resolver.entries, entry)
		}
	}
	return resolver
}

func (r *carrierResolver) Resolve(srcIP, dstIP net.IP) string {
	if r == nil {
		return defaultCarrier
	}
	if carrier := r.lookup(srcIP); carrier != "" {
		return carrier
	}
	if carrier := r.lookup(dstIP); carrier != "" {
		return carrier
	}
	return defaultCarrier
}

func (r *carrierResolver) lookup(ip net.IP) string {
	if ip == nil {
		return ""
	}
	for _, entry := range r.entries {
		for _, network := range entry.nets {
			if network.Contains(ip) {
				return entry.name
			}
		}
	}
	return ""
}
