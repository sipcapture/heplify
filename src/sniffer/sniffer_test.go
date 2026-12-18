package sniffer

import (
	"net"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	io_prometheus_client "github.com/prometheus/client_model/go"
	"github.com/sipcapture/heplify/src/config"
	"github.com/sipcapture/heplify/src/decoder"
	"github.com/sipcapture/heplify/src/transport"
)

func TestBuildBPFFilter(t *testing.T) {
	s := &Sniffer{cfg: &config.Config{}}
	filter := s.buildBPFFilter(config.SocketSettings{Vlan: true, Erspan: true})
	expected := "((udp or tcp) or proto 47) or (vlan and ((udp or tcp) or proto 47))"
	if filter != expected {
		t.Fatalf("unexpected filter: %s", filter)
	}
}

func TestBuildBPFFilterWithProtocols(t *testing.T) {
	s := &Sniffer{cfg: &config.Config{
		ProtocolSettings: []config.ProtocolSettings{
			{Name: "SIP", MinPort: 5060, MaxPort: 5090, Protocol: []string{"udp", "tcp"}},
		},
	}}
	filter := s.buildBPFFilter(config.SocketSettings{})
	expected := "(udp and portrange 5060-5090) or (tcp and portrange 5060-5090)"
	if filter != expected {
		t.Fatalf("unexpected filter: got %q, want %q", filter, expected)
	}
}

func TestBuildBPFFilterWithSCTP(t *testing.T) {
	s := &Sniffer{cfg: &config.Config{
		ProtocolSettings: []config.ProtocolSettings{
			{Name: "DIAMETER", MinPort: 3868, MaxPort: 3868, Protocol: []string{"tcp", "sctp"}},
		},
	}}
	filter := s.buildBPFFilter(config.SocketSettings{})
	expected := "(tcp and port 3868) or (sctp and port 3868)"
	if filter != expected {
		t.Fatalf("unexpected filter: got %q, want %q", filter, expected)
	}
}

func TestBuildBPFFilterRTCPDefault(t *testing.T) {
	s := &Sniffer{cfg: &config.Config{
		ProtocolSettings: []config.ProtocolSettings{
			{Name: "RTCP", MinPort: 1024, MaxPort: 65535, Protocol: []string{"udp"}},
		},
	}}
	filter := s.buildBPFFilter(config.SocketSettings{})
	if !strings.Contains(filter, "udp[9] >= 200") {
		t.Fatalf("expected RTCP PT lower bound in filter, got %q", filter)
	}
	if !strings.Contains(filter, "udp[9] <= 207") {
		t.Fatalf("expected RTCP PT upper bound 207 (incl. XR) in filter, got %q", filter)
	}
	if !strings.Contains(filter, "ip6[49] <= 207") {
		t.Fatalf("expected IPv6 RTCP PT upper bound 207 in filter, got %q", filter)
	}
	if strings.Contains(filter, "(udp and portrange 1024-65535)") {
		t.Fatalf("plain RTCP port-range filter without header check should be absent, got %q", filter)
	}
}

func TestBuildBPFFilterUsesTemplate(t *testing.T) {
	s := &Sniffer{cfg: &config.Config{
		ProtocolSettings: []config.ProtocolSettings{
			{
				Name:     "CUSTOM",
				Filter:   "udp and portrange $minport-$maxport and udp[8] = 1",
				MinPort:  5000,
				MaxPort:  6000,
				Protocol: []string{"udp"},
			},
		},
	}}
	filter := s.buildBPFFilter(config.SocketSettings{})
	expected := "(udp and portrange 5000-6000 and udp[8] = 1)"
	if filter != expected {
		t.Fatalf("unexpected filter: got %q, want %q", filter, expected)
	}
}

func TestProtocolActiveRTPFollowsCaptureMode(t *testing.T) {
	rtp := config.ProtocolSettings{Name: "RTP", MinPort: 1024, MaxPort: 65535, Protocol: []string{"udp"}}
	hep := config.ProtocolSettings{Name: "HEP", MinPort: 9062, MaxPort: 9063, Protocol: []string{"udp"}}
	cases := []struct {
		name  string
		proto config.ProtocolSettings
		modes []string
		want  bool
	}{
		{"RTP without RTP mode", rtp, []string{"SIP", "RTCP"}, false},
		{"RTP with RTP mode", rtp, []string{"SIP", "RTP"}, true},
		{"RTP with no capture mode", rtp, nil, true},
		{"other entry not in capture mode", hep, []string{"SIP", "RTCP"}, true},
	}
	for _, tc := range cases {
		if got := protocolActive(tc.proto, config.SocketSettings{CaptureMode: tc.modes}); got != tc.want {
			t.Errorf("%s: protocolActive = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestBuildBPFFilterSkipsRTPWithoutRTPMode(t *testing.T) {
	s := &Sniffer{cfg: &config.Config{
		ProtocolSettings: []config.ProtocolSettings{
			{Name: "SIP", MinPort: 5060, MaxPort: 5090, Protocol: []string{"udp"}},
			{Name: "RTP", MinPort: 1024, MaxPort: 65535, Protocol: []string{"udp"}},
		},
	}}
	filter := s.buildBPFFilter(config.SocketSettings{CaptureMode: []string{"SIP", "RTCP"}})
	if want := "(udp and portrange 5060-5090)"; filter != want {
		t.Fatalf("SIP+RTCP mode: got %q, want %q", filter, want)
	}
	filter = s.buildBPFFilter(config.SocketSettings{CaptureMode: []string{"SIP", "RTP"}})
	if !strings.Contains(filter, "(udp and portrange 1024-65535)") {
		t.Fatalf("SIP+RTP mode: expected RTP port range in filter, got %q", filter)
	}
}

func TestMatchProtocolSCTP(t *testing.T) {
	setting := config.ProtocolSettings{
		Name:     "DIAMETER",
		Protocol: []string{"tcp", "sctp"},
		MinPort:  3868,
		MaxPort:  3868,
	}
	if !matchProtocol(setting, 0x84) {
		t.Fatal("expected sctp protocol match for Diameter")
	}
	if !matchProtocol(setting, 0x06) {
		t.Fatal("expected tcp protocol match for Diameter")
	}
}

func TestStatsIncUpdatesPrometheusPacketCount(t *testing.T) {
	before := prometheusPacketCounterValue(t, "sip")
	stats := NewStats()

	stats.Inc(StatSIP)

	after := prometheusPacketCounterValue(t, "sip")
	if after != before+1 {
		t.Fatalf("packet counter after Inc(StatSIP) = %v, want %v", after, before+1)
	}
}

func prometheusPacketCounterValue(t *testing.T, packetType string) float64 {
	t.Helper()
	families, err := prometheus.DefaultGatherer.Gather()
	if err != nil {
		t.Fatalf("gather prometheus metrics: %v", err)
	}
	for _, family := range families {
		if family.GetName() != "heplify_packet_count" {
			continue
		}
		for _, metric := range family.GetMetric() {
			for _, label := range metric.GetLabel() {
				if label.GetName() == "type" && label.GetValue() == packetType {
					return metric.GetCounter().GetValue()
				}
			}
		}
	}
	return 0
}

func TestParseSIPMetricRequest(t *testing.T) {
	got, ok := parseSIPMetric([]byte("INVITE sip:bob@example.com SIP/2.0\r\nCall-ID: abc\r\n\r\n"))
	if !ok {
		t.Fatal("expected SIP request metric")
	}
	if got.Method != "INVITE" || got.IsResponse || got.StatusCode != "" {
		t.Fatalf("unexpected request metric: %+v", got)
	}
}

func TestParseSIPMetricResponseWithCSeqMethod(t *testing.T) {
	got, ok := parseSIPMetric([]byte("SIP/2.0 200 OK\r\nCSeq: 42 REGISTER\r\n\r\n"))
	if !ok {
		t.Fatal("expected SIP response metric")
	}
	if !got.IsResponse || got.StatusCode != "200" || got.StatusClass != "2xx" || got.Method != "REGISTER" {
		t.Fatalf("unexpected response metric: %+v", got)
	}
}

func TestParseSIPMetricNormalizesUnknownMethods(t *testing.T) {
	req, ok := parseSIPMetric([]byte("X-RANDOM sip:bob@example.com SIP/2.0\r\n\r\n"))
	if !ok {
		t.Fatal("expected SIP-like request metric")
	}
	if req.Method != "UNKNOWN" {
		t.Fatalf("request method = %q, want UNKNOWN", req.Method)
	}

	resp, ok := parseSIPMetric([]byte("SIP/2.0 500 Server Error\r\nCSeq: 42 X-RANDOM\r\n\r\n"))
	if !ok {
		t.Fatal("expected SIP response metric")
	}
	if resp.Method != "UNKNOWN" {
		t.Fatalf("response CSeq method = %q, want UNKNOWN", resp.Method)
	}
}

func TestParseSIPMetricAllowsConfiguredMethods(t *testing.T) {
	methods := newSIPMethodSet([]string{"PING", "SERVICE"})
	req, ok := parseSIPMetricWithMethods([]byte("PING sip:bob@example.com SIP/2.0\r\n\r\n"), methods)
	if !ok {
		t.Fatal("expected SIP-like request metric")
	}
	if req.Method != "PING" {
		t.Fatalf("configured request method = %q, want PING", req.Method)
	}

	resp, ok := parseSIPMetricWithMethods([]byte("SIP/2.0 200 OK\r\nCSeq: 1 SERVICE\r\n\r\n"), methods)
	if !ok {
		t.Fatal("expected SIP response metric")
	}
	if resp.Method != "SERVICE" {
		t.Fatalf("configured response method = %q, want SERVICE", resp.Method)
	}
}

func TestCarrierResolverMatchesSourceThenDestination(t *testing.T) {
	resolver := newCarrierResolver([]config.CarrierSettings{
		{Name: "alpha", CIDRs: []string{"10.0.0.0/24"}},
		{Name: "beta", CIDRs: []string{"192.0.2.0/24"}},
	})

	if got := resolver.Resolve(net.ParseIP("10.0.0.10"), net.ParseIP("192.0.2.20")); got != "alpha" {
		t.Fatalf("source carrier = %q, want alpha", got)
	}
	if got := resolver.Resolve(net.ParseIP("203.0.113.10"), net.ParseIP("192.0.2.20")); got != "beta" {
		t.Fatalf("destination fallback carrier = %q, want beta", got)
	}
	if got := resolver.Resolve(net.ParseIP("203.0.113.10"), net.ParseIP("198.51.100.20")); got != "other" {
		t.Fatalf("default carrier = %q, want other", got)
	}
}

// stubSender records HEP forwards from handleSIP without a real transport.
type stubSender struct {
	sent int
}

func (s *stubSender) SendNoErr([]byte)                  { s.sent++ }
func (s *stubSender) SendRecord(transport.PacketRecord) { s.sent++ }
func (s *stubSender) HasFlightClients() bool            { return false }

func TestHandleSIPDiscardMethods(t *testing.T) {
	src := net.ParseIP("192.0.2.10")
	dst := net.ParseIP("192.0.2.20")
	optionsReq := []byte("OPTIONS sip:bob@example.com SIP/2.0\r\nCSeq: 1 OPTIONS\r\nCall-ID: opt-1\r\n\r\n")
	optionsResp := []byte("SIP/2.0 200 OK\r\nCSeq: 1 OPTIONS\r\nCall-ID: opt-1\r\n\r\n")
	inviteReq := []byte("INVITE sip:bob@example.com SIP/2.0\r\nCSeq: 1 INVITE\r\nCall-ID: inv-1\r\n\r\n")
	inviteResp := []byte("SIP/2.0 200 OK\r\nCSeq: 1 INVITE\r\nCall-ID: inv-1\r\n\r\n")
	notifyLower := []byte("SIP/2.0 200 OK\r\nCSeq: 9 notify\r\nCall-ID: nfy-1\r\n\r\n")

	cases := []struct {
		name    string
		methods []string
		payload []byte
		want    int
	}{
		{"drop OPTIONS request", []string{"OPTIONS"}, optionsReq, 0},
		{"drop OPTIONS response", []string{"OPTIONS"}, optionsResp, 0},
		{"keep INVITE request", []string{"OPTIONS"}, inviteReq, 1},
		{"keep INVITE response", []string{"OPTIONS"}, inviteResp, 1},
		{"lowercase -dim keeps OPTIONS request", []string{"options"}, optionsReq, 1},
		{"lowercase -dim keeps OPTIONS response", []string{"options"}, optionsResp, 1},
		{"NOTIFY does not match notify CSeq", []string{"NOTIFY"}, notifyLower, 1},
		{"empty methods forwards OPTIONS request", nil, optionsReq, 1},
		{"empty methods forwards OPTIONS response", nil, optionsResp, 1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			sender := &stubSender{}
			cfg := &config.Config{}
			cfg.SipSettings.DiscardMethods = c.methods
			s := &Sniffer{
				cfg:      cfg,
				stats:    NewStats(),
				carriers: newCarrierResolver(nil),
			}
			s.handleSIP(testSIPPacket(src, dst, c.payload), sender)
			if sender.sent != c.want {
				t.Fatalf("forwarded = %d, want %d", sender.sent, c.want)
			}
		})
	}
}

func TestHandleSIPObservesRequestMetricWithCarrier(t *testing.T) {
	s := &Sniffer{
		cfg:   &config.Config{},
		stats: NewStats(),
		carriers: newCarrierResolver([]config.CarrierSettings{
			{Name: "alpha", CIDRs: []string{"10.0.0.0/24"}},
		}),
	}
	labels := map[string]string{"method": "INVITE", "carrier": "alpha"}
	before := prometheusCounterValue(t, "heplify_sip_requests_total", labels)

	s.handleSIP(testSIPPacket(
		net.ParseIP("10.0.0.10"),
		net.ParseIP("192.0.2.20"),
		[]byte("INVITE sip:bob@example.com SIP/2.0\r\nCall-ID: req-1\r\n\r\n"),
	), nil)

	after := prometheusCounterValue(t, "heplify_sip_requests_total", labels)
	if after != before+1 {
		t.Fatalf("SIP request counter = %v, want %v", after, before+1)
	}
}

func TestHandleSIPObservesResponseMetric(t *testing.T) {
	s := &Sniffer{cfg: &config.Config{}, stats: NewStats(), carriers: newCarrierResolver(nil)}
	labels := map[string]string{
		"status_code":  "486",
		"status_class": "4xx",
		"method":       "INVITE",
		"carrier":      "other",
	}
	before := prometheusCounterValue(t, "heplify_sip_responses_total", labels)

	s.handleSIP(testSIPPacket(
		net.ParseIP("192.0.2.20"),
		net.ParseIP("10.0.0.10"),
		[]byte("SIP/2.0 486 Busy Here\r\nCSeq: 42 INVITE\r\nCall-ID: resp-1\r\n\r\n"),
	), nil)

	after := prometheusCounterValue(t, "heplify_sip_responses_total", labels)
	if after != before+1 {
		t.Fatalf("SIP response counter = %v, want %v", after, before+1)
	}
}

func testSIPPacket(srcIP, dstIP net.IP, payload []byte) *decoder.Packet {
	return &decoder.Packet{
		SrcIP:   srcIP,
		DstIP:   dstIP,
		SrcPort: 5060,
		DstPort: 5060,
		Payload: payload,
	}
}

func prometheusCounterValue(t *testing.T, name string, labels map[string]string) float64 {
	t.Helper()
	families, err := prometheus.DefaultGatherer.Gather()
	if err != nil {
		t.Fatalf("gather prometheus metrics: %v", err)
	}
	for _, family := range families {
		if family.GetName() != name {
			continue
		}
		for _, metric := range family.GetMetric() {
			if metricHasLabels(metric.GetLabel(), labels) {
				return metric.GetCounter().GetValue()
			}
		}
	}
	return 0
}

func metricHasLabels(metricLabels []*io_prometheus_client.LabelPair, want map[string]string) bool {
	for name, value := range want {
		found := false
		for _, label := range metricLabels {
			if label.GetName() == name && label.GetValue() == value {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func rtcpTestSniffer() *Sniffer {
	cfg := &config.Config{}
	cfg.RtcpSettings.Active = true
	return &Sniffer{cfg: cfg, stats: NewStats()}
}

func rtcpTestPacket(payload []byte) *decoder.Packet {
	return &decoder.Packet{
		SrcIP:   net.ParseIP("192.0.2.10"),
		DstIP:   net.ParseIP("192.0.2.20"),
		SrcPort: 40000,
		DstPort: 40002,
		Payload: payload,
	}
}

func TestHandleRTCPDropsRTPWithoutCountingFailure(t *testing.T) {
	s := rtcpTestSniffer()
	rtp := make([]byte, 172)
	rtp[0], rtp[1] = 0x80, 0x00 // V=2, PT=0 (PCMU)

	s.handleRTCP(rtcpTestPacket(rtp), nil)

	snap := s.stats.Snapshot()
	if snap.RTP != 1 || snap.RTCPFail != 0 || snap.RTCP != 0 {
		t.Fatalf("RTP=%d RTCPFail=%d RTCP=%d, want 1/0/0", snap.RTP, snap.RTCPFail, snap.RTCP)
	}
}

func TestHandleRTCPStillParsesRTCP(t *testing.T) {
	s := rtcpTestSniffer()
	sr := make([]byte, 28)
	sr[0], sr[1] = 0x80, decoder.RTCPTypeSR
	sr[3] = 6

	// No SDP was seen for this flow, so correlation fails: the packet must
	// reach the RTCP path (RTCPFail), not be mistaken for RTP.
	s.handleRTCP(rtcpTestPacket(sr), nil)

	snap := s.stats.Snapshot()
	if snap.RTP != 0 || snap.RTCPFail != 1 {
		t.Fatalf("RTP=%d RTCPFail=%d, want 0/1", snap.RTP, snap.RTCPFail)
	}
}

func TestHandleProtocolRTPIsRTCPAlias(t *testing.T) {
	s := rtcpTestSniffer()
	rtp := []byte{0x80, 0x08, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1}
	sr := make([]byte, 28)
	sr[0], sr[1] = 0x80, decoder.RTCPTypeSR
	sr[3] = 6

	proto := config.ProtocolSettings{Name: "RTP"}
	s.handleProtocol(rtcpTestPacket(rtp), proto, config.SocketSettings{}, nil)
	s.handleProtocol(rtcpTestPacket(sr), proto, config.SocketSettings{}, nil)

	snap := s.stats.Snapshot()
	if snap.RTP != 1 || snap.RTCPFail != 1 {
		t.Fatalf("RTP=%d RTCPFail=%d, want 1/1", snap.RTP, snap.RTCPFail)
	}
}
