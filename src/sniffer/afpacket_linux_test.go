//go:build linux

package sniffer

import (
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
	"github.com/sipcapture/heplify/src/config"
)

func TestDetectLinkType(t *testing.T) {
	tests := []struct {
		arphrd   string
		device   string
		wantType layers.LinkType
	}{
		{"1", "eth0", layers.LinkTypeEthernet},       // ARPHRD_ETHER
		{"772", "lo", layers.LinkTypeEthernet},       // ARPHRD_LOOPBACK
		{"768", "tunl0", layers.LinkTypeRaw},         // ARPHRD_TUNNEL (ipip)
		{"776", "sit0", layers.LinkTypeRaw},          // ARPHRD_SIT
		{"778", "gre0", layers.LinkTypeRaw},          // ARPHRD_IPGRE
		{"823", "ip6gre0", layers.LinkTypeRaw},       // ARPHRD_IP6GRE
		{"65534", "dummy0", layers.LinkTypeRaw},      // ARPHRD_NONE
		{"999", "unknown0", layers.LinkTypeEthernet}, // unknown — safe fallback
	}

	tmp := t.TempDir()
	orig := sysfsNetPath
	sysfsNetPath = tmp
	defer func() { sysfsNetPath = orig }()

	for _, tc := range tests {
		ifDir := filepath.Join(tmp, tc.device)
		if err := os.MkdirAll(ifDir, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", ifDir, err)
		}
		if err := os.WriteFile(filepath.Join(ifDir, "type"), []byte(tc.arphrd+"\n"), 0o644); err != nil {
			t.Fatalf("write type for %s: %v", tc.device, err)
		}

		got := detectLinkType(tc.device)
		if got != tc.wantType {
			t.Errorf("detectLinkType(%q, arphrd=%s): got %v, want %v",
				tc.device, tc.arphrd, got, tc.wantType)
		}
	}
}

func TestDetectLinkTypeAny(t *testing.T) {
	if got := detectLinkType("any"); got != layers.LinkTypeEthernet {
		t.Fatalf("detectLinkType(\"any\") = %v, want Ethernet", got)
	}
}

func TestCompileBPFFilterRawIPLinkType(t *testing.T) {
	filter := "udp and portrange 5060-5090"
	if _, err := compileBPFFilter(layers.LinkTypeRaw, 65535, filter); err != nil {
		t.Fatalf("compileBPFFilter(raw IP) returned error: %v", err)
	}
}

func TestRTCPFilterMatchesOnlyRTCP(t *testing.T) {
	s := &Sniffer{cfg: &config.Config{
		ProtocolSettings: []config.ProtocolSettings{
			{Name: "SIP", MinPort: 5060, MaxPort: 5090, Protocol: []string{"udp", "tcp"}},
			{Name: "RTCP", MinPort: 1024, MaxPort: 65535, Protocol: []string{"udp"}},
		},
		TransportSettings: []config.TransportSettings{
			{Active: true, Port: 9060},
		},
	}}
	filter := s.buildBPFFilter(config.SocketSettings{})
	bpf, err := pcap.NewBPF(layers.LinkTypeEthernet, 65535, filter)
	if err != nil {
		t.Fatalf("NewBPF(%q): %v", filter, err)
	}

	srcMAC, _ := net.ParseMAC("02:00:00:00:00:01")
	dstMAC, _ := net.ParseMAC("02:00:00:00:00:02")
	srcIP4 := net.ParseIP("192.0.2.10").To4()
	dstIP4 := net.ParseIP("192.0.2.20").To4()
	srcIP6 := net.ParseIP("2001:db8::10")
	dstIP6 := net.ParseIP("2001:db8::20")

	buildUDP4 := func(srcPort, dstPort uint16, payload []byte) []byte {
		t.Helper()
		buf := gopacket.NewSerializeBuffer()
		opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
		ip := &layers.IPv4{
			Version:  4,
			IHL:      5,
			TTL:      64,
			Protocol: layers.IPProtocolUDP,
			SrcIP:    srcIP4,
			DstIP:    dstIP4,
		}
		udp := &layers.UDP{SrcPort: layers.UDPPort(srcPort), DstPort: layers.UDPPort(dstPort)}
		if err := udp.SetNetworkLayerForChecksum(ip); err != nil {
			t.Fatalf("SetNetworkLayerForChecksum: %v", err)
		}
		if err := gopacket.SerializeLayers(buf, opts,
			&layers.Ethernet{SrcMAC: srcMAC, DstMAC: dstMAC, EthernetType: layers.EthernetTypeIPv4},
			ip, udp, gopacket.Payload(payload),
		); err != nil {
			t.Fatalf("SerializeLayers IPv4: %v", err)
		}
		return buf.Bytes()
	}
	buildUDP6 := func(srcPort, dstPort uint16, payload []byte) []byte {
		t.Helper()
		buf := gopacket.NewSerializeBuffer()
		opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
		ip := &layers.IPv6{
			Version:    6,
			NextHeader: layers.IPProtocolUDP,
			HopLimit:   64,
			SrcIP:      srcIP6,
			DstIP:      dstIP6,
		}
		udp := &layers.UDP{SrcPort: layers.UDPPort(srcPort), DstPort: layers.UDPPort(dstPort)}
		if err := udp.SetNetworkLayerForChecksum(ip); err != nil {
			t.Fatalf("SetNetworkLayerForChecksum: %v", err)
		}
		if err := gopacket.SerializeLayers(buf, opts,
			&layers.Ethernet{SrcMAC: srcMAC, DstMAC: dstMAC, EthernetType: layers.EthernetTypeIPv6},
			ip, udp, gopacket.Payload(payload),
		); err != nil {
			t.Fatalf("SerializeLayers IPv6: %v", err)
		}
		return buf.Bytes()
	}
	match := func(pkt []byte) bool {
		ci := gopacket.CaptureInfo{CaptureLength: len(pkt), Length: len(pkt)}
		return bpf.Matches(ci, pkt)
	}

	cases := []struct {
		name string
		pkt  []byte
		want bool
	}{
		{"ipv4 RTCP SR", buildUDP4(10000, 10001, []byte{0x80, 0xC8, 0x00, 0x06, 0x00, 0x00, 0x00, 0x01}), true},
		{"ipv4 RTCP XR", buildUDP4(10000, 10001, []byte{0x80, 0xCF, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01}), true},
		{"ipv4 RTP PT0", buildUDP4(10000, 10001, []byte{0x80, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01}), false},
		{"ipv4 RTP PT96", buildUDP4(10000, 10001, []byte{0x80, 0x60, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01}), false},
		{"ipv6 RTCP RR", buildUDP6(10000, 10001, []byte{0x81, 0xC9, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01}), true},
		{"ipv6 RTCP XR", buildUDP6(10000, 10001, []byte{0x80, 0xCF, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01}), true},
		{"ipv6 RTP", buildUDP6(10000, 10001, []byte{0x80, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01}), false},
		{"sip udp 5060", buildUDP4(5060, 5060, []byte("INVITE sip:bob@example.com SIP/2.0\r\n\r\n")), true},
		{"hep udp 9060", buildUDP4(12345, 9060, []byte{0x48, 0x45, 0x50, 0x33}), false},
	}
	for _, tc := range cases {
		if got := match(tc.pkt); got != tc.want {
			t.Errorf("%s: Matches = %v, want %v (filter=%q)", tc.name, got, tc.want, filter)
		}
	}
}

func TestExampleConfigFiltersCompile(t *testing.T) {
	path := findExampleConfig(t)
	cfg, err := config.LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig(%s): %v", path, err)
	}
	s := &Sniffer{cfg: cfg}
	socket := config.SocketSettings{}
	if len(cfg.SocketSettings) > 0 {
		socket = cfg.SocketSettings[0]
	}
	filter := s.buildBPFFilter(socket)
	if filter == "" {
		t.Fatal("expected non-empty BPF filter from example config")
	}
	if _, err := compileBPFFilter(layers.LinkTypeEthernet, 65535, filter); err != nil {
		t.Fatalf("compileBPFFilter(%q): %v", filter, err)
	}
}

// TestExampleSIPFilterMatchesSmallACK ensures the example SIP BPF template
// (udp and greater 128 …) still accepts a typical short ACK on port 5060.
func TestExampleSIPFilterMatchesSmallACK(t *testing.T) {
	path := findExampleConfig(t)
	cfg, err := config.LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig(%s): %v", path, err)
	}
	var sipFilter string
	for _, p := range cfg.ProtocolSettings {
		if p.Name == "SIP" && p.Filter != "" {
			sipFilter = protocolFilter(p)
			break
		}
	}
	if sipFilter == "" {
		t.Fatal("expected SIP filter template in example config")
	}
	bpf, err := pcap.NewBPF(layers.LinkTypeEthernet, 65535, sipFilter)
	if err != nil {
		t.Fatalf("NewBPF(%q): %v", sipFilter, err)
	}

	srcMAC, _ := net.ParseMAC("02:00:00:00:00:01")
	dstMAC, _ := net.ParseMAC("02:00:00:00:00:02")
	// Short SIP ACK (~100 B payload); Ethernet+IP+UDP (~42) still clears "greater 128".
	ack := []byte("ACK sip:bob@192.0.2.20 SIP/2.0\r\nVia: SIP/2.0/UDP a\r\n" +
		"From: <sip:a@b>;tag=a\r\nTo: <sip:b@b>;tag=b\r\nCall-ID: 1\r\nCSeq: 1 ACK\r\n\r\n")
	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	ip := &layers.IPv4{
		Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolUDP,
		SrcIP: net.ParseIP("192.0.2.10").To4(), DstIP: net.ParseIP("192.0.2.20").To4(),
	}
	udp := &layers.UDP{SrcPort: 5060, DstPort: 5060}
	if err := udp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatalf("SetNetworkLayerForChecksum: %v", err)
	}
	if err := gopacket.SerializeLayers(buf, opts,
		&layers.Ethernet{SrcMAC: srcMAC, DstMAC: dstMAC, EthernetType: layers.EthernetTypeIPv4},
		ip, udp, gopacket.Payload(ack),
	); err != nil {
		t.Fatalf("SerializeLayers: %v", err)
	}
	pkt := buf.Bytes()
	ci := gopacket.CaptureInfo{CaptureLength: len(pkt), Length: len(pkt)}
	if !bpf.Matches(ci, pkt) {
		t.Fatalf("example SIP filter rejected short ACK (len=%d filter=%q)", len(pkt), sipFilter)
	}
}

// TestExampleRTPFilterMatchesIPv4AndIPv6 ensures the example RTP template keeps
// RTP over both IPv4 and IPv6 (the template is applied since #422).
func TestExampleRTPFilterMatchesIPv4AndIPv6(t *testing.T) {
	cfg, err := config.LoadConfig(findExampleConfig(t))
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	var rtpFilter string
	for _, p := range cfg.ProtocolSettings {
		if p.Name == "RTP" && p.Filter != "" {
			rtpFilter = protocolFilter(p)
			break
		}
	}
	if rtpFilter == "" {
		t.Fatal("expected RTP filter template in example config")
	}
	bpf, err := pcap.NewBPF(layers.LinkTypeEthernet, 65535, rtpFilter)
	if err != nil {
		t.Fatalf("NewBPF(%q): %v", rtpFilter, err)
	}

	rtp := []byte{0x80, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01}
	notRTP := []byte{0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01}
	cases := []struct {
		name string
		pkt  []byte
		want bool
	}{
		{"ipv4 RTP", buildTestUDP(t, false, 20000, 30000, rtp), true},
		{"ipv6 RTP", buildTestUDP(t, true, 20000, 30000, rtp), true},
		{"ipv4 version 0", buildTestUDP(t, false, 20000, 30000, notRTP), false},
		{"ipv6 version 0", buildTestUDP(t, true, 20000, 30000, notRTP), false},
		{"ipv6 RTP below port range", buildTestUDP(t, true, 53, 1000, rtp), false},
	}
	for _, tc := range cases {
		ci := gopacket.CaptureInfo{CaptureLength: len(tc.pkt), Length: len(tc.pkt)}
		if got := bpf.Matches(ci, tc.pkt); got != tc.want {
			t.Errorf("%s: Matches = %v, want %v (filter=%q)", tc.name, got, tc.want, rtpFilter)
		}
	}
}

// TestExampleConfigRTPFollowsCaptureMode builds the full filter from the
// packaged config (#422): RTP reaches user space only when the socket's
// capture_mode includes RTP, while RTCP passes in both cases.
func TestExampleConfigRTPFollowsCaptureMode(t *testing.T) {
	cfg, err := config.LoadConfig(findExampleConfig(t))
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if len(cfg.SocketSettings) == 0 {
		t.Fatal("expected a socket in example config")
	}
	s := &Sniffer{cfg: cfg}

	rtp := []byte{0x80, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01}
	rtcpSR := []byte{0x80, 0xC8, 0x00, 0x06, 0x00, 0x00, 0x00, 0x01}
	cases := []struct {
		modes    []string
		v6       bool
		payload  []byte
		name     string
		wantPass bool
	}{
		{cfg.SocketSettings[0].CaptureMode, false, rtp, "packaged mode, ipv4 RTP", false},
		{cfg.SocketSettings[0].CaptureMode, true, rtp, "packaged mode, ipv6 RTP", false},
		{cfg.SocketSettings[0].CaptureMode, false, rtcpSR, "packaged mode, ipv4 RTCP", true},
		{cfg.SocketSettings[0].CaptureMode, true, rtcpSR, "packaged mode, ipv6 RTCP", true},
		{[]string{"SIP", "RTP"}, false, rtp, "SIP+RTP, ipv4 RTP", true},
		{[]string{"SIP", "RTP"}, true, rtp, "SIP+RTP, ipv6 RTP", true},
	}
	for _, tc := range cases {
		socket := cfg.SocketSettings[0]
		socket.CaptureMode = tc.modes
		filter := s.buildBPFFilter(socket)
		bpf, err := pcap.NewBPF(layers.LinkTypeEthernet, 65535, filter)
		if err != nil {
			t.Fatalf("%s: NewBPF(%q): %v", tc.name, filter, err)
		}
		pkt := buildTestUDP(t, tc.v6, 20000, 30000, tc.payload)
		ci := gopacket.CaptureInfo{CaptureLength: len(pkt), Length: len(pkt)}
		if got := bpf.Matches(ci, pkt); got != tc.wantPass {
			t.Errorf("%s: Matches = %v, want %v (filter=%q)", tc.name, got, tc.wantPass, filter)
		}
	}
}

// buildTestUDP returns an Ethernet frame carrying payload in UDP over IPv4 or IPv6.
func buildTestUDP(t *testing.T, ipv6 bool, srcPort, dstPort uint16, payload []byte) []byte {
	t.Helper()
	srcMAC, _ := net.ParseMAC("02:00:00:00:00:01")
	dstMAC, _ := net.ParseMAC("02:00:00:00:00:02")
	eth := &layers.Ethernet{SrcMAC: srcMAC, DstMAC: dstMAC, EthernetType: layers.EthernetTypeIPv4}
	udp := &layers.UDP{SrcPort: layers.UDPPort(srcPort), DstPort: layers.UDPPort(dstPort)}
	var ip gopacket.SerializableLayer
	if ipv6 {
		ip6 := &layers.IPv6{
			Version: 6, NextHeader: layers.IPProtocolUDP, HopLimit: 64,
			SrcIP: net.ParseIP("2001:db8::10"), DstIP: net.ParseIP("2001:db8::20"),
		}
		if err := udp.SetNetworkLayerForChecksum(ip6); err != nil {
			t.Fatalf("SetNetworkLayerForChecksum: %v", err)
		}
		eth.EthernetType = layers.EthernetTypeIPv6
		ip = ip6
	} else {
		ip4 := &layers.IPv4{
			Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolUDP,
			SrcIP: net.ParseIP("192.0.2.10").To4(), DstIP: net.ParseIP("192.0.2.20").To4(),
		}
		if err := udp.SetNetworkLayerForChecksum(ip4); err != nil {
			t.Fatalf("SetNetworkLayerForChecksum: %v", err)
		}
		ip = ip4
	}
	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	if err := gopacket.SerializeLayers(buf, opts, eth, ip, udp, gopacket.Payload(payload)); err != nil {
		t.Fatalf("SerializeLayers: %v", err)
	}
	return buf.Bytes()
}

func findExampleConfig(t *testing.T) string {
	t.Helper()
	candidates := []string{
		"examples/heplify.json",
		filepath.Join("..", "..", "examples", "heplify.json"),
		filepath.Join("..", "examples", "heplify.json"),
	}
	for _, c := range candidates {
		if _, err := os.Stat(c); err == nil {
			return c
		}
	}
	t.Fatal("examples/heplify.json not found")
	return ""
}

func TestSetInterfacePromiscNonExistent(t *testing.T) {
	// setInterfacePromisc should return an error for a non-existent interface.
	err := setInterfacePromisc("__no_such_iface__", true)
	if err == nil {
		t.Fatal("expected error for non-existent interface, got nil")
	}
}

func TestApplyPromiscNoRoot(t *testing.T) {
	// applyPromisc for a non-existent device must not panic; it logs a warning
	// and leaves promiscIfaces empty.
	h := &afpacketHandle{}
	h.applyPromisc("__no_such_iface__", nil)
	if len(h.promiscIfaces) != 0 {
		t.Fatalf("expected empty promiscIfaces, got %v", h.promiscIfaces)
	}
}

func TestApplyPromiscAnyEmptyList(t *testing.T) {
	// With device="any" and an empty promiscIfaces list, applyPromisc must not
	// touch any interface (it emits a warning instead).
	h := &afpacketHandle{}
	h.applyPromisc("any", nil)
	if len(h.promiscIfaces) != 0 {
		t.Fatalf("expected no interfaces set, got %v", h.promiscIfaces)
	}
}

func TestApplyPromiscAnyWithList(t *testing.T) {
	// With device="any" and a non-empty list, only the listed interfaces should
	// be attempted. Non-existent ones produce a warning but no panic.
	h := &afpacketHandle{}
	h.applyPromisc("any", []string{"__no_such_iface_a__", "__no_such_iface_b__"})
	// Both will fail (no such interface), so promiscIfaces stays empty.
	if len(h.promiscIfaces) != 0 {
		t.Fatalf("expected empty promiscIfaces for non-existent interfaces, got %v", h.promiscIfaces)
	}
}

func TestDetectLinkTypeMissingSysfs(t *testing.T) {
	orig := sysfsNetPath
	sysfsNetPath = "/nonexistent/path"
	defer func() { sysfsNetPath = orig }()

	if got := detectLinkType("eth0"); got != layers.LinkTypeEthernet {
		t.Fatalf("expected fallback to Ethernet when sysfs missing, got %v", got)
	}
}
