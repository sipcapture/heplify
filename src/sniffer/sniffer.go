package sniffer

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"hash/maphash"
	"os"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
	lru "github.com/hashicorp/golang-lru"
	"github.com/rs/zerolog/log"
	"github.com/sipcapture/heplify/src/apiserver"
	"github.com/sipcapture/heplify/src/config"
	"github.com/sipcapture/heplify/src/decoder"
	"github.com/sipcapture/heplify/src/hep"
	"github.com/sipcapture/heplify/src/script"
	"github.com/sipcapture/heplify/src/transport"
)

// Sender is the minimal interface the sniffer needs to forward HEP packets.
type Sender interface {
	SendNoErr(data []byte)
	SendRecord(r transport.PacketRecord)
	HasFlightClients() bool
}

// PacketSource interface for different capture methods
type PacketSource interface {
	ReadPacketData() ([]byte, gopacket.CaptureInfo, error)
	Close()
	LinkType() layers.LinkType
}

// pcapWrapper wraps pcap.Handle to implement PacketSource
type pcapWrapper struct {
	handle    *pcap.Handle
	closeOnce sync.Once
}

func (p *pcapWrapper) ReadPacketData() ([]byte, gopacket.CaptureInfo, error) {
	return p.handle.ReadPacketData()
}

func (p *pcapWrapper) Close() {
	p.closeOnce.Do(p.handle.Close)
}

func (p *pcapWrapper) LinkType() layers.LinkType {
	return p.handle.LinkType()
}

// Sniffer manages packet capture and processing
type Sniffer struct {
	cfg        *config.Config
	lua        *script.Engine
	sender     Sender            // global fallback sender (used by SetSender / syslog)
	senders    map[string]Sender // per-socket senders keyed by socket.Name
	dedupCache *lru.Cache
	dedupSeed  maphash.Seed
	stats      *Stats
	carriers   *carrierResolver
	sipMethods sipMethodSet
	debug      debugFlags

	// promTargetMap: IP string → target label for RTCP Prometheus metrics; nil = label as unknown only.
	promTargetMap map[string]string

	mu      sync.Mutex     // guards sources
	sources []PacketSource // all active capture sources; closed by Stop()

	wg       sync.WaitGroup // capture goroutines and pcap writers
	stopCh   chan struct{}
	stopOnce sync.Once
	exitCh   chan struct{} // closed when pcap replay asks the process to exit
	exitOnce sync.Once
}

type debugFlags struct {
	defrag     bool
	layer      bool
	payload    bool
	rtp        bool
	rtcp       bool
	sdp        bool
	logPayload bool // print SIP payload as plain text
}

var (
	processedPacketsForDebug uint64
	queuedForHepDebug        uint64
	matchedForDebug          uint64
	sipProcessingDebug       uint64
	unmatchedForDebug        uint64
)

func parseDebugFlags(selectors []string) debugFlags {
	f := debugFlags{}
	for _, s := range selectors {
		switch s {
		case "defrag":
			f.defrag = true
		case "layer":
			f.layer = true
		case "payload":
			f.payload = true
		case "rtp":
			f.rtp = true
		case "rtcp":
			f.rtcp = true
		case "sdp":
			f.sdp = true
		}
	}
	return f
}

// isResponseToMethod reports whether a SIP payload is a response to the given
// request method, i.e. whether it starts with "SIP/2.0" and its CSeq header
// carries the method (e.g. "CSeq: 31415 OPTIONS"). This lets -dim also
// discard the answers (200 OK, 408, 481, ...) of discarded requests.
func isResponseToMethod(payload []byte, method string) bool {
	if !bytes.HasPrefix(payload, []byte("SIP/2.0")) {
		return false
	}
	// Header names are case-insensitive (RFC 3261); stop at the empty line
	// that ends the header section so message bodies are never scanned.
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
		if len(line) < 5 || !bytes.EqualFold(line[:5], []byte("CSeq:")) {
			continue
		}
		// CSeq: <cseq-value> <method> — the method is the last token.
		if fields := bytes.Fields(line[5:]); len(fields) > 1 &&
			bytes.EqualFold(fields[len(fields)-1], []byte(method)) {
			return true
		}
	}
	return false
}

// New creates a new Sniffer. sender may be nil during testing.
func New(cfg *config.Config, lua *script.Engine) *Sniffer {
	cache, _ := lru.New(10000)
	dbg := parseDebugFlags(cfg.DebugSelectors)
	dbg.logPayload = cfg.LogSettings.LogPayload
	for i, p := range cfg.ProtocolSettings {
		if p.Name == "RTP" {
			log.Warn().Int("protocol", i).Msg(`Protocol name "RTP" is deprecated and handled as "RTCP": heplify never forwards RTP media. Rename it to "RTCP"`)
		}
	}
	return &Sniffer{
		cfg:        cfg,
		lua:        lua,
		senders:    make(map[string]Sender),
		dedupCache: cache,
		dedupSeed:  maphash.MakeSeed(),
		stats:      NewStats(),
		carriers:   newCarrierResolver(cfg.PrometheusSettings.Carriers),
		sipMethods: newSIPMethodSet(cfg.PrometheusSettings.SIPMethods),
		promTargetMap: apiserver.BuildPromTargetMap(
			cfg.PrometheusSettings.PromTargetIP,
			cfg.PrometheusSettings.PromTargetName,
		),
		debug:  dbg,
		stopCh: make(chan struct{}),
		exitCh: make(chan struct{}),
	}
}

// Done is closed when capture asks the process to exit (pcap replay
// finished with eof_exit or loop_count reached). main shuts down cleanly on it
// instead of the capture goroutine calling os.Exit.
func (s *Sniffer) Done() <-chan struct{} {
	return s.exitCh
}

func (s *Sniffer) requestExit() {
	s.exitOnce.Do(func() { close(s.exitCh) })
}

func (s *Sniffer) stopping() bool {
	select {
	case <-s.stopCh:
		return true
	default:
		return false
	}
}

// SetSender wires the global fallback sender — used when no per-socket sender is configured.
func (s *Sniffer) SetSender(sender Sender) {
	s.sender = sender
}

// SetSenderForSocket wires a dedicated sender for the socket identified by name.
// Packets captured on that socket are forwarded only through this sender.
// If name is not found at runtime the global fallback sender is used.
func (s *Sniffer) SetSenderForSocket(name string, sender Sender) {
	s.senders[name] = sender
}

// senderForSocket returns the per-socket sender if registered, otherwise the global fallback.
func (s *Sniffer) senderForSocket(name string) Sender {
	if snd, ok := s.senders[name]; ok {
		return snd
	}
	return s.sender
}

// GetStats returns the Stats instance for external access (e.g. web stats endpoint).
func (s *Sniffer) GetStats() *Stats {
	return s.stats
}

// registerSource adds a PacketSource to the tracked set so that Stop can close it.
func (s *Sniffer) registerSource(src PacketSource) {
	s.mu.Lock()
	s.sources = append(s.sources, src)
	s.mu.Unlock()
}

// deregisterSource removes a PacketSource from the tracked set after it is closed.
func (s *Sniffer) deregisterSource(src PacketSource) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, ps := range s.sources {
		if ps == src {
			s.sources = append(s.sources[:i], s.sources[i+1:]...)
			return
		}
	}
}

// Stop asks every capture goroutine to finish and waits for them, so pcap
// files are flushed and promiscuous mode is restored before exit.
//
// Sources are not closed from here at first: closing an AF_PACKET ring (or a
// pcap handle) while another goroutine is inside ReadPacketData unmaps memory
// under it and crashes the process (SIGSEGV). Each capture loop sees the stop
// flag at its next read timeout (10 ms by default) and closes its own source.
// Only if a loop is still stuck after 3 s are the sources closed forcibly.
func (s *Sniffer) Stop() {
	s.stopOnce.Do(func() { close(s.stopCh) })

	done := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		return
	case <-time.After(3 * time.Second):
	}

	log.Warn().Msg("Capture goroutines did not stop in time, closing packet sources")
	s.mu.Lock()
	srcs := make([]PacketSource, len(s.sources))
	copy(srcs, s.sources)
	s.mu.Unlock()
	for _, src := range srcs {
		src.Close()
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		log.Warn().Msg("Timed out waiting for capture goroutines to stop")
	}
}

// Start begins packet capture for all active socket settings.
func (s *Sniffer) Start() error {
	for _, socket := range s.cfg.SocketSettings {
		if !socket.Active {
			continue
		}

		// Start LOG/Syslog listener if SIPLOG mode is active
		if hasCaptureMode(socket.CaptureMode, "LOG") {
			go s.startSyslogCapture()
		}

		// A pcap file is always read by one goroutine; fanout applies to live AF_PACKET only.
		if socket.SocketType == "afpacket" && socket.FanoutWorkers > 1 && socket.PcapFile == "" {
			if socket.FanoutID == 0 {
				// Without a shared non-zero FanoutID the kernel never creates
				// a fanout group, so every socket receives the full traffic
				// stream independently — causing N-fold packet duplication.
				// Derive a stable, non-zero ID from the process PID so that
				// all workers in this run share the same fanout group while
				// being unlikely to collide with another heplify process.
				socket.FanoutID = uint16(os.Getpid()%65535) + 1
				log.Debug().
					Uint16("fanout_id", socket.FanoutID).
					Int("workers", socket.FanoutWorkers).
					Str("interface", socket.Device).
					Msg("Auto-assigned fanout group ID")
			}
			for i := 0; i < socket.FanoutWorkers; i++ {
				s.wg.Add(1)
				go func(id int) {
					defer s.wg.Done()
					s.captureAFPacket(socket, id)
				}(i)
			}
		} else {
			s.wg.Add(1)
			go func() {
				defer s.wg.Done()
				s.capture(socket)
			}()
		}
	}
	// Start per-minute stats logging
	go s.stats.RunLogger()
	return nil
}

func (s *Sniffer) capture(socket config.SocketSettings) {
	log.Info().Str("interface", socket.Device).Str("type", socket.SocketType).Msg("Starting capture")

	snapLen := socket.SnapLen
	if snapLen == 0 {
		snapLen = 65535
	}

	var source PacketSource
	var err error

	// When a pcap file is specified, always use the pcap reader regardless of SocketType.
	if socket.PcapFile != "" {
		source, err = s.createPcapSource(socket, snapLen)
	} else {
		switch socket.SocketType {
		case "afpacket":
			source, err = s.createAFPacketSource(socket, snapLen, 0)
		default:
			source, err = s.createPcapSource(socket, snapLen)
		}
	}
	if err != nil {
		log.Error().Err(err).Msg("Failed to create packet source")
		return
	}
	s.registerSource(source)
	defer func() {
		s.deregisterSource(source)
		source.Close()
	}()

	var dumpCh chan<- dumpPacket
	if s.cfg.PcapSettings.WriteFile != "" {
		ch := make(chan dumpPacket, 100000)
		lt := source.LinkType() // read now: the goroutine may outlive source
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.dumpPcap(ch, socket.Device, lt)
		}()
		dumpCh = ch
	}

	s.processPackets(source, socket, dumpCh, s.senderForSocket(socket.Name))
}

func (s *Sniffer) captureAFPacket(socket config.SocketSettings, workerID int) {
	snapLen := socket.SnapLen
	if snapLen == 0 {
		snapLen = 65535
	}
	source, err := s.createAFPacketSource(socket, snapLen, workerID)
	if err != nil {
		log.Error().Err(err).Int("worker", workerID).Msg("Failed to create AF_PACKET source")
		return
	}
	s.registerSource(source)
	defer func() {
		s.deregisterSource(source)
		source.Close()
	}()

	var dumpCh chan<- dumpPacket
	if s.cfg.PcapSettings.WriteFile != "" {
		ch := make(chan dumpPacket, 100000)
		lt := source.LinkType() // read now: the goroutine may outlive source
		name := fmt.Sprintf("%s_w%d", socket.Device, workerID)
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.dumpPcap(ch, name, lt)
		}()
		dumpCh = ch
	}

	s.processPackets(source, socket, dumpCh, s.senderForSocket(socket.Name))
}

func (s *Sniffer) createPcapSource(socket config.SocketSettings, snapLen int) (PacketSource, error) {
	var handle *pcap.Handle
	var err error

	if socket.PcapFile != "" {
		handle, err = pcap.OpenOffline(socket.PcapFile)
	} else {
		readTimeout := time.Duration(socket.ReadTimeoutMs) * time.Millisecond
		if readTimeout <= 0 {
			readTimeout = 10 * time.Millisecond
		}
		handle, err = pcap.OpenLive(socket.Device, int32(snapLen), socket.Promisc, readTimeout)
	}
	if err != nil {
		return nil, err
	}

	filter := socket.BPFFilter
	if filter == "" && socket.PcapFile == "" && len(socket.CaptureMode) > 0 {
		filter = s.buildBPFFilter(socket)
	}
	if filter != "" {
		if err := handle.SetBPFFilter(filter); err != nil {
			log.Error().Err(err).Str("filter", filter).Msg("Failed to set BPF filter")
		} else {
			log.Info().Str("filter", filter).Str("interface", socket.Device).Msg("BPF filter applied")
		}
	}
	return &pcapWrapper{handle: handle}, nil
}

func (s *Sniffer) createAFPacketSource(socket config.SocketSettings, snapLen int, workerID int) (PacketSource, error) {
	if !afpacketSupported() {
		return nil, fmt.Errorf("AF_PACKET is not supported on this platform")
	}

	bufferMB := socket.BufferSizeMB
	if bufferMB == 0 {
		bufferMB = 32
	}

	pageSize := os.Getpagesize()
	frameSize, blockSize, numBlocks, err := afpacketComputeSize(bufferMB, snapLen, pageSize)
	if err != nil {
		return nil, err
	}

	readTimeout := time.Duration(socket.ReadTimeoutMs) * time.Millisecond
	if readTimeout <= 0 {
		readTimeout = 10 * time.Millisecond
	}

	handle, err := newAfpacketHandle(socket.Device, frameSize, blockSize, numBlocks,
		readTimeout, socket.Vlan, socket.Promisc && workerID == 0, socket.PromiscInterfaces)
	if err != nil {
		return nil, err
	}

	if socket.FanoutID > 0 {
		if err := handle.SetFanout(socket.FanoutID); err != nil {
			log.Warn().Err(err).Msg("Failed to set fanout, continuing without")
		}
	}

	filter := socket.BPFFilter
	if filter == "" && len(socket.CaptureMode) > 0 {
		filter = s.buildBPFFilter(socket)
	}
	if filter != "" {
		if err := handle.SetBPFFilter(filter, snapLen); err != nil {
			log.Error().Err(err).Str("filter", filter).Msg("Failed to set BPF filter")
		} else if workerID == 0 {
			log.Info().Str("filter", filter).Str("interface", socket.Device).Msg("BPF filter applied")
		}
	}
	return handle, nil
}

// defaultRTCPFilter is the built-in BPF template for RTCP when ProtocolSettings.Filter
// is empty. It matches RTCP headers that ParseRTCP can decode (V=2, PT 200–207,
// including XR 207 for VoIP Metrics MOS) and adds an IPv6 branch (no extension
// headers: 40-byte IPv6 + 8-byte UDP → ip6[48]/ip6[49]).
const defaultRTCPFilter = "(udp and portrange $minport-$maxport and " +
	"((ip and udp[8] & 0xc0 = 0x80 and udp[9] >= 200 and udp[9] <= 207) or " +
	"(ip6 and ip6[6] = 17 and ip6[48] & 0xc0 = 0x80 and ip6[49] >= 200 and ip6[49] <= 207)))"

// protocolFilter returns the BPF expression for one protocol entry. A non-empty
// Filter template replaces the automatic "<proto> and portrange" parts after
// $minport/$maxport substitution. An empty Filter on an RTCP entry uses the
// built-in RTCP header check.
func protocolFilter(p config.ProtocolSettings) string {
	f := strings.TrimSpace(p.Filter)
	if f == "" {
		if !strings.EqualFold(p.Name, "RTCP") {
			return ""
		}
		f = defaultRTCPFilter
	}
	f = strings.ReplaceAll(f, "$minport", fmt.Sprintf("%d", p.MinPort))
	f = strings.ReplaceAll(f, "$maxport", fmt.Sprintf("%d", p.MaxPort))
	return f
}

// protocolActive reports whether a protocol entry is used for a socket, both in
// the auto-generated BPF filter and when dispatching packets. "RTP" is a
// deprecated alias for "RTCP", but a legacy RTP entry usually carries a filter
// that matches every RTP stream on the RTCP port range, so it is used only when
// the socket's capture_mode includes RTP; otherwise all RTP would reach user
// space in SIP+RTCP mode (#422) only to be dropped. Other entries are always used.
func protocolActive(p config.ProtocolSettings, socket config.SocketSettings) bool {
	if p.Name == "RTP" && len(socket.CaptureMode) > 0 {
		return hasCaptureMode(socket.CaptureMode, "RTP")
	}
	return true
}

func (s *Sniffer) buildBPFFilter(socket config.SocketSettings) string {
	var parts []string

	for _, proto := range s.cfg.ProtocolSettings {
		if proto.MinPort == 0 && proto.MaxPort == 0 {
			continue
		}
		if !protocolActive(proto, socket) {
			continue
		}
		if f := protocolFilter(proto); f != "" {
			parts = append(parts, "("+f+")")
			continue
		}
		portExpr := ""
		if proto.MinPort == proto.MaxPort {
			portExpr = fmt.Sprintf("port %d", proto.MinPort)
		} else {
			portExpr = fmt.Sprintf("portrange %d-%d", proto.MinPort, proto.MaxPort)
		}
		for _, p := range proto.Protocol {
			switch p {
			case "udp":
				parts = append(parts, fmt.Sprintf("(udp and %s)", portExpr))
			case "tcp":
				parts = append(parts, fmt.Sprintf("(tcp and %s)", portExpr))
			case "sctp":
				parts = append(parts, fmt.Sprintf("(sctp and %s)", portExpr))
			}
		}
	}

	var filter string
	if len(parts) > 0 {
		filter = strings.Join(parts, " or ")
	} else {
		filter = "udp or tcp"
	}

	if socket.Erspan {
		filter = fmt.Sprintf("(%s) or proto 47", filter)
	}
	if hasCaptureMode(socket.CaptureMode, "DNS") {
		filter = fmt.Sprintf("(%s) or (udp port 53)", filter)
	}
	if socket.Vlan {
		filter = fmt.Sprintf("(%s) or (vlan and (%s))", filter, filter)
	}

	// Exclude outgoing HEP traffic so heplify does not capture its own output.
	// Without this exclusion, every HEP packet sent to a server is also captured
	// and processed (wasted CPU + misleading debug counters).
	var hepExcludes []string
	for _, t := range s.cfg.TransportSettings {
		if !t.Active || t.Port == 0 {
			continue
		}
		hepExcludes = append(hepExcludes, fmt.Sprintf("not dst port %d", t.Port))
	}
	if len(hepExcludes) > 0 {
		filter = fmt.Sprintf("(%s) and %s", filter, strings.Join(hepExcludes, " and "))
	}

	return filter
}

// newDecoder builds a decoder for one capture source with the configured
// defragmentation and TCP reassembly. It is called again for every pcap replay
// loop so later loops behave like the first one.
func (s *Sniffer) newDecoder(linkType layers.LinkType, sender Sender, socket config.SocketSettings) *decoder.Decoder {
	dec := decoder.NewDecoder(linkType)
	if allowed := parseTunnelSources(socket.TunnelAllowedSources); allowed != nil {
		dec.TunnelSourceAllowed = allowed
	}
	if s.cfg.DebugSettings.DisableIPDefrag {
		dec.DisableDefrag()
	}
	// TCP reassembly: enabled by default, disabled via disable_tcp_reassembly.
	// The assembler also Length-frames Diameter (version 0x01) before SIP text.
	if !s.cfg.DebugSettings.DisableTcpReassembly {
		dec.TCPAssembler = decoder.NewSIPAssembler(func(pkt *decoder.Packet) {
			if decoder.IsDiameterPayload(pkt.Payload) {
				s.handleDiameter(pkt, sender)
				return
			}
			s.handleSIP(pkt, sender)
		})
	}
	return dec
}

// Housekeeping intervals, measured in capture time (packet timestamps).
const (
	tcpFlushEvery = 200 * time.Millisecond
	// tcpStreamIdle: streams silent for longer are flushed. The short window
	// lets the assembler deliver data from half-open streams (no SYN captured)
	// within ~1 s; in-order segments of established streams are delivered on
	// arrival anyway.
	tcpStreamIdle = time.Second
)

func (s *Sniffer) processPackets(source PacketSource, socket config.SocketSettings, dumpCh chan<- dumpPacket, sender Sender) {
	if dumpCh != nil {
		// Closing the channel lets the pcap writer flush and rotate its file.
		defer close(dumpCh)
	}
	pcapFile := socket.PcapFile
	dec := s.newDecoder(source.LinkType(), sender, socket)
	packetCount := 0

	// Live capture: flush idle TCP streams on a wall-clock timer, so the last
	// message of a quiet half-open stream is still delivered. The assembler
	// has its own lock. For pcap replay the flush runs in the loop below on
	// packet time instead: a wall-clock cutoff would close every stream of an
	// old capture on each tick.
	stop := make(chan struct{})
	defer close(stop)
	var assemblerMu sync.Mutex
	currentAssembler := func() *decoder.SIPAssembler {
		assemblerMu.Lock()
		defer assemblerMu.Unlock()
		return dec.TCPAssembler
	}
	if pcapFile == "" && dec.TCPAssembler != nil {
		go func() {
			ticker := time.NewTicker(tcpFlushEvery)
			defer ticker.Stop()
			for {
				select {
				case <-stop:
					return
				case <-ticker.C:
					if a := currentAssembler(); a != nil {
						a.FlushOlderThan(time.Now().Add(-tcpStreamIdle))
					}
				}
			}
		}()
	}

	// Stale IP fragments are dropped from this goroutine (the defragmenters
	// are not safe for concurrent use), on capture time.
	var lastFragFlush, lastTCPFlush time.Time

	loopCount := s.cfg.PcapSettings.LoopCount
	loopsDone := 0

	for {
		if s.stopping() {
			return
		}
		data, ci, err := source.ReadPacketData()
		if err != nil {
			if afh, ok := source.(*afpacketHandle); ok && afh.IsErrTimeout(err) {
				continue
			}
			if err.Error() == "EOF" {
				if pcapFile != "" {
					// pcap replay finished
					loopsDone++
					if dec.TCPAssembler != nil {
						// Deliver whatever the last streams of the file still hold.
						dec.TCPAssembler.FlushAll()
					}
					if s.cfg.PcapSettings.EOFExit || (loopCount > 0 && loopsDone >= loopCount) {
						log.Info().Msg("End of pcap file, exiting")
						s.requestExit()
						return
					}
					// Loop: reopen the file
					newHandle, rerr := pcap.OpenOffline(pcapFile)
					if rerr != nil {
						log.Error().Err(rerr).Msg("Failed to reopen pcap file for loop")
						return
					}
					s.deregisterSource(source)
					source.Close()
					source = &pcapWrapper{handle: newHandle}
					s.registerSource(source)
					newDec := s.newDecoder(source.LinkType(), sender, socket)
					assemblerMu.Lock()
					dec = newDec
					assemblerMu.Unlock()
					lastFragFlush, lastTCPFlush = time.Time{}, time.Time{}
					log.Info().Int("loop", loopsDone+1).Msg("Restarting pcap replay")
					continue
				}
				log.Info().Msg("End of pcap file")
				return
			}
			if s.stopping() {
				return
			}
			log.Debug().Err(err).Msg("Error reading packet")
			continue
		}
		packetCount++
		if packetCount <= 5 || packetCount%100 == 0 {
			log.Debug().
				Str("interface", socket.Device).
				Str("capture_type", socket.SocketType).
				Int("length", len(data)).
				Int("caplen", ci.Length).
				Int("num", packetCount).
				Str("cap_ts", ci.Timestamp.Format("15:04:05.000000")).
				Msg("Received packet from interface")
		}

		// MaxSpeed: ignore packet timestamps when replaying pcap
		if pcapFile != "" && s.cfg.PcapSettings.MaxSpeed {
			ci.Timestamp = time.Now()
		}

		if dumpCh != nil {
			select {
			case dumpCh <- dumpPacket{ci, data}:
			default:
			}
		}

		s.processPacket(data, ci, dec, socket, sender)

		now := ci.Timestamp
		if lastFragFlush.IsZero() {
			lastFragFlush = now
		} else if now.Sub(lastFragFlush) >= decoder.IPFragmentFlushInterval {
			v4, v6 := dec.DiscardStaleFragments(now.Add(-decoder.IPFragmentFlushInterval))
			lastFragFlush = now
			if (v4 > 0 || v6 > 0) && s.debug.defrag {
				log.Debug().
					Int("ipv4_flows", v4).
					Int("ipv6_flows", v6).
					Dur("max_age", decoder.IPFragmentFlushInterval).
					Msg("[defrag] discarded stale incomplete IP fragment flows")
			}
		}
		if pcapFile != "" && dec.TCPAssembler != nil {
			if lastTCPFlush.IsZero() {
				lastTCPFlush = now
			} else if now.Sub(lastTCPFlush) >= tcpFlushEvery {
				dec.TCPAssembler.FlushOlderThan(now.Add(-tcpStreamIdle))
				lastTCPFlush = now
			}
		}
	}
}

func (s *Sniffer) processPacket(data []byte, ci gopacket.CaptureInfo, dec *decoder.Decoder, socket config.SocketSettings, sender Sender) {
	// One malformed packet must never take down the capture process.
	defer recoverPacketPanic("capture", data)
	processedNum := atomic.AddUint64(&processedPacketsForDebug, 1)
	pkt, err := dec.Decode(data, ci)
	if err != nil || pkt == nil {
		s.stats.Inc(StatUnknown)
		return
	}

	if processedNum <= 5 || processedNum%100 == 0 {
		log.Debug().
			Str("interface", socket.Device).
			Str("capture_type", socket.SocketType).
			Str("timestamp", ci.Timestamp.Format(time.RFC3339Nano)).
			Str("source", fmt.Sprintf("%s:%d", pkt.SrcIP, pkt.SrcPort)).
			Str("destination", fmt.Sprintf("%s:%d", pkt.DstIP, pkt.DstPort)).
			Int("len", len(data)).
			Int("payload", len(pkt.Payload)).
			Str("payload_hex", formatPayloadHex(pkt.Payload)).
			Uint64("num", processedNum).
			Msg("Start processing packet")
	}

	if s.debug.layer {
		log.Debug().
			Str("src", fmt.Sprintf("%s:%d", pkt.SrcIP, pkt.SrcPort)).
			Str("dst", fmt.Sprintf("%s:%d", pkt.DstIP, pkt.DstPort)).
			Uint8("proto", pkt.Protocol).
			Msg("[layer] decoded packet")
	}

	if len(pkt.Payload) == 0 {
		s.stats.Inc(StatUnknown)
		return
	}

	// Global include-filter: payload must contain ALL strings
	for _, include := range s.cfg.FilterInclude {
		if !bytes.Contains(pkt.Payload, []byte(include)) {
			return
		}
	}
	// Global exclude-filter: drop if payload contains ANY string
	for _, exclude := range s.cfg.FilterExclude {
		if bytes.Contains(pkt.Payload, []byte(exclude)) {
			return
		}
	}

	// IP filtering
	srcIPStr := pkt.SrcIP.String()
	dstIPStr := pkt.DstIP.String()
	for _, ip := range s.cfg.SipSettings.DiscardIPs {
		if srcIPStr == ip || dstIPStr == ip {
			return
		}
	}
	for _, ip := range s.cfg.SipSettings.DiscardSrcIP {
		if srcIPStr == ip {
			return
		}
	}
	for _, ip := range s.cfg.SipSettings.DiscardDstIP {
		if dstIPStr == ip {
			return
		}
	}

	// Deduplication (global). The key is a seeded 64-bit hash of the payload,
	// so the cache holds 8 bytes per entry instead of a copy of every packet.
	// The random seed keeps outsiders from crafting colliding payloads.
	if s.cfg.HepSettings.Deduplicate && s.dedupCache != nil {
		key := maphash.Bytes(s.dedupSeed, pkt.Payload)
		if s.dedupCache.Contains(key) {
			s.stats.Inc(StatDuplicates)
			return
		}
		s.dedupCache.Add(key, struct{}{})
	}

	// Match against configured protocols
	for _, protoSetting := range s.cfg.ProtocolSettings {
		if !protocolActive(protoSetting, socket) {
			continue
		}
		if !matchProtocol(protoSetting, pkt.Protocol) {
			continue
		}
		if !matchPort(protoSetting, pkt.SrcPort) && !matchPort(protoSetting, pkt.DstPort) {
			continue
		}
		dispatchNum := atomic.AddUint64(&matchedForDebug, 1)
		if dispatchNum <= 5 || dispatchNum%100 == 0 {
			log.Debug().
				Uint64("num", dispatchNum).
				Str("protocol", protoSetting.Name).
				Str("source", fmt.Sprintf("%s:%d", pkt.SrcIP, pkt.SrcPort)).
				Str("destination", fmt.Sprintf("%s:%d", pkt.DstIP, pkt.DstPort)).
				Uint16("src_port", pkt.SrcPort).
				Uint16("dst_port", pkt.DstPort).
				Uint8("proto", pkt.Protocol).
				Msg("Packet matched configured protocol")
		}

		s.handleProtocol(pkt, protoSetting, socket, sender)
		return
	}

	// DNS handling (port 53, any protocol)
	if hasCaptureMode(socket.CaptureMode, "DNS") {
		if pkt.SrcPort == 53 || pkt.DstPort == 53 {
			s.handleDNS(pkt, sender)
			return
		}
	}

	// Packet decoded and non-empty but matched no configured protocol — count as unknown.
	s.stats.Inc(StatUnknown)
	unmatchedNum := atomic.AddUint64(&unmatchedForDebug, 1)
	if unmatchedNum <= 5 || unmatchedNum%100 == 0 {
		log.Debug().
			Uint64("num", unmatchedNum).
			Str("source", fmt.Sprintf("%s:%d", pkt.SrcIP, pkt.SrcPort)).
			Str("destination", fmt.Sprintf("%s:%d", pkt.DstIP, pkt.DstPort)).
			Uint16("src_port", pkt.SrcPort).
			Uint16("dst_port", pkt.DstPort).
			Uint8("proto", pkt.Protocol).
			Str("reason", "no configured protocol/port match").
			Int("payload", len(pkt.Payload)).
			Str("payload_hex", formatPayloadHex(pkt.Payload)).
			Msg("Packet ignored by protocol filter")
	}
}

func (s *Sniffer) handleProtocol(pkt *decoder.Packet, proto config.ProtocolSettings, _ config.SocketSettings, sender Sender) {
	switch proto.Name {
	case "SIP":
		s.handleSIP(pkt, sender)
	case "RTCP", "RTP": // "RTP" is a deprecated alias for "RTCP"
		s.handleRTCP(pkt, sender)
	case "DNS":
		s.handleDNS(pkt, sender)
	case "DIAMETER":
		s.handleDiameter(pkt, sender)
	case "HEP":
		// Incoming HEP in sniffer mode — forward as-is
		if sender != nil {
			sender.SendNoErr(pkt.Payload)
		}
	default:
		s.sendHEP(pkt, 99, sender)
	}
}

func (s *Sniffer) handleSIP(pkt *decoder.Packet, sender Sender) {
	sipNum := atomic.AddUint64(&sipProcessingDebug, 1)

	if s.debug.logPayload && len(pkt.Payload) > 0 {
		log.Debug().
			Str("source", fmt.Sprintf("%s:%d", pkt.SrcIP, pkt.SrcPort)).
			Str("destination", fmt.Sprintf("%s:%d", pkt.DstIP, pkt.DstPort)).
			Str("payload", maskSIPCredentials(pkt.Payload)).
			Msg("SIP packet")
	} else if sipNum <= 20 || sipNum%50 == 0 {
		capTime := time.Unix(int64(pkt.Tsec), int64(pkt.Tmsec)*1000)
		var lagMs int64
		if pkt.Tsec > 0 {
			lagMs = time.Since(capTime).Milliseconds()
		}
		log.Debug().
			Uint64("num", sipNum).
			Str("source", fmt.Sprintf("%s:%d", pkt.SrcIP, pkt.SrcPort)).
			Str("destination", fmt.Sprintf("%s:%d", pkt.DstIP, pkt.DstPort)).
			Uint8("proto", pkt.Protocol).
			Str("proto_type", "1").
			Int("payload", len(pkt.Payload)).
			Str("cap_ts", capTime.Format("15:04:05.000000")).
			Int64("lag_ms", lagMs).
			Str("payload_hex", formatPayloadHex(pkt.Payload)).
			Msg("Handling SIP packet")
	}

	if len(pkt.Payload) == 0 {
		return
	}

	// WebSocket handling for TCP packets
	if pkt.Protocol == 0x06 {
		if decoder.IsWebSocketUpgrade(pkt.Payload) {
			// WS handshake — skip, but note the stream
			if s.debug.layer {
				log.Debug().Str("src", fmt.Sprintf("%s:%d", pkt.SrcIP, pkt.SrcPort)).Msg("[ws] WebSocket upgrade")
			}
			return
		}
		if decoder.IsWebSocketFrame(pkt.Payload) {
			sipPayload, err := decoder.ExtractSIPFromWebSocket(pkt.Payload)
			if err != nil || len(sipPayload) == 0 {
				return
			}
			if s.debug.layer {
				log.Debug().Str("src", fmt.Sprintf("%s:%d", pkt.SrcIP, pkt.SrcPort)).Msg("[ws] SIP-over-WebSocket")
			}
			pkt.Payload = sipPayload
		}
	}

	// SIP method discard: requests start with the method; responses
	// carry it only in the CSeq header, so check both.
	for _, method := range s.cfg.SipSettings.DiscardMethods {
		if len(pkt.Payload) >= len(method) && string(pkt.Payload[:len(method)]) == method {
			return
		}
		if isResponseToMethod(pkt.Payload, method) {
			return
		}
	}

	// Extract Call-ID for RTCP correlation
	decoder.ExtractCID(pkt.SrcIP, pkt.SrcPort, pkt.DstIP, pkt.DstPort, pkt.Payload)
	s.observeSIPMetrics(pkt)

	if s.debug.sdp {
		log.Debug().Str("src", fmt.Sprintf("%s:%d", pkt.SrcIP, pkt.SrcPort)).Msg("[sdp] SIP packet")
	}

	pkt.ProtoType = 1
	s.callLua(pkt)
	s.stats.Inc(StatSIP)
	s.sendHEP(pkt, 1, sender)
}

func (s *Sniffer) observeSIPMetrics(pkt *decoder.Packet) {
	metric, ok := parseSIPMetricWithMethods(pkt.Payload, s.sipMethods)
	if !ok {
		return
	}
	carrier := s.carriers.Resolve(pkt.SrcIP, pkt.DstIP)
	if metric.IsResponse {
		apiserver.ObserveSIPResponse(metric.StatusCode, metric.StatusClass, metric.Method, carrier)
		return
	}
	apiserver.ObserveSIPRequest(metric.Method, carrier)
}

func (s *Sniffer) handleRTCP(pkt *decoder.Packet, sender Sender) {
	if !s.cfg.RtcpSettings.Active {
		return
	}
	// The RTCP port range also carries RTP media (and, with rtcp-mux per
	// RFC 5761, RTCP and RTP share a port). RTP is never forwarded: count
	// it and drop it before RTCP parsing so it does not inflate RTCPFail.
	if decoder.IsRTP(pkt.Payload) {
		if s.debug.rtp {
			log.Debug().Str("src", fmt.Sprintf("%s:%d", pkt.SrcIP, pkt.SrcPort)).Msg("[rtp] packet skipped")
		}
		s.stats.Inc(StatRTP)
		return
	}
	jsonData, cid, mos := decoder.CorrelateRTCP(pkt.SrcIP, pkt.SrcPort, pkt.DstIP, pkt.DstPort, pkt.Payload)
	if jsonData == nil {
		s.stats.Inc(StatRTCPFail)
		return
	}

	if s.debug.rtcp {
		log.Debug().
			Str("src", fmt.Sprintf("%s:%d", pkt.SrcIP, pkt.SrcPort)).
			Uint16("mos100", mos).
			Msg("[rtcp] correlated")
	}

	pkt.ProtoType = 5
	pkt.Payload = jsonData
	pkt.CID = cid
	s.stats.Inc(StatRTCP)
	if s.cfg.PrometheusSettings.Active {
		apiserver.ObserveRTCPMetrics(pkt.Payload, s.cfg.SystemSettings.NodeName, pkt.SrcIP, pkt.DstIP, s.promTargetMap)
	}
	s.sendHEPWithMOS(pkt, 5, mos, sender)
}

func (s *Sniffer) handleDNS(pkt *decoder.Packet, sender Sender) {
	jsonData := decoder.ParseDNS(pkt.Payload)
	if jsonData == nil {
		return
	}
	pkt.ProtoType = 53
	pkt.Payload = jsonData
	s.stats.Inc(StatDNS)
	s.sendHEP(pkt, 53, sender)
}

func (s *Sniffer) handleDiameter(pkt *decoder.Packet, sender Sender) {
	msgs := decoder.ParseDiameterFromPacket(pkt.Protocol, pkt.Payload)
	if len(msgs) == 0 {
		return
	}
	for _, msg := range msgs {
		out := *pkt
		out.ProtoType = decoder.HEPProtoDiameter
		out.Payload = msg.JSON
		out.CID = msg.CID
		s.stats.Inc(StatDiameter)
		s.sendHEP(&out, decoder.HEPProtoDiameter, sender)
	}
}

func (s *Sniffer) callLua(pkt *decoder.Packet) {
	if s.lua == nil {
		return
	}
	s.lua.ProcessPacket(pkt, fmt.Sprintf("%d", pkt.ProtoType))
}

func (s *Sniffer) sendHEP(pkt *decoder.Packet, protoType byte, sender Sender) {
	s.sendHEPWithMOS(pkt, protoType, 0, sender)
}

func (s *Sniffer) sendHEPWithMOS(pkt *decoder.Packet, protoType byte, mos uint16, sender Sender) {
	if sender == nil {
		return
	}

	sendNum := atomic.AddUint64(&queuedForHepDebug, 1)
	if sendNum <= 5 || sendNum%100 == 0 {
		log.Debug().
			Uint64("num", sendNum).
			Str("source", fmt.Sprintf("%s:%d", pkt.SrcIP, pkt.SrcPort)).
			Str("destination", fmt.Sprintf("%s:%d", pkt.DstIP, pkt.DstPort)).
			Uint16("proto", uint16(pkt.Protocol)).
			Uint8("proto_type", protoType).
			Int("payload", len(pkt.Payload)).
			Str("payload_hex", formatPayloadHex(pkt.Payload)).
			Msg("Queue packet for HEP sending")
	}

	// Arrow Flight path: send structured record, skip HEP encoding entirely.
	if sender.HasFlightClients() {
		ts := uint64(pkt.Tsec)*1_000_000 + uint64(pkt.Tmsec)
		sender.SendRecord(transport.PacketRecord{
			TimestampUs: ts,
			SrcIP:       pkt.SrcIP,
			DstIP:       pkt.DstIP,
			SrcPort:     pkt.SrcPort,
			DstPort:     pkt.DstPort,
			IPProtocol:  pkt.Protocol,
			ProtoType:   protoType,
			Payload:     pkt.Payload,
			CID:         pkt.CID,
			NodeID:      s.cfg.SystemSettings.NodeID,
			NodeName:    s.cfg.SystemSettings.NodeName,
			MOS:         mos,
		})
		s.stats.Inc(StatHEPSent)
		return
	}

	// HEP path (UDP / TCP / TLS)
	msg := &hep.Msg{
		Version:   pkt.Version,
		Protocol:  pkt.Protocol,
		SrcIP:     pkt.SrcIP,
		DstIP:     pkt.DstIP,
		SrcPort:   pkt.SrcPort,
		DstPort:   pkt.DstPort,
		Tsec:      pkt.Tsec,
		Tmsec:     pkt.Tmsec,
		ProtoType: protoType,
		NodeID:    s.cfg.SystemSettings.NodeID,
		NodePW:    s.cfg.SystemSettings.NodePW,
		NodeName:  s.cfg.SystemSettings.NodeName,
		Payload:   pkt.Payload,
		CID:       pkt.CID,
		Vlan:      pkt.Vlan,
		TCPFlag:   pkt.TCPFlag,
		IPTos:     pkt.IPTos,
		MOS:       mos,
	}

	if s.debug.payload {
		log.Debug().Str("payload", maskSIPCredentials(pkt.Payload[:min(200, len(pkt.Payload))])).Msg("[payload]")
	}

	data := hep.Encode(msg)
	if data == nil {
		log.Debug().Int("payload", len(pkt.Payload)).Int("cid", len(pkt.CID)).Msg("HEP packet too large, dropped")
		return
	}
	sender.SendNoErr(data)
	s.stats.Inc(StatHEPSent)
}

// --- helpers ---

// recoverPacketPanic logs and swallows a panic raised while handling one
// untrusted packet, so a parser bug drops that packet instead of the process.
func recoverPacketPanic(where string, data []byte) {
	if r := recover(); r != nil {
		apiserver.IncPacketPanic(where)
		log.Error().
			Str("where", where).
			Interface("panic", r).
			Str("stack", string(debug.Stack())).
			Str("packet_hex", formatPayloadHex(data)).
			Msg("Recovered from panic while processing packet")
	}
}

func matchProtocol(setting config.ProtocolSettings, proto byte) bool {
	for _, p := range setting.Protocol {
		switch p {
		case "udp":
			if proto == 0x11 {
				return true
			}
		case "tcp":
			if proto == 0x06 {
				return true
			}
		case "sctp":
			if proto == 0x84 {
				return true
			}
		}
	}
	return false
}

func matchPort(setting config.ProtocolSettings, port uint16) bool {
	return port >= setting.MinPort && port <= setting.MaxPort
}

func hasCaptureMode(modes []string, mode string) bool {
	for _, m := range modes {
		if m == mode {
			return true
		}
	}
	return false
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func formatPayloadHex(payload []byte) string {
	const maxLen = 128
	if len(payload) == 0 {
		return ""
	}
	limit := maxLen
	if len(payload) < limit {
		limit = len(payload)
	}
	return hex.EncodeToString(payload[:limit])
}
