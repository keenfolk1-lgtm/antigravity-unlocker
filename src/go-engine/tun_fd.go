//go:build darwin || linux

package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// fdTUNRunner bridges an OS TUN file descriptor (macOS utun with 4-byte PI header,
// or Linux /dev/net/tun with IFF_NO_PI) to TUNPacketProcessor and internal TCP relay.
type fdTUNRunner struct {
	rw          io.ReadWriteCloser
	hasPIHeader bool
	opts        TUNOptions
	directCtrl  func(network, address string, c syscall.RawConn) error

	opMu      sync.Mutex
	txMu      sync.Mutex
	active    atomic.Bool
	relayLn   net.Listener
	processor *TUNPacketProcessor
	ctx       context.Context
	cancel    context.CancelFunc
	wg        sync.WaitGroup
}

func newFDTUNRunner(
	rw io.ReadWriteCloser,
	hasPIHeader bool,
	opts TUNOptions,
	directCtrl func(network, address string, c syscall.RawConn) error,
) *fdTUNRunner {
	return &fdTUNRunner{
		rw:          rw,
		hasPIHeader: hasPIHeader,
		opts:        opts,
		directCtrl:  directCtrl,
	}
}

func (r *fdTUNRunner) start(parentCtx context.Context) error {
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	r.opMu.Lock()
	defer r.opMu.Unlock()

	if r.active.Load() {
		return nil
	}
	if r.rw == nil {
		return errors.New("tun file descriptor is nil")
	}

	relayAddr := net.JoinHostPort(TUNAdapterIPStr, "0")
	ln, err := net.Listen("tcp4", relayAddr)
	if err != nil {
		ln, err = net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			return err
		}
	}
	r.relayLn = ln
	ta, _ := ln.Addr().(*net.TCPAddr)
	relayIP := net.ParseIP(TUNAdapterIPStr)
	relayPort := 0
	if ta != nil {
		if v4 := ta.IP.To4(); v4 != nil {
			relayIP = v4
		}
		relayPort = ta.Port
	}

	r.ctx, r.cancel = context.WithCancel(parentCtx)
	r.processor = NewTUNPacketProcessor(r.opts, relayIP, relayPort, r.writePacket)
	r.processor.SetRelayHandlesTCPRadar(true)
	r.processor.SetDirectDialControl(r.directCtrl)
	r.active.Store(true)

	r.wg.Add(2)
	go r.rxLoop()
	go r.acceptLoop(ln)
	return nil
}

func (r *fdTUNRunner) stop() {
	r.opMu.Lock()
	r.active.Store(false)
	cancel := r.cancel
	r.cancel = nil
	ln := r.relayLn
	r.relayLn = nil
	rw := r.rw
	r.rw = nil
	proc := r.processor
	r.processor = nil
	r.opMu.Unlock()

	if cancel != nil {
		cancel()
	}
	if ln != nil {
		_ = ln.Close()
	}
	if rw != nil {
		_ = rw.Close()
	}
	r.wg.Wait()
	if proc != nil {
		proc.Close()
	}
}

func (r *fdTUNRunner) counts() (fakeIPs, udpFlows, tcpFlows int) {
	r.opMu.Lock()
	p := r.processor
	r.opMu.Unlock()
	if p == nil {
		return 0, 0, 0
	}
	return p.FakeIPCount(), p.UDPFlowCount(), p.TCPFlowCount()
}

func (r *fdTUNRunner) writePacket(pkt []byte) error {
	if len(pkt) == 0 || !r.active.Load() {
		return nil
	}
	out := pkt
	if r.hasPIHeader {
		framed := make([]byte, 4+len(pkt))
		binary.BigEndian.PutUint32(framed[:4], 2) // AF_INET
		copy(framed[4:], pkt)
		out = framed
	}
	r.txMu.Lock()
	defer r.txMu.Unlock()
	if !r.active.Load() || r.rw == nil {
		return io.ErrClosedPipe
	}
	_, err := r.rw.Write(out)
	return err
}

func (r *fdTUNRunner) rxLoop() {
	defer r.wg.Done()
	buf := make([]byte, 65536)
	for r.active.Load() {
		rw := r.rw
		if rw == nil {
			return
		}
		n, err := rw.Read(buf)
		if err != nil {
			return
		}
		if n <= 0 {
			continue
		}
		select {
		case <-r.ctx.Done():
			return
		default:
		}
		pkt := buf[:n]
		if r.hasPIHeader {
			if n <= 4 {
				continue
			}
			if binary.BigEndian.Uint32(pkt[:4]) != 2 { // AF_INET only
				continue
			}
			pkt = pkt[4:]
		}
		proc := r.processor
		if proc != nil {
			cp := make([]byte, len(pkt))
			copy(cp, pkt)
			proc.ProcessPacket(cp)
		}
	}
}

func (r *fdTUNRunner) acceptLoop(ln net.Listener) {
	defer r.wg.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		r.wg.Add(1)
		go func(cl net.Conn) {
			defer r.wg.Done()
			r.handleRelayTCPConn(cl)
		}(conn)
	}
}

func (r *fdTUNRunner) handleRelayTCPConn(clientConn net.Conn) {
	defer clientConn.Close()

	tcpAddr, ok := clientConn.RemoteAddr().(*net.TCPAddr)
	if !ok || tcpAddr == nil || tcpAddr.Port <= 0 || r.processor == nil {
		return
	}

	host, port, isFakeIP, found := r.processor.NAT.LookupOriginalTargetForAddr(tcpAddr.IP, tcpAddr.Port)
	if !found || host == "" || port <= 0 || port > 65535 {
		return
	}
	prePID, preProc, preIsAI, preRoot := r.processor.NAT.LookupProcessForAddr(tcpAddr.IP, tcpAddr.Port)

	decision := RuleAction{Action: "PROXY", Rule: "default", Role: "ai"}
	if r.opts.ClassifyFn != nil {
		decision = r.opts.ClassifyFn(host)
	}
	isDirectIP := false
	if !isFakeIP && r.opts.IsDirectIPFn != nil {
		if ip := net.ParseIP(host); ip != nil && r.opts.IsDirectIPFn(ip) {
			isDirectIP = true
			decision.Action = "DIRECT"
		}
	}
	if !isFakeIP && !isDirectIP && !strings.EqualFold(decision.Action, "PROXY") &&
		(port == 443 || port == 8443 || port == 2053 || port == 2083 || port == 2087 || port == 2096) &&
		r.opts.ClassifyFn != nil {
		sni, wrappedConn := PeekConnTLSClientHelloSNI(clientConn, 250*time.Millisecond)
		clientConn = wrappedConn
		if sni != "" && !IsECHCoverDomain(sni) {
			sniDecision := r.opts.ClassifyFn(sni)
			if strings.EqualFold(sniDecision.Action, "PROXY") {
				decision = sniDecision
				host = sni
			}
		}
	}
	if preIsAI && !isDirectIP && !strings.EqualFold(decision.Action, "BLOCK") {
		if !strings.EqualFold(decision.Action, "PROXY") {
			decision.Action = "PROXY"
			decision.Role = "ai"
			decision.Rule = "process_ai_tree"
		} else if !IsMediaOnlyDomain(host) {
			decision.Role = "ai"
		}
	}

	dialCtx, cancel := context.WithTimeout(r.ctx, 15*time.Second)
	defer cancel()

	pid, proc := prePID, preProc
	if pid == 0 {
		pid, proc = LookupProcessForConnection(clientConn.RemoteAddr(), 0, 0)
	}
	if proc == "" && preRoot != "" {
		proc = preRoot
	}
	t0 := time.Now()
	var upstream net.Conn
	var nodeUsed string
	var err error
	if strings.EqualFold(decision.Action, "PROXY") && r.opts.Mux != nil {
		var initialData []byte
		if r.opts.Mux.SupportsPWP5ZeroRTT() && IsPWP5AIDomain(host) && (port == 443 || port == 8443) {
			initialData, clientConn = peek0RTTPayload(clientConn, 4096, 8*time.Millisecond)
		}
		upstream, nodeUsed, err = r.opts.Mux.OpenStreamWithPayload(dialCtx, decision.Role, host, port, initialData)
	} else {
		nodeUsed = "DIRECT"
		dialHost := host
		if isFakeIP {
			if r.opts.Resolver == nil {
				r.recordRadarError(pid, proc, host, port, decision, nodeUsed, t0, "doh resolver unavailable")
				return
			}
			ips, rErr := r.opts.Resolver.LookupHost(dialCtx, host)
			if rErr != nil {
				r.recordRadarError(pid, proc, host, port, decision, nodeUsed, t0, rErr.Error())
				return
			}
			var chosen net.IP
			for _, ip := range ips {
				if v4 := ip.To4(); v4 != nil {
					chosen = v4
					break
				}
			}
			if chosen == nil {
				r.recordRadarError(pid, proc, host, port, decision, nodeUsed, t0, "no IPv4 address resolved for FakeIP DIRECT target")
				return
			}
			dialHost = chosen.String()
		}
		d := &net.Dialer{
			Timeout:   6 * time.Second,
			KeepAlive: 30 * time.Second,
			Control:   r.directCtrl,
		}
		upstream, err = d.DialContext(dialCtx, "tcp4", net.JoinHostPort(dialHost, strconv.Itoa(port)))
	}

	latMs := time.Since(t0).Milliseconds()
	if latMs <= 0 && strings.EqualFold(decision.Action, "PROXY") && r.opts.Mux != nil {
		if snap := r.opts.Mux.Snapshot(); snap.PingMs > 0 {
			latMs = snap.PingMs
		}
	}
	var radarSeq uint64
	if r.opts.Radar != nil {
		errStr := ""
		if err != nil {
			errStr = err.Error()
		}
		action := strings.ToUpper(strings.TrimSpace(decision.Action))
		if action == "" {
			action = "DIRECT"
		}
		radarSeq = r.opts.Radar.Record(RouteRadarEntry{
			PID:     pid,
			Process: proc,
			Domain:  host,
			Port:    port,
			Proto:   "TUN-TCP",
			Action:  action,
			Rule:    decision.Rule,
			Node:    nodeUsed,
			Role:    decision.Role,
			PingMs:  latMs,
			Error:   errStr,
		})
	}
	if err != nil || upstream == nil {
		return
	}
	defer upstream.Close()

	var upBytes, downBytes atomic.Int64
	var copyWg sync.WaitGroup
	copyWg.Add(2)
	go func() {
		defer copyWg.Done()
		n, _ := io.Copy(upstream, clientConn)
		upBytes.Store(n)
		if cw, ok := upstream.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()
	go func() {
		defer copyWg.Done()
		n, _ := io.Copy(clientConn, upstream)
		downBytes.Store(n)
		if cw, ok := clientConn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()
	copyWg.Wait()
	if r.opts.Radar != nil && radarSeq != 0 {
		r.opts.Radar.UpdateTraffic(radarSeq, upBytes.Load(), downBytes.Load(), "")
	}
}

func (r *fdTUNRunner) recordRadarError(pid int, proc, host string, port int, decision RuleAction, nodeUsed string, t0 time.Time, errMsg string) {
	if r.opts.Radar == nil {
		return
	}
	r.opts.Radar.Record(RouteRadarEntry{
		PID:     pid,
		Process: proc,
		Domain:  host,
		Port:    port,
		Proto:   "TUN-TCP",
		Action:  strings.ToUpper(strings.TrimSpace(decision.Action)),
		Rule:    decision.Rule,
		Node:    nodeUsed,
		Role:    decision.Role,
		PingMs:  time.Since(t0).Milliseconds(),
		Error:   errMsg,
	})
}

func collectTUNBypassIPv4s(opts TUNOptions) []net.IP {
	seen := make(map[string]struct{})
	var out []net.IP
	addIP := func(ip net.IP) {
		if ip == nil {
			return
		}
		v4 := ip.To4()
		if v4 == nil || v4.IsLoopback() || v4.IsUnspecified() || v4.IsMulticast() || IsPrivateOrReservedIP(v4) {
			return
		}
		if v4[0] == 198 && (v4[1] == 18 || v4[1] == 19) {
			return
		}
		s := v4.String()
		if _, exists := seen[s]; exists {
			return
		}
		seen[s] = struct{}{}
		out = append(out, append(net.IP(nil), v4...))
	}

	if opts.BypassNodeIPsFn != nil {
		for _, ip := range opts.BypassNodeIPsFn() {
			addIP(ip)
		}
	}
	if opts.Resolver != nil {
		for _, ep := range opts.Resolver.endpoints {
			if u, err := url.Parse(ep.URL); err == nil {
				if ip := net.ParseIP(u.Hostname()); ip != nil {
					addIP(ip)
				}
			}
		}
	}
	for _, ep := range defaultDohEndpoints {
		if u, err := url.Parse(ep.URL); err == nil {
			if ip := net.ParseIP(u.Hostname()); ip != nil {
				addIP(ip)
			}
		}
	}
	return out
}

func runTUNShellCmd(name string, args ...string) error {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %w (%s)", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}
