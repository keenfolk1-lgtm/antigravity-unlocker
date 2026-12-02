package main

import (
	"errors"
	"fmt"
	"html"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"
)

// FindPrimaryLANIP selects the host's primary physical LAN IPv4 address and subnet
// (192.168.0.0/16, 10.0.0.0/8, 172.16.0.0/12), skipping loopback, WSL/Hyper-V, Docker,
// and virtual VPN/TAP/TUN adapters so Wi-Fi/LAN clients get a reachable local IP.
func FindPrimaryLANIP() (string, *net.IPNet, error) {
	defaultRouteIP := ""
	if uc, err := net.DialTimeout("udp4", "8.8.8.8:80", 150*time.Millisecond); err == nil {
		if ua, ok := uc.LocalAddr().(*net.UDPAddr); ok && ua.IP != nil {
			if v4 := ua.IP.To4(); v4 != nil {
				defaultRouteIP = v4.String()
			}
		}
		_ = uc.Close()
	}

	ifaces, err := net.Interfaces()
	if err != nil {
		return "", nil, err
	}

	type lanCandidate struct {
		ipStr  string
		net    *net.IPNet
		score  int
		iface  string
	}
	var cands []lanCandidate

	for _, iface := range ifaces {
		if (iface.Flags&net.FlagUp) == 0 || (iface.Flags&net.FlagLoopback) != 0 || (iface.Flags&net.FlagPointToPoint) != 0 {
			continue
		}
		if isVirtualOrTunnelAdapterName(iface.Name) {
			continue
		}
		addrs, aErr := iface.Addrs()
		if aErr != nil {
			continue
		}
		for _, addr := range addrs {
			ipNet, ok := addr.(*net.IPNet)
			if !ok || ipNet.IP == nil {
				continue
			}
			v4 := ipNet.IP.To4()
			if v4 == nil || v4.IsLoopback() || v4.IsLinkLocalUnicast() || v4.IsUnspecified() {
				continue
			}
			if !isRFC1918IPv4(v4) {
				continue
			}
			mask := net.IPMask(net.IP(ipNet.Mask).To4())
			if len(mask) != 4 {
				mask = net.CIDRMask(24, 32)
			}
			subnet := &net.IPNet{
				IP:   v4.Mask(mask),
				Mask: mask,
			}
			score := scoreLANIPv4(v4, iface.Name, defaultRouteIP)
			cands = append(cands, lanCandidate{
				ipStr: v4.String(),
				net:   subnet,
				score: score,
				iface: iface.Name,
			})
		}
	}

	if len(cands) == 0 {
		return "", nil, errors.New("no active physical LAN IPv4 adapter found")
	}
	sort.Slice(cands, func(i, j int) bool {
		if cands[i].score != cands[j].score {
			return cands[i].score > cands[j].score
		}
		return cands[i].ipStr < cands[j].ipStr
	})
	return cands[0].ipStr, cands[0].net, nil
}

func isVirtualOrTunnelAdapterName(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	if lower == "" {
		return true
	}
	markers := []string{
		"wsl", "vethernet", "docker", "hyper-v", "default switch",
		"wintun", "wireguard", "radmin", "tailscale", "zerotier",
		"hamachi", "vmware", "vmnet", "virtualbox", "vbox",
		"tap-", "tap ", "tun", "vgate", "rust wintun",
		"nordlynx", "proton", "mullvad", "warp", "cloudflare",
		"adguard", "kaspersky", "teredo", "isatap", "loopback",
		"pixeltun", "bridge",
	}
	for _, m := range markers {
		if strings.Contains(lower, m) {
			return true
		}
	}
	return false
}

func isRFC1918IPv4(v4 net.IP) bool {
	v4 = v4.To4()
	if v4 == nil {
		return false
	}
	if v4[0] == 10 {
		return true
	}
	if v4[0] == 172 && v4[1] >= 16 && v4[1] <= 31 {
		return true
	}
	if v4[0] == 192 && v4[1] == 168 {
		return true
	}
	return false
}

func scoreLANIPv4(v4 net.IP, ifaceName, defaultRouteIP string) int {
	score := 0
	if defaultRouteIP != "" && v4.String() == defaultRouteIP {
		score += 100
	}
	if v4[0] == 192 && v4[1] == 168 {
		score += 30
	} else if v4[0] == 10 {
		score += 20
	} else {
		score += 10
	}
	lower := strings.ToLower(ifaceName)
	if strings.Contains(lower, "wi-fi") || strings.Contains(lower, "wifi") || strings.Contains(lower, "wlan") || strings.Contains(lower, "беспроводн") || strings.Contains(lower, "ethernet") {
		score += 15
	}
	return score
}

func isLANClientAllowed(remoteAddr net.Addr, lanNet *net.IPNet) bool {
	if remoteAddr == nil {
		return false
	}
	var ip net.IP
	switch a := remoteAddr.(type) {
	case *net.TCPAddr:
		ip = a.IP
	default:
		h, _, err := net.SplitHostPort(remoteAddr.String())
		if err != nil {
			h = remoteAddr.String()
		}
		ip = net.ParseIP(strings.Trim(h, "[]"))
	}
	if ip == nil {
		return false
	}
	if ip.IsLoopback() {
		return true
	}
	if lanNet == nil {
		return false
	}
	return lanNet.Contains(ip)
}

func (s *LocalProxyServer) isLANRestrictedHost(host string) bool {
	h := normalizeHostForMatch(host)
	if h == "" || h == "localhost" || h == "localhost.localdomain" ||
		strings.HasSuffix(h, ".local") || strings.HasSuffix(h, ".internal") ||
		h == "::1" || h == "0.0.0.0" || h == "::" {
		return true
	}
	s.mu.RLock()
	lanIP := s.lanShareIP
	wslIP := s.wslBridgeIP
	s.mu.RUnlock()
	if (lanIP != "" && h == lanIP) || (wslIP != "" && h == wslIP) {
		return true
	}
	if ip := net.ParseIP(h); ip != nil {
		return s.isLANRestrictedIP(ip)
	}
	return false
}

func (s *LocalProxyServer) isLANRestrictedIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	s.mu.RLock()
	lanIP := s.lanShareIP
	wslIP := s.wslBridgeIP
	s.mu.RUnlock()
	if (lanIP != "" && ip.String() == lanIP) || (wslIP != "" && ip.String() == wslIP) {
		return true
	}
	return ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || IsPrivateOrReservedIP(ip)
}

// GenerateLANPACJS produces PAC rules for LAN devices (smart mode or all non-RU/non-local traffic).
func GenerateLANPACJS(cfg *EngineConfig, lanIP string) string {
	if cfg == nil {
		return GenerateSmartPACJS(nil, lanIP)
	}
	if !cfg.LANProxyAll {
		return GenerateSmartPACJS(cfg, lanIP)
	}
	cp := cfg.Clone()
	cp.ProxyAll = true
	return GenerateSmartPACJS(cp, lanIP)
}

// RenderLANSetupHTML renders a self-contained light/dark adaptive setup page for phones/TVs/consoles.
func RenderLANSetupHTML(lanIP string, httpPort, socksPort int, lanProxyAll bool) string {
	safeIP := html.EscapeString(strings.TrimSpace(lanIP))
	pacURL := fmt.Sprintf("http://%s:%d/proxy.pac", safeIP, httpPort)
	httpStr := strconv.Itoa(httpPort)
	socksStr := strconv.Itoa(socksPort)
	modeLabel := "Умный режим (как на ПК)"
	if lanProxyAll {
		modeLabel = "Весь трафик (кроме локальных сетей)"
	}

	var b strings.Builder
	b.WriteString(`<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>PixelTunnel — Настройка Wi-Fi устройства</title>
<style>
:root{
  --bg-light:#f6f7f9;
  --bg-dark:#0d0f13;
  --surface-light:#ffffff;
  --surface-dark:#161922;
  --ink-light:#111318;
  --ink-dark:#eef1f6;
  --muted-light:#5b6472;
  --muted-dark:#9aa3b2;
  --accent-light:#1d4ed8;
  --accent-dark:#60a5fa;
  --accent-ink-light:#ffffff;
  --accent-ink-dark:#0b1120;
  --border-light:#e2e6ed;
  --border-dark:#262b38;
  --ok-bg-light:#ecfdf3;
  --ok-bg-dark:#0d281c;
  --ok-ink-light:#15803d;
  --ok-ink-dark:#4ade80;

  --bg:var(--bg-light);
  --surface:var(--surface-light);
  --ink:var(--ink-light);
  --muted:var(--muted-light);
  --accent:var(--accent-light);
  --accent-ink:var(--accent-ink-light);
  --border:var(--border-light);
  --ok-bg:var(--ok-bg-light);
  --ok-ink:var(--ok-ink-light);
  color-scheme:light dark;
}
@media (prefers-color-scheme:dark){
  :root{
    --bg:var(--bg-dark);
    --surface:var(--surface-dark);
    --ink:var(--ink-dark);
    --muted:var(--muted-dark);
    --accent:var(--accent-dark);
    --accent-ink:var(--accent-ink-dark);
    --border:var(--border-dark);
    --ok-bg:var(--ok-bg-dark);
    --ok-ink:var(--ok-ink-dark);
  }
}
@supports (color:light-dark(white,black)){
  :root{
    --bg:light-dark(var(--bg-light),var(--bg-dark));
    --surface:light-dark(var(--surface-light),var(--surface-dark));
    --ink:light-dark(var(--ink-light),var(--ink-dark));
    --muted:light-dark(var(--muted-light),var(--muted-dark));
    --accent:light-dark(var(--accent-light),var(--accent-dark));
    --accent-ink:light-dark(var(--accent-ink-light),var(--accent-ink-dark));
    --border:light-dark(var(--border-light),var(--border-dark));
    --ok-bg:light-dark(var(--ok-bg-light),var(--ok-bg-dark));
    --ok-ink:light-dark(var(--ok-ink-light),var(--ok-ink-dark));
  }
}
*{box-sizing:border-box}
body{margin:0;padding:18px 14px 36px;background:var(--bg);color:var(--ink);font:15px/1.45 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif}
.wrap{max-width:480px;margin:0 auto}
.hdr{display:flex;align-items:center;justify-content:space-between;gap:10px;margin-bottom:14px}
.brand{font-size:20px;font-weight:700;letter-spacing:-0.02em}
.pill{background:var(--ok-bg);color:var(--ok-ink);border:1px solid var(--border);border-radius:999px;padding:4px 10px;font-size:12px;font-weight:600}
.card{background:var(--surface);border:1px solid var(--border);border-radius:14px;padding:14px 15px;margin-bottom:12px}
.lbl{font-size:12px;font-weight:600;color:var(--muted);margin-bottom:4px;text-transform:uppercase;letter-spacing:.03em}
.val{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:15px;font-weight:600;word-break:break-all;margin-bottom:10px}
.row{display:flex;gap:8px;flex-wrap:wrap}
button{appearance:none;border:0;border-radius:10px;padding:10px 14px;font-size:14px;font-weight:600;cursor:pointer;background:var(--accent);color:var(--accent-ink)}
button.sec{background:transparent;color:var(--ink);border:1px solid var(--border)}
details{background:var(--surface);border:1px solid var(--border);border-radius:12px;padding:11px 14px;margin-bottom:9px}
summary{cursor:pointer;font-weight:600;font-size:14px}
ol{margin:8px 0 2px 18px;padding:0;color:var(--muted);font-size:13.5px}
li{margin-bottom:4px}
.note{font-size:12.5px;color:var(--muted);text-align:center;margin-top:14px}
</style>
</head>
<body>
<div class="wrap">
  <div class="hdr">
    <div class="brand">PixelTunnel LAN</div>
    <span class="pill">`)
	b.WriteString(html.EscapeString(modeLabel))
	b.WriteString(`</span>
  </div>

  <div class="card">
    <div class="lbl">1. PAC URL (автонастройка — iPhone / Mac)</div>
    <div class="val" id="pacVal">`)
	b.WriteString(pacURL)
	b.WriteString(`</div>
    <div class="row">
      <button type="button" onclick="copyText('`)
	b.WriteString(pacURL)
	b.WriteString(`', this)">Скопировать PAC URL</button>
    </div>
  </div>

  <div class="card">
    <div class="lbl">2. HTTP Прокси (Android / Smart TV / PS5 / Xbox)</div>
    <div class="val">`)
	b.WriteString(safeIP)
	b.WriteString(`:`)
	b.WriteString(httpStr)
	b.WriteString(`</div>
    <div class="row">
      <button type="button" onclick="copyText('`)
	b.WriteString(safeIP)
	b.WriteString(`', this)">Скопировать IP</button>
      <button type="button" class="sec" onclick="copyText('`)
	b.WriteString(httpStr)
	b.WriteString(`', this)">Порт `)
	b.WriteString(httpStr)
	b.WriteString(`</button>
      <button type="button" class="sec" onclick="copyText('`)
	b.WriteString(safeIP)
	b.WriteString(`:`)
	b.WriteString(httpStr)
	b.WriteString(`', this)">IP:порт</button>
    </div>
  </div>

  <div class="card">
    <div class="lbl">3. SOCKS5 Прокси</div>
    <div class="val">`)
	b.WriteString(safeIP)
	b.WriteString(`:`)
	b.WriteString(socksStr)
	b.WriteString(`</div>
    <div class="row">
      <button type="button" class="sec" onclick="copyText('`)
	b.WriteString(socksStr)
	b.WriteString(`', this)">Скопировать порт `)
	b.WriteString(socksStr)
	b.WriteString(`</button>
    </div>
  </div>

  <details open>
    <summary>iPhone / iPad</summary>
    <ol>
      <li>Настройки → Wi-Fi → значок (i) рядом с вашей сетью.</li>
      <li>Пролистайте вниз → Настройка прокси → <b>Авто</b>.</li>
      <li>Вставьте скопированный <b>PAC URL</b> и нажмите «Сохранить».</li>
    </ol>
  </details>

  <details>
    <summary>Android / Android TV</summary>
    <ol>
      <li>Настройки → Wi-Fi → параметры сети (карандаш) → Дополнительно → Прокси: <b>Вручную</b>.</li>
      <li>Имя хоста: <b>`)
	b.WriteString(safeIP)
	b.WriteString(`</b>, порт: <b>`)
	b.WriteString(httpStr)
	b.WriteString(`</b>.</li>
    </ol>
  </details>

  <details>
    <summary>PlayStation 5 / Xbox</summary>
    <ol>
      <li>Настройки сети → Настроить соединение с Интернетом → Дополнительные настройки.</li>
      <li>Прокси-сервер → Использовать → адрес <b>`)
	b.WriteString(safeIP)
	b.WriteString(`</b>, порт <b>`)
	b.WriteString(httpStr)
	b.WriteString(`</b>.</li>
    </ol>
  </details>

  <div class="note">Работает только в вашей домашней Wi-Fi подсети, пока включён PixelTunnel на ПК.</div>
</div>
<script>
function copyText(text, btn){
  var orig = btn.textContent;
  function done(){
    btn.textContent = "Скопировано!";
    setTimeout(function(){ btn.textContent = orig; }, 1600);
  }
  if (window.isSecureContext && navigator.clipboard && navigator.clipboard.writeText){
    navigator.clipboard.writeText(text).then(done, function(){ fallbackCopy(text, done); });
  } else {
    fallbackCopy(text, done);
  }
}
function fallbackCopy(text, cb){
  var ta = document.createElement("textarea");
  ta.value = text;
  ta.style.position = "fixed";
  ta.style.opacity = "0";
  document.body.appendChild(ta);
  ta.focus();
  ta.select();
  try { ta.setSelectionRange(0, 99999); } catch(e){}
  try { document.execCommand("copy"); } catch(e){}
  document.body.removeChild(ta);
  if (cb) cb();
}
</script>
</body>
</html>`)
	return b.String()
}

// =========================================================================
// Pure-Stdlib ISO-18004 QR Encoder (Versions 1..5, EC Level L, Byte Mode)
// =========================================================================

type qrVersionSpec struct {
	version    int
	size       int
	dataCW     int
	ecCW       int
	alignCoord int // 0 for V1; else alignment center c in {18, 22, 26, 30}
}

var qrVersionsL = []qrVersionSpec{
	{version: 1, size: 21, dataCW: 19, ecCW: 7, alignCoord: 0},
	{version: 2, size: 25, dataCW: 34, ecCW: 10, alignCoord: 18},
	{version: 3, size: 29, dataCW: 55, ecCW: 15, alignCoord: 22},
	{version: 4, size: 33, dataCW: 80, ecCW: 20, alignCoord: 26},
	{version: 5, size: 37, dataCW: 108, ecCW: 26, alignCoord: 30},
}

var gfExp [512]byte
var gfLog [256]byte

func init() {
	x := 1
	for i := 0; i < 255; i++ {
		gfExp[i] = byte(x)
		gfLog[x] = byte(i)
		x <<= 1
		if x >= 256 {
			x ^= 0x11d
		}
	}
	for i := 255; i < 512; i++ {
		gfExp[i] = gfExp[i-255]
	}
}

func gfMul(a, b byte) byte {
	if a == 0 || b == 0 {
		return 0
	}
	return gfExp[int(gfLog[a])+int(gfLog[b])]
}

func qrRSGenerator(ecCount int) []byte {
	gen := []byte{1}
	for i := 0; i < ecCount; i++ {
		next := make([]byte, len(gen)+1)
		root := gfExp[i]
		for j := 0; j < len(gen); j++ {
			next[j] ^= gen[j]
			next[j+1] ^= gfMul(gen[j], root)
		}
		gen = next
	}
	return gen
}

func qrComputeRS(data []byte, ecCount int) []byte {
	gen := qrRSGenerator(ecCount)
	rem := make([]byte, len(data)+ecCount)
	copy(rem, data)
	for i := 0; i < len(data); i++ {
		coef := rem[i]
		if coef == 0 {
			continue
		}
		for j := 0; j < len(gen); j++ {
			rem[i+j] ^= gfMul(gen[j], coef)
		}
	}
	return rem[len(data):]
}

// EncodeQRCodeWords builds the raw data+EC codewords (exposed for RS unit testing).
func EncodeQRCodeWords(text string) (qrVersionSpec, []byte, error) {
	payload := []byte(text)
	var chosen *qrVersionSpec
	for i := range qrVersionsL {
		// 4 mode bits + 8 length bits + 4 terminator bits = 16 bits (2 bytes)
		if len(payload) <= qrVersionsL[i].dataCW-2 {
			chosen = &qrVersionsL[i]
			break
		}
	}
	if chosen == nil {
		return qrVersionSpec{}, nil, fmt.Errorf("QR payload too long (%d bytes, max %d)", len(payload), qrVersionsL[len(qrVersionsL)-1].dataCW-2)
	}

	var bitBuf []byte
	appendBits := func(val, bits int) {
		for i := bits - 1; i >= 0; i-- {
			bitBuf = append(bitBuf, byte((val>>uint(i))&1))
		}
	}
	appendBits(0x4, 4) // Byte mode
	appendBits(len(payload), 8)
	for _, b := range payload {
		appendBits(int(b), 8)
	}
	maxDataBits := chosen.dataCW * 8
	for i := 0; i < 4 && len(bitBuf) < maxDataBits; i++ {
		bitBuf = append(bitBuf, 0)
	}
	for len(bitBuf)%8 != 0 && len(bitBuf) < maxDataBits {
		bitBuf = append(bitBuf, 0)
	}
	dataCW := make([]byte, 0, chosen.dataCW)
	for i := 0; i < len(bitBuf); i += 8 {
		var bv byte
		for j := 0; j < 8; j++ {
			bv = (bv << 1) | bitBuf[i+j]
		}
		dataCW = append(dataCW, bv)
	}
	padBytes := [2]byte{0xEC, 0x11}
	for pi := 0; len(dataCW) < chosen.dataCW; pi++ {
		dataCW = append(dataCW, padBytes[pi&1])
	}

	ecCW := qrComputeRS(dataCW, chosen.ecCW)
	allCW := make([]byte, 0, len(dataCW)+len(ecCW))
	allCW = append(allCW, dataCW...)
	allCW = append(allCW, ecCW...)
	return *chosen, allCW, nil
}

// EncodeQRByteL encodes text into a square QR bit matrix (EC level L, byte mode, versions 1..5).
// Returned bits is row-major '1'/'0' string of length size*size (without quiet zone).
func EncodeQRByteL(text string) (int, string, error) {
	spec, allCW, err := EncodeQRCodeWords(text)
	if err != nil {
		return 0, "", err
	}
	n := spec.size
	grid := make([][]byte, n)
	isFn := make([][]bool, n)
	for r := 0; r < n; r++ {
		grid[r] = make([]byte, n)
		isFn[r] = make([]bool, n)
	}

	setFn := func(r, c int, dark bool) {
		if r < 0 || r >= n || c < 0 || c >= n {
			return
		}
		isFn[r][c] = true
		if dark {
			grid[r][c] = 1
		} else {
			grid[r][c] = 0
		}
	}

	placeFinder := func(topR, leftC int) {
		for dr := -1; dr <= 7; dr++ {
			for dc := -1; dc <= 7; dc++ {
				rr, cc := topR+dr, leftC+dc
				if rr < 0 || rr >= n || cc < 0 || cc >= n {
					continue
				}
				if dr == -1 || dr == 7 || dc == -1 || dc == 7 {
					setFn(rr, cc, false)
					continue
				}
				drAbs := dr - 3
				if drAbs < 0 {
					drAbs = -drAbs
				}
				dcAbs := dc - 3
				if dcAbs < 0 {
					dcAbs = -dcAbs
				}
				dist := drAbs
				if dcAbs > dist {
					dist = dcAbs
				}
				dark := dist == 3 || dist <= 1
				setFn(rr, cc, dark)
			}
		}
	}

	placeFinder(0, 0)
	placeFinder(0, n-7)
	placeFinder(n-7, 0)

	// Timing patterns
	for i := 8; i < n-8; i++ {
		dark := i%2 == 0
		setFn(6, i, dark)
		setFn(i, 6, dark)
	}

	// Single alignment pattern at (c, c) for versions 2..5
	if spec.alignCoord > 0 {
		cr := spec.alignCoord
		for dr := -2; dr <= 2; dr++ {
			for dc := -2; dc <= 2; dc++ {
				dark := dr == -2 || dr == 2 || dc == -2 || dc == 2 || (dr == 0 && dc == 0)
				setFn(cr+dr, cr+dc, dark)
			}
		}
	}

	// Dark module + reserve format info areas so data placement skips them
	for i := 0; i < 9; i++ {
		if i != 6 {
			isFn[8][i] = true
			isFn[i][8] = true
		}
	}
	for i := n - 8; i < n; i++ {
		isFn[8][i] = true
	}
	for i := n - 7; i < n; i++ {
		isFn[i][8] = true
	}
	setFn(4*spec.version+9, 8, true)

	// Place data+EC bits zig-zag bottom-to-top / top-to-bottom right-to-left
	totalBits := len(allCW) * 8
	bitIdx := 0
	upward := true
	for col := n - 1; col >= 1; col -= 2 {
		if col == 6 {
			col--
		}
		for step := 0; step < n; step++ {
			row := step
			if upward {
				row = n - 1 - step
			}
			for dx := 0; dx < 2; dx++ {
				c := col - dx
				if isFn[row][c] {
					continue
				}
				var bit byte
				if bitIdx < totalBits {
					cwIdx := bitIdx >> 3
					bShift := 7 - (bitIdx & 7)
					bit = (allCW[cwIdx] >> uint(bShift)) & 1
					bitIdx++
				}
				grid[row][c] = bit
			}
		}
		upward = !upward
	}

	// Choose best of 8 masks
	bestMask := 0
	bestPenalty := 1 << 30
	for mask := 0; mask < 8; mask++ {
		cand := make([][]byte, n)
		for r := 0; r < n; r++ {
			cand[r] = make([]byte, n)
			for c := 0; c < n; c++ {
				v := grid[r][c]
				if !isFn[r][c] && qrMaskBit(mask, r, c) {
					v ^= 1
				}
				cand[r][c] = v
			}
		}
		qrWriteFormatBits(cand, n, mask)
		p := qrEvalPenalty(cand, n)
		if p < bestPenalty {
			bestPenalty = p
			bestMask = mask
		}
	}

	for r := 0; r < n; r++ {
		for c := 0; c < n; c++ {
			if !isFn[r][c] && qrMaskBit(bestMask, r, c) {
				grid[r][c] ^= 1
			}
		}
	}
	qrWriteFormatBits(grid, n, bestMask)

	out := make([]byte, 0, n*n)
	for r := 0; r < n; r++ {
		for c := 0; c < n; c++ {
			if grid[r][c] != 0 {
				out = append(out, '1')
			} else {
				out = append(out, '0')
			}
		}
	}
	return n, string(out), nil
}

func qrMaskBit(mask, r, c int) bool {
	switch mask {
	case 0:
		return (r+c)%2 == 0
	case 1:
		return r%2 == 0
	case 2:
		return c%3 == 0
	case 3:
		return (r+c)%3 == 0
	case 4:
		return ((r/2)+(c/3))%2 == 0
	case 5:
		return ((r*c)%2)+((r*c)%3) == 0
	case 6:
		return (((r*c)%2)+((r*c)%3))%2 == 0
	case 7:
		return (((r+c)%2)+((r*c)%3))%2 == 0
	}
	return false
}

func qrFormatCodeL(mask int) int {
	// EC Level L = 01 (bits 4..3), mask = bits 2..0
	data := (1 << 3) | (mask & 7)
	rem := data << 10
	for i := 14; i >= 10; i-- {
		if (rem & (1 << uint(i))) != 0 {
			rem ^= 0x537 << uint(i-10)
		}
	}
	return ((data << 10) | rem) ^ 0x5412
}

func qrWriteFormatBits(grid [][]byte, n, mask int) {
	fmtBits := qrFormatCodeL(mask)
	bitAt := func(idx int) byte {
		return byte((fmtBits >> uint(idx)) & 1)
	}
	// Top-left copy: MSB (14) -> LSB (0)
	grid[8][0] = bitAt(14)
	grid[8][1] = bitAt(13)
	grid[8][2] = bitAt(12)
	grid[8][3] = bitAt(11)
	grid[8][4] = bitAt(10)
	grid[8][5] = bitAt(9)
	grid[8][7] = bitAt(8)
	grid[8][8] = bitAt(7)
	grid[7][8] = bitAt(6)
	grid[5][8] = bitAt(5)
	grid[4][8] = bitAt(4)
	grid[3][8] = bitAt(3)
	grid[2][8] = bitAt(2)
	grid[1][8] = bitAt(1)
	grid[0][8] = bitAt(0)

	// Bottom-left vertical + top-right horizontal copy
	for i := 0; i < 7; i++ {
		grid[n-1-i][8] = bitAt(14 - i)
	}
	for i := 0; i < 8; i++ {
		grid[8][n-8+i] = bitAt(7 - i)
	}
}

func qrEvalPenalty(grid [][]byte, n int) int {
	penalty := 0

	// Rule 1: 5+ same-color adjacent in rows/cols
	for r := 0; r < n; r++ {
		run := 1
		for c := 1; c < n; c++ {
			if grid[r][c] == grid[r][c-1] {
				run++
			} else {
				if run >= 5 {
					penalty += 3 + (run - 5)
				}
				run = 1
			}
		}
		if run >= 5 {
			penalty += 3 + (run - 5)
		}
	}
	for c := 0; c < n; c++ {
		run := 1
		for r := 1; r < n; r++ {
			if grid[r][c] == grid[r-1][c] {
				run++
			} else {
				if run >= 5 {
					penalty += 3 + (run - 5)
				}
				run = 1
			}
		}
		if run >= 5 {
			penalty += 3 + (run - 5)
		}
	}

	// Rule 2: 2x2 solid blocks
	for r := 0; r < n-1; r++ {
		for c := 0; c < n-1; c++ {
			v := grid[r][c]
			if grid[r][c+1] == v && grid[r+1][c] == v && grid[r+1][c+1] == v {
				penalty += 3
			}
		}
	}

	// Rule 3: Finder-like 1:1:3:1:1 patterns
	matchPat := func(seq []byte) bool {
		if len(seq) != 11 {
			return false
		}
		a := seq[0] == 0 && seq[1] == 0 && seq[2] == 0 && seq[3] == 0 &&
			seq[4] == 1 && seq[5] == 0 && seq[6] == 1 && seq[7] == 1 && seq[8] == 1 && seq[9] == 0 && seq[10] == 1
		b := seq[0] == 1 && seq[1] == 0 && seq[2] == 1 && seq[3] == 1 && seq[4] == 1 &&
			seq[5] == 0 && seq[6] == 1 && seq[7] == 0 && seq[8] == 0 && seq[9] == 0 && seq[10] == 0
		return a || b
	}
	var seq [11]byte
	for r := 0; r < n; r++ {
		for c := 0; c <= n-11; c++ {
			for k := 0; k < 11; k++ {
				seq[k] = grid[r][c+k]
			}
			if matchPat(seq[:]) {
				penalty += 40
			}
		}
	}
	for c := 0; c < n; c++ {
		for r := 0; r <= n-11; r++ {
			for k := 0; k < 11; k++ {
				seq[k] = grid[r+k][c]
			}
			if matchPat(seq[:]) {
				penalty += 40
			}
		}
	}

	// Rule 4: Dark ratio deviation from 50%
	dark := 0
	for r := 0; r < n; r++ {
		for c := 0; c < n; c++ {
			if grid[r][c] != 0 {
				dark++
			}
		}
	}
	total := n * n
	pct := (dark * 100) / total
	prev5 := (pct / 5) * 5
	next5 := prev5 + 5
	d1 := prev5 - 50
	if d1 < 0 {
		d1 = -d1
	}
	d2 := next5 - 50
	if d2 < 0 {
		d2 = -d2
	}
	if d2 < d1 {
		d1 = d2
	}
	penalty += (d1 / 5) * 10

	return penalty
}
