package core

import (
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
)

// DefaultShaperSchemeSpec configures AnyTLS-style initial packet splitting/padding (packets 0..7, 0% steady-state bulk overhead).
const DefaultShaperSchemeSpec = `stop=8
0=48-128
1=120-420
2=380-520,c,450-980,c,500-1100
3=64-180,c,600-1200
4=400-1200
5=400-1200
6=400-1200
7=400-1200`

// ShaperRangeStep describes one target size range in a packet-index shaping chain.
type ShaperRangeStep struct {
	Min             int
	Max             int
	StopIfExhausted bool // true when preceded by ',c,' conditional-continue marker
}

// PaddingScheme defines per-packet-index splitting and padding rules up to StopIndex.
type PaddingScheme struct {
	Raw       string
	StopIndex int
	Rules     map[int][]ShaperRangeStep
}

// ShapedSegment represents one outgoing frame slice produced by the shaper.
type ShapedSegment struct {
	Payload []byte
	PadLen  int
	IsWaste bool
}

// ParsePaddingScheme parses an AnyTLS-inspired dynamic padding specification string.
func ParsePaddingScheme(spec string) (*PaddingScheme, error) {
	ps := &PaddingScheme{
		Raw:       spec,
		StopIndex: 8,
		Rules:     make(map[int][]ShaperRangeStep),
	}
	lines := strings.Split(spec, "\n")
	for _, rawLine := range lines {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq <= 0 {
			return nil, fmt.Errorf("invalid padding rule line %q", line)
		}
		key := strings.TrimSpace(line[:eq])
		val := strings.TrimSpace(line[eq+1:])
		if key == "stop" {
			stopN, err := strconv.Atoi(val)
			if err != nil || stopN < 0 || stopN > 256 {
				return nil, fmt.Errorf("invalid stop index %q", val)
			}
			ps.StopIndex = stopN
			continue
		}

		pktIdx, err := strconv.Atoi(key)
		if err != nil || pktIdx < 0 || pktIdx > 256 {
			return nil, fmt.Errorf("invalid packet index %q", key)
		}
		tokens := strings.Split(val, ",")
		var steps []ShaperRangeStep
		nextConditional := false
		for _, tok := range tokens {
			tok = strings.TrimSpace(tok)
			if tok == "" {
				continue
			}
			if tok == "c" {
				nextConditional = true
				continue
			}
			minVal, maxVal, rErr := parseShaperRangeToken(tok)
			if rErr != nil {
				return nil, rErr
			}
			steps = append(steps, ShaperRangeStep{
				Min:             minVal,
				Max:             maxVal,
				StopIfExhausted: nextConditional,
			})
			nextConditional = false
		}
		if len(steps) == 0 {
			return nil, fmt.Errorf("empty range steps for packet %d", pktIdx)
		}
		ps.Rules[pktIdx] = steps
	}
	return ps, nil
}

func parseShaperRangeToken(tok string) (int, int, error) {
	dash := strings.IndexByte(tok, '-')
	if dash <= 0 {
		v, err := strconv.Atoi(tok)
		if err != nil || v < 1 || v > 16384 {
			return 0, 0, fmt.Errorf("invalid size %q", tok)
		}
		return v, v, nil
	}
	lo, err1 := strconv.Atoi(strings.TrimSpace(tok[:dash]))
	hi, err2 := strconv.Atoi(strings.TrimSpace(tok[dash+1:]))
	if err1 != nil || err2 != nil || lo < 1 || hi < lo || hi > 16384 {
		return 0, 0, fmt.Errorf("invalid range %q", tok)
	}
	return lo, hi, nil
}

// DefaultPaddingScheme returns the built-in anti-ML PaddingScheme.
func DefaultPaddingScheme() *PaddingScheme {
	ps, err := ParsePaddingScheme(DefaultShaperSchemeSpec)
	if err != nil {
		return &PaddingScheme{StopIndex: 0, Rules: make(map[int][]ShaperRangeStep)}
	}
	return ps
}

func shaperPickUniformInt(minVal, maxVal int) int {
	if maxVal <= minVal {
		return minVal
	}
	span := int64(maxVal - minVal + 1)
	nBig, err := rand.Int(rand.Reader, big.NewInt(span))
	if err != nil {
		return minVal
	}
	return minVal + int(nBig.Int64())
}

// ShapePacket splits and/or pads data according to pktIndex in ps.
func (ps *PaddingScheme) ShapePacket(pktIndex int, data []byte) []ShapedSegment {
	if ps == nil || pktIndex < 0 || pktIndex >= ps.StopIndex {
		return []ShapedSegment{{Payload: data}}
	}
	steps, ok := ps.Rules[pktIndex]
	if !ok || len(steps) == 0 {
		return []ShapedSegment{{Payload: data}}
	}

	rem := data
	out := make([]ShapedSegment, 0, len(steps)+1)
	for _, step := range steps {
		if len(rem) == 0 && step.StopIfExhausted {
			break
		}
		target := shaperPickUniformInt(step.Min, step.Max)
		if len(rem) == 0 {
			out = append(out, ShapedSegment{
				PadLen:  target,
				IsWaste: true,
			})
			continue
		}
		if len(rem) >= target {
			chunk := rem[:target:target]
			rem = rem[target:]
			out = append(out, ShapedSegment{
				Payload: chunk,
				PadLen:  0,
			})
		} else {
			chunk := rem[:len(rem):len(rem)]
			pad := target - len(chunk)
			rem = nil
			out = append(out, ShapedSegment{
				Payload: chunk,
				PadLen:  pad,
			})
		}
	}
	if len(rem) > 0 {
		out = append(out, ShapedSegment{
			Payload: rem,
			PadLen:  0,
		})
	}
	return out
}

// DynamicShaper holds an atomically swappable PaddingScheme updated via server FramePolicyUpdate.
type DynamicShaper struct {
	current     atomic.Pointer[PaddingScheme]
	passthrough atomic.Bool
}

// SetPassthrough toggles zero-overhead passthrough shaping (used on Hydra-16 sub-16KB HTTP chunks).
func (ds *DynamicShaper) SetPassthrough(enabled bool) {
	if ds == nil {
		return
	}
	ds.passthrough.Store(enabled)
}

// IsPassthrough reports whether passthrough shaping mode is enabled.
func (ds *DynamicShaper) IsPassthrough() bool {
	if ds == nil {
		return false
	}
	return ds.passthrough.Load()
}

// NewDynamicShaper creates a DynamicShaper initialized with scheme (or DefaultPaddingScheme if nil).
func NewDynamicShaper(scheme *PaddingScheme) *DynamicShaper {
	ds := &DynamicShaper{}
	if scheme == nil {
		scheme = DefaultPaddingScheme()
	}
	ds.current.Store(scheme)
	return ds
}

// UpdateFromSpec parses and atomically installs a new server-pushed PaddingScheme.
func (ds *DynamicShaper) UpdateFromSpec(spec string) error {
	if strings.TrimSpace(spec) == "" {
		return errors.New("empty padding scheme spec")
	}
	parsed, err := ParsePaddingScheme(spec)
	if err != nil {
		return err
	}
	ds.current.Store(parsed)
	return nil
}

// Load returns the active immutable PaddingScheme snapshot.
func (ds *DynamicShaper) Load() *PaddingScheme {
	p := ds.current.Load()
	if p == nil {
		return DefaultPaddingScheme()
	}
	return p
}

// LooksLikeInnerTLSHandshake detects nested TLS 1.x ClientHello or ServerHello records
// so PWP-5 can split and pad them before outer encryption (defeating TLS-in-TLS ML classifiers).
func LooksLikeInnerTLSHandshake(b []byte) bool {
	if len(b) < 6 {
		return false
	}
	if b[0] != 0x16 || b[1] != 0x03 || b[2] < 0x01 || b[2] > 0x04 {
		return false
	}
	hsType := b[5]
	return hsType == 0x01 || hsType == 0x02
}

// StreamShaper tracks packet index state per logical stream and neutralizes TLS-in-TLS bursts.
type StreamShaper struct {
	mu       sync.Mutex
	dyn      *DynamicShaper
	writeIdx int
}

// NewStreamShaper creates a per-stream shaper bound to a shared DynamicShaper.
func NewStreamShaper(dyn *DynamicShaper) *StreamShaper {
	if dyn == nil {
		dyn = NewDynamicShaper(nil)
	}
	return &StreamShaper{dyn: dyn}
}

// ShapeNextWrite transforms an application write into one or more ShapedSegments.
func (ss *StreamShaper) ShapeNextWrite(data []byte) []ShapedSegment {
	if ss.dyn != nil && ss.dyn.IsPassthrough() {
		return []ShapedSegment{{Payload: data}}
	}
	ss.mu.Lock()
	idx := ss.writeIdx
	ss.writeIdx++
	ss.mu.Unlock()

	scheme := ss.dyn.Load()
	if LooksLikeInnerTLSHandshake(data) && len(data) > 96 {
		maxCut := 140
		if len(data)-32 < maxCut {
			maxCut = len(data) - 32
		}
		cut := shaperPickUniformInt(40, maxCut)
		headPad := shaperPickUniformInt(16, 96)
		tailPad := shaperPickUniformInt(32, 180)
		wastePad := shaperPickUniformInt(24, 88)
		return []ShapedSegment{
			{Payload: data[:cut:cut], PadLen: headPad},
			{Payload: data[cut:], PadLen: tailPad},
			{PadLen: wastePad, IsWaste: true},
		}
	}
	return scheme.ShapePacket(idx, data)
}
