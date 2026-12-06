package ui

import (
	"math"
	"sync"
)

const (
	prismCols    = 45
	prismRows    = 13
	prismCellW   = 9.0
	prismCellH   = 14.0
	prismVirtW   = float64(prismCols) * prismCellW // 405
	prismVirtH   = float64(prismRows) * prismCellH // 182
	prismRampStr = " .,:;~-+*rvcxznuwqpbd0OQWD8%$#@"
)

var (
	prismMaskOnce sync.Once
	prismMask     [prismCols * prismRows]float64
	prismASCII    [128]string

	prismDarkStops = [][3]uint8{
		{49, 134, 255},
		{116, 155, 255},
		{0, 185, 92},
		{251, 188, 4},
		{252, 65, 61},
		{116, 155, 255},
	}

	prismLightStops = [][3]uint8{
		{29, 78, 216},
		{2, 132, 199},
		{4, 120, 87},
		{217, 119, 6},
		{220, 38, 38},
		{29, 78, 216},
	}
)

func init() {
	for i := 1; i < len(prismASCII); i++ {
		prismASCII[i] = string(byte(i))
	}
}

// PrismGlyph represents one positioned ASCII character cell for GDI ClearType rendering.
type PrismGlyph struct {
	Text  string
	Rect  rectF
	Color Color
}

type pt2D struct {
	x, y float64
}

func buildAntigravityPolygon() []pt2D {
	type bezierSeg struct {
		rel                  bool
		x1, y1, x2, y2, x, y float64
	}
	// Exact SVG contour from v3.1 AsciiAntigravityPrismEngine:
	// M21.751 22.607 c... C... C... c... c... c... z
	curX, curY := 21.751, 22.607
	segs := []bezierSeg{
		{true, 1.34, 1.005, 3.35, 0.335, 1.508, -1.508},
		{false, 17.73, 15.74, 18.904, 1.0, 12.037, 1.0},
		{false, 5.17, 1.0, 6.342, 15.74, 0.815, 21.1},
		{true, -2.01, 2.009, 0.167, 2.511, 1.507, 1.506},
		{true, 5.192, -3.517, 4.857, -9.714, 9.715, -9.714},
		{true, 4.857, 0.0, 4.522, 6.197, 9.714, 9.715},
	}

	const stepsPerCurve = 28
	poly := make([]pt2D, 0, len(segs)*stepsPerCurve+1)
	poly = append(poly, pt2D{curX, curY})

	for _, sg := range segs {
		cx1, cy1 := sg.x1, sg.y1
		cx2, cy2 := sg.x2, sg.y2
		ex, ey := sg.x, sg.y
		if sg.rel {
			cx1 += curX
			cy1 += curY
			cx2 += curX
			cy2 += curY
			ex += curX
			ey += curY
		}
		for i := 1; i <= stepsPerCurve; i++ {
			t := float64(i) / float64(stepsPerCurve)
			mt := 1.0 - t
			mt2 := mt * mt
			t2 := t * t
			px := mt2*mt*curX + 3.0*mt2*t*cx1 + 3.0*mt*t2*cx2 + t2*t*ex
			py := mt2*mt*curY + 3.0*mt2*t*cy1 + 3.0*mt*t2*cy2 + t2*t*ey
			poly = append(poly, pt2D{px, py})
		}
		curX, curY = ex, ey
	}
	return poly
}

func pointInPolygon(px, py float64, poly []pt2D) bool {
	inside := false
	j := len(poly) - 1
	for i := 0; i < len(poly); i++ {
		xi, yi := poly[i].x, poly[i].y
		xj, yj := poly[j].x, poly[j].y
		if ((yi > py) != (yj > py)) && (px < (xj-xi)*(py-yi)/(yj-yi+1e-12)+xi) {
			inside = !inside
		}
		j = i
	}
	return inside
}

func ensurePrismMask() {
	prismMaskOnce.Do(func() {
		poly := buildAntigravityPolygon()
		fitSize := math.Min(prismVirtW*0.66, prismVirtH*0.72)
		scale := fitSize / 24.0
		offX := (prismVirtW - 24.0*scale) * 0.5
		offY := (prismVirtH - 24.0*scale) * 0.22

		for r := 0; r < prismRows; r++ {
			for c := 0; c < prismCols; c++ {
				sum := 0.0
				for sy := 0; sy < 2; sy++ {
					py := float64(r)*prismCellH + (float64(sy)+0.5)*(prismCellH*0.5)
					svgY := (py - offY) / scale
					for sx := 0; sx < 2; sx++ {
						px := float64(c)*prismCellW + (float64(sx)+0.5)*(prismCellW*0.5)
						svgX := (px - offX) / scale
						if pointInPolygon(svgX, svgY, poly) {
							sum += 1.0
						}
					}
				}
				prismMask[r*prismCols+c] = sum * 0.25
			}
		}
	})
}

func prismHash2(ix, iy int32) float64 {
	n := ix*374761393 + iy*668265263
	n = (n ^ (n >> 13)) * 1274126177
	u := uint32(n ^ (n >> 16))
	return float64(u) / 4294967295.0
}

func prismNoise2(x, y float64) float64 {
	ix := int32(math.Floor(x))
	iy := int32(math.Floor(y))
	fx := x - float64(ix)
	fy := y - float64(iy)
	ux := fx * fx * (3.0 - 2.0*fx)
	uy := fy * fy * (3.0 - 2.0*fy)
	a := prismHash2(ix, iy)
	b := prismHash2(ix+1, iy)
	c := prismHash2(ix, iy+1)
	d := prismHash2(ix+1, iy+1)
	return a + (b-a)*ux + (c-a)*uy + (a-b-c+d)*ux*uy
}

func prismSampleRamp(stops [][3]uint8, t float64) Color {
	wrapped := t - math.Floor(t)
	count := len(stops)
	u := wrapped * float64(count-1)
	idx := int(math.Floor(u))
	if idx < 0 {
		idx = 0
	}
	if idx >= count-1 {
		idx = count - 2
	}
	f := u - float64(idx)
	s0, s1 := stops[idx], stops[idx+1]
	r := uint8(math.Round(float64(s0[0]) + float64(int(s1[0])-int(s0[0]))*f))
	g := uint8(math.Round(float64(s0[1]) + float64(int(s1[1])-int(s0[1]))*f))
	b := uint8(math.Round(float64(s0[2]) + float64(int(s1[2])-int(s0[2]))*f))
	return RGB(r, g, b)
}

// ComputePrismGlyphs renders one frame of the v3.1 AsciiAntigravityPrismEngine inside chamber.
func ComputePrismGlyphs(chamber rectF, state string, dark bool, t float64, pointerActive bool, ptrNormX, ptrNormY float64) []PrismGlyph {
	ensurePrismMask()

	if chamber.W <= 20 || chamber.H <= 20 {
		return nil
	}

	drawScale := chamber.H / prismVirtH
	if maxWScale := chamber.W / prismVirtW; maxWScale < drawScale {
		drawScale = maxWScale
	}
	cellW := prismCellW * drawScale
	cellH := prismCellH * drawScale
	originX := chamber.X + (chamber.W-prismVirtW*drawScale)*0.5
	originY := chamber.Y

	stops := prismDarkStops
	specColor := RGB(244, 248, 250)
	if !dark {
		stops = prismLightStops
		specColor = RGB(20, 20, 19)
	}

	rampLen := len(prismRampStr)
	isConnected := state == "connected"
	isConnecting := state == "connecting"
	simT := t
	if !isConnected && !isConnecting {
		simT = 1.15
	}

	tiltX, tiltY := 0.0, 0.0
	if pointerActive {
		tiltX = (ptrNormX - 0.5) * 1.4
		tiltY = (ptrNormY - 0.5) * 1.4
	}

	// Generous box width/height around each cell center prevents GDI DrawTextW from clipping wide chars like '@'.
	boxW := math.Max(12.0, cellW*1.9)
	boxH := math.Max(14.0, cellH*1.4)

	glyphs := make([]PrismGlyph, 0, 140)
	for r := 0; r < prismRows; r++ {
		ny := float64(r) / float64(prismRows-1)
		cy := originY + (float64(r)+0.5)*cellH
		for c := 0; c < prismCols; c++ {
			cov := prismMask[r*prismCols+c]
			if cov <= 0.08 {
				continue
			}

			nx := float64(c) / float64(prismCols-1)
			cx := originX + (float64(c)+0.5)*cellW
			flowN := prismNoise2(float64(c)*0.24-simT*0.65, float64(r)*0.34+simT*0.9)
			wave := math.Sin((nx*4.4+ny*2.8+tiltX+tiltY)*1.6 - simT*2.1 + flowN*1.4)
			crest := 0.0
			if wave > 0 {
				crest = wave * wave * wave
			}

			var ch byte = ' '
			var col Color

			if !isConnected && !isConnecting {
				idleLum := mathClamp(cov*(0.42+flowN*0.22+crest*0.18), 0.26, 0.74)
				idx := int(math.Floor(idleLum * float64(rampLen-1)))
				ch = prismRampStr[idx]
				if dark {
					sh := uint8(math.Round(66.0 + idleLum*48.0))
					col = RGB(sh, sh, sh+4)
				} else {
					sh := uint8(math.Round(170.0 - idleLum*48.0))
					col = RGB(sh, sh, sh-5)
				}
			} else if isConnecting {
				scanY := 1.0 - math.Mod(simT*1.35, 1.25)
				scanBand := math.Max(0.0, 1.0-math.Abs(ny-scanY)*5.2)
				lum := math.Min(1.0, cov*(0.35+scanBand*0.65+flowN*0.15))
				idx := minInt(rampLen-1, int(math.Floor(lum*float64(rampLen-1))))
				ch = prismRampStr[idx]
				if scanBand > 0.55 {
					col = specColor
				} else {
					col = prismSampleRamp(stops, nx+ny+simT*0.6)
				}
			} else {
				oLum := math.Min(1.0, cov*(0.50+flowN*0.28+crest*0.34))
				rIdx := minInt(rampLen-1, maxInt(2, int(math.Floor(oLum*float64(rampLen-1)))))
				ch = prismRampStr[rIdx]
				if crest > 0.72 && cov > 0.75 {
					col = specColor
				} else {
					phase := nx*0.85 + ny*0.45 + tiltX*0.25 - simT*0.28 + flowN*0.22
					col = prismSampleRamp(stops, phase)
				}
			}

			if ch == ' ' || int(ch) >= len(prismASCII) {
				continue
			}

			glyphs = append(glyphs, PrismGlyph{
				Text: prismASCII[ch],
				Rect: rectF{
					X: cx - boxW*0.5,
					Y: cy - boxH*0.5,
					W: boxW,
					H: boxH,
				},
				Color: col,
			})
		}
	}
	return glyphs
}
