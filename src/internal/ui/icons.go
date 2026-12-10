package ui

import (
	"bytes"
	_ "embed"
	"image"
	"image/draw"
	_ "image/png"
	"math"
	"sync"
)

//go:embed logo_v4_128.png
var embeddedV4LogoPNG []byte

var (
	v4LogoOnce sync.Once
	v4LogoImg  *image.NRGBA
)

func ensureV4LogoImage() *image.NRGBA {
	v4LogoOnce.Do(func() {
		src, _, err := image.Decode(bytes.NewReader(embeddedV4LogoPNG))
		if err != nil {
			return
		}
		b := src.Bounds()
		nrgba := image.NewNRGBA(image.Rect(0, 0, b.Dx(), b.Dy()))
		draw.Draw(nrgba, nrgba.Bounds(), src, b.Min, draw.Src)
		v4LogoImg = nrgba
	})
	return v4LogoImg
}

// DrawV4Logo draws the PixelTunnel v4 rainbow ASCII prism emblem inside a rounded tile.
func DrawV4Logo(c *Canvas, x, y, size float64, state string, dark bool) {
	if size <= 4 {
		return
	}
	r := size * 0.22
	tileFill := RGB(9, 12, 20)
	tileBorder := RGBA(255, 255, 255, 34)
	if !dark {
		tileBorder = RGB(201, 201, 193)
	}

	c.FillRoundedRect(x, y, size, size, r, tileFill)

	img := ensureV4LogoImage()
	if img != nil && img.Rect.Dx() > 0 && img.Rect.Dy() > 0 {
		srcW := img.Rect.Dx()
		srcH := img.Rect.Dy()
		// Add slight inner padding so the rounded-corner perimeter of icon_128 sits inside the tile cleanly.
		inset := size * 0.04
		innerX := x + inset
		innerY := y + inset
		innerS := size - inset*2

		x0 := maxInt(0, int(math.Floor(x)))
		y0 := maxInt(0, int(math.Floor(y)))
		x1 := minInt(c.W-1, int(math.Ceil(x+size))-1)
		y1 := minInt(c.H-1, int(math.Ceil(y+size))-1)

		cx := x + size*0.5
		cy := y + size*0.5
		hs := size * 0.5
		dimFactor := 1.0
		if state == "disconnected" {
			dimFactor = 0.85
		}

		for py := y0; py <= y1; py++ {
			fy := float64(py) + 0.5
			sy0f := ((fy - 0.5 - innerY) / innerS) * float64(srcH)
			sy1f := ((fy + 0.5 - innerY) / innerS) * float64(srcH)
			sy0 := maxInt(0, minInt(srcH-1, int(math.Floor(sy0f))))
			sy1 := maxInt(sy0, minInt(srcH-1, int(math.Floor(sy1f))))

			for px := x0; px <= x1; px++ {
				fx := float64(px) + 0.5
				d := sdRoundedBox(fx, fy, cx, cy, hs, hs, r)
				maskCov := clamp01(0.5 - d)
				if maskCov <= 0 {
					continue
				}

				sx0f := ((fx - 0.5 - innerX) / innerS) * float64(srcW)
				sx1f := ((fx + 0.5 - innerX) / innerS) * float64(srcW)
				sx0 := maxInt(0, minInt(srcW-1, int(math.Floor(sx0f))))
				sx1 := maxInt(sx0, minInt(srcW-1, int(math.Floor(sx1f))))

				var sumR, sumG, sumB, sumA, count float64
				for sy := sy0; sy <= sy1; sy++ {
					rowOff := sy * img.Stride
					for sx := sx0; sx <= sx1; sx++ {
						off := rowOff + sx*4
						a := float64(img.Pix[off+3]) / 255.0
						sumR += float64(img.Pix[off+0]) * a
						sumG += float64(img.Pix[off+1]) * a
						sumB += float64(img.Pix[off+2]) * a
						sumA += a
						count += 1.0
					}
				}
				if count <= 0 || sumA <= 0.01 {
					continue
				}
				// Composite source sample over tileFill so edge semi-transparency looks crisp.
				bgWeight := 1.0 - (sumA / count)
				rr := (sumR/count)*dimFactor + float64(tileFill.R)*bgWeight
				gg := (sumG/count)*dimFactor + float64(tileFill.G)*bgWeight
				bb := (sumB/count)*dimFactor + float64(tileFill.B)*bgWeight
				col := RGB(
					uint8(mathClamp(math.Round(rr), 0, 255)),
					uint8(mathClamp(math.Round(gg), 0, 255)),
					uint8(mathClamp(math.Round(bb), 0, 255)),
				)
				c.BlendPixel(px, py, col, maskCov)
			}
		}
	}

	c.StrokeRoundedRect(x+0.5, y+0.5, size-1.0, size-1.0, math.Max(0, r-0.5), 1.0, tileBorder)
}

// DrawIcon renders a crisp vector icon centered inside the square (x, y, size, size).
func DrawIcon(c *Canvas, name string, x, y, size float64, col Color) {
	if size <= 2 || col.A == 0 {
		return
	}
	cx := x + size*0.5
	cy := y + size*0.5
	sw := math.Max(1.3, size*0.095)

	switch name {
	case "power":
		r := size * 0.34
		c.DrawCircleArcAA(cx, cy+size*0.03, r, sw, 38, 322, col)
		c.DrawLineAA(cx, cy-size*0.40, cx, cy-size*0.05, sw, col)

	case "globe":
		r := size * 0.36
		c.StrokeCircle(cx, cy, r, sw, col)
		c.DrawLineAA(cx-r, cy, cx+r, cy, sw*0.85, col)
		c.DrawLineAA(cx, cy-r, cx, cy+r, sw*0.85, col)
		c.DrawCircleArcAA(cx+r*0.26, cy, r*0.88, sw*0.82, 222, 318, col)
		c.DrawCircleArcAA(cx-r*0.26, cy, r*0.88, sw*0.82, 42, 138, col)

	case "diag":
		c.DrawLineAA(cx-size*0.38, cy+size*0.04, cx-size*0.18, cy+size*0.04, sw, col)
		c.DrawLineAA(cx-size*0.18, cy+size*0.04, cx-size*0.06, cy-size*0.26, sw, col)
		c.DrawLineAA(cx-size*0.06, cy-size*0.26, cx+size*0.08, cy+size*0.28, sw, col)
		c.DrawLineAA(cx+size*0.08, cy+size*0.28, cx+size*0.20, cy-size*0.04, sw, col)
		c.DrawLineAA(cx+size*0.20, cy-size*0.04, cx+size*0.38, cy-size*0.04, sw, col)

	case "sliders":
		y1, y2, y3 := cy-size*0.24, cy, cy+size*0.24
		xL, xR := cx-size*0.36, cx+size*0.36
		c.DrawLineAA(xL, y1, xR, y1, sw*0.9, col)
		c.DrawLineAA(xL, y2, xR, y2, sw*0.9, col)
		c.DrawLineAA(xL, y3, xR, y3, sw*0.9, col)
		kr := sw * 1.15
		c.FillCircle(cx-size*0.12, y1, kr, col)
		c.FillCircle(cx+size*0.16, y2, kr, col)
		c.FillCircle(cx-size*0.04, y3, kr, col)

	case "telegram":
		// Paper-plane outline pointing upper-right
		xTip, yTip := cx+size*0.36, cy-size*0.30
		xL, yL := cx-size*0.38, cy-size*0.02
		xB, yB := cx+size*0.14, cy+size*0.34
		xM, yM := cx-size*0.04, cy+size*0.10
		c.DrawLineAA(xL, yL, xTip, yTip, sw, col)
		c.DrawLineAA(xTip, yTip, xB, yB, sw, col)
		c.DrawLineAA(xB, yB, xM, yM, sw, col)
		c.DrawLineAA(xM, yM, xL, yL, sw, col)
		c.DrawLineAA(xM, yM, xTip, yTip, sw*0.85, col)

	case "domains":
		// Three clean list/domain rows
		x0, x1 := cx-size*0.34, cx+size*0.34
		c.FillCircle(x0+sw*0.4, cy-size*0.23, sw*0.75, col)
		c.DrawLineAA(x0+size*0.18, cy-size*0.23, x1, cy-size*0.23, sw, col)
		c.FillCircle(x0+sw*0.4, cy, sw*0.75, col)
		c.DrawLineAA(x0+size*0.18, cy, x1, cy, sw, col)
		c.FillCircle(x0+sw*0.4, cy+size*0.23, sw*0.75, col)
		c.DrawLineAA(x0+size*0.18, cy+size*0.23, x1, cy+size*0.23, sw, col)

	case "heart":
		r := size * 0.17
		c.DrawCircleArcAA(cx-r*0.95, cy-size*0.09, r, sw, 230, 60, col)
		c.DrawCircleArcAA(cx+r*0.95, cy-size*0.09, r, sw, 300, 130, col)
		c.DrawLineAA(cx-r*1.82, cy-size*0.02, cx, cy+size*0.34, sw, col)
		c.DrawLineAA(cx+r*1.82, cy-size*0.02, cx, cy+size*0.34, sw, col)

	case "sun":
		c.FillCircle(cx, cy, size*0.18, col)
		for k := 0; k < 8; k++ {
			a := float64(k) * math.Pi / 4.0
			r0 := size * 0.29
			r1 := size * 0.41
			c.DrawLineAA(cx+math.Cos(a)*r0, cy+math.Sin(a)*r0, cx+math.Cos(a)*r1, cy+math.Sin(a)*r1, sw*0.95, col)
		}

	case "moon":
		c.FillCrescent(cx+size*0.02, cy, size*0.36, size*0.18, -size*0.12, size*0.34, col)

	case "chevron":
		c.DrawLineAA(cx-size*0.10, cy-size*0.22, cx+size*0.14, cy, sw, col)
		c.DrawLineAA(cx+size*0.14, cy, cx-size*0.10, cy+size*0.22, sw, col)

	case "shield":
		c.DrawLineAA(cx, cy-size*0.36, cx+size*0.30, cy-size*0.24, sw, col)
		c.DrawLineAA(cx+size*0.30, cy-size*0.24, cx+size*0.26, cy+size*0.08, sw, col)
		c.DrawLineAA(cx+size*0.26, cy+size*0.08, cx, cy+size*0.38, sw, col)
		c.DrawLineAA(cx, cy+size*0.38, cx-size*0.26, cy+size*0.08, sw, col)
		c.DrawLineAA(cx-size*0.26, cy+size*0.08, cx-size*0.30, cy-size*0.24, sw, col)
		c.DrawLineAA(cx-size*0.30, cy-size*0.24, cx, cy-size*0.36, sw, col)

	case "back":
		c.DrawLineAA(cx+size*0.30, cy, cx-size*0.28, cy, sw, col)
		c.DrawLineAA(cx-size*0.28, cy, cx-size*0.04, cy-size*0.24, sw, col)
		c.DrawLineAA(cx-size*0.28, cy, cx-size*0.04, cy+size*0.24, sw, col)

	case "close":
		r := size * 0.24
		c.DrawLineAA(cx-r, cy-r, cx+r, cy+r, sw, col)
		c.DrawLineAA(cx+r, cy-r, cx-r, cy+r, sw, col)

	case "check":
		c.DrawLineAA(cx-size*0.28, cy+size*0.02, cx-size*0.06, cy+size*0.24, sw*1.05, col)
		c.DrawLineAA(cx-size*0.06, cy+size*0.24, cx+size*0.30, cy-size*0.22, sw*1.05, col)

	case "plus":
		c.DrawLineAA(cx-size*0.28, cy, cx+size*0.28, cy, sw, col)
		c.DrawLineAA(cx, cy-size*0.28, cx, cy+size*0.28, sw, col)

	case "copy":
		c.StrokeRoundedRect(cx-size*0.12, cy-size*0.28, size*0.42, size*0.46, size*0.06, sw*0.85, col)
		c.StrokeRoundedRect(cx-size*0.30, cy-size*0.10, size*0.42, size*0.46, size*0.06, sw*0.85, col)

	case "search":
		rc := size * 0.24
		gx, gy := cx-size*0.07, cy-size*0.07
		c.StrokeCircle(gx, gy, rc, sw, col)
		c.DrawLineAA(gx+rc*0.72, gy+rc*0.72, cx+size*0.32, cy+size*0.32, sw, col)

	case "wrench":
		c.DrawLineAA(cx-size*0.28, cy+size*0.28, cx+size*0.06, cy-size*0.06, sw*1.1, col)
		c.DrawCircleArcAA(cx+size*0.18, cy-size*0.18, size*0.18, sw, 110, 340, col)

	case "trash":
		c.DrawLineAA(cx-size*0.26, cy-size*0.20, cx+size*0.26, cy-size*0.20, sw, col)
		c.DrawLineAA(cx-size*0.10, cy-size*0.28, cx+size*0.10, cy-size*0.28, sw, col)
		c.StrokeRoundedRect(cx-size*0.20, cy-size*0.20, size*0.40, size*0.50, size*0.06, sw*0.9, col)
		c.DrawLineAA(cx-size*0.06, cy-size*0.06, cx-size*0.06, cy+size*0.18, sw*0.8, col)
		c.DrawLineAA(cx+size*0.06, cy-size*0.06, cx+size*0.06, cy+size*0.18, sw*0.8, col)

	case "min":
		c.DrawLineAA(cx-size*0.28, cy, cx+size*0.28, cy, sw, col)

	case "gear":
		c.StrokeCircle(cx, cy, size*0.18, sw, col)
		for k := 0; k < 6; k++ {
			a := float64(k) * math.Pi / 3.0
			r0 := size * 0.25
			r1 := size * 0.37
			c.DrawLineAA(cx+math.Cos(a)*r0, cy+math.Sin(a)*r0, cx+math.Cos(a)*r1, cy+math.Sin(a)*r1, sw*1.15, col)
		}

	case "arrowRight":
		c.DrawLineAA(cx-size*0.30, cy, cx+size*0.28, cy, sw, col)
		c.DrawLineAA(cx+size*0.04, cy-size*0.24, cx+size*0.28, cy, sw, col)
		c.DrawLineAA(cx+size*0.04, cy+size*0.24, cx+size*0.28, cy, sw, col)

	case "download":
		c.DrawLineAA(cx, cy-size*0.32, cx, cy+size*0.14, sw, col)
		c.DrawLineAA(cx-size*0.20, cy-size*0.04, cx, cy+size*0.14, sw, col)
		c.DrawLineAA(cx+size*0.20, cy-size*0.04, cx, cy+size*0.14, sw, col)
		c.DrawLineAA(cx-size*0.28, cy+size*0.30, cx+size*0.28, cy+size*0.30, sw, col)

	case "chevronDown":
		c.DrawLineAA(cx-size*0.24, cy-size*0.10, cx, cy+size*0.14, sw, col)
		c.DrawLineAA(cx+size*0.24, cy-size*0.10, cx, cy+size*0.14, sw, col)

	case "chevronUp":
		c.DrawLineAA(cx-size*0.24, cy+size*0.14, cx, cy-size*0.10, sw, col)
		c.DrawLineAA(cx+size*0.24, cy+size*0.14, cx, cy-size*0.10, sw, col)

	case "exit":
		c.DrawLineAA(cx-size*0.06, cy-size*0.32, cx-size*0.28, cy-size*0.32, sw, col)
		c.DrawLineAA(cx-size*0.28, cy-size*0.32, cx-size*0.28, cy+size*0.32, sw, col)
		c.DrawLineAA(cx-size*0.28, cy+size*0.32, cx-size*0.06, cy+size*0.32, sw, col)
		c.DrawLineAA(cx-size*0.04, cy, cx+size*0.34, cy, sw, col)
		c.DrawLineAA(cx+size*0.16, cy-size*0.18, cx+size*0.34, cy, sw, col)
		c.DrawLineAA(cx+size*0.16, cy+size*0.18, cx+size*0.34, cy, sw, col)

	case "external":
		c.DrawLineAA(cx-size*0.24, cy+size*0.24, cx+size*0.24, cy-size*0.24, sw, col)
		c.DrawLineAA(cx-size*0.04, cy-size*0.24, cx+size*0.24, cy-size*0.24, sw, col)
		c.DrawLineAA(cx+size*0.24, cy-size*0.24, cx+size*0.24, cy+size*0.04, sw, col)

	case "refresh":
		r := size * 0.34
		// Open circular arrow clockwise from ~4:30 (130 deg) around to ~1:45 (50 deg)
		c.DrawCircleArcAA(cx, cy, r, sw, 130, 50, col)
		// Clockwise arrowhead at 50 deg (upper-right tip)
		rad := 50.0 * math.Pi / 180.0
		ax := cx + math.Sin(rad)*r
		ay := cy - math.Cos(rad)*r
		c.DrawLineAA(ax, ay, ax-size*0.22, ay-size*0.01, sw, col)
		c.DrawLineAA(ax, ay, ax-size*0.01, ay-size*0.22, sw, col)
	}
}

// DrawPrismEmblem draws a static stepped PRISM arch emblem matching the v3.1.0 aesthetic.
func DrawPrismEmblem(c *Canvas, cx, cy, size float64, connected bool) {
	if size <= 8 {
		return
	}
	cell := size / 14.0
	x0 := cx - size*0.5
	y0 := cy - size*0.5

	// Crisp stepped A-prism silhouette inspired by the ASCII PRISM banner
	for gy := 1; gy <= 12; gy++ {
		halfW := 1.0 + float64(gy)*0.44
		for gx := 0; gx < 14; gx++ {
			dx := math.Abs((float64(gx) + 0.5) - 7.0)
			if dx > halfW {
				continue
			}
			// Hollow inner arch below row 5
			if gy >= 6 && dx < halfW-2.3 {
				continue
			}
			col := RGB(82, 82, 91)
			if connected {
				tY := float64(gy-1) / 11.0
				tX := float64(gx) / 13.0
				if tX < 0.5 {
					col = Mix(RGB(59, 130, 246), RGB(6, 182, 212), tY)
				} else {
					col = Mix(RGB(56, 189, 248), RGB(52, 211, 153), tY)
				}
			}
			px := x0 + float64(gx)*cell
			py := y0 + float64(gy)*cell
			c.FillRoundedRect(px, py, math.Max(1.2, cell*0.80), math.Max(1.2, cell*0.76), math.Max(0.4, cell*0.18), col)
		}
	}
}

// DrawSignalBars draws 4 ascending signal quality bars inside (x, y, w, h).
func DrawSignalBars(c *Canvas, x, y, w, h float64, active bool, col, muted Color) {
	const bars = 4
	gap := math.Max(1.5, w*0.14)
	bw := (w - gap*float64(bars-1)) / float64(bars)
	if bw < 1.5 {
		bw = 1.5
	}
	for i := 0; i < bars; i++ {
		frac := float64(i+1) / float64(bars)
		bh := h * (0.30 + 0.70*frac)
		bx := x + float64(i)*(bw+gap)
		by := y + h - bh
		barCol := muted
		if active {
			barCol = col
		}
		c.FillRoundedRect(bx, by, bw, bh, math.Max(0.8, bw*0.35), barCol)
	}
}

// DrawSparkline renders a smooth anti-aliased live speed graph inside (x, y, w, h).
func DrawSparkline(c *Canvas, x, y, w, h float64, samples []float64, col Color) {
	if len(samples) < 2 || w <= 4 || h <= 4 {
		c.DrawLineAA(x, y+h*0.78, x+w, y+h*0.78, math.Max(1.2, h*0.08), col)
		return
	}
	maxVal := 1.0
	for _, v := range samples {
		if v > maxVal {
			maxVal = v
		}
	}
	step := w / float64(len(samples)-1)
	sw := math.Max(1.4, h*0.10)
	prevX := x
	prevY := y + h - (samples[0]/maxVal)*h*0.85 - h*0.05
	for i := 1; i < len(samples); i++ {
		nx := x + float64(i)*step
		ny := y + h - (samples[i]/maxVal)*h*0.85 - h*0.05
		c.DrawLineAA(prevX, prevY, nx, ny, sw, col)
		prevX, prevY = nx, ny
	}
}
