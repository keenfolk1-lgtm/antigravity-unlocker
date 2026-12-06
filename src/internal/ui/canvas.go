package ui

import "math"

// Canvas renders anti-aliased UI primitives into a top-down 32-bit BGRA pixel buffer.
type Canvas struct {
	W, H   int
	Stride int
	Pix    []byte
}

// NewCanvas allocates a headless Canvas for tests and offscreen rendering.
func NewCanvas(w, h int) *Canvas {
	return &Canvas{
		W:      w,
		H:      h,
		Stride: w * 4,
		Pix:    make([]byte, w*h*4),
	}
}

// Clear fills the entire buffer with an opaque Color.
func (c *Canvas) Clear(col Color) {
	if c.W <= 0 || c.H <= 0 {
		return
	}
	rowBytes := c.W * 4
	row0 := c.Pix[:rowBytes]
	for i := 0; i < rowBytes; i += 4 {
		row0[i+0] = col.B
		row0[i+1] = col.G
		row0[i+2] = col.R
		row0[i+3] = 255
	}
	for y := 1; y < c.H; y++ {
		off := y * c.Stride
		copy(c.Pix[off:off+rowBytes], row0)
	}
}

// FillRect fills an axis-aligned rectangle with a solid or alpha-blended Color.
func (c *Canvas) FillRect(x, y, w, h float64, col Color) {
	if w <= 0 || h <= 0 || col.A == 0 {
		return
	}
	x0 := maxInt(0, int(math.Floor(x)))
	y0 := maxInt(0, int(math.Floor(y)))
	x1 := minInt(c.W-1, int(math.Ceil(x+w))-1)
	y1 := minInt(c.H-1, int(math.Ceil(y+h))-1)
	if x0 > x1 || y0 > y1 {
		return
	}
	if col.A == 255 {
		spanBytes := (x1 - x0 + 1) * 4
		row0Off := y0*c.Stride + x0*4
		row0 := c.Pix[row0Off : row0Off+spanBytes]
		for i := 0; i < spanBytes; i += 4 {
			row0[i+0] = col.B
			row0[i+1] = col.G
			row0[i+2] = col.R
			row0[i+3] = 255
		}
		for py := y0 + 1; py <= y1; py++ {
			off := py*c.Stride + x0*4
			copy(c.Pix[off:off+spanBytes], row0)
		}
		return
	}
	for py := y0; py <= y1; py++ {
		for px := x0; px <= x1; px++ {
			c.BlendPixel(px, py, col, 1.0)
		}
	}
}

// BlendPixel alpha-blends col scaled by coverage [0, 1] at (x, y).
func (c *Canvas) BlendPixel(x, y int, col Color, cov float64) {
	if x < 0 || x >= c.W || y < 0 || y >= c.H || cov <= 0 || col.A == 0 {
		return
	}
	if cov > 1 {
		cov = 1
	}
	a := (float64(col.A) / 255.0) * cov
	i := y*c.Stride + x*4
	if a >= 0.999 {
		c.Pix[i+0] = col.B
		c.Pix[i+1] = col.G
		c.Pix[i+2] = col.R
		c.Pix[i+3] = 255
		return
	}
	inv := 1.0 - a
	c.Pix[i+0] = uint8(float64(c.Pix[i+0])*inv + float64(col.B)*a + 0.5)
	c.Pix[i+1] = uint8(float64(c.Pix[i+1])*inv + float64(col.G)*a + 0.5)
	c.Pix[i+2] = uint8(float64(c.Pix[i+2])*inv + float64(col.R)*a + 0.5)
	c.Pix[i+3] = 255
}

func sdRoundedBox(px, py, cx, cy, hx, hy, r float64) float64 {
	dx := math.Abs(px-cx) - (hx - r)
	dy := math.Abs(py-cy) - (hy - r)
	ox := math.Max(dx, 0)
	oy := math.Max(dy, 0)
	return math.Hypot(ox, oy) + math.Min(math.Max(dx, dy), 0) - r
}

func clamp01(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}

// FillRoundedRect draws an anti-aliased filled rounded rectangle.
func (c *Canvas) FillRoundedRect(x, y, w, h, r float64, col Color) {
	if w <= 0 || h <= 0 || col.A == 0 {
		return
	}
	if r*2 > w {
		r = w * 0.5
	}
	if r*2 > h {
		r = h * 0.5
	}
	cx, cy := x+w*0.5, y+h*0.5
	hx, hy := w*0.5, h*0.5

	x0 := maxInt(0, int(math.Floor(x-1)))
	y0 := maxInt(0, int(math.Floor(y-1)))
	x1 := minInt(c.W-1, int(math.Ceil(x+w+1)))
	y1 := minInt(c.H-1, int(math.Ceil(y+h+1)))
	if x0 > x1 || y0 > y1 {
		return
	}

	if col.A == 255 {
		insetY := math.Max(r, 0.5)
		solidY0 := maxInt(y0, int(math.Ceil(cy-hy+insetY-0.5)))
		solidY1 := minInt(y1, int(math.Floor(cy+hy-insetY-0.5)))
		solidX0 := maxInt(x0, int(math.Ceil(cx-hx)))
		solidX1 := minInt(x1, int(math.Floor(cx+hx-1.0)))
		if solidY0 <= solidY1 && solidX0 <= solidX1 {
			for py := y0; py <= y1; py++ {
				fy := float64(py) + 0.5
				if py >= solidY0 && py <= solidY1 {
					for px := x0; px < solidX0; px++ {
						d := sdRoundedBox(float64(px)+0.5, fy, cx, cy, hx, hy, r)
						if cov := clamp01(0.5 - d); cov > 0 {
							c.BlendPixel(px, py, col, cov)
						}
					}
					row := py * c.Stride
					for px := solidX0; px <= solidX1; px++ {
						i := row + px*4
						c.Pix[i+0] = col.B
						c.Pix[i+1] = col.G
						c.Pix[i+2] = col.R
						c.Pix[i+3] = 255
					}
					for px := solidX1 + 1; px <= x1; px++ {
						d := sdRoundedBox(float64(px)+0.5, fy, cx, cy, hx, hy, r)
						if cov := clamp01(0.5 - d); cov > 0 {
							c.BlendPixel(px, py, col, cov)
						}
					}
					continue
				}
				for px := x0; px <= x1; px++ {
					d := sdRoundedBox(float64(px)+0.5, fy, cx, cy, hx, hy, r)
					if cov := clamp01(0.5 - d); cov > 0 {
						c.BlendPixel(px, py, col, cov)
					}
				}
			}
			return
		}
	}

	for py := y0; py <= y1; py++ {
		fy := float64(py) + 0.5
		for px := x0; px <= x1; px++ {
			d := sdRoundedBox(float64(px)+0.5, fy, cx, cy, hx, hy, r)
			cov := clamp01(0.5 - d)
			if cov > 0 {
				c.BlendPixel(px, py, col, cov)
			}
		}
	}
}

// StrokeRoundedRect draws an anti-aliased rounded rectangle border.
func (c *Canvas) StrokeRoundedRect(x, y, w, h, r, strokeW float64, col Color) {
	if w <= 0 || h <= 0 || strokeW <= 0 || col.A == 0 {
		return
	}
	if r*2 > w {
		r = w * 0.5
	}
	if r*2 > h {
		r = h * 0.5
	}
	cx, cy := x+w*0.5, y+h*0.5
	hx, hy := w*0.5, h*0.5
	halfS := strokeW * 0.5

	x0 := maxInt(0, int(math.Floor(x-strokeW-1)))
	y0 := maxInt(0, int(math.Floor(y-strokeW-1)))
	x1 := minInt(c.W-1, int(math.Ceil(x+w+strokeW+1)))
	y1 := minInt(c.H-1, int(math.Ceil(y+h+strokeW+1)))
	if x0 > x1 || y0 > y1 {
		return
	}

	// Fast-skip hollow center rectangle inset from rounded corners + stroke width where coverage == 0.
	insetX := 0.5 + halfS
	insetY := math.Max(r, 0.5+halfS)
	ix0 := maxInt(x0, int(math.Ceil(cx-hx+insetX-0.5)))
	ix1 := minInt(x1, int(math.Floor(cx+hx-insetX-0.5)))
	iy0 := maxInt(y0, int(math.Ceil(cy-hy+insetY-0.5)))
	iy1 := minInt(y1, int(math.Floor(cy+hy-insetY-0.5)))
	skipHollow := ix0 <= ix1 && iy0 <= iy1

	for py := y0; py <= y1; py++ {
		fy := float64(py) + 0.5
		if skipHollow && py >= iy0 && py <= iy1 {
			for px := x0; px < ix0; px++ {
				d := sdRoundedBox(float64(px)+0.5, fy, cx, cy, hx, hy, r)
				if cov := clamp01(0.5 + halfS - math.Abs(d)); cov > 0 {
					c.BlendPixel(px, py, col, cov)
				}
			}
			for px := ix1 + 1; px <= x1; px++ {
				d := sdRoundedBox(float64(px)+0.5, fy, cx, cy, hx, hy, r)
				if cov := clamp01(0.5 + halfS - math.Abs(d)); cov > 0 {
					c.BlendPixel(px, py, col, cov)
				}
			}
			continue
		}
		for px := x0; px <= x1; px++ {
			d := sdRoundedBox(float64(px)+0.5, fy, cx, cy, hx, hy, r)
			cov := clamp01(0.5 + halfS - math.Abs(d))
			if cov > 0 {
				c.BlendPixel(px, py, col, cov)
			}
		}
	}
}

// DrawCard draws a filled rounded card with a 1px crisp border in a single pass.
func (c *Canvas) DrawCard(x, y, w, h, r, borderW float64, fill, border Color) {
	c.FillRoundedRect(x, y, w, h, r, fill)
	if borderW > 0 && border.A > 0 {
		c.StrokeRoundedRect(x+borderW*0.5, y+borderW*0.5, w-borderW, h-borderW, math.Max(0, r-borderW*0.5), borderW, border)
	}
}

// FillCircle draws an anti-aliased filled circle.
func (c *Canvas) FillCircle(cx, cy, r float64, col Color) {
	if r <= 0 || col.A == 0 {
		return
	}
	x0 := maxInt(0, int(math.Floor(cx-r-1)))
	y0 := maxInt(0, int(math.Floor(cy-r-1)))
	x1 := minInt(c.W-1, int(math.Ceil(cx+r+1)))
	y1 := minInt(c.H-1, int(math.Ceil(cy+r+1)))

	for py := y0; py <= y1; py++ {
		dy := float64(py) + 0.5 - cy
		for px := x0; px <= x1; px++ {
			dx := float64(px) + 0.5 - cx
			d := math.Hypot(dx, dy) - r
			cov := clamp01(0.5 - d)
			if cov > 0 {
				c.BlendPixel(px, py, col, cov)
			}
		}
	}
}

// StrokeCircle draws an anti-aliased circle ring.
func (c *Canvas) StrokeCircle(cx, cy, r, strokeW float64, col Color) {
	if r <= 0 || strokeW <= 0 || col.A == 0 {
		return
	}
	halfS := strokeW * 0.5
	x0 := maxInt(0, int(math.Floor(cx-r-strokeW-1)))
	y0 := maxInt(0, int(math.Floor(cy-r-strokeW-1)))
	x1 := minInt(c.W-1, int(math.Ceil(cx+r+strokeW+1)))
	y1 := minInt(c.H-1, int(math.Ceil(cy+r+strokeW+1)))

	for py := y0; py <= y1; py++ {
		dy := float64(py) + 0.5 - cy
		for px := x0; px <= x1; px++ {
			dx := float64(px) + 0.5 - cx
			d := math.Abs(math.Hypot(dx, dy) - r)
			cov := clamp01(0.5 + halfS - d)
			if cov > 0 {
				c.BlendPixel(px, py, col, cov)
			}
		}
	}
}

// DrawLineAA draws an anti-aliased capsule segment between (x1, y1) and (x2, y2).
func (c *Canvas) DrawLineAA(x1, y1, x2, y2, strokeW float64, col Color) {
	if strokeW <= 0 || col.A == 0 {
		return
	}
	halfS := strokeW * 0.5
	vx, vy := x2-x1, y2-y1
	lenSq := vx*vx + vy*vy

	xMin := maxInt(0, int(math.Floor(math.Min(x1, x2)-strokeW-1)))
	yMin := maxInt(0, int(math.Floor(math.Min(y1, y2)-strokeW-1)))
	xMax := minInt(c.W-1, int(math.Ceil(math.Max(x1, x2)+strokeW+1)))
	yMax := minInt(c.H-1, int(math.Ceil(math.Max(y1, y2)+strokeW+1)))

	for py := yMin; py <= yMax; py++ {
		fy := float64(py) + 0.5
		for px := xMin; px <= xMax; px++ {
			fx := float64(px) + 0.5
			wx, wy := fx-x1, fy-y1
			t := 0.0
			if lenSq > 1e-6 {
				t = clamp01((wx*vx + wy*vy) / lenSq)
			}
			dx := wx - t*vx
			dy := wy - t*vy
			d := math.Hypot(dx, dy) - halfS
			cov := clamp01(0.5 - d)
			if cov > 0 {
				c.BlendPixel(px, py, col, cov)
			}
		}
	}
}

// FillCrescent draws a closed, anti-aliased SDF crescent moon icon.
func (c *Canvas) FillCrescent(cx, cy, rOuter, cutDX, cutDY, rCut float64, col Color) {
	if rOuter <= 0 || col.A == 0 {
		return
	}
	x0 := maxInt(0, int(math.Floor(cx-rOuter-1)))
	y0 := maxInt(0, int(math.Floor(cy-rOuter-1)))
	x1 := minInt(c.W-1, int(math.Ceil(cx+rOuter+1)))
	y1 := minInt(c.H-1, int(math.Ceil(cy+rOuter+1)))

	for py := y0; py <= y1; py++ {
		dy := float64(py) + 0.5 - cy
		for px := x0; px <= x1; px++ {
			dx := float64(px) + 0.5 - cx
			dOuter := math.Hypot(dx, dy) - rOuter
			dCut := math.Hypot(dx-cutDX, dy-cutDY) - rCut
			if cov := clamp01(0.5 - math.Max(dOuter, -dCut)); cov > 0 {
				c.BlendPixel(px, py, col, cov)
			}
		}
	}
}

// DrawCircleArcAA draws a rounded-cap circular arc between startDeg and endDeg (clockwise, 0 deg = top).
func (c *Canvas) DrawCircleArcAA(cx, cy, r, strokeW, startDeg, endDeg float64, col Color) {
	if r <= 0 || strokeW <= 0 || col.A == 0 {
		return
	}
	halfS := strokeW * 0.5
	x0 := maxInt(0, int(math.Floor(cx-r-strokeW-1)))
	y0 := maxInt(0, int(math.Floor(cy-r-strokeW-1)))
	x1 := minInt(c.W-1, int(math.Ceil(cx+r+strokeW+1)))
	y1 := minInt(c.H-1, int(math.Ceil(cy+r+strokeW+1)))

	rad0 := startDeg * math.Pi / 180.0
	rad1 := endDeg * math.Pi / 180.0
	sx, sy := cx+r*math.Sin(rad0), cy-r*math.Cos(rad0)
	ex, ey := cx+r*math.Sin(rad1), cy-r*math.Cos(rad1)

	for py := y0; py <= y1; py++ {
		fy := float64(py) + 0.5
		dy := fy - cy
		for px := x0; px <= x1; px++ {
			fx := float64(px) + 0.5
			dx := fx - cx
			// 0 deg = 12 o'clock (dx=0, dy=-r), increasing clockwise.
			ang := math.Atan2(dx, -dy) * 180.0 / math.Pi
			if ang < 0 {
				ang += 360.0
			}
			var dist float64
			if angleInRange(ang, startDeg, endDeg) {
				dist = math.Abs(math.Hypot(dx, dy) - r)
			} else {
				dist = math.Min(math.Hypot(fx-sx, fy-sy), math.Hypot(fx-ex, fy-ey))
			}
			if cov := clamp01(0.5 + halfS - dist); cov > 0 {
				c.BlendPixel(px, py, col, cov)
			}
		}
	}
}

func angleInRange(ang, startDeg, endDeg float64) bool {
	if startDeg <= endDeg {
		return ang >= startDeg && ang <= endDeg
	}
	return ang >= startDeg || ang <= endDeg
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
