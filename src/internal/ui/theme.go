package ui

// Color represents an RGBA color and provides GDI COLORREF encoding.
type Color struct {
	R, G, B, A uint8
}

// RGB returns an opaque Color from 8-bit red, green, and blue channels.
func RGB(r, g, b uint8) Color {
	return Color{R: r, G: g, B: b, A: 255}
}

// RGBA returns a Color with explicit alpha transparency.
func RGBA(r, g, b, a uint8) Color {
	return Color{R: r, G: g, B: b, A: a}
}

// COLORREF returns the Win32 GDI 0x00BBGGRR packed color value.
func (c Color) COLORREF() uint32 {
	return uint32(c.R) | uint32(c.G)<<8 | uint32(c.B)<<16
}

// Mix linearly interpolates between two colors at t in [0, 1].
func Mix(a, b Color, t float64) Color {
	if t <= 0 {
		return a
	}
	if t >= 1 {
		return b
	}
	lerp := func(x, y uint8) uint8 {
		v := float64(x) + (float64(y)-float64(x))*t
		if v < 0 {
			return 0
		}
		if v > 255 {
			return 255
		}
		return uint8(v + 0.5)
	}
	return Color{
		R: lerp(a.R, b.R),
		G: lerp(a.G, b.G),
		B: lerp(a.B, b.B),
		A: lerp(a.A, b.A),
	}
}

// Theme holds all semantic surface, ink, and status tokens for Quiet Monochrome.
type Theme struct {
	Dark          bool
	Bg            Color
	Surface       Color
	SurfaceHover  Color
	StatusCardBg  Color
	ChamberBg     Color
	Well          Color
	Border        Color
	BorderStrong  Color
	Ink           Color
	Muted         Color
	Faint         Color
	Accent        Color
	AccentInk     Color
	AccentSoft    Color
	AccentBorder  Color
	Ok            Color
	OkSoft        Color
	OkBorder      Color
	Warn          Color
	WarnSoft      Color
	WarnBorder    Color
	Err           Color
	ErrSoft       Color
	ErrBorder     Color
	CtaIdleBg     Color
	CtaIdleInk    Color
	SwitchKnobOff Color
}

// DarkTheme returns the Quiet Monochrome Carbon dark palette.
func DarkTheme() Theme {
	return Theme{
		Dark:          true,
		Bg:            RGB(10, 10, 10),    // #0A0A0A
		Surface:       RGB(19, 19, 19),    // #131313
		SurfaceHover:  RGB(28, 28, 28),    // #1C1C1C
		StatusCardBg:  RGB(17, 17, 17),    // #111111
		ChamberBg:     RGB(7, 7, 7),       // #070707
		Well:          RGB(28, 28, 28),    // #1C1C1C
		Border:        RGB(38, 38, 38),    // #262626
		BorderStrong:  RGB(58, 58, 58),    // #3A3A3A
		Ink:           RGB(250, 250, 250), // #FAFAFA
		Muted:         RGB(163, 163, 163), // #A3A3A3
		Faint:         RGB(138, 138, 138), // #8A8A8A
		Accent:        RGB(59, 130, 246),  // #3B82F6
		AccentInk:     RGB(255, 255, 255), // #FFFFFF
		AccentSoft:    RGB(20, 34, 62),    // #14223E
		AccentBorder:  RGB(37, 68, 126),   // #25447E
		Ok:            RGB(52, 211, 153),  // #34D399
		OkSoft:        RGB(11, 41, 32),    // #0B2920
		OkBorder:      RGB(21, 94, 71),    // #155E47
		Warn:          RGB(251, 191, 36),  // #FBBF24
		WarnSoft:      RGB(43, 31, 9),     // #2B1F09
		WarnBorder:    RGB(107, 76, 18),   // #6B4C12
		Err:           RGB(248, 113, 113), // #F87171
		ErrSoft:       RGB(48, 16, 20),    // #301014
		ErrBorder:     RGB(127, 29, 29),   // #7F1D1D
		CtaIdleBg:     RGB(250, 250, 250), // #FAFAFA
		CtaIdleInk:    RGB(10, 10, 10),    // #0A0A0A
		SwitchKnobOff: RGB(163, 163, 163), // #A3A3A3
	}
}

// LightTheme returns the Warm Paper Porcelain light palette.
func LightTheme() Theme {
	return Theme{
		Dark:          false,
		Bg:            RGB(247, 247, 245), // #F7F7F5
		Surface:       RGB(255, 255, 255), // #FFFFFF
		SurfaceHover:  RGB(240, 240, 236), // #F0F0EC
		StatusCardBg:  RGB(243, 243, 239), // #F3F3EF
		ChamberBg:     RGB(240, 240, 236), // #F0F0EC
		Well:          RGB(239, 239, 236), // #EFEFEC
		Border:        RGB(227, 227, 221), // #E3E3DD
		BorderStrong:  RGB(201, 201, 193), // #C9C9C1
		Ink:           RGB(20, 20, 19),    // #141413
		Muted:         RGB(87, 87, 83),    // #575753
		Faint:         RGB(108, 108, 102), // #6C6C66
		Accent:        RGB(29, 78, 216),   // #1D4ED8
		AccentInk:     RGB(255, 255, 255), // #FFFFFF
		AccentSoft:    RGB(238, 242, 255), // #EEF2FF
		AccentBorder:  RGB(199, 215, 254), // #C7D7FE
		Ok:            RGB(4, 120, 87),    // #047857
		OkSoft:        RGB(236, 253, 245), // #ECFDF5
		OkBorder:      RGB(167, 243, 208), // #A7F3D0
		Warn:          RGB(180, 83, 9),    // #B45309
		WarnSoft:      RGB(255, 251, 235), // #FFFBEB
		WarnBorder:    RGB(253, 230, 138), // #FDE68A
		Err:           RGB(220, 38, 38),   // #DC2626
		ErrSoft:       RGB(254, 242, 242), // #FEF2F2
		ErrBorder:     RGB(254, 202, 202), // #FECACA
		CtaIdleBg:     RGB(20, 20, 19),    // #141413
		CtaIdleInk:    RGB(255, 255, 255), // #FFFFFF
		SwitchKnobOff: RGB(87, 87, 83),    // #575753
	}
}
