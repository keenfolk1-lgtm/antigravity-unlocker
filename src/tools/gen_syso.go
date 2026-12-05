//go:build ignore

// Pure-Go PixelTunnel v4 brand icon & COFF .syso generator (RT_ICON + RT_GROUP_ICON ID 3 + RT_MANIFEST ID 1).
package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"math"
	"os"
	"path/filepath"
)

const manifestXML = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity version="4.0.0.0" processorArchitecture="amd64" name="PixelStore.PixelTunnel.v4" type="win32"/>
  <description>PixelTunnel v4 — AI and IDE Unlocker</description>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="asInvoker" uiAccess="false"/>
      </requestedPrivileges>
    </security>
  </trustInfo>
  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1">
    <application>
      <supportedOS Id="{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}"/>
      <supportedOS Id="{1f676c76-80e1-4239-95bb-83d0f6d0da78}"/>
    </application>
  </compatibility>
  <application xmlns="urn:schemas-microsoft-com:asm.v3">
    <windowsSettings>
      <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2, PerMonitor</dpiAwareness>
      <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true/pm</dpiAware>
    </windowsSettings>
  </application>
</assembly>
`

func sdRoundedBox(x, y, bx, by, r float64) float64 {
	qx := math.Abs(x) - (bx - r)
	qy := math.Abs(y) - (by - r)
	ox := math.Max(qx, 0)
	oy := math.Max(qy, 0)
	return math.Hypot(ox, oy) + math.Min(math.Max(qx, qy), 0) - r
}

// tunnelGridCell returns palette code for the 16x16 Swiss stepped pixel-tunnel emblem:
// 0 = background, 1 = outer crisp white (#FAFAFA), 2 = recessed inner graphite arch (#52525B), 3 = cobalt core (#3B82F6).
func tunnelGridCell(gx, gy int) int {
	if gx < 0 || gx >= 16 || gy < 0 || gy >= 16 {
		return 0
	}
	if gy >= 8 && gy <= 9 && gx >= 7 && gx <= 8 {
		return 3
	}
	switch gy {
	case 2:
		if gx >= 4 && gx <= 11 {
			return 1
		}
	case 3:
		if gx >= 3 && gx <= 12 {
			return 1
		}
	case 4:
		if (gx >= 2 && gx <= 4) || (gx >= 11 && gx <= 13) {
			return 1
		}
	case 5:
		if (gx >= 2 && gx <= 3) || (gx >= 12 && gx <= 13) {
			return 1
		}
		if gx >= 6 && gx <= 9 {
			return 2
		}
	case 6:
		if (gx >= 2 && gx <= 3) || (gx >= 12 && gx <= 13) {
			return 1
		}
		if (gx >= 5 && gx <= 6) || (gx >= 9 && gx <= 10) {
			return 2
		}
	case 7:
		if (gx >= 2 && gx <= 3) || (gx >= 12 && gx <= 13) {
			return 1
		}
		if gx == 5 || gx == 10 {
			return 2
		}
	case 8, 9, 10, 11:
		if (gx >= 2 && gx <= 3) || (gx >= 12 && gx <= 13) {
			return 1
		}
		if gx == 5 || gx == 10 {
			return 2
		}
	case 12, 13:
		if (gx >= 2 && gx <= 3) || (gx >= 12 && gx <= 13) {
			return 1
		}
	}
	return 0
}

func sampleLogoPixel(u, v float64, gridMargin float64) (r, g, b, a float64) {
	// Normalized space [-1, 1] x [-1, 1]
	x := u*2.0 - 1.0
	y := v*2.0 - 1.0

	// Matte obsidian squircle badge (#0B0C10) with crisp #27272A 1px-equivalent rim
	dBox := sdRoundedBox(x, y, 0.94, 0.94, 0.24)
	badgeCov := math.Max(0, math.Min(1, (0.014-dBox)/0.028))
	if badgeCov <= 0 {
		return 0, 0, 0, 0
	}

	cr, cg, cb := 11.0, 12.0, 16.0
	if dBox > -0.055 && dBox <= 0.008 {
		cr, cg, cb = 39.0, 39.0, 42.0 // #27272A crisp Swiss border
	}

	span := 1.0 - 2.0*gridMargin
	gu := (u - gridMargin) / span
	gv := (v - gridMargin) / span
	if gu >= 0 && gu < 1 && gv >= 0 && gv < 1 {
		gx := int(math.Floor(gu * 16.0))
		gy := int(math.Floor(gv * 16.0))
		switch tunnelGridCell(gx, gy) {
		case 1:
			cr, cg, cb = 250.0, 250.0, 250.0 // #FAFAFA
		case 2:
			cr, cg, cb = 82.0, 82.0, 91.0 // #52525B
		case 3:
			cr, cg, cb = 59.0, 130.0, 246.0 // #3B82F6
		}
	}

	return cr, cg, cb, 255.0 * badgeCov
}

func renderPNG(size int) ([]byte, error) {
	img := image.NewNRGBA(image.Rect(0, 0, size, size))
	// Align 16px and 32px icons directly onto the 16x16 pixel grid for razor-sharp taskbar/titlebar rendering.
	margin := 0.08
	ss := 4
	if size == 16 || size == 32 {
		margin = 0.0
		ss = 2
	}
	for py := 0; py < size; py++ {
		for px := 0; px < size; px++ {
			var rSum, gSum, bSum, aSum float64
			for sy := 0; sy < ss; sy++ {
				v := (float64(py) + (float64(sy)+0.5)/float64(ss)) / float64(size)
				for sx := 0; sx < ss; sx++ {
					u := (float64(px) + (float64(sx)+0.5)/float64(ss)) / float64(size)
					r, g, b, a := sampleLogoPixel(u, v, margin)
					rSum += r * (a / 255.0)
					gSum += g * (a / 255.0)
					bSum += b * (a / 255.0)
					aSum += a
				}
			}
			n := float64(ss * ss)
			avgA := aSum / n
			var fr, fg, fb uint8
			if avgA > 0.5 {
				af := avgA / 255.0
				fr = clampU8(rSum / n / af)
				fg = clampU8(gSum / n / af)
				fb = clampU8(bSum / n / af)
			}
			img.SetNRGBA(px, py, color.NRGBA{R: fr, G: fg, B: fb, A: clampU8(avgA)})
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func clampU8(v float64) uint8 {
	if v <= 0 {
		return 0
	}
	if v >= 255 {
		return 255
	}
	return uint8(math.Round(v))
}

func writeICO(path string, sizes []int, pngs [][]byte) error {
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.LittleEndian, uint16(0))
	_ = binary.Write(&buf, binary.LittleEndian, uint16(1))
	_ = binary.Write(&buf, binary.LittleEndian, uint16(len(sizes)))

	offset := 6 + len(sizes)*16
	for i, sz := range sizes {
		wh := uint8(sz)
		if sz >= 256 {
			wh = 0
		}
		buf.WriteByte(wh)
		buf.WriteByte(wh)
		buf.WriteByte(0)
		buf.WriteByte(0)
		_ = binary.Write(&buf, binary.LittleEndian, uint16(1))
		_ = binary.Write(&buf, binary.LittleEndian, uint16(32))
		_ = binary.Write(&buf, binary.LittleEndian, uint32(len(pngs[i])))
		_ = binary.Write(&buf, binary.LittleEndian, uint32(offset))
		offset += len(pngs[i])
	}
	for _, p := range pngs {
		buf.Write(p)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, buf.Bytes(), 0o644)
}

type resLeaf struct {
	typeID uint32
	nameID uint32
	langID uint32
	data   []byte
}

func writeResourceDirHeader(buf *bytes.Buffer, idCount uint16) {
	_ = binary.Write(buf, binary.LittleEndian, uint32(0)) // Characteristics
	_ = binary.Write(buf, binary.LittleEndian, uint32(0)) // TimeDateStamp
	_ = binary.Write(buf, binary.LittleEndian, uint16(0)) // MajorVersion
	_ = binary.Write(buf, binary.LittleEndian, uint16(0)) // MinorVersion
	_ = binary.Write(buf, binary.LittleEndian, uint16(0)) // NumberOfNamedEntries
	_ = binary.Write(buf, binary.LittleEndian, idCount)   // NumberOfIdEntries
}

func writeResEntry(buf *bytes.Buffer, id uint32, off uint32, isSubdir bool) {
	_ = binary.Write(buf, binary.LittleEndian, id)
	if isSubdir {
		off |= 0x80000000
	}
	_ = binary.Write(buf, binary.LittleEndian, off)
}

// buildCOFFSyso encodes a valid windows/amd64 PE/COFF .rsrc section object with relocations.
func buildCOFFSyso(sizes []int, pngs [][]byte) ([]byte, error) {
	var grpBuf bytes.Buffer
	_ = binary.Write(&grpBuf, binary.LittleEndian, uint16(0))
	_ = binary.Write(&grpBuf, binary.LittleEndian, uint16(1))
	_ = binary.Write(&grpBuf, binary.LittleEndian, uint16(len(sizes)))
	for i, sz := range sizes {
		wh := uint8(sz)
		if sz >= 256 {
			wh = 0
		}
		grpBuf.WriteByte(wh)
		grpBuf.WriteByte(wh)
		grpBuf.WriteByte(0)
		grpBuf.WriteByte(0)
		_ = binary.Write(&grpBuf, binary.LittleEndian, uint16(1))
		_ = binary.Write(&grpBuf, binary.LittleEndian, uint16(32))
		_ = binary.Write(&grpBuf, binary.LittleEndian, uint32(len(pngs[i])))
		_ = binary.Write(&grpBuf, binary.LittleEndian, uint16(i+1))
	}

	// Sorted strictly ascending by typeID (3, 14, 24) and nameID:
	leaves := make([]resLeaf, 0, len(pngs)+2)
	for i, p := range pngs {
		leaves = append(leaves, resLeaf{typeID: 3, nameID: uint32(i + 1), langID: 1033, data: p})
	}
	// Group ID 3 matches Wails v2 winc.AppIconID = 3 and Windows Explorer default icon.
	leaves = append(leaves, resLeaf{typeID: 14, nameID: 3, langID: 1033, data: grpBuf.Bytes()})
	leaves = append(leaves, resLeaf{typeID: 24, nameID: 1, langID: 1033, data: []byte(manifestXML)})

	// Group leaves by typeID (3 types: 3, 14, 24)
	type typeGroup struct {
		typeID uint32
		items  []resLeaf
	}
	groups := []typeGroup{
		{typeID: 3, items: leaves[:len(pngs)]},
		{typeID: 14, items: []resLeaf{leaves[len(pngs)]}},
		{typeID: 24, items: []resLeaf{leaves[len(pngs)+1]}},
	}

	const dirHeaderSize = 16
	const dirEntrySize = 8
	const dataEntrySize = 16

	// Compute deterministic offsets inside .rsrc
	rootSize := dirHeaderSize + len(groups)*dirEntrySize
	typeDirOff := make([]int, len(groups))
	cursor := rootSize
	for i, g := range groups {
		typeDirOff[i] = cursor
		cursor += dirHeaderSize + len(g.items)*dirEntrySize
	}

	langDirOff := make([]int, len(leaves))
	for i := range leaves {
		langDirOff[i] = cursor
		cursor += dirHeaderSize + dirEntrySize
	}

	dataEntryOff := make([]int, len(leaves))
	for i := range leaves {
		dataEntryOff[i] = cursor
		cursor += dataEntrySize
	}

	payloadOff := make([]int, len(leaves))
	for i, lf := range leaves {
		for cursor%4 != 0 {
			cursor++
		}
		payloadOff[i] = cursor
		cursor += len(lf.data)
	}
	for cursor%4 != 0 {
		cursor++
	}
	rsrcSize := cursor

	var rsrc bytes.Buffer
	// Root dir
	writeResourceDirHeader(&rsrc, uint16(len(groups)))
	for i, g := range groups {
		writeResEntry(&rsrc, g.typeID, uint32(typeDirOff[i]), true)
	}
	// Level 2: name/ID dirs
	leafCursor := 0
	for _, g := range groups {
		writeResourceDirHeader(&rsrc, uint16(len(g.items)))
		for _, lf := range g.items {
			writeResEntry(&rsrc, lf.nameID, uint32(langDirOff[leafCursor]), true)
			leafCursor++
		}
	}
	// Level 3: lang dirs
	for i, lf := range leaves {
		writeResourceDirHeader(&rsrc, 1)
		writeResEntry(&rsrc, lf.langID, uint32(dataEntryOff[i]), false)
	}
	// Data entries + relocation targets (RVA of OffsetToData field)
	relocRVAs := make([]uint32, len(leaves))
	for i, lf := range leaves {
		relocRVAs[i] = uint32(rsrc.Len())
		_ = binary.Write(&rsrc, binary.LittleEndian, uint32(payloadOff[i]))
		_ = binary.Write(&rsrc, binary.LittleEndian, uint32(len(lf.data)))
		_ = binary.Write(&rsrc, binary.LittleEndian, uint32(0))
		_ = binary.Write(&rsrc, binary.LittleEndian, uint32(0))
	}
	// Payloads (4-byte aligned)
	for i, lf := range leaves {
		for rsrc.Len() < payloadOff[i] {
			rsrc.WriteByte(0)
		}
		rsrc.Write(lf.data)
	}
	for rsrc.Len() < rsrcSize {
		rsrc.WriteByte(0)
	}

	// Build COFF file (Header + SectionHeader + .rsrc + Relocations + SymTab + StrTab)
	const coffHdrSize = 20
	const secHdrSize = 40
	const rawPtr = coffHdrSize + secHdrSize
	relocPtr := rawPtr + rsrc.Len()
	symPtr := relocPtr + len(relocRVAs)*10

	var out bytes.Buffer
	// IMAGE_FILE_HEADER
	_ = binary.Write(&out, binary.LittleEndian, uint16(0x8664)) // AMD64
	_ = binary.Write(&out, binary.LittleEndian, uint16(1))      // 1 section
	_ = binary.Write(&out, binary.LittleEndian, uint32(0))      // Timestamp
	_ = binary.Write(&out, binary.LittleEndian, uint32(symPtr)) // PointerToSymbolTable
	_ = binary.Write(&out, binary.LittleEndian, uint32(1))      // NumberOfSymbols
	_ = binary.Write(&out, binary.LittleEndian, uint16(0))      // SizeOfOptionalHeader
	_ = binary.Write(&out, binary.LittleEndian, uint16(0x0104)) // Characteristics

	// IMAGE_SECTION_HEADER (.rsrc)
	var secName [8]byte
	copy(secName[:], ".rsrc")
	out.Write(secName[:])
	_ = binary.Write(&out, binary.LittleEndian, uint32(rsrc.Len()))
	_ = binary.Write(&out, binary.LittleEndian, uint32(0))
	_ = binary.Write(&out, binary.LittleEndian, uint32(rsrc.Len()))
	_ = binary.Write(&out, binary.LittleEndian, uint32(rawPtr))
	_ = binary.Write(&out, binary.LittleEndian, uint32(relocPtr))
	_ = binary.Write(&out, binary.LittleEndian, uint32(0))
	_ = binary.Write(&out, binary.LittleEndian, uint16(len(relocRVAs)))
	_ = binary.Write(&out, binary.LittleEndian, uint16(0))
	_ = binary.Write(&out, binary.LittleEndian, uint32(0x40000040)) // INITIALIZED_DATA | MEM_READ

	// Section data
	out.Write(rsrc.Bytes())

	// Relocations (IMAGE_REL_AMD64_ADDR32NB = 0x0003)
	for _, rva := range relocRVAs {
		_ = binary.Write(&out, binary.LittleEndian, rva)
		_ = binary.Write(&out, binary.LittleEndian, uint32(0))      // SymIdx 0 (".rsrc")
		_ = binary.Write(&out, binary.LittleEndian, uint16(0x0003)) // IMAGE_REL_AMD64_ADDR32NB
	}

	// Symbol table: single ".rsrc" section symbol (18 bytes)
	out.Write(secName[:])
	_ = binary.Write(&out, binary.LittleEndian, uint32(0)) // Value
	_ = binary.Write(&out, binary.LittleEndian, int16(1))  // SectionNumber 1
	_ = binary.Write(&out, binary.LittleEndian, uint16(0)) // Type
	out.WriteByte(3)                                       // IMAGE_SYM_CLASS_STATIC
	out.WriteByte(0)                                       // NumberOfAuxSymbols

	// Empty COFF String Table (uint32 size = 4)
	_ = binary.Write(&out, binary.LittleEndian, uint32(4))

	return out.Bytes(), nil
}

func main() {
	wd, err := os.Getwd()
	if err != nil {
		fmt.Fprintf(os.Stderr, "getwd: %v\n", err)
		os.Exit(1)
	}
	sizes := []int{16, 32, 48, 64, 256}
	pngs := make([][]byte, len(sizes))
	for i, sz := range sizes {
		srcPath := filepath.Join(wd, "build", "windows", "icon_src", fmt.Sprintf("icon_%d.png", sz))
		if data, rerr := os.ReadFile(srcPath); rerr == nil && len(data) > 8 {
			pngs[i] = data
			continue
		}
		p, perr := renderPNG(sz)
		if perr != nil {
			fmt.Fprintf(os.Stderr, "render %d: %v\n", sz, perr)
			os.Exit(1)
		}
		pngs[i] = p
	}

	icoPath := filepath.Join(wd, "build", "windows", "icon.ico")
	if err := writeICO(icoPath, sizes, pngs); err != nil {
		fmt.Fprintf(os.Stderr, "write ico: %v\n", err)
		os.Exit(1)
	}

	sysoBytes, err := buildCOFFSyso(sizes, pngs)
	if err != nil {
		fmt.Fprintf(os.Stderr, "build syso: %v\n", err)
		os.Exit(1)
	}
	sysoPath := filepath.Join(wd, "rsrc_windows_amd64.syso")
	if err := os.WriteFile(sysoPath, sysoBytes, 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "write syso: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("Generated %s & %s (%d bytes)\n", icoPath, sysoPath, len(sysoBytes))
}
