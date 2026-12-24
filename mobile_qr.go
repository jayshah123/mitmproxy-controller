package main

import (
	"fmt"
	"strings"
)

// Pure-Go ISO/IEC 18004 QR Code encoder (Byte mode, Error Correction Level M, Versions 1–6).
// Zero external dependencies; produces scannable SVG QR codes for local onboarding URLs up to 106 bytes.

type qrVersionSpec struct {
	version       int
	size          int
	totalDataCW   int
	numBlocks     int
	dataCWPerBlk  int
	ecCWPerBlk    int
	alignCenters  []int
	maxByteLength int
}

// ISO/IEC 18004 Table 9 specs for Error Correction Level M, Versions 1–6.
var qrSpecsM = []qrVersionSpec{
	{version: 1, size: 21, totalDataCW: 16, numBlocks: 1, dataCWPerBlk: 16, ecCWPerBlk: 10, alignCenters: nil, maxByteLength: 14},
	{version: 2, size: 25, totalDataCW: 28, numBlocks: 1, dataCWPerBlk: 28, ecCWPerBlk: 16, alignCenters: []int{6, 18}, maxByteLength: 26},
	{version: 3, size: 29, totalDataCW: 44, numBlocks: 1, dataCWPerBlk: 44, ecCWPerBlk: 26, alignCenters: []int{6, 22}, maxByteLength: 42},
	{version: 4, size: 33, totalDataCW: 64, numBlocks: 2, dataCWPerBlk: 32, ecCWPerBlk: 18, alignCenters: []int{6, 26}, maxByteLength: 62},
	{version: 5, size: 37, totalDataCW: 86, numBlocks: 2, dataCWPerBlk: 43, ecCWPerBlk: 24, alignCenters: []int{6, 30}, maxByteLength: 84},
	{version: 6, size: 41, totalDataCW: 108, numBlocks: 4, dataCWPerBlk: 27, ecCWPerBlk: 16, alignCenters: []int{6, 34}, maxByteLength: 106},
}

var (
	qrGFExp [512]byte
	qrGFLog [256]byte
)

func init() {
	x := 1
	for i := 0; i < 255; i++ {
		qrGFExp[i] = byte(x)
		qrGFLog[x] = byte(i)
		x <<= 1
		if x&0x100 != 0 {
			x ^= 0x11d // ISO/IEC 18004 GF(256) primitive polynomial
		}
	}
	for i := 255; i < 512; i++ {
		qrGFExp[i] = qrGFExp[i-255]
	}
}

func qrGFMul(a, b byte) byte {
	if a == 0 || b == 0 {
		return 0
	}
	return qrGFExp[int(qrGFLog[a])+int(qrGFLog[b])]
}

func qrRSGeneratorPoly(degree int) []byte {
	poly := []byte{1}
	for i := 0; i < degree; i++ {
		next := make([]byte, len(poly)+1)
		factor := qrGFExp[i]
		for j, coef := range poly {
			next[j] ^= coef
			next[j+1] ^= qrGFMul(coef, factor)
		}
		poly = next
	}
	return poly
}

func qrRSRemainder(data []byte, ecLen int) []byte {
	gen := qrRSGeneratorPoly(ecLen)
	rem := make([]byte, ecLen)
	for _, b := range data {
		factor := b ^ rem[0]
		copy(rem, rem[1:])
		rem[ecLen-1] = 0
		if factor != 0 {
			for j := 0; j < ecLen; j++ {
				rem[j] ^= qrGFMul(gen[j+1], factor)
			}
		}
	}
	return rem
}

type qrBitBuffer struct {
	bytes  []byte
	bitLen int
}

func (b *qrBitBuffer) appendBits(val uint32, count int) {
	for i := count - 1; i >= 0; i-- {
		bit := (val >> uint(i)) & 1
		if b.bitLen%8 == 0 {
			b.bytes = append(b.bytes, 0)
		}
		if bit == 1 {
			b.bytes[b.bitLen/8] |= 1 << uint(7-(b.bitLen%8))
		}
		b.bitLen++
	}
}

// encodeQRMatrix encodes payload into a boolean QR module matrix (true = dark).
func encodeQRMatrix(payload string) ([][]bool, error) {
	raw := []byte(payload)
	var spec *qrVersionSpec
	for i := range qrSpecsM {
		if len(raw) <= qrSpecsM[i].maxByteLength {
			spec = &qrSpecsM[i]
			break
		}
	}
	if spec == nil {
		return nil, fmt.Errorf("QR payload too long (%d bytes, max %d)", len(raw), qrSpecsM[len(qrSpecsM)-1].maxByteLength)
	}

	// 1. Encode byte-mode bitstream + terminator + padding codewords.
	var bits qrBitBuffer
	bits.appendBits(0b0100, 4) // Byte mode indicator
	bits.appendBits(uint32(len(raw)), 8)
	for _, ch := range raw {
		bits.appendBits(uint32(ch), 8)
	}
	capBits := spec.totalDataCW * 8
	term := capBits - bits.bitLen
	if term > 4 {
		term = 4
	}
	if term > 0 {
		bits.appendBits(0, term)
	}
	if rem := bits.bitLen % 8; rem != 0 {
		bits.appendBits(0, 8-rem)
	}
	padBytes := []byte{0xEC, 0x11}
	for i := 0; len(bits.bytes) < spec.totalDataCW; i++ {
		bits.bytes = append(bits.bytes, padBytes[i%2])
	}

	// 2. Split into RS blocks, compute EC codewords, and interleave.
	dataBlocks := make([][]byte, spec.numBlocks)
	ecBlocks := make([][]byte, spec.numBlocks)
	offset := 0
	for blk := 0; blk < spec.numBlocks; blk++ {
		chunk := make([]byte, spec.dataCWPerBlk)
		copy(chunk, bits.bytes[offset:offset+spec.dataCWPerBlk])
		offset += spec.dataCWPerBlk
		dataBlocks[blk] = chunk
		ecBlocks[blk] = qrRSRemainder(chunk, spec.ecCWPerBlk)
	}

	codewords := make([]byte, 0, spec.totalDataCW+spec.numBlocks*spec.ecCWPerBlk)
	for i := 0; i < spec.dataCWPerBlk; i++ {
		for blk := 0; blk < spec.numBlocks; blk++ {
			codewords = append(codewords, dataBlocks[blk][i])
		}
	}
	for i := 0; i < spec.ecCWPerBlk; i++ {
		for blk := 0; blk < spec.numBlocks; blk++ {
			codewords = append(codewords, ecBlocks[blk][i])
		}
	}

	// 3. Lay out function patterns + reserved areas.
	size := spec.size
	modules := make([][]bool, size)
	isFunc := make([][]bool, size)
	for r := 0; r < size; r++ {
		modules[r] = make([]bool, size)
		isFunc[r] = make([]bool, size)
	}

	setFunc := func(r, c int, dark bool) {
		if r < 0 || r >= size || c < 0 || c >= size {
			return
		}
		modules[r][c] = dark
		isFunc[r][c] = true
	}

	drawFinder := func(r0, c0 int) {
		for dr := -1; dr <= 7; dr++ {
			for dc := -1; dc <= 7; dc++ {
				r, c := r0+dr, c0+dc
				if r < 0 || r >= size || c < 0 || c >= size {
					continue
				}
				dark := false
				if dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6 {
					if dr == 0 || dr == 6 || dc == 0 || dc == 6 || (dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4) {
						dark = true
					}
				}
				setFunc(r, c, dark)
			}
		}
	}
	drawFinder(0, 0)
	drawFinder(0, size-7)
	drawFinder(size-7, 0)

	// Alignment patterns.
	for _, rCenter := range spec.alignCenters {
		for _, cCenter := range spec.alignCenters {
			if isFunc[rCenter][cCenter] {
				continue
			}
			for dr := -2; dr <= 2; dr++ {
				for dc := -2; dc <= 2; dc++ {
					dark := dr == -2 || dr == 2 || dc == -2 || dc == 2 || (dr == 0 && dc == 0)
					setFunc(rCenter+dr, cCenter+dc, dark)
				}
			}
		}
	}

	// Timing patterns.
	for i := 8; i < size-8; i++ {
		dark := i%2 == 0
		if !isFunc[6][i] {
			setFunc(6, i, dark)
		}
		if !isFunc[i][6] {
			setFunc(i, 6, dark)
		}
	}

	// Dark module (always at (4*version + 9, 8) == (size - 8, 8)).
	setFunc(size-8, 8, true)

	// Reserve format info cells (populated after mask selection).
	for i := 0; i <= 8; i++ {
		if !isFunc[8][i] {
			setFunc(8, i, false)
		}
		if !isFunc[i][8] {
			setFunc(i, 8, false)
		}
	}
	for i := size - 8; i < size; i++ {
		if !isFunc[8][i] {
			setFunc(8, i, false)
		}
	}
	for i := size - 7; i < size; i++ {
		if !isFunc[i][8] {
			setFunc(i, 8, false)
		}
	}

	// 4. Place data + EC bits in standard upward/downward zigzag order.
	bitIdx := 0
	totalBits := len(codewords) * 8
	upward := true
	for right := size - 1; right >= 1; right -= 2 {
		if right == 6 {
			right = 5 // Skip vertical timing pattern column
		}
		for step := 0; step < size; step++ {
			r := step
			if upward {
				r = size - 1 - step
			}
			for dx := 0; dx < 2; dx++ {
				c := right - dx
				if isFunc[r][c] {
					continue
				}
				dark := false
				if bitIdx < totalBits {
					dark = ((codewords[bitIdx/8] >> uint(7-(bitIdx%8))) & 1) == 1
					bitIdx++
				}
				modules[r][c] = dark
			}
		}
		upward = !upward
	}

	// 5. Evaluate all 8 masks and choose lowest ISO/IEC 18004 penalty score.
	bestScore := int(^uint(0) >> 1)
	var bestMatrix [][]bool
	for maskID := 0; maskID < 8; maskID++ {
		cand := make([][]bool, size)
		for r := 0; r < size; r++ {
			cand[r] = make([]bool, size)
			for c := 0; c < size; c++ {
				v := modules[r][c]
				if !isFunc[r][c] && qrMaskBit(maskID, r, c) {
					v = !v
				}
				cand[r][c] = v
			}
		}
		applyQRFormatInfo(cand, maskID)
		score := qrPenaltyScore(cand)
		if score < bestScore {
			bestScore = score
			bestMatrix = cand
		}
	}

	return bestMatrix, nil
}

func qrMaskBit(maskID, r, c int) bool {
	switch maskID {
	case 0:
		return (r+c)%2 == 0
	case 1:
		return r%2 == 0
	case 2:
		return c%3 == 0
	case 3:
		return (r+c)%3 == 0
	case 4:
		return (r/2+c/3)%2 == 0
	case 5:
		return (r*c)%2+(r*c)%3 == 0
	case 6:
		return ((r*c)%2+(r*c)%3)%2 == 0
	case 7:
		return ((r+c)%2+(r*c)%3)%2 == 0
	default:
		return false
	}
}

// qrFormatInfoM returns the 15-bit BCH(15,5) format string for Error Correction Level M (00) + maskID.
func qrFormatInfoM(maskID int) uint16 {
	data := uint16(maskID & 0x7) // Level M indicator is 0b00
	rem := data << 10
	for i := 4; i >= 0; i-- {
		if (rem & (1 << uint(i+10))) != 0 {
			rem ^= 0x537 << uint(i)
		}
	}
	return ((data << 10) | rem) ^ 0x5412
}

func applyQRFormatInfo(m [][]bool, maskID int) {
	size := len(m)
	bits := qrFormatInfoM(maskID)
	bitAt := func(pos int) bool {
		return ((bits >> uint(pos)) & 1) == 1
	}

	// Copy 1: around top-left finder (MSB = bit 14 at (8,0) .. LSB = bit 0 at (0,8)).
	tlCoords := [15][2]int{
		{8, 0}, {8, 1}, {8, 2}, {8, 3}, {8, 4}, {8, 5}, {8, 7}, {8, 8},
		{7, 8}, {5, 8}, {4, 8}, {3, 8}, {2, 8}, {1, 8}, {0, 8},
	}
	for i, rc := range tlCoords {
		m[rc[0]][rc[1]] = bitAt(14 - i)
	}

	// Copy 2: bottom-left vertical (bits 14..8) + top-right horizontal (bits 7..0).
	for i := 0; i < 7; i++ {
		m[size-1-i][8] = bitAt(14 - i)
	}
	for i := 0; i < 8; i++ {
		m[8][size-8+i] = bitAt(7 - i)
	}
}

func qrPenaltyScore(m [][]bool) int {
	size := len(m)
	penalty := 0

	// Rule 1: adjacent modules in row/col of same color (5+ in a row).
	for r := 0; r < size; r++ {
		runColor := m[r][0]
		runLen := 1
		for c := 1; c < size; c++ {
			if m[r][c] == runColor {
				runLen++
			} else {
				if runLen >= 5 {
					penalty += 3 + (runLen - 5)
				}
				runColor = m[r][c]
				runLen = 1
			}
		}
		if runLen >= 5 {
			penalty += 3 + (runLen - 5)
		}
	}
	for c := 0; c < size; c++ {
		runColor := m[0][c]
		runLen := 1
		for r := 1; r < size; r++ {
			if m[r][c] == runColor {
				runLen++
			} else {
				if runLen >= 5 {
					penalty += 3 + (runLen - 5)
				}
				runColor = m[r][c]
				runLen = 1
			}
		}
		if runLen >= 5 {
			penalty += 3 + (runLen - 5)
		}
	}

	// Rule 2: 2x2 blocks of same color.
	for r := 0; r < size-1; r++ {
		for c := 0; c < size-1; c++ {
			v := m[r][c]
			if m[r][c+1] == v && m[r+1][c] == v && m[r+1][c+1] == v {
				penalty += 3
			}
		}
	}

	// Rule 3: finder-like 1:1:3:1:1 patterns preceded/followed by 4 light modules (including quiet zone).
	for r := 0; r < size; r++ {
		for c := -4; c <= size-7; c++ {
			if qrMatchesFinderPattern(func(k int) bool {
				col := c + k
				if col < 0 || col >= size {
					return false
				}
				return m[r][col]
			}) {
				penalty += 40
			}
		}
	}
	for c := 0; c < size; c++ {
		for r := -4; r <= size-7; r++ {
			if qrMatchesFinderPattern(func(k int) bool {
				row := r + k
				if row < 0 || row >= size {
					return false
				}
				return m[row][c]
			}) {
				penalty += 40
			}
		}
	}

	// Rule 4: ISO/IEC 18004 dark module balance penalty: floor(|dark% - 50%| / 5) * 10.
	darkCount := 0
	for r := 0; r < size; r++ {
		for c := 0; c < size; c++ {
			if m[r][c] {
				darkCount++
			}
		}
	}
	total := size * size
	k := absInt(darkCount*20-total*10) / total
	penalty += k * 10
	return penalty
}

func qrMatchesFinderPattern(at func(int) bool) bool {
	// 10111010000 or 00001011101
	p1 := [11]bool{true, false, true, true, true, false, true, false, false, false, false}
	p2 := [11]bool{false, false, false, false, true, false, true, true, true, false, true}
	m1, m2 := true, true
	for i := 0; i < 11; i++ {
		v := at(i)
		if v != p1[i] {
			m1 = false
		}
		if v != p2[i] {
			m2 = false
		}
	}
	return m1 || m2
}

func absInt(x int) int {
	if x < 0 {
		return -x
	}
	return x
}

// renderQRSVG renders a scannable inline SVG QR code with a 4-module white quiet zone.
func renderQRSVG(payload string) (string, error) {
	matrix, err := encodeQRMatrix(payload)
	if err != nil {
		return "", err
	}
	size := len(matrix)
	quiet := 4
	vb := size + 2*quiet

	var sb strings.Builder
	fmt.Fprintf(&sb, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" shape-rendering="crispEdges" role="img" aria-label="QR code for phone setup">`, vb, vb)
	fmt.Fprintf(&sb, `<rect width="%d" height="%d" fill="#ffffff"/>`, vb, vb)
	sb.WriteString(`<path fill="#0f172a" d="`)
	for r := 0; r < size; r++ {
		for c := 0; c < size; {
			if !matrix[r][c] {
				c++
				continue
			}
			runStart := c
			for c < size && matrix[r][c] {
				c++
			}
			runLen := c - runStart
			fmt.Fprintf(&sb, "M%d %dh%dv1h-%dz", runStart+quiet, r+quiet, runLen, runLen)
		}
	}
	sb.WriteString(`"/></svg>`)
	return sb.String(), nil
}
