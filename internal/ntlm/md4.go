package ntlm

import "encoding/binary"

var md4Index2 = [16]int{0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15}

var md4Index3 = [16]int{0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15}

var md4Shift1 = [4]uint{3, 7, 11, 19}

var md4Shift2 = [4]uint{3, 5, 9, 13}

var md4Shift3 = [4]uint{3, 9, 11, 15}

func md4Rot(x uint32, n uint) uint32 {
	return x<<n | x>>(32-n)
}

func MD4(data []byte) [16]byte {
	s := [4]uint32{0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476}
	msg := make([]byte, len(data), len(data)+72)
	copy(msg, data)
	pad := (56 - (len(msg)+1)%64 + 64) % 64
	msg = append(msg, 0x80)
	msg = append(msg, make([]byte, pad)...)
	var l [8]byte
	binary.LittleEndian.PutUint64(l[:], uint64(len(data))*8)
	msg = append(msg, l[:]...)

	var x [16]uint32
	for off := 0; off < len(msg); off += 64 {
		blk := msg[off : off+64]
		for i := 0; i < 16; i++ {
			x[i] = binary.LittleEndian.Uint32(blk[i*4:])
		}
		a, b, c, d := s[0], s[1], s[2], s[3]
		for i := 0; i < 16; i++ {
			f := (b & c) | (^b & d)
			n := a + f + x[i]
			a, b, c, d = d, md4Rot(n, md4Shift1[i%4]), b, c
		}
		for i := 0; i < 16; i++ {
			g := (b & c) | (b & d) | (c & d)
			n := a + g + x[md4Index2[i]] + 0x5A827999
			a, b, c, d = d, md4Rot(n, md4Shift2[i%4]), b, c
		}
		for i := 0; i < 16; i++ {
			h := b ^ c ^ d
			n := a + h + x[md4Index3[i]] + 0x6ED9EBA1
			a, b, c, d = d, md4Rot(n, md4Shift3[i%4]), b, c
		}
		s[0] += a
		s[1] += b
		s[2] += c
		s[3] += d
	}
	var out [16]byte
	binary.LittleEndian.PutUint32(out[0:], s[0])
	binary.LittleEndian.PutUint32(out[4:], s[1])
	binary.LittleEndian.PutUint32(out[8:], s[2])
	binary.LittleEndian.PutUint32(out[12:], s[3])
	return out
}
