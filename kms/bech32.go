package kms

import (
	"errors"
	"fmt"
	"strings"
)

// BIP-173 bech32 (not bech32m), matching the Rust `bech32` crate with
// Variant::Bech32 used by src/core/nusa_tx.rs and wallet-app/lib.mjs.
// Implemented locally (encoding only, no secret material) and pinned
// against the wallet-app address regression vector in wallet_test.go.

const bech32Charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

var bech32Rev = func() [128]int8 {
	var rev [128]int8
	for i := range rev {
		rev[i] = -1
	}
	for i := 0; i < len(bech32Charset); i++ {
		rev[bech32Charset[i]] = int8(i)
	}
	return rev
}()

func bech32Polymod(values []byte) uint32 {
	generators := [5]uint32{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3}
	chk := uint32(1)
	for _, v := range values {
		top := chk >> 25
		chk = (chk&0x1ffffff)<<5 ^ uint32(v)
		for i := 0; i < 5; i++ {
			if (top>>uint(i))&1 == 1 {
				chk ^= generators[i]
			}
		}
	}
	return chk
}

func bech32HRPExpand(hrp string) []byte {
	out := make([]byte, 0, len(hrp)*2+1)
	for i := 0; i < len(hrp); i++ {
		out = append(out, hrp[i]>>5)
	}
	out = append(out, 0)
	for i := 0; i < len(hrp); i++ {
		out = append(out, hrp[i]&31)
	}
	return out
}

// convertBits regroups bytes between bit widths (BIP-173 reference
// algorithm). With pad=false, non-zero or over-long padding is an error.
func convertBits(data []byte, fromBits, toBits uint, pad bool) ([]byte, error) {
	acc := 0
	bits := uint(0)
	maxv := (1 << toBits) - 1
	var out []byte
	for _, value := range data {
		v := int(value)
		if v>>fromBits != 0 {
			return nil, errors.New("kms: invalid value for convertBits")
		}
		acc = (acc << fromBits) | v
		bits += fromBits
		for bits >= toBits {
			bits -= toBits
			out = append(out, byte((acc>>bits)&maxv))
		}
	}
	if pad {
		if bits > 0 {
			out = append(out, byte((acc<<(toBits-bits))&maxv))
		}
	} else if bits >= fromBits || ((acc<<(toBits-bits))&maxv) != 0 {
		return nil, errors.New("kms: invalid padding in bech32 data")
	}
	return out, nil
}

// bech32Encode encodes raw bytes as hrp + "1" + data + 6-char checksum.
func bech32Encode(hrp string, data []byte) (string, error) {
	values, err := convertBits(data, 8, 5, true)
	if err != nil {
		return "", err
	}
	polymod := bech32Polymod(append(bech32HRPExpand(hrp),
		append(append([]byte{}, values...), 0, 0, 0, 0, 0, 0)...)) ^ 1
	var sb strings.Builder
	sb.WriteString(hrp)
	sb.WriteByte('1')
	for _, v := range values {
		sb.WriteByte(bech32Charset[v])
	}
	for i := 0; i < 6; i++ {
		sb.WriteByte(bech32Charset[(polymod>>uint(5*(5-i)))&31])
	}
	return sb.String(), nil
}

// bech32Decode verifies the checksum and returns hrp and raw bytes.
func bech32Decode(addr string) (string, []byte, error) {
	if len(addr) < 8 || len(addr) > 90 {
		return "", nil, errors.New("kms: invalid bech32 address length")
	}
	if addr != strings.ToLower(addr) && addr != strings.ToUpper(addr) {
		return "", nil, errors.New("kms: mixed-case bech32 address")
	}
	addr = strings.ToLower(addr)
	pos := strings.LastIndexByte(addr, '1')
	if pos < 1 || pos+7 > len(addr) {
		return "", nil, errors.New("kms: invalid bech32 address: no separator")
	}
	hrp := addr[:pos]
	dataPart := addr[pos+1:]
	data := make([]byte, len(dataPart))
	for i := 0; i < len(dataPart); i++ {
		c := dataPart[i]
		if c >= 128 || bech32Rev[c] == -1 {
			return "", nil, fmt.Errorf("kms: invalid bech32 character %q", c)
		}
		data[i] = byte(bech32Rev[c])
	}
	if bech32Polymod(append(bech32HRPExpand(hrp), data...)) != 1 {
		return "", nil, errors.New("kms: invalid bech32 checksum")
	}
	raw, err := convertBits(data[:len(data)-6], 5, 8, false)
	if err != nil {
		return "", nil, err
	}
	return hrp, raw, nil
}
