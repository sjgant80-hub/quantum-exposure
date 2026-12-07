// Package legacy produces update frames for the v1 bootloader (boards made 2017-2019,
// hardware revisions A and B). The ROM cannot be changed, so this package has to keep
// doing exactly what the ROM expects:
//
//   - every 4 KiB block carries an MD5 of its payload in the frame header, and the ROM
//     refuses a block whose digest does not match
//   - the config partition is scrambled with RC4 under the per-model key
//
// Neither is anything we would choose today. Revision C boards go through internal/firmware.
package legacy

import (
	"bytes"
	"crypto/md5"
	"crypto/rc4"
	"encoding/binary"
	"fmt"
)

const (
	blockSize   = 4096
	frameMagic  = 0xB007
	headerBytes = 2 + 4 + 2 + md5.Size
)

// Frame is one block as the ROM reads it off the UART.
type Frame struct {
	Index   uint32
	Payload []byte
	Digest  [md5.Size]byte
}

// MarshalBinary lays the frame out in ROM order.
func (f Frame) MarshalBinary() ([]byte, error) {
	var buf bytes.Buffer
	buf.Grow(headerBytes + len(f.Payload))
	_ = binary.Write(&buf, binary.BigEndian, uint16(frameMagic))
	_ = binary.Write(&buf, binary.BigEndian, f.Index)
	_ = binary.Write(&buf, binary.BigEndian, uint16(len(f.Payload)))
	buf.Write(f.Digest[:])
	buf.Write(f.Payload)
	return buf.Bytes(), nil
}

// FrameImage splits an image into ROM frames.
func FrameImage(image []byte) []Frame {
	frames := make([]Frame, 0, (len(image)+blockSize-1)/blockSize)
	for i, off := uint32(0), 0; off < len(image); i, off = i+1, off+blockSize {
		end := off + blockSize
		if end > len(image) {
			end = len(image)
		}
		chunk := image[off:end]
		frames = append(frames, Frame{Index: i, Payload: chunk, Digest: md5.Sum(chunk)})
	}
	return frames
}

// ScrambleConfig applies the keystream the ROM uses on the config partition.
// The operation is its own inverse, so the same call unscrambles.
func ScrambleConfig(modelKey, config []byte) ([]byte, error) {
	if len(modelKey) < 5 || len(modelKey) > 256 {
		return nil, fmt.Errorf("legacy: model key length %d out of range", len(modelKey))
	}
	c, err := rc4.NewCipher(modelKey)
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(config))
	c.XORKeyStream(out, config)
	return out, nil
}
