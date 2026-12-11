// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

// TestPcapRouting checks that captures bypass the NUL-byte check, count as
// analysed only when they parse as pcap or pcapng, and produce nothing for an
// empty capture. Handshake analysis itself is tested in internal/pcap.
func TestPcapRouting(t *testing.T) {
	dir := t.TempDir()
	hdr := make([]byte, 24)
	binary.LittleEndian.PutUint32(hdr[0:], 0xa1b2c3d4)
	binary.LittleEndian.PutUint16(hdr[4:], 2)
	binary.LittleEndian.PutUint16(hdr[6:], 4)
	binary.LittleEndian.PutUint32(hdr[16:], 65535)
	binary.LittleEndian.PutUint32(hdr[20:], 1)
	files := map[string][]byte{
		"empty.pcap":   hdr,
		"garbage.cap":  {0, 1, 2, 3, 0, 0, 0, 0},
		"notes.pcapng": []byte("not a capture"),
	}
	for name, b := range files {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	res, st, err := Scan(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(res) != 0 || st.FilesAnalyzed != 1 || st.Binary != 0 {
		t.Errorf("results = %d, analysed = %d, binary = %d; want 0, 1, 0", len(res), st.FilesAnalyzed, st.Binary)
	}
	if classify("a/b/Trace.PCAPNG") != kindPcap {
		t.Error("classify should be case-insensitive for captures")
	}
}
