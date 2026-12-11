// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package certscan

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"strings"

	"github.com/radumarias/pqcscope-common/oid"
)

// sshReader reads the SSH wire format (RFC 4251): uint32 and length-prefixed
// strings.
type sshReader struct{ b []byte }

func (r *sshReader) uint32() (uint32, bool) {
	if len(r.b) < 4 {
		return 0, false
	}
	v := binary.BigEndian.Uint32(r.b)
	r.b = r.b[4:]
	return v, true
}

func (r *sshReader) string() ([]byte, bool) {
	n, ok := r.uint32()
	if !ok || uint64(n) > uint64(len(r.b)) {
		return nil, false
	}
	s := r.b[:n]
	r.b = r.b[n:]
	return s, true
}

// sshKeyInfo identifies a key from an SSH public key blob.
func sshKeyInfo(blob []byte) (algInfo, bool) {
	r := &sshReader{blob}
	t, ok := r.string()
	if !ok {
		return algInfo{}, false
	}
	typ := strings.TrimSuffix(strings.TrimPrefix(string(t), "sk-"), "@openssh.com")
	switch {
	case typ == "ssh-rsa":
		if _, ok := r.string(); !ok { // exponent
			return algInfo{}, false
		}
		n, ok := r.string()
		if !ok {
			return algInfo{}, false
		}
		n = bytes.TrimLeft(n, "\x00")
		bits := 0
		if len(n) > 0 {
			bits = (len(n)-1)*8 + bitLen(n[0])
		}
		return algInfo{Name: "RSA", Family: familyRSA, Bits: bits, OID: oid.RSA}, true
	case typ == "ssh-ed25519":
		return simpleByOID[oidEd25519.String()], true
	case typ == "ssh-dss":
		return algInfo{Name: "DSA", Family: familyDSA}, true
	case strings.HasPrefix(typ, "ecdsa-sha2-nistp"):
		curve := map[string]string{"ecdsa-sha2-nistp256": "P-256", "ecdsa-sha2-nistp384": "P-384", "ecdsa-sha2-nistp521": "P-521"}[typ]
		if curve == "" {
			return algInfo{}, false
		}
		for _, c := range curveByOID {
			if c.Curve == curve {
				return c, true
			}
		}
	}
	return algInfo{}, false
}

func bitLen(b byte) int {
	n := 0
	for b != 0 {
		n++
		b >>= 1
	}
	return n
}

var sshKeyTypes = []string{"ssh-rsa ", "ssh-ed25519 ", "ssh-dss ", "ecdsa-sha2-nistp256 ", "ecdsa-sha2-nistp384 ", "ecdsa-sha2-nistp521 ", "sk-ssh-ed25519@openssh.com ", "sk-ecdsa-sha2-nistp256@openssh.com "}

// parseSSHPublicLines finds OpenSSH public key lines ("ssh-ed25519 AAAA... comment").
// The comment is ignored: it often holds a person's name or address.
func parseSSHPublicLines(data []byte) []struct {
	Line int
	Alg  algInfo
} {
	var out []struct {
		Line int
		Alg  algInfo
	}
	for i, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		var rest string
		for _, p := range sshKeyTypes {
			if strings.HasPrefix(line, p) {
				rest = line[len(p):]
				break
			}
		}
		if rest == "" {
			continue
		}
		field := strings.Fields(rest)[0]
		blob, err := base64.StdEncoding.DecodeString(field)
		if err != nil {
			continue
		}
		if a, ok := sshKeyInfo(blob); ok {
			out = append(out, struct {
				Line int
				Alg  algInfo
			}{i + 1, a})
		}
	}
	return out
}

const opensshMagic = "openssh-key-v1\x00"

// parseOpenSSHPrivate reads only the header and the public half of an
// openssh-key-v1 private key. The private section is never touched.
func parseOpenSSHPrivate(b []byte) (a algInfo, encrypted bool, ok bool) {
	if !bytes.HasPrefix(b, []byte(opensshMagic)) {
		return algInfo{}, false, false
	}
	r := &sshReader{b[len(opensshMagic):]}
	cipher, ok1 := r.string()
	_, ok2 := r.string() // kdf name
	_, ok3 := r.string() // kdf options
	n, ok4 := r.uint32()
	if !ok1 || !ok2 || !ok3 || !ok4 || n < 1 {
		return algInfo{}, false, false
	}
	encrypted = string(cipher) != "none"
	pub, ok := r.string()
	if !ok {
		return algInfo{}, encrypted, false
	}
	a, ok = sshKeyInfo(pub)
	return a, encrypted, ok
}
