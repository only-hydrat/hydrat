package xrayconfig

import (
	"bytes"
	"crypto/mlkem"
	"encoding/base64"
	"net/url"
	"strings"
	"testing"
)

func TestHTTPUpgradeTransportAndIdentity(t *testing.T) {
	const base = "vless://user@example.com:443?security=tls&type=httpupgrade&path=%2Fa%3Fx%3D1&host="
	a, err := VLESSIdentity(base + "front.example")
	if err != nil {
		t.Fatal(err)
	}
	b, err := VLESSIdentity(base + "other.example")
	if err != nil || a.RouteKey == b.RouteKey || a.FailureDomain != b.FailureDomain {
		t.Fatal("HTTPUpgrade fronting hosts must distinguish routes on the same endpoint")
	}
	ob, err := VLESSOutbound(base+"front.example", "probe")
	if err != nil {
		t.Fatal(err)
	}
	stream := ob["streamSettings"].(map[string]any)
	settings, ok := stream["httpupgradeSettings"].(map[string]any)
	if !ok || stream["network"] != "httpupgrade" || settings["host"] != "front.example" || settings["path"] != "/a?x=1" {
		t.Fatal("HTTPUpgrade transport parameters lost")
	}
}

func TestRealitySpiderXDecodesOnlyOuterLayers(t *testing.T) {
	const base = "vless://user@example.com:443?security=reality&pbk=test&sid=aa&spx="
	for _, path := range []string{"/", "/a%2Fb?x=%252F&y=one+two", "/search?next=%2F&fp=edge", "/literal%25"} {
		for _, layers := range []int{1, 2, 4, 27, 32, 73, 128} {
			encoded := path
			for range layers - 1 {
				encoded = url.PathEscape(encoded)
			}
			encoded = url.QueryEscape(encoded)
			ob, err := VLESSOutbound(base+encoded+"&fp=chrome", "probe")
			if err != nil {
				t.Fatalf("layers=%d: %v", layers, err)
			}
			settings := ob["streamSettings"].(map[string]any)["realitySettings"].(map[string]any)
			if settings["spiderX"] != path || settings["fingerprint"] != "chrome" {
				t.Fatalf("layers=%d, path=%q want %q", layers, settings["spiderX"], path)
			}
		}
	}
	for _, bad := range []string{"not-a-path", "%25ZZ", "%252F%250A", "%" + strings.Repeat("25", 80) + "ZZ"} {
		if _, err := VLESSOutbound(base+bad, "probe"); err == nil {
			t.Errorf("accepted malformed path %q", bad)
		}
	}
}

func TestVLESSMLKEMKeyIsValidatedWithoutChangingEncryption(t *testing.T) {
	const base = "vless://user@example.com:443?encryption="
	const prefix = "mlkem768x25519plus.random.0rtt."
	key, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	good := base64.RawURLEncoding.EncodeToString(key.EncapsulationKey().Bytes())
	bad := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0xff}, mlkem.EncapsulationKeySize768))
	x25519 := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32))
	for _, suffix := range []string{good, x25519, x25519 + "." + good} {
		ob, err := VLESSOutbound(base+prefix+suffix, "probe")
		if err != nil {
			t.Fatal(err)
		}
		endpoint := ob["settings"].(map[string]any)["vnext"].([]any)[0].(map[string]any)
		user := endpoint["users"].([]any)[0].(map[string]any)
		if user["encryption"] != prefix+suffix {
			t.Fatal("encryption changed")
		}
	}
	for _, suffix := range []string{bad, x25519 + "." + bad} {
		if _, err := VLESSOutbound(base+prefix+suffix, "probe"); err == nil || strings.Contains(err.Error(), bad) {
			t.Fatal("invalid ML-KEM key not rejected safely")
		}
	}
}
