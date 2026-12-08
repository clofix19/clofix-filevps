package discovery_test

import (
	"testing"
	"time"

	"github.com/clofix/connectx/discovery"
)

func TestResolveAndVerify(t *testing.T) {
	reg, err := discovery.NewRegistry(nil)
	if err != nil {
		t.Fatal(err)
	}
	reg.Put("cx01", discovery.Endpoint{AdminURL: "https://admin.example", RelayURL: "wss://relay.example"})
	resp, err := reg.Resolve("C9X1", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if resp.AdminURL != "https://admin.example" || resp.Signature == "" {
		t.Fatalf("%+v", resp)
	}
	if !discovery.Verify(reg.Pub, resp) {
		t.Fatal("verify failed")
	}
	resp.AdminURL = "https://evil"
	if discovery.Verify(reg.Pub, resp) {
		t.Fatal("tamper accepted")
	}
	if _, err := reg.Resolve("missing", 0); err != discovery.ErrUnknownRoute {
		t.Fatalf("got %v", err)
	}
}
