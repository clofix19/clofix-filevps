package stateguard

import "testing"

func TestObjectFileName(t *testing.T) {
	got := ObjectFileName("sgc-abc123def456", "install nginx")
	want := "sgc-abc123def456__install-nginx.json"
	if got != want {
		t.Fatalf("got %q want %q", got, want)
	}
	key := ObjectKey("acc-1", "vps-1", "sgc-abc123def456", "install nginx")
	if key != "stateguard/acc-1/vps-1/"+want {
		t.Fatalf("key %q", key)
	}
}
