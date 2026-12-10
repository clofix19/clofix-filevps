package docker

import "testing"

func TestHardeningPolicy(t *testing.T) {
	base := ContainerSpec{ID: "dck-0123456789abcdef", Name: "web", Image: "nginx", RAMMB: 128, CPU: 0.5}
	if HardeningOf(Operation{}) != (Hardening{}) {
		t.Fatal("missing policy means fully hardened")
	}
	priv := base
	priv.Privileged = true
	if priv.Validate() == nil || priv.ValidateWith(Hardening{AllowPrivileged: true}) != nil {
		t.Fatal("privileged follows policy")
	}
	host := base
	host.HostNetwork = true
	if host.Validate() == nil || host.ValidateWith(Hardening{AllowHostNetwork: true}) != nil {
		t.Fatal("host network follows policy")
	}
	sock := base
	sock.Volumes = []VolumeMount{{Source: "/var/run/docker.sock", Target: "/var/run/docker.sock"}}
	if sock.Validate() == nil || sock.ValidateWith(Hardening{AllowDockerSocket: true}) != nil {
		t.Fatal("docker.sock follows policy")
	}
	if ComposePolicyViolation("services:\n  a:\n    network_mode: host\n", Hardening{}) == "" {
		t.Fatal("compose host network blocked")
	}
	if ComposePolicyViolation("services:\n  a:\n    network_mode: host\n", Hardening{AllowHostNetwork: true}) != "" {
		t.Fatal("compose host network allowed")
	}
	if ComposePolicyViolation("services:\n  a:\n    pid: host\n", Hardening{AllowHostNetwork: true}) == "" {
		t.Fatal("pid host stays tied to privileged")
	}
}

func TestHardeningExtraControls(t *testing.T) {
	base := ContainerSpec{ID: "dck-0123456789abcdef", Name: "web", Image: "nginx", Tag: "1.27", RAMMB: 128, CPU: 0.5}
	hostMount := base
	hostMount.Volumes = []VolumeMount{{Source: "/etc", Target: "/host-etc"}}
	if hostMount.Validate() == nil || hostMount.ValidateWith(Hardening{AllowHostMounts: true}) != nil {
		t.Fatal("host path mounts follow policy")
	}
	named := base
	named.Volumes = []VolumeMount{{VolumeID: "vol-1", Target: "/data"}, {Name: "cache", Target: "/cache"}}
	if err := named.Validate(); err != nil {
		t.Fatalf("named volumes allowed: %v", err)
	}
	latest := base
	latest.Tag = ""
	if latest.Validate() != nil {
		t.Fatal("unpinned images allowed by default")
	}
	if latest.ValidateWith(Hardening{RequirePinnedImages: true}) == nil {
		t.Fatal("unpinned image rejected when pinned images required")
	}
	if base.ValidateWith(Hardening{RequirePinnedImages: true}) != nil {
		t.Fatal("tagged image accepted")
	}
	for ref, want := range map[string]bool{"nginx": false, "nginx:latest": false, "nginx:1.27": true, "registry:5000/app": false, "registry:5000/app:v2": true, "app@sha256:abc": true} {
		if ImagePinned(ref) != want {
			t.Fatalf("ImagePinned(%q) != %v", ref, want)
		}
	}
	compose := map[string]Hardening{
		"services:\n  a:\n    volumes:\n      - /etc:/etc\n":                        {},
		"services:\n  a:\n    volumes:\n      - type: bind\n        source: /var\n": {},
		"services:\n  a:\n    cap_add: [SYS_ADMIN]\n":                               {},
		"services:\n  a:\n    devices: [/dev/sda]\n":                                {},
		"services:\n  a:\n    security_opt: [seccomp:unconfined]\n":                 {},
		"services:\n  a:\n    image: nginx\n":                                       {RequirePinnedImages: true},
	}
	for yaml, h := range compose {
		if ComposePolicyViolation(yaml, h) == "" {
			t.Fatalf("compose not blocked: %q", yaml)
		}
	}
	if v := ComposePolicyViolation("services:\n  a:\n    image: nginx:1.27\n    volumes:\n      - ./data:/data\n      - cache:/cache\n", Hardening{RequirePinnedImages: true}); v != "" {
		t.Fatalf("relative and named volumes allowed: %s", v)
	}
	if v := ComposePolicyViolation("services:\n  a:\n    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock\n", Hardening{AllowDockerSocket: true}); v != "" {
		t.Fatalf("allowed docker.sock is not a blocked host mount: %s", v)
	}
	if ComposePolicyViolation("services:\n  a:\n    volumes:\n      - /etc:/etc\n", Hardening{AllowHostMounts: true}) != "" {
		t.Fatal("host mounts allowed when disabled")
	}
}
