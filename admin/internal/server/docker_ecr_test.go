package server

import "testing"

func TestNormalizeDockerRegistryProvider(t *testing.T) {
	if normalizeDockerRegistryProvider("Docker-Hub") != "dockerhub" {
		t.Fatal("dockerhub")
	}
	if normalizeDockerRegistryProvider("aws-ecr") != "ecr" {
		t.Fatal("ecr")
	}
	if normalizeDockerRegistryProvider("") != "custom" {
		t.Fatal("custom")
	}
}

func TestECRRegistryServer(t *testing.T) {
	got := ecrRegistryServer("123456789012", "eu-west-1")
	if got != "https://123456789012.dkr.ecr.eu-west-1.amazonaws.com" {
		t.Fatalf("got %s", got)
	}
}
