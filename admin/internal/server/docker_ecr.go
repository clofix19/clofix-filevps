package server

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	dock "github.com/clofix/filevps/worker/pkg/docker"
)

func ecrHMAC(key []byte, s string) []byte {
	h := hmac.New(sha256.New, key)
	_, _ = h.Write([]byte(s))
	return h.Sum(nil)
}

func ecrHexSHA256(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// ecrGetLoginPassword exchanges IAM access keys for a short-lived Docker login password.
func ecrGetLoginPassword(region, accessKey, secretKey, accountID string) (password, proxyEndpoint string, err error) {
	region = strings.TrimSpace(region)
	accessKey = strings.TrimSpace(accessKey)
	secretKey = strings.TrimSpace(secretKey)
	accountID = strings.TrimSpace(accountID)
	if region == "" || accessKey == "" || secretKey == "" {
		return "", "", fmt.Errorf("ECR requires region, access key id, and secret access key")
	}
	host := "api.ecr." + region + ".amazonaws.com"
	body := []byte(`{}`)
	if accountID != "" {
		payload, _ := json.Marshal(map[string]any{"registryIds": []string{accountID}})
		body = payload
	}
	payloadHash := ecrHexSHA256(body)
	now := time.Now().UTC()
	stamp := now.Format("20060102T150405Z")
	day := now.Format("20060102")
	headers := map[string]string{
		"content-type":         "application/x-amz-json-1.1",
		"host":                 host,
		"x-amz-content-sha256": payloadHash,
		"x-amz-date":           stamp,
		"x-amz-target":         "AmazonEC2ContainerRegistry_V20150921.GetAuthorizationToken",
	}
	keys := make([]string, 0, len(headers))
	for k := range headers {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var canonicalHdr strings.Builder
	for _, k := range keys {
		canonicalHdr.WriteString(k + ":" + strings.Join(strings.Fields(headers[k]), " ") + "\n")
	}
	signed := strings.Join(keys, ";")
	canonicalReq := "POST\n/\n\n" + canonicalHdr.String() + "\n" + signed + "\n" + payloadHash
	scope := day + "/" + region + "/ecr/aws4_request"
	toSign := "AWS4-HMAC-SHA256\n" + stamp + "\n" + scope + "\n" + ecrHexSHA256([]byte(canonicalReq))
	kDate := ecrHMAC([]byte("AWS4"+secretKey), day)
	kRegion := ecrHMAC(kDate, region)
	kService := ecrHMAC(kRegion, "ecr")
	kSigning := ecrHMAC(kService, "aws4_request")
	signature := hex.EncodeToString(ecrHMAC(kSigning, toSign))

	req, err := http.NewRequest(http.MethodPost, "https://"+host+"/", bytes.NewReader(body))
	if err != nil {
		return "", "", err
	}
	for k, v := range headers {
		if k != "host" {
			req.Header.Set(k, v)
		}
	}
	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+accessKey+"/"+scope+", SignedHeaders="+signed+", Signature="+signature)
	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", "", fmt.Errorf("ECR GetAuthorizationToken HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var out struct {
		AuthorizationData []struct {
			AuthorizationToken string `json:"authorizationToken"`
			ProxyEndpoint      string `json:"proxyEndpoint"`
		} `json:"authorizationData"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || len(out.AuthorizationData) == 0 {
		return "", "", fmt.Errorf("ECR response missing authorizationData")
	}
	decoded, err := base64.StdEncoding.DecodeString(out.AuthorizationData[0].AuthorizationToken)
	if err != nil {
		return "", "", fmt.Errorf("ECR authorization token decode failed")
	}
	parts := strings.SplitN(string(decoded), ":", 2)
	if len(parts) != 2 || parts[1] == "" {
		return "", "", fmt.Errorf("ECR authorization token format invalid")
	}
	endpoint := strings.TrimSpace(out.AuthorizationData[0].ProxyEndpoint)
	if endpoint == "" && accountID != "" {
		endpoint = "https://" + accountID + ".dkr.ecr." + region + ".amazonaws.com"
	}
	return parts[1], endpoint, nil
}

func normalizeDockerRegistryProvider(p string) string {
	switch strings.ToLower(strings.TrimSpace(p)) {
	case "dockerhub", "docker-hub", "hub":
		return "dockerhub"
	case "ecr", "aws", "aws-ecr":
		return "ecr"
	case "", "custom":
		return "custom"
	default:
		return "custom"
	}
}

func ecrRegistryServer(accountID, region string) string {
	accountID = strings.TrimSpace(accountID)
	region = strings.TrimSpace(region)
	if accountID == "" || region == "" {
		return ""
	}
	return "https://" + accountID + ".dkr.ecr." + region + ".amazonaws.com"
}

func (s *Server) resolveDockerRegistryAuth(rr dockerRegistry) (*dock.RegistryAuth, error) {
	provider := normalizeDockerRegistryProvider(rr.Provider)
	switch provider {
	case "dockerhub":
		server := strings.TrimSpace(rr.Server)
		if server == "" {
			server = "https://index.docker.io/v1/"
		}
		return &dock.RegistryAuth{Server: server, Username: rr.Username, Password: rr.Password}, nil
	case "ecr":
		pass, endpoint, err := ecrGetLoginPassword(rr.Region, rr.Username, rr.Password, rr.AccountID)
		if err != nil {
			return nil, err
		}
		server := strings.TrimSpace(rr.Server)
		if server == "" {
			server = endpoint
		}
		if server == "" {
			server = ecrRegistryServer(rr.AccountID, rr.Region)
		}
		return &dock.RegistryAuth{Server: server, Username: "AWS", Password: pass}, nil
	default:
		return &dock.RegistryAuth{Server: rr.Server, Username: rr.Username, Password: rr.Password}, nil
	}
}
