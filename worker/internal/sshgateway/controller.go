package sshgateway

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

type controllerClient struct {
	base   string
	client *http.Client
}

func newControllerClient(base string, hc *http.Client) *controllerClient {
	if hc == nil {
		hc = &http.Client{Timeout: 15 * time.Second}
	}
	return &controllerClient{base: strings.TrimRight(base, "/"), client: hc}
}

type challengeResponse struct {
	ChallengeID string    `json:"challenge_id"`
	ExpiresAt   time.Time `json:"expires_at"`
	Status      string    `json:"status"`
	Message     string    `json:"message"`
}

type verifyResponse struct {
	SessionID     string    `json:"session_id"`
	WriteLayer    string    `json:"write_layer"`
	ExpiresAt     time.Time `json:"expires_at"`
	IdleExpiresAt time.Time `json:"idle_expires_at"`
}

func (c *controllerClient) createChallenge(instanceID, username, sourceIP, keyFP, authMethod string) (challengeResponse, error) {
	body, _ := json.Marshal(map[string]string{
		"instance_id": instanceID, "username": username, "source_ip": sourceIP,
		"key_fingerprint": keyFP, "auth_method": authMethod,
	})
	var out challengeResponse
	if err := c.postJSON("/v1/ssh-secure/challenges", body, &out); err != nil {
		return out, err
	}
	if out.ChallengeID == "" {
		return out, fmt.Errorf("controller rejected challenge")
	}
	return out, nil
}

func (c *controllerClient) verifyOTP(challengeID, otp string) (verifyResponse, error) {
	body, _ := json.Marshal(map[string]string{"challenge_id": challengeID, "otp": otp})
	var out verifyResponse
	if err := c.postJSON("/v1/ssh-secure/verify", body, &out); err != nil {
		return out, err
	}
	if out.SessionID == "" {
		return out, fmt.Errorf("otp verification failed")
	}
	return out, nil
}

func (c *controllerClient) touchSession(sessionID string) error {
	req, err := http.NewRequest(http.MethodPost, c.base+"/v1/ssh-secure/sessions/"+sessionID+"/touch", nil)
	if err != nil {
		return err
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	if resp.StatusCode >= 300 {
		return fmt.Errorf("touch session: %s", resp.Status)
	}
	return nil
}

func (c *controllerClient) postJSON(path string, body []byte, out any) error {
	req, err := http.NewRequest(http.MethodPost, c.base+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.client.Do(req)
	if err != nil {
		return fmt.Errorf("controller unavailable: %w", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 300 {
		var er struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(raw, &er)
		if er.Error != "" {
			return fmt.Errorf("%s", er.Error)
		}
		return fmt.Errorf("controller error: %s", resp.Status)
	}
	if out != nil {
		return json.Unmarshal(raw, out)
	}
	return nil
}
