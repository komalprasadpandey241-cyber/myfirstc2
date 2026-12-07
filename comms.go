package comms

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

type Client struct {
	BaseURL    string
	HTTPClient *http.Client
	UserAgent  string
}

func New(baseURL string, insecureTLS bool, timeout time.Duration) *Client {
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: insecureTLS}, //nolint:gosec
		Proxy:           http.ProxyFromEnvironment,
	}
	return &Client{
		BaseURL: baseURL,
		HTTPClient: &http.Client{
			Transport: tr,
			Timeout:   timeout,
		},
		UserAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
	}
}

type Envelope struct {
	ID   string `json:"id"`
	Data string `json:"data,omitempty"`
}

type RegisterResponse struct {
	ID   string `json:"id"`
	Data string `json:"data"`
}

func (c *Client) postJSON(path string, payload interface{}, out interface{}) error {
	b, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, c.BaseURL+path, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", c.UserAgent)
	req.Header.Set("Accept", "application/json")
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 10*1024*1024))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("http %d: %s", resp.StatusCode, string(body))
	}
	if out != nil {
		return json.Unmarshal(body, out)
	}
	return nil
}

func (c *Client) Register(agentID string, encInfo string) (Envelope, error) {
	var out Envelope
	err := c.postJSON("/a/r", Envelope{ID: agentID, Data: encInfo}, &out)
	return out, err
}

func (c *Client) Beacon(agentID string) (Envelope, error) {
	var out Envelope
	err := c.postJSON("/a/b", Envelope{ID: agentID}, &out)
	return out, err
}

func (c *Client) SendResults(agentID string, encResults string) error {
	var out map[string]interface{}
	return c.postJSON("/a/x", Envelope{ID: agentID, Data: encResults}, &out)
}
