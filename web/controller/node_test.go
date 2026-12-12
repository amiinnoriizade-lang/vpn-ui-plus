package controller

import (
	"crypto/tls"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
)

func initNodeControllerTestDB(t *testing.T) {
	t.Helper()
	if err := database.InitDB(filepath.Join(t.TempDir(), "nodes.db")); err != nil {
		t.Fatalf("initialize test database: %v", err)
	}
	t.Cleanup(func() {
		if err := database.CloseDB(); err != nil {
			t.Errorf("close test database: %v", err)
		}
	})
}

func TestNodeHeartbeatRequiresTLSAndRejectsSpoofedForwardedProto(t *testing.T) {
	gin.SetMode(gin.TestMode)
	initNodeControllerTestDB(t)

	token := "vupn_" + strings.Repeat("a", 64)
	node := model.Node{
		Name:      "test-node",
		Address:   "node.example.test",
		APIPort:   8443,
		TokenHash: tokenDigest(token),
		Enabled:   true,
		Status:    "offline",
	}
	if err := database.GetDB().Create(&node).Error; err != nil {
		t.Fatalf("create test node: %v", err)
	}

	r := gin.New()
	r.POST("/node-api/v1/heartbeat", (&NodeController{}).heartbeat)

	// A caller-controlled forwarding header must not turn a clear-text request
	// into an authenticated bearer-token transport.
	plain := httptest.NewRequest(http.MethodPost, "/node-api/v1/heartbeat", strings.NewReader(`{"version":"test"}`))
	plain.Header.Set("Authorization", "Bearer "+token)
	plain.Header.Set("X-Forwarded-Proto", "https")
	plainResult := httptest.NewRecorder()
	r.ServeHTTP(plainResult, plain)
	if plainResult.Code != http.StatusUpgradeRequired {
		t.Fatalf("spoofed forwarded-proto request status = %d; want %d", plainResult.Code, http.StatusUpgradeRequired)
	}

	secure := httptest.NewRequest(http.MethodPost, "/node-api/v1/heartbeat", strings.NewReader(`{"version":"test"}`))
	secure.TLS = &tls.ConnectionState{}
	secure.Header.Set("Authorization", "Bearer "+token)
	secureResult := httptest.NewRecorder()
	r.ServeHTTP(secureResult, secure)
	if secureResult.Code != http.StatusOK {
		t.Fatalf("TLS heartbeat status = %d; want %d; body=%s", secureResult.Code, http.StatusOK, secureResult.Body.String())
	}

	var updated model.Node
	if err := database.GetDB().First(&updated, node.ID).Error; err != nil {
		t.Fatalf("reload node: %v", err)
	}
	if updated.LastHeartbeat == 0 || updated.Status != "online" || updated.Version != "test" {
		t.Fatalf("heartbeat was not persisted: %+v", updated)
	}

	if err := database.GetDB().Model(&model.Node{}).Where("id = ?", node.ID).Update("enabled", false).Error; err != nil {
		t.Fatalf("disable node: %v", err)
	}
	revoked := httptest.NewRequest(http.MethodPost, "/node-api/v1/heartbeat", strings.NewReader(`{"version":"test"}`))
	revoked.TLS = &tls.ConnectionState{}
	revoked.Header.Set("Authorization", "Bearer "+token)
	revokedResult := httptest.NewRecorder()
	r.ServeHTTP(revokedResult, revoked)
	if revokedResult.Code != http.StatusUnauthorized {
		t.Fatalf("disabled node heartbeat status = %d; want %d", revokedResult.Code, http.StatusUnauthorized)
	}
}


func TestCreateNodeIssuesOneTimeTokenWhenNoTokenSupplied(t *testing.T) {
	gin.SetMode(gin.TestMode)
	initNodeControllerTestDB(t)

	r := gin.New()
	r.POST("/nodes/create", (&NodeController{}).create)
	req := httptest.NewRequest(http.MethodPost, "/nodes/create",
		strings.NewReader(`{"name":"new-node","address":"node.example.test","apiPort":8443}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("create status = %d; body=%s", rec.Code, rec.Body.String())
	}

	var response struct {
		Success bool `json:"success"`
		Obj struct {
			Token string `json:"token"`
			Node struct {
				ID uint `json:"id"`
			} `json:"node"`
		} `json:"obj"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !response.Success {
		t.Fatalf("create failed: %s", rec.Body.String())
	}
	if len(response.Obj.Token) != 69 || !strings.HasPrefix(response.Obj.Token, "vupn_") {
		t.Fatalf("invalid one-time token returned: %q", response.Obj.Token)
	}
	if response.Obj.Node.ID == 0 {
		t.Fatal("created node ID was not returned")
	}
	if strings.Contains(rec.Body.String(), "TokenHash") || strings.Contains(rec.Body.String(), tokenDigest(response.Obj.Token)) {
		t.Fatal("token digest must not be exposed in the API response")
	}

	var stored model.Node
	if err := database.GetDB().First(&stored, response.Obj.Node.ID).Error; err != nil {
		t.Fatalf("load persisted node: %v", err)
	}
	if stored.TokenHash != tokenDigest(response.Obj.Token) {
		t.Fatal("persisted token digest does not match the one-time token")
	}
	if strings.Contains(stored.TokenHash, response.Obj.Token) {
		t.Fatal("plaintext token was persisted")
	}
}

func TestCreateNodeAcceptsExistingTokenWithoutEchoingIt(t *testing.T) {
	gin.SetMode(gin.TestMode)
	initNodeControllerTestDB(t)

	token := "vupn_" + strings.Repeat("b", 64)
	body := `{"name":"existing-node","address":"node.example.test","apiPort":8443,"apiToken":"` + token + `"}`
	r := gin.New()
	r.POST("/nodes/create", (&NodeController{}).create)
	req := httptest.NewRequest(http.MethodPost, "/nodes/create", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("create status = %d; body=%s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), token) {
		t.Fatal("server echoed the supplied plaintext token")
	}

	var node model.Node
	if err := database.GetDB().Where("name = ?", "existing-node").First(&node).Error; err != nil {
		t.Fatalf("load created node: %v", err)
	}
	sum := sha256.Sum256([]byte(token))
	want := hex.EncodeToString(sum[:])
	if node.TokenHash != want {
		t.Fatalf("stored token hash = %q; want %q", node.TokenHash, want)
	}

	// The same credential cannot silently enroll a second node.
	duplicate := httptest.NewRequest(http.MethodPost, "/nodes/create", strings.NewReader(
		`{"name":"duplicate-node","address":"other.example.test","apiPort":8443,"apiToken":"`+token+`"}`,
	))
	duplicate.Header.Set("Content-Type", "application/json")
	duplicateRec := httptest.NewRecorder()
	r.ServeHTTP(duplicateRec, duplicate)
	if duplicateRec.Code != http.StatusOK || !strings.Contains(duplicateRec.Body.String(), "already registered") {
		t.Fatalf("duplicate token should be rejected; status=%d body=%s", duplicateRec.Code, duplicateRec.Body.String())
	}
}

func TestIssueNodeTokenRegistersNodeAndStoresOnlyDigest(t *testing.T) {
	gin.SetMode(gin.TestMode)
	initNodeControllerTestDB(t)

	token, node, err := IssueNodeToken("install-node", "node.example.test", 9443)
	if err != nil {
		t.Fatalf("issue node token: %v", err)
	}
	if node == nil || node.ID == 0 {
		t.Fatal("node was not registered")
	}
	if !strings.HasPrefix(token, "vupn_") || len(token) != 69 {
		t.Fatalf("unexpected token format: %q", token)
	}
	var stored model.Node
	if err := database.GetDB().First(&stored, node.ID).Error; err != nil {
		t.Fatalf("reload registered node: %v", err)
	}
	if stored.TokenHash != tokenDigest(token) {
		t.Fatal("database did not store the token digest")
	}
	if stored.Name != "install-node" || stored.Address != "node.example.test" || stored.APIPort != 9443 {
		t.Fatalf("wrong node details stored: %+v", stored)
	}
}
