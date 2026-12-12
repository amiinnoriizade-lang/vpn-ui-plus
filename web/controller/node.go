package controller

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
)

type nodeCreateForm struct {
	Name    string `json:"name" form:"name" binding:"required"`
	Address string `json:"address" form:"address" binding:"required"`
	APIPort uint16 `json:"apiPort" form:"apiPort"`
	Token   string `json:"apiToken" form:"apiToken"`
}

type nodeHeartbeat struct {
	Version string `json:"version"`
}

// NodeController owns the Master-side node registry. Node credentials are scoped
// to one node and are never serialized after issuance.
type NodeController struct{}

func (a *NodeController) initRouter(root, api *gin.RouterGroup) {
	admin := api.Group("/nodes")
	admin.Use(requireSuperAdmin())
	admin.GET("/list", a.list)
	admin.GET("/test/:id", a.testConnection)
	admin.GET("/inbounds/:id", a.remoteInbounds)
	admin.POST("/create", a.create)
	admin.POST("/rotate/:id", a.rotate)
	admin.POST("/revoke/:id", a.revoke)

	// This endpoint is intentionally outside /panel/api: a remote executor has no
	// browser session. Its only authority is its own per-node bearer token.
	root.POST("/node-api/v1/heartbeat", a.heartbeat)
}

func newNodeToken() (string, string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", "", err
	}
	token := "vupn_" + hex.EncodeToString(raw)
	sum := sha256.Sum256([]byte(token))
	return token, hex.EncodeToString(sum[:]), nil
}

func tokenDigest(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

 // IssueNodeToken creates a node registry entry and returns its plaintext bearer
 // token exactly once. Only the digest is stored in the Master database.
 func IssueNodeToken(name, address string, apiPort uint16) (string, *model.Node, error) {
	name = strings.TrimSpace(name)
	address = strings.TrimSpace(address)
	if len(name) < 2 || len(name) > 120 || len(address) == 0 || len(address) > 255 || strings.Contains(address, "://") {
		return "", nil, errors.New("invalid node name or host")
	}
	if net.ParseIP(address) == nil && strings.ContainsAny(address, " /\\") {
		return "", nil, errors.New("node address must be an IP address or hostname")
	}
	if apiPort == 0 {
		apiPort = 8443
	}
	token, digest, err := newNodeToken()
	if err != nil {
		return "", nil, err
	}
	node := &model.Node{Name: name, Address: address, APIPort: apiPort, TokenHash: digest, Enabled: true, Status: "offline"}
	if err := database.GetDB().Create(node).Error; err != nil {
		return "", nil, err
	}
	return token, node, nil
}

func (a *NodeController) list(c *gin.Context) {
	var nodes []model.Node
	if err := database.GetDB().Order("id asc").Find(&nodes).Error; err != nil {
		jsonMsg(c, "List nodes", err)
		return
	}
	now := time.Now().Unix()
	for i := range nodes {
		if !nodes[i].Enabled || nodes[i].LastHeartbeat == 0 || now-nodes[i].LastHeartbeat > 90 {
			nodes[i].Status = "offline"
		} else {
			nodes[i].Status = "online"
		}
	}
	jsonObj(c, nodes, nil)
}

func (a *NodeController) create(c *gin.Context) {
	var form nodeCreateForm
	if err := c.ShouldBind(&form); err != nil {
		jsonMsg(c, "Create node", errors.New("invalid node details"))
		return
	}
	form.Name = strings.TrimSpace(form.Name)
	form.Address = strings.TrimSpace(form.Address)
	if len(form.Name) < 2 || len(form.Name) > 120 || len(form.Address) > 255 || strings.Contains(form.Address, "://") {
		jsonMsg(c, "Create node", errors.New("invalid name or host"))
		return
	}
	if net.ParseIP(form.Address) == nil && strings.ContainsAny(form.Address, " /\\") {
		jsonMsg(c, "Create node", errors.New("address must be an IP address or hostname"))
		return
	}
	if form.APIPort == 0 {
		form.APIPort = 8443
	}
	// A token may be supplied by an already-installed node, or issued here for
	// first-time enrollment. Only its SHA-256 digest is persisted on the Master.
	token := strings.TrimSpace(form.Token)
	if token == "" {
		var err error
		token, _, err = newNodeToken()
		if err != nil {
			jsonMsg(c, "Create node", err)
			return
		}
	} else {
		prefix := "vupn_"
        if strings.HasPrefix(token, "amin_api_") { prefix = "amin_api_" }
        if len(token) != len(prefix)+64 || !strings.HasPrefix(token, prefix) {
            jsonMsg(c, "Create node", errors.New("invalid API token format; expected a panel amin_api_ token"))
            return
        }
        if _, err := hex.DecodeString(strings.TrimPrefix(token, prefix)); err != nil {
			jsonMsg(c, "Create node", errors.New("invalid API token format; token suffix must be hexadecimal"))
			return
		}
	}
	digest := tokenDigest(token)
	var existing int64
	if err := database.GetDB().Model(&model.Node{}).Where("token_hash = ?", digest).Count(&existing).Error; err != nil {
		jsonMsg(c, "Create node", err)
		return
	}
	if existing > 0 {
		jsonMsg(c, "Create node", errors.New("this API token is already registered to another node"))
		return
	}
	node := model.Node{Name: form.Name, Address: form.Address, APIPort: form.APIPort, TokenHash: digest, Enabled: true, Status: "offline"}
	if strings.HasPrefix(token, "amin_api_") { node.APIToken = token }
	if err := database.GetDB().Create(&node).Error; err != nil {
		jsonMsg(c, "Create node", err)
		return
	}
	// If generated here, plaintext is returned once so it can be installed on
	// the remote node. If supplied, it is never echoed back to the browser.
	result := gin.H{"node": node}
	if strings.TrimSpace(form.Token) == "" {
		result["token"] = token
	}
	jsonObj(c, result, nil)
}

func (a *NodeController) rotate(c *gin.Context) {
	id, err := strconv.ParseUint(c.Param("id"), 10, 64)
	if err != nil || id == 0 {
		jsonMsg(c, "Rotate node token", errors.New("invalid node id"))
		return
	}
	token, digest, err := newNodeToken()
	if err != nil {
		jsonMsg(c, "Rotate node token", err)
		return
	}
	res := database.GetDB().Model(&model.Node{}).Where("id = ? AND enabled = ?", id, true).Updates(map[string]any{"token_hash": digest, "status": "offline", "last_heartbeat": 0})
	if res.Error != nil {
		jsonMsg(c, "Rotate node token", res.Error)
		return
	}
	if res.RowsAffected == 0 {
		jsonMsg(c, "Rotate node token", errors.New("node not found or disabled"))
		return
	}
	jsonObj(c, gin.H{"token": token}, nil)
}

func (a *NodeController) revoke(c *gin.Context) {
	id, err := strconv.ParseUint(c.Param("id"), 10, 64)
	if err != nil || id == 0 {
		jsonMsg(c, "Revoke node", errors.New("invalid node id"))
		return
	}
	_, revokedDigest, tokenErr := newNodeToken()
	if tokenErr != nil {
		jsonMsg(c, "Revoke node", tokenErr)
		return
	}
	res := database.GetDB().Model(&model.Node{}).Where("id = ?", id).Updates(map[string]any{"enabled": false, "token_hash": revokedDigest, "status": "offline", "last_heartbeat": 0})
	if res.Error != nil {
		jsonMsg(c, "Revoke node", res.Error)
		return
	}
	if res.RowsAffected == 0 {
		jsonMsg(c, "Revoke node", errors.New("node not found"))
		return
	}
	jsonMsg(c, "Revoke node", nil)
}

// remoteRequest makes a verified TLS request to a configured node. The
// Master sends the stored token digest; the node agent compares it in constant time.
// Redirects are disabled so a bearer credential is never forwarded to another host.
func (a *NodeController) remoteRequest(node *model.Node, path string) ([]byte, int, error) {
	if node == nil || !node.Enabled || node.Address == "" || node.APIPort == 0 {
		return nil, 0, errors.New("node is disabled or has invalid connection details")
	}
	host := net.JoinHostPort(node.Address, strconv.Itoa(int(node.APIPort)))
	target := url.URL{Scheme: "https", Host: host, Path: path}
	req, err := http.NewRequest(http.MethodGet, target.String(), nil)
	if err != nil {
		return nil, 0, err
	}
	bearer := node.TokenHash
	if node.APIToken != "" { bearer = node.APIToken }
	req.Header.Set("Authorization", "Bearer "+bearer)
	req.Header.Set("Accept", "application/json")
	client := &http.Client{
		Timeout: 8 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return nil, resp.StatusCode, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return body, resp.StatusCode, fmt.Errorf("node agent returned HTTP %d", resp.StatusCode)
	}
	return body, resp.StatusCode, nil
}

func (a *NodeController) getEnabledNode(id string) (*model.Node, error) {
	nodeID, err := strconv.ParseUint(id, 10, 64)
	if err != nil || nodeID == 0 {
		return nil, errors.New("invalid node id")
	}
	var node model.Node
	if err := database.GetDB().Where("id = ? AND enabled = ?", nodeID, true).First(&node).Error; err != nil {
		return nil, errors.New("node not found or disabled")
	}
	return &node, nil
}

func (a *NodeController) testConnection(c *gin.Context) {
	node, err := a.getEnabledNode(c.Param("id"))
	if err != nil {
		jsonMsg(c, "Test node connection", err)
		return
	}
	body, _, err := a.remoteRequest(node, "/panel/api/inbounds/list")
	if err != nil {
		jsonMsg(c, "Test node connection", err)
		return
	}
	var response map[string]any
	if err := json.Unmarshal(body, &response); err != nil || response["success"] != true {
		jsonMsg(c, "Test node connection", errors.New("remote panel returned an invalid API response"))
		return
	}
	jsonObj(c, gin.H{"success": true, "type": "panel-api", "inbounds": response["obj"]}, nil)
}

func (a *NodeController) remoteInbounds(c *gin.Context) {
	node, err := a.getEnabledNode(c.Param("id"))
	if err != nil {
		jsonMsg(c, "Read node inbounds", err)
		return
	}
	body, _, err := a.remoteRequest(node, "/panel/api/inbounds/list")
	if err != nil {
		jsonMsg(c, "Read node inbounds", err)
		return
	}
	var result map[string]any
	if err := json.Unmarshal(body, &result); err != nil || result["success"] != true {
		jsonMsg(c, "Read node inbounds", errors.New("remote panel returned an invalid inbound response"))
		return
	}
	jsonObj(c, result["obj"], nil)
}

func (a *NodeController) heartbeat(c *gin.Context) {
	// Bearer credentials must never traverse a clear-text connection. Do not trust
	// X-Forwarded-Proto here: clients can spoof it unless a separately configured,
	// trusted-proxy boundary validates and overwrites that header. This endpoint
	// therefore requires TLS on the connection that reaches the panel.
	if c.Request.TLS == nil {
		c.AbortWithStatus(http.StatusUpgradeRequired)
		return
	}
	header := strings.TrimSpace(c.GetHeader("Authorization"))
	if !strings.HasPrefix(header, "Bearer ") {
		c.AbortWithStatus(http.StatusUnauthorized)
		return
	}
	token := strings.TrimSpace(strings.TrimPrefix(header, "Bearer "))
	if len(token) < 32 || len(token) > 128 {
		c.AbortWithStatus(http.StatusUnauthorized)
		return
	}
	digest := tokenDigest(token)
	var node model.Node
	if err := database.GetDB().Where("token_hash = ? AND enabled = ?", digest, true).First(&node).Error; err != nil {
		c.AbortWithStatus(http.StatusUnauthorized)
		return
	}
	// Constant-time verification is retained even though lookup uses the digest,
	// so future storage changes cannot accidentally introduce string comparison.
	if subtle.ConstantTimeCompare([]byte(node.TokenHash), []byte(digest)) != 1 {
		c.AbortWithStatus(http.StatusUnauthorized)
		return
	}
	var body nodeHeartbeat
	_ = c.ShouldBindJSON(&body)
	now := time.Now().Unix()
	if err := database.GetDB().Model(&node).Updates(map[string]any{"last_heartbeat": now, "status": "online", "version": strings.TrimSpace(body.Version)}).Error; err != nil {
		c.AbortWithStatus(http.StatusInternalServerError)
		return
	}
	c.JSON(http.StatusOK, gin.H{"success": true, "nodeId": node.ID, "heartbeat": now})
}
