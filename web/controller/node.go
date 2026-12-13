package controller

import (
	"crypto/rand"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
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
	Name string `json:"name" form:"name" binding:"required"`
	Remark string `json:"remark" form:"remark"`
	Scheme string `json:"scheme" form:"scheme"`
	Address string `json:"address" form:"address" binding:"required"`
	APIPort uint16 `json:"apiPort" form:"apiPort"`
	BasePath string `json:"basePath" form:"basePath"`
	AllowPrivate bool `json:"allowPrivate" form:"allowPrivate"`
	TLSVerify *bool `json:"tlsVerify" form:"tlsVerify"`
	Enabled *bool `json:"enabled" form:"enabled"`
	ConnectionOutbound string `json:"connectionOutbound" form:"connectionOutbound"`
	InboundImport string `json:"inboundImport" form:"inboundImport"`
	SelectedInboundIDs []int `json:"selectedInboundIds" form:"selectedInboundIds"`
	Token string `json:"apiToken" form:"apiToken"`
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
	admin.POST("/test-draft", a.testDraftConnection)
	admin.GET("/inbounds/:id", a.remoteInbounds)
	admin.POST("/create", a.create)
	admin.POST("/rotate/:id", a.rotate)
	admin.POST("/revoke/:id", a.revoke)
	admin.Any("/proxy/:id/*path", a.proxy)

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

func validateNodeAddress(host string, allowPrivate bool) error {
	host = strings.TrimSpace(host)
	if host == "" || strings.ContainsAny(host, " /\\\\") { return errors.New("invalid node host") }
	var ips []net.IP
	if ip := net.ParseIP(host); ip != nil { ips = []net.IP{ip} } else {
		resolved, err := net.LookupIP(host)
		if err != nil || len(resolved) == 0 { return errors.New("node hostname could not be resolved") }
		ips = resolved
	}
	if !allowPrivate {
		for _, ip := range ips {
			if ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() {
				return errors.New("private or local node addresses are blocked; enable Allow private address only for a trusted network")
			}
		}
	}
	return nil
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
	node := &model.Node{Name: name, Address: address, APIPort: apiPort, Scheme: "https", BasePath: "/", TLSVerify: true, TokenHash: digest, Enabled: true, Status: "offline"}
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
	form.Remark = strings.TrimSpace(form.Remark)
	form.Address = strings.TrimSpace(form.Address)
	form.Scheme = strings.ToLower(strings.TrimSpace(form.Scheme))
	if form.Scheme == "" { form.Scheme = "https" }
	if form.Scheme != "https" && form.Scheme != "http" { jsonMsg(c, "Create node", errors.New("scheme must be http or https")); return }
	form.BasePath = "/" + strings.Trim(strings.TrimSpace(form.BasePath), "/")
	if form.BasePath == "/" { form.BasePath = "" }
	if form.Scheme == "http" { jsonMsg(c, "Create node", errors.New("HTTP is not supported for bearer-token connections; use HTTPS")); return }
	if len(form.Name) < 2 || len(form.Name) > 120 || len(form.Address) > 255 || strings.Contains(form.Address, "://") {
		jsonMsg(c, "Create node", errors.New("invalid name or host"))
		return
	}
	if net.ParseIP(form.Address) == nil && strings.ContainsAny(form.Address, " /\\") {
		jsonMsg(c, "Create node", errors.New("address must be an IP address or hostname"))
		return
	}
	if err := validateNodeAddress(form.Address, form.AllowPrivate); err != nil { jsonMsg(c, "Create node", err); return }
	if form.APIPort == 0 {
		form.APIPort = 8443
	}
	// A node must be an independently installed AMIN panel. The master never
	// mints credentials for a remote host: the token is created on that child
	// panel under Settings > Security > Panel API Tokens.
	token := strings.TrimSpace(form.Token)
	if len(token) != 73 || !strings.HasPrefix(token, "amin_api_") {
		jsonMsg(c, "Create node", errors.New("enter a valid amin_api_ token generated by the remote panel"))
		return
	}
	if _, err := hex.DecodeString(strings.TrimPrefix(token, "amin_api_")); err != nil {
		jsonMsg(c, "Create node", errors.New("invalid panel API token format"))
		return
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
	encryptedToken, encErr := encryptRemotePanelToken(token)
	if encErr != nil { jsonMsg(c, "Create node", encErr); return }
	tlsVerify := true
	if form.TLSVerify != nil { tlsVerify = *form.TLSVerify }
	outbound := strings.TrimSpace(form.ConnectionOutbound)
	if outbound == "" { outbound = "direct" }
	if outbound != "direct" { jsonMsg(c, "Create node", errors.New("unsupported connection outbound")); return }
	inboundImport := strings.TrimSpace(form.InboundImport)
	if inboundImport == "" { inboundImport = "all" }
	if inboundImport != "all" && inboundImport != "selected" { jsonMsg(c, "Create node", errors.New("invalid inbound import mode")); return }
	if inboundImport == "selected" && len(form.SelectedInboundIDs) == 0 { jsonMsg(c, "Create node", errors.New("select at least one inbound to import")); return }
	selectedIDs := make([]string, 0, len(form.SelectedInboundIDs))
	for _, id := range form.SelectedInboundIDs { if id <= 0 { jsonMsg(c, "Create node", errors.New("invalid inbound id")); return }; selectedIDs = append(selectedIDs, strconv.Itoa(id)) }
	node := model.Node{Name: form.Name, Remark: form.Remark, Scheme: form.Scheme, Address: form.Address, APIPort: form.APIPort, BasePath: form.BasePath, AllowPrivate: form.AllowPrivate, TLSVerify: tlsVerify, ConnectionOutbound: outbound, InboundImport: inboundImport, SelectedInboundIDs: strings.Join(selectedIDs, ","), TokenHash: digest, APIToken: encryptedToken, Enabled: form.Enabled == nil || *form.Enabled, Status: "offline"}
	if err := database.GetDB().Create(&node).Error; err != nil {
		jsonMsg(c, "Create node", err)
		return
	}
	// The credential is never echoed by the master after registration.
	jsonObj(c, gin.H{"node": node}, nil)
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

func remotePanelTokenKey() ([]byte, error) {
 var setting model.Setting
 if err := database.GetDB().Where("key = ?", "secret").First(&setting).Error; err != nil || setting.Value == "" { return nil, errors.New("panel secret is unavailable; cannot protect remote API credential") }
 sum := sha256.Sum256([]byte(setting.Value)); return sum[:], nil
}
func encryptRemotePanelToken(token string) (string, error) {
 key, err := remotePanelTokenKey(); if err != nil { return "", err }
 block, err := aes.NewCipher(key); if err != nil { return "", err }; gcm, err := cipher.NewGCM(block); if err != nil { return "", err }
 nonce := make([]byte, gcm.NonceSize()); if _, err = rand.Read(nonce); err != nil { return "", err }
 sealed := gcm.Seal(nonce, nonce, []byte(token), []byte("amin-panel-node-token-v1")); return "enc:"+base64.RawStdEncoding.EncodeToString(sealed), nil
}
func decryptRemotePanelToken(value string) (string, error) {
 if !strings.HasPrefix(value, "enc:") { return "", errors.New("remote panel token is not encrypted") }
 raw, err := base64.RawStdEncoding.DecodeString(strings.TrimPrefix(value, "enc:")); if err != nil { return "", err }
 key, err := remotePanelTokenKey(); if err != nil { return "", err }; block, err := aes.NewCipher(key); if err != nil { return "", err }; gcm, err := cipher.NewGCM(block); if err != nil { return "", err }
 if len(raw) < gcm.NonceSize() { return "", errors.New("encrypted remote panel token is truncated") }
 plain, err := gcm.Open(nil, raw[:gcm.NonceSize()], raw[gcm.NonceSize():], []byte("amin-panel-node-token-v1")); if err != nil { return "", errors.New("could not decrypt remote panel token; panel secret may have changed") }; return string(plain), nil
}
func (a *NodeController) remoteRequest(node *model.Node, path string) ([]byte, int, error) {
	if node == nil || !node.Enabled || node.Address == "" || node.APIPort == 0 {
		return nil, 0, errors.New("node is disabled or has invalid connection details")
	}
	if err := validateNodeAddress(node.Address, node.AllowPrivate); err != nil { return nil, 0, err }
	host := net.JoinHostPort(node.Address, strconv.Itoa(int(node.APIPort)))
	basePath := strings.TrimRight(node.BasePath, "/")
	target := url.URL{Scheme: "https", Host: host, Path: basePath + path}
	req, err := http.NewRequest(http.MethodGet, target.String(), nil)
	if err != nil {
		return nil, 0, err
	}
	bearer := node.TokenHash
	if node.APIToken != "" {
		var decryptErr error
		bearer, decryptErr = decryptRemotePanelToken(node.APIToken)
		if decryptErr != nil { return nil, 0, decryptErr }
	}
	req.Header.Set("Authorization", "Bearer "+bearer)
	req.Header.Set("Accept", "application/json")
	transport := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: !node.TLSVerify}}
	client := &http.Client{
		Transport: transport,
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

func (a *NodeController) testDraftConnection(c *gin.Context) {
	var form nodeCreateForm
	if err := c.ShouldBindJSON(&form); err != nil { jsonMsg(c, "Test node connection", errors.New("invalid node details")); return }
	host := strings.TrimSpace(form.Address)
	if host == "" || form.APIPort == 0 { jsonMsg(c, "Test node connection", errors.New("enter host and port")); return }
	if err := validateNodeAddress(host, form.AllowPrivate); err != nil { jsonMsg(c, "Test node connection", err); return }
	token := strings.TrimSpace(form.Token)
	if len(token) != 73 || !strings.HasPrefix(token, "amin_api_") { jsonMsg(c, "Test node connection", errors.New("enter the remote panel API token")); return }
	base := "/" + strings.Trim(strings.TrimSpace(form.BasePath), "/")
	if base == "/" { base = "" }
	target := url.URL{Scheme:"https", Host:net.JoinHostPort(host,strconv.Itoa(int(form.APIPort))), Path:base+"/panel/api/inbounds/list"}
	req, err := http.NewRequest(http.MethodGet,target.String(),nil); if err != nil { jsonMsg(c,"Test node connection",err); return }
	req.Header.Set("Authorization","Bearer "+token); req.Header.Set("Accept","application/json")
	verify := form.TLSVerify == nil || *form.TLSVerify
	client := &http.Client{Timeout:8*time.Second, Transport:&http.Transport{TLSClientConfig:&tls.Config{MinVersion:tls.VersionTLS12,InsecureSkipVerify:!verify}}, CheckRedirect:func(*http.Request,[]*http.Request)error{return http.ErrUseLastResponse}}
	resp, err := client.Do(req); if err != nil { jsonMsg(c,"Test node connection",err); return }; defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body,2<<20)); if err != nil { jsonMsg(c,"Test node connection",err); return }
	var payload map[string]any
	if resp.StatusCode < 200 || resp.StatusCode >= 300 || json.Unmarshal(body,&payload)!=nil || payload["success"]!=true { jsonMsg(c,"Test node connection",fmt.Errorf("remote panel API check failed (HTTP %d)",resp.StatusCode)); return }
	jsonObj(c,gin.H{"reachable":true,"inbounds":payload["obj"]},nil)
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


func (a *NodeController) proxy(c *gin.Context) {
 node, err := a.getEnabledNode(c.Param("id")); if err != nil { jsonMsg(c,"Proxy remote panel API",err); return }
 if err := validateNodeAddress(node.Address, node.AllowPrivate); err != nil { jsonMsg(c,"Proxy remote panel API",err); return }
 remotePath := c.Param("path")
 if !strings.HasPrefix(remotePath,"/panel/api/") || strings.HasPrefix(remotePath,"/panel/api/security/tokens") || strings.Contains(remotePath,"..") {
  c.AbortWithStatus(http.StatusForbidden); return
 }
 bearer, err := decryptRemotePanelToken(node.APIToken); if err != nil { jsonMsg(c,"Proxy remote panel API",err); return }
 host := net.JoinHostPort(node.Address,strconv.Itoa(int(node.APIPort)))
 basePath := strings.TrimRight(node.BasePath, "/")
 targetURL := url.URL{Scheme: "https", Host: host, Path: basePath + remotePath}
 target := targetURL.String()
 var body io.Reader
 if c.Request.Body != nil { body = c.Request.Body }
 req, err := http.NewRequestWithContext(c.Request.Context(),c.Request.Method,target,body)
 if err != nil { jsonMsg(c,"Proxy remote panel API",err); return }
 req.Header.Set("Authorization","Bearer "+bearer)
 for _, key := range []string{"Content-Type","Accept"} { if value:=c.GetHeader(key); value!="" { req.Header.Set(key,value) } }
 transport := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: !node.TLSVerify}}
 client:=&http.Client{Transport: transport, Timeout:30*time.Second,CheckRedirect:func(*http.Request,[]*http.Request)error{return http.ErrUseLastResponse}}
 resp,err:=client.Do(req); if err!=nil { jsonMsg(c,"Proxy remote panel API",err); return }
 defer resp.Body.Close()
 c.Header("Content-Type",resp.Header.Get("Content-Type"))
 c.Status(resp.StatusCode)
 _,_ = io.Copy(c.Writer,io.LimitReader(resp.Body,8<<20))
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
