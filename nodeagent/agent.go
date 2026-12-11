// Package nodeagent runs the read-only execution-side API on a managed VPN-UI node.
package nodeagent

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/mhsanaei/3x-ui/v2/config"
	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
)

type heartbeat struct {
	Version string `json:"version"`
}

func tokenDigest(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func bearerMatches(c *gin.Context, digest string) bool {
	header := strings.TrimSpace(c.GetHeader("Authorization"))
	if !strings.HasPrefix(header, "Bearer ") {
		return false
	}
	got := strings.TrimSpace(strings.TrimPrefix(header, "Bearer "))
	return len(got) == len(digest) && subtle.ConstantTimeCompare([]byte(got), []byte(digest)) == 1
}

func requiredEnv(key string) (string, error) {
	value := strings.TrimSpace(os.Getenv(key))
	if value == "" {
		return "", fmt.Errorf("%s is required", key)
	}
	return value, nil
}

// Run starts the node's TLS API. The node token is supplied through the service
// environment; only its digest is accepted on Master->Node requests. Heartbeats
// use the original token in the reverse direction, where the Master stores its
// digest. No token is written to disk or logged by this process.
func Run() error {
	token, err := requiredEnv("VPNUI_NODE_TOKEN")
	if err != nil {
		return err
	}
	masterURL, err := requiredEnv("VPNUI_NODE_MASTER_URL")
	if err != nil {
		return err
	}
	certFile, err := requiredEnv("VPNUI_NODE_TLS_CERT")
	if err != nil {
		return err
	}
	keyFile, err := requiredEnv("VPNUI_NODE_TLS_KEY")
	if err != nil {
		return err
	}
	if !strings.HasPrefix(token, "vupn_") || len(token) < 40 || len(token) > 128 {
		return errors.New("VPNUI_NODE_TOKEN has an invalid format")
	}
	if !strings.HasPrefix(strings.ToLower(masterURL), "https://") {
		return errors.New("VPNUI_NODE_MASTER_URL must use https://")
	}
	listen := strings.TrimSpace(os.Getenv("VPNUI_NODE_LISTEN"))
	if listen == "" {
		listen = ":8443"
	}
	if err := database.InitDB(config.GetDBPath()); err != nil {
		return fmt.Errorf("initialize node database: %w", err)
	}
	defer database.CloseDB()

	digest := tokenDigest(token)
	gin.SetMode(gin.ReleaseMode)
	router := gin.New()
	router.Use(gin.Recovery())
	auth := func(c *gin.Context) {
		if !bearerMatches(c, digest) {
			c.AbortWithStatus(http.StatusUnauthorized)
			return
		}
		c.Next()
	}
	router.GET("/node-api/v1/health", auth, func(c *gin.Context) {
		hostname, _ := os.Hostname()
		c.JSON(http.StatusOK, gin.H{
			"success": true, "hostname": hostname, "version": config.GetVersion(),
			"capabilities": []string{"health.read", "inbounds.read"},
		})
	})
	router.GET("/node-api/v1/inbounds", auth, func(c *gin.Context) {
		var inbounds []model.Inbound
		if err := database.GetDB().Order("id asc").Find(&inbounds).Error; err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"success": false, "error": "could not read node inbounds"})
			return
		}
		c.JSON(http.StatusOK, gin.H{"success": true, "inbounds": inbounds})
	})

	client := &http.Client{Timeout: 10 * time.Second}
	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		send := func() {
			body, _ := json.Marshal(heartbeat{Version: config.GetVersion()})
			req, e := http.NewRequest(http.MethodPost, strings.TrimRight(masterURL, "/")+"/node-api/v1/heartbeat", bytes.NewReader(body))
			if e != nil {
				return
			}
			req.Header.Set("Authorization", "Bearer "+token)
			req.Header.Set("Content-Type", "application/json")
			resp, e := client.Do(req)
			if e == nil {
				resp.Body.Close()
			}
		}
		send()
		for range ticker.C {
			send()
		}
	}()

	server := &http.Server{
		Addr:              listen,
		Handler:           router,
		ReadHeaderTimeout: 5 * time.Second,
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS12},
	}
	return server.ListenAndServeTLS(certFile, keyFile)
}
