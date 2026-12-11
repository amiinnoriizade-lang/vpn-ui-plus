package nodeagent

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestBearerMatchesRequiresDigestNotPlaintext(t *testing.T) {
	gin.SetMode(gin.TestMode)
	token := "vupn_" + strings.Repeat("a", 64)
	digest := tokenDigest(token)

	tests := []struct {
		name   string
		header string
		want   bool
	}{
		{name: "master stored digest", header: "Bearer " + digest, want: true},
		{name: "raw enrollment token is not accepted on node API", header: "Bearer " + token, want: false},
		{name: "missing bearer", header: "", want: false},
		{name: "wrong digest", header: "Bearer " + strings.Repeat("0", 64), want: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := gin.New()
			got := false
			r.GET("/check", func(c *gin.Context) {
				got = bearerMatches(c, digest)
				c.Status(http.StatusNoContent)
			})
			req := httptest.NewRequest(http.MethodGet, "/check", nil)
			if tc.header != "" {
				req.Header.Set("Authorization", tc.header)
			}
			r.ServeHTTP(httptest.NewRecorder(), req)
			if got != tc.want {
				t.Fatalf("bearerMatches() = %v; want %v", got, tc.want)
			}
		})
	}
}
