package controller

import (
 "crypto/tls"
 "net/http"
 "net/http/httptest"
 "path/filepath"
 "strings"
 "testing"

 "github.com/gin-gonic/gin"
 "github.com/mhsanaei/3x-ui/v2/database"
 "github.com/mhsanaei/3x-ui/v2/database/model"
 "github.com/mhsanaei/3x-ui/v2/web/session"
)

func TestPanelBearerAuthenticatesOnlyOverTLSAndAsSuperAdmin(t *testing.T) {
 gin.SetMode(gin.TestMode)
 if err:=database.InitDB(filepath.Join(t.TempDir(),"panel-api-token.db"));err!=nil{t.Fatal(err)}
 t.Cleanup(func(){if err:=database.CloseDB();err!=nil{t.Error(err)}})
 var user model.User
 if err:=database.GetDB().Where("is_super_admin = ?",true).First(&user).Error;err!=nil{t.Fatal(err)}
 raw:="amin_api_"+strings.Repeat("c",64)
 token:=model.PanelAPIToken{UserID:user.Id,Name:"test",TokenHash:panelTokenDigest(raw),Enabled:true}
 if err:=database.GetDB().Create(&token).Error;err!=nil{t.Fatal(err)}
 r:=gin.New()
 r.GET("/protected",func(c *gin.Context){if !authenticatePanelBearer(c){c.AbortWithStatus(http.StatusUnauthorized);return}; if session.GetLoginUser(c)==nil{c.AbortWithStatus(http.StatusUnauthorized);return};c.Status(http.StatusNoContent)})
 plain:=httptest.NewRequest(http.MethodGet,"/protected",nil);plain.Header.Set("Authorization","Bearer "+raw)
 plainRec:=httptest.NewRecorder();r.ServeHTTP(plainRec,plain)
 if plainRec.Code!=http.StatusUnauthorized{t.Fatalf("cleartext bearer status=%d; want 401",plainRec.Code)}
 secure:=httptest.NewRequest(http.MethodGet,"/protected",nil);secure.TLS=&tls.ConnectionState{};secure.Header.Set("Authorization","Bearer "+raw)
 secureRec:=httptest.NewRecorder();r.ServeHTTP(secureRec,secure)
 if secureRec.Code!=http.StatusNoContent{t.Fatalf("TLS bearer status=%d; want 204",secureRec.Code)}
 if err:=database.GetDB().Model(&model.PanelAPIToken{}).Where("id = ?",token.ID).Update("enabled",false).Error;err!=nil{t.Fatal(err)}
 revoked:=httptest.NewRequest(http.MethodGet,"/protected",nil);revoked.TLS=&tls.ConnectionState{};revoked.Header.Set("Authorization","Bearer "+raw)
 revokedRec:=httptest.NewRecorder();r.ServeHTTP(revokedRec,revoked)
 if revokedRec.Code!=http.StatusUnauthorized{t.Fatalf("revoked bearer status=%d; want 401",revokedRec.Code)}
}
