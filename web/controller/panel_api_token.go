package controller

import (
 "crypto/rand"
 "crypto/sha256"
 "encoding/hex"
 "errors"
 "strings"
 "time"

 "github.com/gin-gonic/gin"
 "github.com/mhsanaei/3x-ui/v2/database"
 "github.com/mhsanaei/3x-ui/v2/database/model"
 "github.com/mhsanaei/3x-ui/v2/web/session"
)

type panelTokenForm struct { Name string `json:"name" form:"name" binding:"required"` }

func panelTokenDigest(raw string) string { sum:=sha256.Sum256([]byte(raw)); return hex.EncodeToString(sum[:]) }

func newPanelAPIToken() (string,error) {
 b:=make([]byte,32); if _,err:=rand.Read(b); err!=nil{return "",err}
 return "amin_api_"+hex.EncodeToString(b),nil
}

type PanelAPITokenController struct{}
func (a *PanelAPITokenController) initRouter(g *gin.RouterGroup) {
 g.Use(requireSuperAdmin())
 g.GET("/list",a.list)
 g.POST("/create",a.create)
 g.POST("/revoke/:id",a.revoke)
}
func (a *PanelAPITokenController) list(c *gin.Context) {
 var rows []model.PanelAPIToken
 if err:=database.GetDB().Where("user_id = ?",session.GetLoginUser(c).Id).Order("id desc").Find(&rows).Error; err!=nil {jsonMsg(c,"List API tokens",err);return}
 jsonObj(c,rows,nil)
}
func (a *PanelAPITokenController) create(c *gin.Context) {
 var f panelTokenForm
 if err:=c.ShouldBind(&f);err!=nil {jsonMsg(c,"Create API token",errors.New("token name is required"));return}
 f.Name=strings.TrimSpace(f.Name); if len(f.Name)<2 || len(f.Name)>120 {jsonMsg(c,"Create API token",errors.New("token name must be between 2 and 120 characters"));return}
 raw,err:=newPanelAPIToken();if err!=nil{jsonMsg(c,"Create API token",err);return}
 row:=model.PanelAPIToken{UserID:session.GetLoginUser(c).Id,Name:f.Name,TokenHash:panelTokenDigest(raw),Enabled:true}
 if err=database.GetDB().Create(&row).Error;err!=nil{jsonMsg(c,"Create API token",err);return}
 jsonObj(c,gin.H{"token":raw,"item":row},nil)
}
func (a *PanelAPITokenController) revoke(c *gin.Context) {
 id:=strings.TrimSpace(c.Param("id")); user:=session.GetLoginUser(c)
 res:=database.GetDB().Model(&model.PanelAPIToken{}).Where("id = ? AND user_id = ?",id,user.Id).Update("enabled",false)
 if res.Error!=nil{jsonMsg(c,"Revoke API token",res.Error);return}; if res.RowsAffected==0{jsonMsg(c,"Revoke API token",errors.New("token not found"));return}
 jsonMsg(c,"API token revoked",nil)
}

func authenticatePanelBearer(c *gin.Context) bool {
 if c.Request.TLS == nil { return false }
 header:=strings.TrimSpace(c.GetHeader("Authorization")); if !strings.HasPrefix(header,"Bearer "){return false}
 raw:=strings.TrimSpace(strings.TrimPrefix(header,"Bearer ")); if len(raw)!=73 || !strings.HasPrefix(raw,"amin_api_"){return false}
 digest:=panelTokenDigest(raw); var token model.PanelAPIToken
 if err:=database.GetDB().Where("token_hash = ? AND enabled = ?",digest,true).First(&token).Error;err!=nil{return false}
 var user model.User
 if err:=database.GetDB().Where("id = ? AND enable = ? AND is_super_admin = ?",token.UserID,true,true).First(&user).Error;err!=nil{return false}
 _=database.GetDB().Model(&token).Update("last_used_at",time.Now().Unix()).Error
 session.SetRequestLoginUser(c,&user)
 return true
}
