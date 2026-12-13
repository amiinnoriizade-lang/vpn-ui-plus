package model

import "time"

// PanelAPIToken is a revocable bearer credential for the panel's authenticated API.
// Only a SHA-256 digest is persisted; the raw token is displayed once at creation.
type PanelAPIToken struct {
 ID uint `json:"id" gorm:"primaryKey;autoIncrement"`
 UserID int `json:"userId" gorm:"not null;index"`
 Name string `json:"name" gorm:"size:120;not null"`
 TokenHash string `json:"-" gorm:"size:64;uniqueIndex;not null"`
 Enabled bool `json:"enabled" gorm:"not null;default:true;index"`
 LastUsedAt int64 `json:"lastUsedAt" gorm:"not null;default:0"`
 CreatedAt time.Time `json:"createdAt" gorm:"autoCreateTime"`
}
