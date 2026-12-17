package sub

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/mhsanaei/3x-ui/v2/database/model"
)

// SubscriptionConnectionField is one credential or endpoint value shown on the
// browser-only subscription information page.
type SubscriptionConnectionField struct {
	Label string `json:"label"`
	Value string `json:"value"`
}

// SubscriptionConnectionCard carries the authoritative protocol identity for a
// username/password VPN. Its Link is used only to match and suppress the synthetic
// Trojan-compatible placeholder in the raw subscription list; it is never shown as
// an importable proxy link on the browser page.
type SubscriptionConnectionCard struct {
	Key      string                       `json:"key"`
	Link     string                       `json:"link"`
	Protocol string                       `json:"protocol"`
	Name     string                       `json:"name"`
	Host     string                       `json:"host"`
	Port     int                          `json:"port"`
	Fields   []SubscriptionConnectionField `json:"fields"`
}

// CredentialCards returns a base64-encoded JSON view model for credential-based VPN
// accounts belonging to subId. Protocol identity and credentials come directly from
// the inbound/client models, never from parsing the synthetic trojan:// URI.
func (s *SubService) CredentialCards(subId, host string) string {
	scoped := s.forResponse()
	scoped.address = host
	inbounds, err := scoped.getInboundsBySubId(subId)
	if err != nil || len(inbounds) == 0 {
		return ""
	}

	cards := make([]SubscriptionConnectionCard, 0)
	for _, inbound := range inbounds {
		switch inbound.Protocol {
		case model.OPENVPN, model.L2TP, model.PPTP, model.OPENCONNECT, model.SSTP, model.IKEV2:
		default:
			continue
		}

		clients, err := scoped.inboundService.GetClients(inbound)
		if err != nil {
			continue
		}
		var settings map[string]any
		_ = json.Unmarshal([]byte(inbound.Settings), &settings)

		server := strings.TrimSpace(inbound.Listen)
		if server == "" || server == "0.0.0.0" || server == "::" || server == "[::]" {
			server = host
		}
		for _, client := range clients {
			if !client.Enable || client.SubID != subId {
				continue
			}
			name := strings.TrimSpace(inbound.Remark)
			if name == "" {
				name = client.Email
			}
			card := SubscriptionConnectionCard{
				Key:      fmt.Sprintf("%s-%d-%s", inbound.Protocol, inbound.Id, client.Email),
				Link:     scoped.genConnectionCard(inbound, client.Email),
				Protocol: protocolLabel(inbound.Protocol),
				Name:     name,
				Host:     server,
				Port:     inbound.Port,
				Fields: []SubscriptionConnectionField{
					{Label: "Server address", Value: server},
					{Label: "Server port", Value: fmt.Sprint(inbound.Port)},
					{Label: "Username", Value: client.Email},
				},
			}
			if client.Password != "" {
				card.Fields = append(card.Fields, SubscriptionConnectionField{Label: "Password", Value: client.Password})
			}

			switch inbound.Protocol {
			case model.L2TP:
				enabled, _ := settings["ipsecEnable"].(bool)
				if enabled {
					card.Fields = append(card.Fields, SubscriptionConnectionField{Label: "IPsec", Value: "Enabled"})
					if psk, _ := settings["ipsecPsk"].(string); strings.TrimSpace(psk) != "" {
						card.Fields = append(card.Fields, SubscriptionConnectionField{Label: "IPsec PSK", Value: psk})
					}
				} else {
					card.Fields = append(card.Fields, SubscriptionConnectionField{Label: "IPsec", Value: "Disabled"})
				}
			case model.IKEV2:
				if mode, _ := settings["authMode"].(string); mode == "psk" {
					if psk, _ := settings["psk"].(string); strings.TrimSpace(psk) != "" {
						card.Fields = append(card.Fields, SubscriptionConnectionField{Label: "IPsec PSK", Value: psk})
					}
				}
			}
			cards = append(cards, card)
		}
	}
	if len(cards) == 0 {
		return ""
	}
	payload, err := json.Marshal(cards)
	if err != nil {
		return ""
	}
	return base64.StdEncoding.EncodeToString(payload)
}
