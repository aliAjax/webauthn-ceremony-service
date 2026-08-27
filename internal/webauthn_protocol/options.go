package webauthn_protocol

import (
	"encoding/base64"
	"errors"
	"net/url"
	"strings"
	"time"
)

type PublicKeyCredentialDescriptor struct {
	Type       string   `json:"type"`
	ID         string   `json:"id"`
	Transports []string `json:"transports,omitempty"`
}
type CredentialParameter struct {
	Type string `json:"type"`
	Alg  int    `json:"alg"`
}
type RPIdentity struct{ ID, Name string }
type UserIdentity struct{ ID, Name, DisplayName string }
type AuthenticatorSelection struct {
	Attachment         string `json:"authenticatorAttachment,omitempty"`
	ResidentKey        string `json:"residentKey"`
	RequireResidentKey bool   `json:"requireResidentKey"`
	UserVerification   string `json:"userVerification"`
}
type CreationOptions struct {
	Challenge   string                          `json:"challenge"`
	RP          RPIdentity                      `json:"rp"`
	User        UserIdentity                    `json:"user"`
	Parameters  []CredentialParameter           `json:"pubKeyCredParams"`
	Timeout     int                             `json:"timeout"`
	Exclude     []PublicKeyCredentialDescriptor `json:"excludeCredentials,omitempty"`
	Selection   AuthenticatorSelection          `json:"authenticatorSelection"`
	Attestation string                          `json:"attestation"`
}
type RequestOptions struct {
	Challenge        string                          `json:"challenge"`
	RPID             string                          `json:"rpId"`
	Timeout          int                             `json:"timeout"`
	Allow            []PublicKeyCredentialDescriptor `json:"allowCredentials,omitempty"`
	UserVerification string                          `json:"userVerification"`
}

func BuildCreation(challenge []byte, rp RPIdentity, user UserIdentity, exclude []PublicKeyCredentialDescriptor, ttl time.Duration, discoverable, uv bool) CreationOptions {
	resident := "discouraged"
	if discoverable {
		resident = "preferred"
	}
	verification := "preferred"
	if uv {
		verification = "required"
	}
	return CreationOptions{Challenge: base64.RawURLEncoding.EncodeToString(challenge), RP: rp, User: user, Parameters: []CredentialParameter{{"public-key", -7}, {"public-key", -257}, {"public-key", -8}}, Timeout: int(ttl / time.Millisecond), Exclude: append([]PublicKeyCredentialDescriptor(nil), exclude...), Selection: AuthenticatorSelection{ResidentKey: resident, RequireResidentKey: false, UserVerification: verification}, Attestation: "direct"}
}
func BuildRequest(challenge []byte, rpid string, allow []PublicKeyCredentialDescriptor, ttl time.Duration, uv bool) RequestOptions {
	verification := "preferred"
	if uv {
		verification = "required"
	}
	return RequestOptions{Challenge: base64.RawURLEncoding.EncodeToString(challenge), RPID: rpid, Timeout: int(ttl / time.Millisecond), Allow: append([]PublicKeyCredentialDescriptor(nil), allow...), UserVerification: verification}
}
func ValidateRPID(rpid string) error {
	if len(rpid) == 0 || len(rpid) > 253 {
		return errors.New("invalid_rp_id_length")
	}
	if strings.Contains(rpid, ":") || strings.HasPrefix(rpid, ".") || strings.HasSuffix(rpid, ".") {
		return errors.New("invalid_rp_id")
	}
	labels := strings.Split(rpid, ".")
	for _, l := range labels {
		if l == "" || len(l) > 63 || strings.HasPrefix(l, "-") || strings.HasSuffix(l, "-") {
			return errors.New("invalid_rp_id_label")
		}
	}
	return nil
}
func ValidateOrigin(origin, rpid string, allowHTTP bool) error {
	u, e := url.Parse(origin)
	if e != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("invalid_origin")
	}
	if u.Scheme != "https" && !(allowHTTP && u.Scheme == "http") {
		return errors.New("insecure_origin")
	}
	host := strings.ToLower(u.Hostname())
	rp := strings.ToLower(rpid)
	if host != rp && !strings.HasSuffix(host, "."+rp) {
		return errors.New("origin_outside_rp_scope")
	}
	return nil
}
func ValidateCredentialDescriptor(v PublicKeyCredentialDescriptor) error {
	if v.Type != "public-key" {
		return errors.New("unsupported_credential_type")
	}
	id, e := base64.RawURLEncoding.DecodeString(v.ID)
	if e != nil || len(id) < 16 || len(id) > 4096 {
		return errors.New("invalid_credential_id")
	}
	for _, t := range v.Transports {
		switch t {
		case "usb", "nfc", "ble", "internal", "hybrid":
		default:
			return errors.New("unsupported_transport")
		}
	}
	return nil
}
