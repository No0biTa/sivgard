package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/ai-guardrails/platform/services/control-plane/internal/auth"
	"github.com/ai-guardrails/platform/services/control-plane/internal/ldapclient"
	"github.com/ai-guardrails/platform/services/control-plane/internal/secretbox"
	"github.com/ai-guardrails/platform/services/control-plane/internal/store"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
)

type userSessionCtxKey struct{}

func userFromContext(ctx context.Context) (*store.UserSessionAuthRecord, bool) {
	rec, ok := ctx.Value(userSessionCtxKey{}).(*store.UserSessionAuthRecord)
	return rec, ok
}

func decodeLargeJSON(w http.ResponseWriter, r *http.Request, maxBytes int64, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	return dec.Decode(dst)
}

/* -------------------------------------------------------------------------- */
/* Admin Portal Users & LDAP Management (/admin/v1/users, /admin/v1/ldap)     */
/* -------------------------------------------------------------------------- */

func (cp *ControlPlane) handleAdminListUsers(w http.ResponseWriter, r *http.Request) {
	reqID := reqIDFromCtx(r.Context())
	p, _ := auth.FromContext(r.Context())
	items, err := cp.store.ListPortalUsers(r.Context(), p.TenantID)
	if err != nil {
		writeAdminError(w, http.StatusInternalServerError, "internal_error", "Unable to list portal users", reqID)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (cp *ControlPlane) handleAdminCreateUser(w http.ResponseWriter, r *http.Request) {
	reqID := reqIDFromCtx(r.Context())
	p, _ := auth.FromContext(r.Context())
	var body struct {
		Username    string `json:"username"`
		Email       string `json:"email"`
		DisplayName string `json:"display_name"`
		Password    string `json:"password"`
		Role        string `json:"role"`
	}
	if err := decodeStrictJSON(r, &body); err != nil {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", err.Error(), reqID)
		return
	}
	username := strings.TrimSpace(body.Username)
	if len(username) < 2 || len(username) > 64 {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", "username must be 2..64 characters", reqID)
		return
	}
	display := strings.TrimSpace(body.DisplayName)
	if display == "" {
		display = username
	}
	role := strings.TrimSpace(body.Role)
	if role == "" {
		role = "user"
	}
	if role != "user" && role != "power_user" {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", "role must be user or power_user", reqID)
		return
	}
	pwHash, err := auth.HashUserPassword(body.Password)
	if err != nil {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", err.Error(), reqID)
		return
	}
	item, err := cp.store.CreatePortalUser(r.Context(), p.TenantID, username, strings.TrimSpace(body.Email), display, pwHash, role, p.ActorID)
	if err != nil {
		writeAdminError(w, http.StatusConflict, "conflict", "Unable to create user (username may already exist)", reqID)
		return
	}
	writeJSON(w, http.StatusCreated, item)
}

func (cp *ControlPlane) handleAdminUpdateUser(w http.ResponseWriter, r *http.Request) {
	reqID := reqIDFromCtx(r.Context())
	p, _ := auth.FromContext(r.Context())
	userID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", "invalid user UUID", reqID)
		return
	}
	var body struct {
		DisplayName string `json:"display_name"`
		Email       string `json:"email"`
		Password    string `json:"password"`
		Role        string `json:"role"`
		Status      string `json:"status"`
	}
	if err := decodeStrictJSON(r, &body); err != nil {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", err.Error(), reqID)
		return
	}
	if body.Role == "" {
		body.Role = "user"
	}
	if body.Status == "" {
		body.Status = "active"
	}
	if (body.Role != "user" && body.Role != "power_user") || (body.Status != "active" && body.Status != "suspended") {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", "invalid role or status", reqID)
		return
	}
	pwHash := ""
	if body.Password != "" {
		pwHash, err = auth.HashUserPassword(body.Password)
		if err != nil {
			writeAdminError(w, http.StatusBadRequest, "invalid_request", err.Error(), reqID)
			return
		}
	}
	item, err := cp.store.UpdatePortalUser(r.Context(), p.TenantID, userID, strings.TrimSpace(body.DisplayName), strings.TrimSpace(body.Email), pwHash, body.Role, body.Status, p.ActorID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeAdminError(w, http.StatusNotFound, "not_found", "User not found", reqID)
			return
		}
		writeAdminError(w, http.StatusInternalServerError, "internal_error", "Unable to update user", reqID)
		return
	}
	writeJSON(w, http.StatusOK, item)
}

func (cp *ControlPlane) handleAdminDeleteUser(w http.ResponseWriter, r *http.Request) {
	reqID := reqIDFromCtx(r.Context())
	p, _ := auth.FromContext(r.Context())
	userID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", "invalid user UUID", reqID)
		return
	}
	if err := cp.store.DeletePortalUser(r.Context(), p.TenantID, userID, p.ActorID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeAdminError(w, http.StatusNotFound, "not_found", "User not found", reqID)
			return
		}
		writeAdminError(w, http.StatusInternalServerError, "internal_error", "Unable to delete user", reqID)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (cp *ControlPlane) handleAdminGetLDAP(w http.ResponseWriter, r *http.Request) {
	reqID := reqIDFromCtx(r.Context())
	p, _ := auth.FromContext(r.Context())
	cfg, err := cp.store.GetLDAPConfig(r.Context(), p.TenantID)
	if err != nil {
		writeAdminError(w, http.StatusInternalServerError, "internal_error", "Unable to load LDAP config", reqID)
		return
	}
	writeJSON(w, http.StatusOK, cfg)
}

func (cp *ControlPlane) handleAdminUpdateLDAP(w http.ResponseWriter, r *http.Request) {
	reqID := reqIDFromCtx(r.Context())
	p, _ := auth.FromContext(r.Context())
	var body struct {
		Enabled            bool   `json:"enabled"`
		Host               string `json:"host"`
		Port               int    `json:"port"`
		UseTLS             bool   `json:"use_tls"`
		StartTLS           bool   `json:"start_tls"`
		InsecureSkipVerify bool   `json:"insecure_skip_verify"`
		BaseDN             string `json:"base_dn"`
		BindDN             string `json:"bind_dn"`
		BindPassword       string `json:"bind_password"`
		ClearBindPassword  bool   `json:"clear_bind_password"`
		UserFilter         string `json:"user_filter"`
		UserDNTemplate     string `json:"user_dn_template"`
		DefaultDomain      string `json:"default_domain"`
		AutoProvision      bool   `json:"auto_provision"`
		UserType           string `json:"user_type"`
		SearchSubcontexts  *bool  `json:"search_subcontexts"`
		DerefAliases       bool   `json:"deref_aliases"`
		UserAttribute      string `json:"user_attribute"`
		AttrFirstName      string `json:"attr_first_name"`
		AttrLastName       string `json:"attr_last_name"`
		AttrEmail          string `json:"attr_email"`
	}
	if err := decodeStrictJSON(r, &body); err != nil {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", err.Error(), reqID)
		return
	}
	host := strings.TrimSpace(body.Host)
	if host == "" {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", "host is required", reqID)
		return
	}
	if body.Port <= 0 || body.Port > 65535 {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", "port must be 1..65535", reqID)
		return
	}
	userType := strings.ToLower(strings.TrimSpace(body.UserType))
	if userType == "" {
		userType = "ad"
	}
	if userType != "ad" && userType != "openldap" {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", "user_type must be ad or openldap", reqID)
		return
	}
	searchSub := true
	if body.SearchSubcontexts != nil {
		searchSub = *body.SearchSubcontexts
	}
	userAttr := strings.TrimSpace(body.UserAttribute)
	if userAttr == "" {
		if userType == "ad" {
			userAttr = "samaccountname"
		} else {
			userAttr = "uid"
		}
	}
	firstAttr := strings.TrimSpace(body.AttrFirstName)
	if firstAttr == "" {
		firstAttr = "givenName"
	}
	lastAttr := strings.TrimSpace(body.AttrLastName)
	if lastAttr == "" {
		lastAttr = "sn"
	}
	emailAttr := strings.TrimSpace(body.AttrEmail)
	if emailAttr == "" {
		emailAttr = "userPrincipalName,mail"
	}
	var cipher, last4 string
	if body.BindPassword != "" {
		var err error
		cipher, err = secretbox.Encrypt(body.BindPassword, cp.providerSecretKey)
		if err != nil {
			writeAdminError(w, http.StatusInternalServerError, "internal_error", "Failed encrypting bind password", reqID)
			return
		}
		last4 = secretbox.Last4(body.BindPassword)
	}
	updated, err := cp.store.UpdateLDAPConfig(r.Context(), p.TenantID, store.LDAPConfigUpdateInput{
		Enabled:                body.Enabled,
		Host:                   host,
		Port:                   body.Port,
		UseTLS:                 body.UseTLS,
		StartTLS:               body.StartTLS,
		InsecureSkipVerify:     body.InsecureSkipVerify,
		BaseDN:                 strings.TrimSpace(body.BaseDN),
		BindDN:                 strings.TrimSpace(body.BindDN),
		BindPasswordCiphertext: cipher,
		BindPasswordLast4:      last4,
		ClearBindPassword:      body.ClearBindPassword,
		UserFilter:             strings.TrimSpace(body.UserFilter),
		UserDNTemplate:         strings.TrimSpace(body.UserDNTemplate),
		DefaultDomain:          strings.TrimSpace(body.DefaultDomain),
		AutoProvision:          body.AutoProvision,
		UserType:               userType,
		SearchSubcontexts:      searchSub,
		DerefAliases:           body.DerefAliases,
		UserAttribute:          userAttr,
		AttrFirstName:          firstAttr,
		AttrLastName:           lastAttr,
		AttrEmail:              emailAttr,
	}, p.ActorID)
	if err != nil {
		writeAdminError(w, http.StatusInternalServerError, "internal_error", "Unable to save LDAP config", reqID)
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func (cp *ControlPlane) handleAdminTestLDAP(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	var override struct {
		Host               string `json:"host"`
		Port               int    `json:"port"`
		UseTLS             *bool  `json:"use_tls"`
		StartTLS           *bool  `json:"start_tls"`
		InsecureSkipVerify *bool  `json:"insecure_skip_verify"`
		BaseDN             string `json:"base_dn"`
		BindDN             *string `json:"bind_dn"`
		BindPassword       string `json:"bind_password"`
		UserType           string `json:"user_type"`
		SearchSubcontexts  *bool  `json:"search_subcontexts"`
		DerefAliases       *bool  `json:"deref_aliases"`
		UserAttribute      string `json:"user_attribute"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 16384)).Decode(&override)

	rec, err := cp.store.GetLDAPConfigWithSecret(r.Context(), p.TenantID)
	if err != nil {
		writeAdminError(w, http.StatusInternalServerError, "internal_error", "Unable to load LDAP config", reqIDFromCtx(r.Context()))
		return
	}
	bindPw := ""
	if rec.BindPasswordCiphertext != "" {
		bindPw, _ = secretbox.Decrypt(rec.BindPasswordCiphertext, cp.providerSecretKey)
	}
	cfg := ldapclient.Config{
		Enabled:            rec.Config.Enabled,
		Host:               rec.Config.Host,
		Port:               rec.Config.Port,
		UseTLS:             rec.Config.UseTLS,
		StartTLS:           rec.Config.StartTLS,
		InsecureSkipVerify: rec.Config.InsecureSkipVerify,
		BaseDN:             rec.Config.BaseDN,
		BindDN:             rec.Config.BindDN,
		BindPassword:       bindPw,
		UserFilter:         rec.Config.UserFilter,
		UserDNTemplate:     rec.Config.UserDNTemplate,
		DefaultDomain:      rec.Config.DefaultDomain,
		UserType:           rec.Config.UserType,
		SearchSubcontexts:  rec.Config.SearchSubcontexts,
		DerefAliases:       rec.Config.DerefAliases,
		UserAttribute:      rec.Config.UserAttribute,
		AttrFirstName:      rec.Config.AttrFirstName,
		AttrLastName:       rec.Config.AttrLastName,
		AttrEmail:          rec.Config.AttrEmail,
	}
	if strings.TrimSpace(override.Host) != "" {
		cfg.Host = strings.TrimSpace(override.Host)
	}
	if override.Port > 0 {
		cfg.Port = override.Port
	}
	if override.UseTLS != nil {
		cfg.UseTLS = *override.UseTLS
	}
	if override.StartTLS != nil {
		cfg.StartTLS = *override.StartTLS
	}
	if override.InsecureSkipVerify != nil {
		cfg.InsecureSkipVerify = *override.InsecureSkipVerify
	}
	if strings.TrimSpace(override.BaseDN) != "" {
		cfg.BaseDN = strings.TrimSpace(override.BaseDN)
	}
	if override.BindDN != nil {
		cfg.BindDN = strings.TrimSpace(*override.BindDN)
	}
	if override.BindPassword != "" {
		cfg.BindPassword = override.BindPassword
	}
	if strings.TrimSpace(override.UserType) != "" {
		cfg.UserType = strings.TrimSpace(override.UserType)
	}
	if override.SearchSubcontexts != nil {
		cfg.SearchSubcontexts = *override.SearchSubcontexts
	}
	if override.DerefAliases != nil {
		cfg.DerefAliases = *override.DerefAliases
	}
	if strings.TrimSpace(override.UserAttribute) != "" {
		cfg.UserAttribute = strings.TrimSpace(override.UserAttribute)
	}
	res := ldapclient.TestConnection(r.Context(), cfg)
	writeJSON(w, http.StatusOK, res)
}

/* -------------------------------------------------------------------------- */
/* End-User Chat Portal Auth & BFF (/user/v1/*)                               */
/* -------------------------------------------------------------------------- */

func (cp *ControlPlane) userAuthMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqID := reqIDFromCtx(r.Context())
		h := strings.TrimSpace(r.Header.Get("Authorization"))
		if !strings.HasPrefix(strings.ToLower(h), "bearer ") {
			writeAdminError(w, http.StatusUnauthorized, "unauthorized", "Missing Bearer session token", reqID)
			return
		}
		tok := strings.TrimSpace(h[len("Bearer "):])
		if tok == "" {
			writeAdminError(w, http.StatusUnauthorized, "unauthorized", "Empty Bearer token", reqID)
			return
		}
		hash := auth.HashAPIKey(tok, cp.pepper)
		sess, err := cp.store.ResolveUserSession(r.Context(), hash)
		if err != nil {
			writeAdminError(w, http.StatusUnauthorized, "unauthorized", "Invalid or expired user session", reqID)
			return
		}
		ctx := context.WithValue(r.Context(), userSessionCtxKey{}, sess)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (cp *ControlPlane) handleUserAuthMethods(w http.ResponseWriter, r *http.Request) {
	settings, _ := cp.store.GetTenantSettings(r.Context(), cp.defaultTenant)
	ldapRec, _ := cp.store.GetLDAPConfig(r.Context(), cp.defaultTenant)
	tenantName := "Default Enterprise Tenant"
	env := "production"
	if settings != nil {
		if settings.TenantName != "" {
			tenantName = settings.TenantName
		}
		if settings.Environment != "" {
			env = settings.Environment
		}
	}
	ldapEnabled := false
	ldapHost := "ldap.example.local"
	ldapPort := 389
	if ldapRec != nil {
		ldapEnabled = ldapRec.Enabled
		ldapHost = ldapRec.Host
		ldapPort = ldapRec.Port
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"tenant_name":   tenantName,
		"environment":   env,
		"local_enabled": true,
		"ldap_enabled":  ldapEnabled,
		"ldap_host":     ldapHost,
		"ldap_port":     ldapPort,
	})
}

func (cp *ControlPlane) handleUserLogin(w http.ResponseWriter, r *http.Request) {
	reqID := reqIDFromCtx(r.Context())
	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Mode     string `json:"mode"` // auto | local | ldap
	}
	if err := decodeStrictJSON(r, &body); err != nil {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", err.Error(), reqID)
		return
	}
	username := strings.TrimSpace(body.Username)
	password := body.Password
	mode := strings.ToLower(strings.TrimSpace(body.Mode))
	if mode == "" {
		mode = "auto"
	}
	if username == "" || password == "" {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", "username and password are required", reqID)
		return
	}
	if mode != "auto" && mode != "local" && mode != "ldap" {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", "mode must be auto, local, or ldap", reqID)
		return
	}

	var loggedInUser *store.PortalUserItem

	// Try Local login first when mode is auto or local
	if mode == "auto" || mode == "local" {
		rec, err := cp.store.GetPortalUserForLogin(r.Context(), cp.defaultTenant, username)
		if err == nil && rec.User.AuthSource == "local" {
			if rec.User.Status != "active" || rec.TenantStatus != "active" {
				writeAdminError(w, http.StatusForbidden, "account_suspended", "User account is suspended", reqID)
				return
			}
			if auth.VerifyUserPassword(password, rec.PasswordHash) {
				u := rec.User
				loggedInUser = &u
			} else if mode == "local" {
				writeAdminError(w, http.StatusUnauthorized, "invalid_credentials", "Invalid username or password", reqID)
				return
			}
		} else if mode == "local" {
			writeAdminError(w, http.StatusUnauthorized, "invalid_credentials", "Invalid username or password", reqID)
			return
		}
	}

	// Try LDAP when local did not authenticate and mode is auto or ldap
	if loggedInUser == nil && (mode == "auto" || mode == "ldap") {
		ldapRec, err := cp.store.GetLDAPConfigWithSecret(r.Context(), cp.defaultTenant)
		if err != nil || !ldapRec.Config.Enabled {
			writeAdminError(w, http.StatusUnauthorized, "invalid_credentials", "Invalid credentials or LDAP is disabled", reqID)
			return
		}
		bindPw := ""
		if ldapRec.BindPasswordCiphertext != "" {
			bindPw, _ = secretbox.Decrypt(ldapRec.BindPasswordCiphertext, cp.providerSecretKey)
		}
		info, lErr := ldapclient.Authenticate(r.Context(), ldapclient.Config{
			Enabled:            ldapRec.Config.Enabled,
			Host:               ldapRec.Config.Host,
			Port:               ldapRec.Config.Port,
			UseTLS:             ldapRec.Config.UseTLS,
			StartTLS:           ldapRec.Config.StartTLS,
			InsecureSkipVerify: ldapRec.Config.InsecureSkipVerify,
			BaseDN:             ldapRec.Config.BaseDN,
			BindDN:             ldapRec.Config.BindDN,
			BindPassword:       bindPw,
			UserFilter:         ldapRec.Config.UserFilter,
			UserDNTemplate:     ldapRec.Config.UserDNTemplate,
			DefaultDomain:      ldapRec.Config.DefaultDomain,
			UserType:           ldapRec.Config.UserType,
			SearchSubcontexts:  ldapRec.Config.SearchSubcontexts,
			DerefAliases:       ldapRec.Config.DerefAliases,
			UserAttribute:      ldapRec.Config.UserAttribute,
			AttrFirstName:      ldapRec.Config.AttrFirstName,
			AttrLastName:       ldapRec.Config.AttrLastName,
			AttrEmail:          ldapRec.Config.AttrEmail,
		}, username, password)
		if lErr != nil {
			cp.logger.Info("ldap authentication failed", "request_id", reqID, "username", username, "error", lErr.Error())
			if mode == "ldap" && (strings.Contains(lErr.Error(), "connect LDAP") || strings.Contains(lErr.Error(), "timeout")) {
				writeAdminError(w, http.StatusBadGateway, "ldap_unreachable", "Unable to reach LDAP server "+ldapRec.Config.Host+": "+lErr.Error(), reqID)
				return
			}
			writeAdminError(w, http.StatusUnauthorized, "invalid_credentials", "Invalid username or password", reqID)
			return
		}
		if !ldapRec.Config.AutoProvision {
			existing, eErr := cp.store.GetPortalUserForLogin(r.Context(), cp.defaultTenant, username)
			if eErr != nil || existing.User.Status != "active" {
				writeAdminError(w, http.StatusForbidden, "forbidden", "User not provisioned for Chat Portal", reqID)
				return
			}
		}
		u, uErr := cp.store.UpsertLDAPUser(r.Context(), cp.defaultTenant, username, info.Email, info.DisplayName, info.DN)
		if uErr != nil {
			writeAdminError(w, http.StatusInternalServerError, "internal_error", "Failed provisioning LDAP user", reqID)
			return
		}
		if u.Status != "active" {
			writeAdminError(w, http.StatusForbidden, "account_suspended", "User account is suspended", reqID)
			return
		}
		loggedInUser = u
	}

	if loggedInUser == nil {
		writeAdminError(w, http.StatusUnauthorized, "invalid_credentials", "Invalid username or password", reqID)
		return
	}

	plainTok, hashTok, err := auth.GenerateUserSessionToken(cp.pepper)
	if err != nil {
		writeAdminError(w, http.StatusInternalServerError, "internal_error", "Failed issuing session token", reqID)
		return
	}
	expiresAt := time.Now().UTC().Add(24 * time.Hour)
	if err := cp.store.CreateUserSession(r.Context(), loggedInUser.TenantID, loggedInUser.ID, hashTok, expiresAt); err != nil {
		writeAdminError(w, http.StatusInternalServerError, "internal_error", "Failed creating session", reqID)
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"session_token": plainTok,
		"expires_at":    expiresAt,
		"user":          loggedInUser,
	})
}

func (cp *ControlPlane) handleUserLogout(w http.ResponseWriter, r *http.Request) {
	sess, _ := userFromContext(r.Context())
	_ = cp.store.RevokeUserSession(r.Context(), sess.TenantID, sess.SessionID)
	writeJSON(w, http.StatusOK, map[string]string{"status": "logged_out"})
}

func (cp *ControlPlane) handleUserMe(w http.ResponseWriter, r *http.Request) {
	sess, _ := userFromContext(r.Context())
	settings, _ := cp.store.GetTenantSettings(r.Context(), sess.TenantID)
	tenantName := "Default Enterprise Tenant"
	if settings != nil && settings.TenantName != "" {
		tenantName = settings.TenantName
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"user":        sess,
		"tenant_name": tenantName,
	})
}

func (cp *ControlPlane) handleUserListModels(w http.ResponseWriter, r *http.Request) {
	reqID := reqIDFromCtx(r.Context())
	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, cp.gatewayURL+"/v1/models", nil)
	if err != nil {
		writeAdminError(w, http.StatusBadGateway, "upstream_error", "Failed creating models request", reqID)
		return
	}
	req.Header.Set("Authorization", "Bearer "+cp.gatewayChatAPIKey)
	resp, err := cp.httpClient.Do(req)
	if err != nil {
		writeAdminError(w, http.StatusBadGateway, "upstream_error", "Gateway unreachable", reqID)
		return
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
	var parsed any
	if json.Unmarshal(raw, &parsed) != nil {
		writeAdminError(w, http.StatusBadGateway, "upstream_error", "Invalid models response", reqID)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(raw)
}

func (cp *ControlPlane) handleUserListConversations(w http.ResponseWriter, r *http.Request) {
	sess, _ := userFromContext(r.Context())
	items, err := cp.store.ListConversations(r.Context(), sess.TenantID, sess.UserID)
	if err != nil {
		writeAdminError(w, http.StatusInternalServerError, "internal_error", "Unable to list conversations", reqIDFromCtx(r.Context()))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (cp *ControlPlane) handleUserCreateConversation(w http.ResponseWriter, r *http.Request) {
	reqID := reqIDFromCtx(r.Context())
	sess, _ := userFromContext(r.Context())
	var body struct {
		Title      string `json:"title"`
		ModelAlias string `json:"model_alias"`
	}
	if err := decodeStrictJSON(r, &body); err != nil {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", err.Error(), reqID)
		return
	}
	title := strings.TrimSpace(body.Title)
	if title == "" {
		title = "New Conversation"
	}
	modelAlias := strings.TrimSpace(body.ModelAlias)
	if modelAlias == "" {
		modelAlias = "internal-chat"
	}
	conv, err := cp.store.CreateConversation(r.Context(), sess.TenantID, sess.UserID, title, modelAlias)
	if err != nil {
		writeAdminError(w, http.StatusInternalServerError, "internal_error", "Unable to create conversation", reqID)
		return
	}
	writeJSON(w, http.StatusCreated, conv)
}

func (cp *ControlPlane) handleUserListMessages(w http.ResponseWriter, r *http.Request) {
	reqID := reqIDFromCtx(r.Context())
	sess, _ := userFromContext(r.Context())
	convID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", "invalid conversation UUID", reqID)
		return
	}
	msgs, err := cp.store.ListChatMessages(r.Context(), sess.TenantID, sess.UserID, convID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeAdminError(w, http.StatusNotFound, "not_found", "Conversation not found", reqID)
			return
		}
		writeAdminError(w, http.StatusInternalServerError, "internal_error", "Unable to load messages", reqID)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": msgs})
}

func (cp *ControlPlane) handleUserDeleteConversation(w http.ResponseWriter, r *http.Request) {
	reqID := reqIDFromCtx(r.Context())
	sess, _ := userFromContext(r.Context())
	convID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", "invalid conversation UUID", reqID)
		return
	}
	if err := cp.store.DeleteConversation(r.Context(), sess.TenantID, sess.UserID, convID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeAdminError(w, http.StatusNotFound, "not_found", "Conversation not found", reqID)
			return
		}
		writeAdminError(w, http.StatusInternalServerError, "internal_error", "Unable to delete conversation", reqID)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

type userUploadedFile struct {
	Filename      string `json:"filename"`
	MimeType      string `json:"mime_type"`
	ContentBase64 string `json:"content_base64"`
}

type guardrailsFileResponse struct {
	Decision          string   `json:"decision"`
	PolicyVersion     string   `json:"policy_version"`
	DetectedFileType  string   `json:"detected_file_type"`
	DeclaredExtension string   `json:"declared_extension"`
	SpoofedExtension  bool     `json:"spoofed_extension"`
	DecodingLayers    []string `json:"decoding_layers"`
	Findings          []struct {
		Category   string  `json:"category"`
		Severity   string  `json:"severity"`
		Scanner    string  `json:"scanner"`
		Confidence float64 `json:"confidence"`
	} `json:"findings"`
	SanitizedText  string `json:"sanitized_text"`
	ExtractedChars int    `json:"extracted_chars"`
	MandatoryOK    bool   `json:"mandatory_ok"`
	DurationMS     int    `json:"duration_ms"`
}

func (cp *ControlPlane) inspectFileWithGuardrails(ctx context.Context, tenantID uuid.UUID, reqID, profile string, f userUploadedFile) (*guardrailsFileResponse, error) {
	rules, _ := cp.store.ListCustomRules(ctx, tenantID)
	activeRules := make([]map[string]any, 0, len(rules))
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		activeRules = append(activeRules, map[string]any{
			"id":         r.ID.String(),
			"name":       r.Name,
			"direction":  r.Direction,
			"match_type": r.MatchType,
			"pattern":    r.Pattern,
			"category":   r.Category,
			"action":     r.Action,
			"severity":   r.Severity,
		})
	}
	if profile == "" {
		profile = "standard"
	}
	payload, _ := json.Marshal(map[string]any{
		"request_id":     reqID,
		"tenant_id":      tenantID.String(),
		"application_id": "user-chat-portal",
		"policy_version": "v1",
		"profile":        profile,
		"filename":       f.Filename,
		"declared_mime":  f.MimeType,
		"content_base64": f.ContentBase64,
		"deadline_ms":    12000,
		"custom_rules":   activeRules,
	})

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cp.guardrailsURL+"/internal/v1/inspect/file", bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+cp.internalToken)
	resp, err := cp.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("guardrails file service returned HTTP %d", resp.StatusCode)
	}
	var out guardrailsFileResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

const maxAttachmentLLMContextRunes = 48000

func capAttachmentTextForLLM(s string, maxRunes int) string {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" || maxRunes <= 0 {
		return ""
	}
	runes := []rune(trimmed)
	if len(runes) <= maxRunes {
		return trimmed
	}
	const notice = "\n\n[... Konten dokumen dipotong otomatis agar sesuai batas ukuran gateway ...]"
	return string(runes[:maxRunes]) + notice
}

func extractCategories(res *guardrailsFileResponse) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, f := range res.Findings {
		if !seen[f.Category] {
			seen[f.Category] = true
			out = append(out, f.Category)
		}
	}
	return out
}

func (cp *ControlPlane) handleUserInspectFile(w http.ResponseWriter, r *http.Request) {
	reqID := reqIDFromCtx(r.Context())
	sess, _ := userFromContext(r.Context())
	var body userUploadedFile
	if err := decodeLargeJSON(w, r, 16*1024*1024, &body); err != nil {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", err.Error(), reqID)
		return
	}
	if strings.TrimSpace(body.Filename) == "" || strings.TrimSpace(body.ContentBase64) == "" {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", "filename and content_base64 are required", reqID)
		return
	}
	settings, _ := cp.store.GetTenantSettings(r.Context(), sess.TenantID)
	profile := "standard"
	if settings != nil && settings.DefaultProfile != "" {
		profile = settings.DefaultProfile
	}
	res, err := cp.inspectFileWithGuardrails(r.Context(), sess.TenantID, reqID, profile, body)
	if err != nil {
		// Fail-closed: if inspection fails, never say ALLOW
		writeAdminError(w, http.StatusServiceUnavailable, "security_unavailable", "File inspection service unavailable (fail-closed)", reqID)
		return
	}
	if res.Decision == "BLOCK" {
		_ = cp.store.RecordFileGuardrailsBlock(r.Context(), sess.TenantID, reqID, sess.Username, body.Filename, res.DetectedFileType, extractCategories(res), res.DurationMS)
	}
	// Never return huge sanitized_text over pre-inspect preview; just short safe stats + categories
	writeJSON(w, http.StatusOK, map[string]any{
		"decision":           res.Decision,
		"detected_file_type": res.DetectedFileType,
		"declared_extension": res.DeclaredExtension,
		"spoofed_extension":  res.SpoofedExtension,
		"decoding_layers":    res.DecodingLayers,
		"findings":           res.Findings,
		"extracted_chars":    res.ExtractedChars,
		"duration_ms":        res.DurationMS,
	})
}

type PipelineStep struct {
	ID         string         `json:"id"`
	Title      string         `json:"title"`
	Status     string         `json:"status"` // running | done | warning | blocked | error
	DurationMS int            `json:"duration_ms"`
	Detail     string         `json:"detail"`
	Meta       map[string]any `json:"meta,omitempty"`
}

type userMessagePipelineInput struct {
	Model       string             `json:"model"`
	Content     string             `json:"content"`
	Attachments []userUploadedFile `json:"attachments"`
}

type userMessagePipelineResult struct {
	HTTPStatus     int
	ErrorCode      string
	ErrorMessage   string
	GuardrailsMeta map[string]any
	RequestID      string
	UserMessage    *store.ChatMessageItem
	AssistantMsg   *store.ChatMessageItem
	Attachments    []map[string]any
	Steps          []PipelineStep
}

func upsertPipelineStep(steps *[]PipelineStep, step PipelineStep) {
	for i := range *steps {
		if (*steps)[i].ID == step.ID {
			(*steps)[i] = step
			return
		}
	}
	*steps = append(*steps, step)
}

func extractSanitizedContentFromDetail(detail any) (string, bool) {
	if detail == nil {
		return "", false
	}
	if m, ok := detail.(map[string]any); ok {
		if sc, ok := m["sanitized_content"].(string); ok && strings.TrimSpace(sc) != "" {
			return sc, true
		}
		return "", false
	}
	raw, err := json.Marshal(detail)
	if err != nil || len(raw) == 0 {
		return "", false
	}
	var parsed map[string]any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return "", false
	}
	if sc, ok := parsed["sanitized_content"].(string); ok && strings.TrimSpace(sc) != "" {
		return sc, true
	}
	return "", false
}

func formatGuardrailCategoriesID(cats []string) string {
	labels := map[string]string{
		"BANK_ACCOUNT":           "Nomor Rekening Bank (BANK_ACCOUNT)",
		"NIK":                    "NIK KTP (NIK)",
		"KARTU_KELUARGA":         "Kartu Keluarga (KARTU_KELUARGA)",
		"NPWP":                   "NPWP (NPWP)",
		"INVESTOR_ID":            "SID/SRE Nasabah (INVESTOR_ID)",
		"PASSPORT_NUMBER":        "Paspor (PASSPORT_NUMBER)",
		"BPJS_NUMBER":            "BPJS (BPJS_NUMBER)",
		"CREDIT_CARD":            "Kartu Kredit (CREDIT_CARD)",
		"PHONE_NUMBER":           "No. Telepon (PHONE_NUMBER)",
		"EMAIL_ADDRESS":          "Email (EMAIL_ADDRESS)",
		"EMPLOYEE_ID":            "ID Pegawai (EMPLOYEE_ID)",
		"BULK_PII_EXFILTRATION":  "Eksfiltrasi Data Pribadi Massal (BULK_PII_EXFILTRATION)",
	}
	seen := make(map[string]struct{}, len(cats))
	out := make([]string, 0, len(cats))
	for _, raw := range cats {
		c := strings.TrimSpace(raw)
		if c == "" {
			continue
		}
		if _, dup := seen[c]; dup {
			continue
		}
		seen[c] = struct{}{}
		if friendly, ok := labels[c]; ok {
			out = append(out, friendly)
		} else {
			out = append(out, c)
		}
	}
	return strings.Join(out, ", ")
}

func extractLastUserMessageFromProviderPayload(providerReq any, fallback string) string {
	if providerReq == nil {
		return fallback
	}
	raw, err := json.Marshal(providerReq)
	if err != nil || len(raw) == 0 {
		return fallback
	}
	var parsed struct {
		Messages []struct {
			Role    string `json:"role"`
			Content string `json:"content"`
		} `json:"messages"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return fallback
	}
	for i := len(parsed.Messages) - 1; i >= 0; i-- {
		if parsed.Messages[i].Role == "user" && strings.TrimSpace(parsed.Messages[i].Content) != "" {
			return parsed.Messages[i].Content
		}
	}
	return fallback
}

func (cp *ControlPlane) sanitizeLegacyHistoryMessages(
	ctx context.Context,
	tenantID uuid.UUID,
	reqID string,
	profile string,
	gwMessages []map[string]string,
	needsSanitizeIdx []int,
) []map[string]string {
	if len(needsSanitizeIdx) == 0 || strings.TrimSpace(cp.guardrailsURL) == "" {
		return gwMessages
	}
	if profile == "" {
		profile = "standard"
	}
	segments := make([]map[string]string, 0, len(needsSanitizeIdx))
	idxBySegID := make(map[string]int, len(needsSanitizeIdx))
	for _, idx := range needsSanitizeIdx {
		if idx < 0 || idx >= len(gwMessages) {
			continue
		}
		segID := fmt.Sprintf("h%d", idx)
		idxBySegID[segID] = idx
		segments = append(segments, map[string]string{
			"id":   segID,
			"role": "user",
			"text": gwMessages[idx]["content"],
		})
	}
	if len(segments) == 0 {
		return gwMessages
	}

	rules, _ := cp.store.ListCustomRules(ctx, tenantID)
	activeRules := make([]map[string]any, 0, len(rules))
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		activeRules = append(activeRules, map[string]any{
			"id":         r.ID.String(),
			"name":       r.Name,
			"direction":  r.Direction,
			"match_type": r.MatchType,
			"pattern":    r.Pattern,
			"category":   r.Category,
			"action":     r.Action,
			"severity":   r.Severity,
		})
	}

	payload, _ := json.Marshal(map[string]any{
		"request_id":     reqID,
		"tenant_id":      tenantID.String(),
		"application_id": "user-chat-history",
		"policy_version": "v1",
		"model_alias":    "history-sanitizer",
		"profile":        profile,
		"segments":       segments,
		"deadline_ms":    2500,
		"custom_rules":   activeRules,
	})

	scanCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(scanCtx, http.MethodPost, cp.guardrailsURL+"/internal/v1/inspect/input", bytes.NewReader(payload))
	if err != nil {
		return gwMessages
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+cp.internalToken)
	resp, err := cp.httpClient.Do(req)
	if err != nil {
		return gwMessages
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return gwMessages
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
	if err != nil {
		return gwMessages
	}
	var parsed struct {
		Decision          string `json:"decision"`
		SanitizedSegments []struct {
			ID   string `json:"id"`
			Role string `json:"role"`
			Text string `json:"text"`
		} `json:"sanitized_segments"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return gwMessages
	}
	switch parsed.Decision {
	case "MASK":
		for _, seg := range parsed.SanitizedSegments {
			if idx, ok := idxBySegID[seg.ID]; ok {
				gwMessages[idx]["content"] = seg.Text
			}
		}
	case "BLOCK":
		for _, idx := range needsSanitizeIdx {
			if idx >= 0 && idx < len(gwMessages) {
				gwMessages[idx]["content"] = "[Pesan sebelumnya disembunyikan oleh kebijakan keamanan]"
			}
		}
	}
	return gwMessages
}

func (cp *ControlPlane) executeUserMessagePipeline(
	ctx context.Context,
	sess *store.UserSessionAuthRecord,
	conv *store.ChatConversationItem,
	reqID string,
	modelAlias string,
	userPrompt string,
	attachments []userUploadedFile,
	onStep func(PipelineStep),
) userMessagePipelineResult {
	started := time.Now()
	steps := make([]PipelineStep, 0, 6)
	emit := func(st PipelineStep) {
		upsertPipelineStep(&steps, st)
		if onStep != nil {
			onStep(st)
		}
	}

	// Stage 1: Context validation & policy profile resolution
	ctxStart := time.Now()
	emit(PipelineStep{
		ID:     "context_validation",
		Title:  "Memvalidasi Sesi & Konteks Percakapan",
		Status: "running",
		Detail: fmt.Sprintf("Memuat profil tenant, riwayat percakapan, dan konfigurasi model %s...", modelAlias),
	})

	settings, _ := cp.store.GetTenantSettings(ctx, sess.TenantID)
	profile := "standard"
	if settings != nil && settings.DefaultProfile != "" {
		profile = settings.DefaultProfile
	}
	history, _ := cp.store.ListChatMessages(ctx, sess.TenantID, sess.UserID, conv.ID)
	gwMessages := make([]map[string]string, 0, 12)
	needsSanitizeIdx := make([]int, 0, 6)
	startIdx := 0
	if len(history) > 10 {
		startIdx = len(history) - 10
	}
	for _, h := range history[startIdx:] {
		if h.GuardrailsState == "BLOCK" || h.Content == "" {
			continue
		}
		content := h.Content
		if h.Role == "user" {
			if sc, ok := extractSanitizedContentFromDetail(h.GuardrailsJSON); ok {
				content = sc
			} else {
				needsSanitizeIdx = append(needsSanitizeIdx, len(gwMessages))
			}
		}
		gwMessages = append(gwMessages, map[string]string{
			"role":    h.Role,
			"content": content,
		})
	}
	gwMessages = cp.sanitizeLegacyHistoryMessages(ctx, sess.TenantID, reqID+"_hist", profile, gwMessages, needsSanitizeIdx)
	emit(PipelineStep{
		ID:         "context_validation",
		Title:      "Memvalidasi Sesi & Konteks Percakapan",
		Status:     "done",
		DurationMS: int(time.Since(ctxStart).Milliseconds()),
		Detail:     fmt.Sprintf("Profil keamanan: %s · Konteks aktif: %d pesan · Model: %s", profile, len(gwMessages), modelAlias),
		Meta: map[string]any{
			"profile":       profile,
			"context_turns": len(gwMessages),
			"model_alias":   modelAlias,
		},
	})

	// Stage 2: Deep File & Anti-Evasion DLP (Fail-Closed BEFORE Gateway/LLM)
	attachmentMeta := make([]map[string]any, 0, len(attachments))
	var extractedSections []string
	overallAttachStatus := "ALLOW"

	if len(attachments) == 0 {
		emit(PipelineStep{
			ID:         "file_guardrails",
			Title:      "Deep File & Anti-Evasion DLP",
			Status:     "done",
			DurationMS: 0,
			Detail:     "Tidak ada lampiran file — lanjut ke pemeriksaan prompt",
		})
	} else {
		fileStart := time.Now()
		emit(PipelineStep{
			ID:     "file_guardrails",
			Title:  "Deep File & Anti-Evasion DLP",
			Status: "running",
			Detail: fmt.Sprintf("Memeriksa %d lampiran (magic bytes, spoofed extension, Base64/Hex/ZIP, ekstraksi teks & Tesseract OCR)...", len(attachments)),
		})

		totalScanMS := 0
		totalChars := 0
		summaries := make([]string, 0, len(attachments))

		for idx, att := range attachments {
			subReqID := fmt.Sprintf("%s_att%d", reqID, idx)
			res, fErr := cp.inspectFileWithGuardrails(ctx, sess.TenantID, subReqID, profile, att)
			if fErr != nil {
				errMsg := "File security scanner unavailable; processing halted (fail-closed)"
				emit(PipelineStep{
					ID:         "file_guardrails",
					Title:      "Deep File & Anti-Evasion DLP",
					Status:     "error",
					DurationMS: int(time.Since(fileStart).Milliseconds()),
					Detail:     errMsg,
				})
				return userMessagePipelineResult{
					HTTPStatus:   http.StatusServiceUnavailable,
					ErrorCode:    "security_unavailable",
					ErrorMessage: errMsg,
					RequestID:    reqID,
					Steps:        steps,
				}
			}
			totalScanMS += res.DurationMS
			totalChars += res.ExtractedChars
			cats := extractCategories(res)
			meta := map[string]any{
				"filename":           att.Filename,
				"detected_file_type": res.DetectedFileType,
				"spoofed_extension":  res.SpoofedExtension,
				"decoding_layers":    res.DecodingLayers,
				"decision":           res.Decision,
				"categories":         cats,
				"extracted_chars":    res.ExtractedChars,
			}
			attachmentMeta = append(attachmentMeta, meta)

			layerNote := ""
			if len(res.DecodingLayers) > 0 {
				layerNote = " (" + strings.Join(res.DecodingLayers, "→") + ")"
			}
			summaries = append(summaries, fmt.Sprintf("%s [%s%s] → %s", att.Filename, res.DetectedFileType, layerNote, res.Decision))

			if res.Decision == "BLOCK" {
				_ = cp.store.RecordFileGuardrailsBlock(ctx, sess.TenantID, subReqID, sess.Username, att.Filename, res.DetectedFileType, cats, res.DurationMS)
				blockMsg := fmt.Sprintf("Proses dihentikan otomatis oleh AI Guardrails: file \"%s\" (terdeteksi sebagai %s) melanggar kebijakan keamanan (%s) dan TIDAK dikirim ke model AI.", att.Filename, res.DetectedFileType, strings.Join(cats, ", "))
				emit(PipelineStep{
					ID:         "file_guardrails",
					Title:      "Deep File & Anti-Evasion DLP",
					Status:     "blocked",
					DurationMS: int(time.Since(fileStart).Milliseconds()),
					Detail:     fmt.Sprintf("DIBLOKIR sebelum ke LLM: %s [%s%s] · Kategori: %s", att.Filename, res.DetectedFileType, layerNote, strings.Join(cats, ", ")),
					Meta: map[string]any{
						"filename":           att.Filename,
						"detected_file_type": res.DetectedFileType,
						"spoofed_extension":  res.SpoofedExtension,
						"decoding_layers":    res.DecodingLayers,
						"categories":         cats,
					},
				})

				savedUser, _ := cp.store.AppendChatMessage(ctx, sess.TenantID, sess.UserID, conv.ID, store.ChatMessageItem{
					Role:            "user",
					Content:         userPrompt,
					AttachmentsJSON: attachmentMeta,
					GuardrailsState: "BLOCK",
					GuardrailsJSON: map[string]any{
						"reason":             "CONFIDENTIAL_OR_RESTRICTED_FILE",
						"blocked_filename":   att.Filename,
						"detected_file_type": res.DetectedFileType,
						"spoofed_extension":  res.SpoofedExtension,
						"decoding_layers":    res.DecodingLayers,
						"categories":         cats,
						"processing_steps":   steps,
					},
					RequestID: subReqID,
				})
				savedAst, _ := cp.store.AppendChatMessage(ctx, sess.TenantID, sess.UserID, conv.ID, store.ChatMessageItem{
					Role:            "assistant",
					Content:         blockMsg,
					AttachmentsJSON: []any{},
					GuardrailsState: "BLOCK",
					GuardrailsJSON: map[string]any{
						"blocked_filename":   att.Filename,
						"detected_file_type": res.DetectedFileType,
						"spoofed_extension":  res.SpoofedExtension,
						"decoding_layers":    res.DecodingLayers,
						"categories":         cats,
						"processing_steps":   steps,
					},
					RequestID: subReqID,
					LatencyMS: int(time.Since(started).Milliseconds()),
				})

				return userMessagePipelineResult{
					HTTPStatus:     http.StatusUnprocessableEntity,
					ErrorCode:      "confidential_file_blocked",
					ErrorMessage:   blockMsg,
					GuardrailsMeta: meta,
					RequestID:      subReqID,
					UserMessage:    savedUser,
					AssistantMsg:   savedAst,
					Attachments:    attachmentMeta,
					Steps:          steps,
				}
			}

			if res.Decision == "MASK" {
				overallAttachStatus = "MASK"
			}
			if bounded := capAttachmentTextForLLM(res.SanitizedText, maxAttachmentLLMContextRunes); bounded != "" {
				extractedSections = append(extractedSections, fmt.Sprintf("[Attached File: %s (%s)]\n%s", att.Filename, res.DetectedFileType, bounded))
			}
		}

		fileStatus := "done"
		if overallAttachStatus == "MASK" {
			fileStatus = "warning"
		}
		fileDur := int(time.Since(fileStart).Milliseconds())
		if fileDur == 0 && totalScanMS > 0 {
			fileDur = totalScanMS
		}
		emit(PipelineStep{
			ID:         "file_guardrails",
			Title:      "Deep File & Anti-Evasion DLP",
			Status:     fileStatus,
			DurationMS: fileDur,
			Detail:     fmt.Sprintf("%d file lolos (%d karakter diekstrak): %s", len(attachments), totalChars, strings.Join(summaries, "; ")),
			Meta: map[string]any{
				"file_count":      len(attachments),
				"extracted_chars": totalChars,
				"decision":        overallAttachStatus,
			},
		})
	}

	// Stage 3 & 4: Input Guardrails + OPA + LLM Inference via Go Gateway
	fullUserTurn := userPrompt
	if len(extractedSections) > 0 {
		if fullUserTurn != "" {
			fullUserTurn = fullUserTurn + "\n\n---\n" + strings.Join(extractedSections, "\n\n---\n")
		} else {
			fullUserTurn = strings.Join(extractedSections, "\n\n---\n")
		}
	}
	gwMessages = append(gwMessages, map[string]string{
		"role":    "user",
		"content": fullUserTurn,
	})

	emit(PipelineStep{
		ID:     "input_guardrails",
		Title:  "Input Guardrails, PII Masking & Policy OPA",
		Status: "running",
		Detail: "Memindai PII (Email, NIK, NPWP, Telepon, Rekening), Secrets, Prompt Injection & mengevaluasi kebijakan OPA...",
	})
	emit(PipelineStep{
		ID:     "llm_inference",
		Title:  "Memproses Inferensi Model AI",
		Status: "running",
		Detail: fmt.Sprintf("Meneruskan prompt tervalidasi ke model %s melalui AI Gateway...", modelAlias),
	})

	gwPayload, _ := json.Marshal(map[string]any{
		"model":    modelAlias,
		"messages": gwMessages,
		"stream":   false,
	})
	gwReq, err := http.NewRequestWithContext(ctx, http.MethodPost, cp.gatewayURL+"/v1/chat/completions", bytes.NewReader(gwPayload))
	if err != nil {
		return userMessagePipelineResult{
			HTTPStatus:   http.StatusBadGateway,
			ErrorCode:    "upstream_error",
			ErrorMessage: "Failed creating gateway request",
			RequestID:    reqID,
			Steps:        steps,
		}
	}
	gwReq.Header.Set("Content-Type", "application/json")
	gwReq.Header.Set("Authorization", "Bearer "+cp.gatewayChatAPIKey)
	gwReq.Header.Set("X-Request-ID", reqID)

	gwCallStart := time.Now()
	gwResp, err := cp.httpClient.Do(gwReq)
	if err != nil {
		errMsg := "Go Gateway unreachable"
		emit(PipelineStep{
			ID:         "llm_inference",
			Title:      "Memproses Inferensi Model AI",
			Status:     "error",
			DurationMS: int(time.Since(gwCallStart).Milliseconds()),
			Detail:     errMsg,
		})
		return userMessagePipelineResult{
			HTTPStatus:   http.StatusBadGateway,
			ErrorCode:    "upstream_error",
			ErrorMessage: errMsg,
			RequestID:    reqID,
			Steps:        steps,
		}
	}
	defer gwResp.Body.Close()

	gwRaw, _ := io.ReadAll(io.LimitReader(gwResp.Body, 4*1024*1024))
	gwTotalMS := int(time.Since(gwCallStart).Milliseconds())
	var gwBody map[string]any
	_ = json.Unmarshal(gwRaw, &gwBody)

	gwReqID, _ := gwBody["request_id"].(string)
	if gwReqID == "" {
		gwReqID = reqID
	}

	// Best-effort trace lookup for real scanner/OPA/provider timings & decisions
	var trace *store.RequestTraceDetail
	if cp.store != nil {
		trace, _ = cp.store.GetRequestTraceDetail(ctx, sess.TenantID, gwReqID)
	}

	inputDecision := "ALLOW"
	outputDecision := "ALLOW"
	inputMS := 0
	outputMS := 0
	providerMS := gwTotalMS
	providerSlug := ""
	upstreamModel := ""
	var inputCategories []string
	var outputCategories []string

	if trace != nil {
		if trace.InputDecision != "" {
			inputDecision = trace.InputDecision
		}
		if trace.OutputDecision != "" {
			outputDecision = trace.OutputDecision
		}
		inputMS = trace.InputGuardrailsMS + trace.OPAInputMS
		outputMS = trace.OutputGuardrailsMS + trace.OPAOutputMS
		if trace.ProviderMS > 0 {
			providerMS = trace.ProviderMS
		}
		providerSlug = trace.ProviderSlug
		upstreamModel = trace.UpstreamModel
		for _, ev := range trace.SecurityEvents {
			if ev.Direction == "output" {
				outputCategories = append(outputCategories, ev.Category)
			} else {
				inputCategories = append(inputCategories, ev.Category)
			}
		}
	}

	if gwResp.StatusCode == http.StatusUnprocessableEntity {
		errObj, _ := gwBody["error"].(map[string]any)
		msgStr, _ := errObj["message"].(string)
		if msgStr == "" {
			msgStr = "Request blocked by AI Gateway Guardrails policy"
		}
		if outputDecision == "BLOCK" || len(outputCategories) > 0 {
			emit(PipelineStep{
				ID:         "input_guardrails",
				Title:      "Input Guardrails, PII Masking & Policy OPA",
				Status:     "done",
				DurationMS: inputMS,
				Detail:     fmt.Sprintf("Input tervalidasi (%s)", inputDecision),
			})
			emit(PipelineStep{
				ID:         "llm_inference",
				Title:      "Memproses Inferensi Model AI",
				Status:     "done",
				DurationMS: providerMS,
				Detail:     fmt.Sprintf("Respons diterima dari %s", modelAlias),
			})
			emit(PipelineStep{
				ID:         "output_guardrails",
				Title:      "Verifikasi Output Guardrails & Anti-Kebocoran",
				Status:     "blocked",
				DurationMS: outputMS,
				Detail:     fmt.Sprintf("Respons AI diblokir kebijakan keamanan (%s): %s", strings.Join(outputCategories, ", "), msgStr),
			})
		} else {
			catSuffix := ""
			if len(inputCategories) > 0 {
				catSuffix = fmt.Sprintf(" [%s]", formatGuardrailCategoriesID(inputCategories))
			}
			emit(PipelineStep{
				ID:         "input_guardrails",
				Title:      "Input Guardrails, PII Masking & Policy OPA",
				Status:     "blocked",
				DurationMS: inputMS,
				Detail:     fmt.Sprintf("Permintaan diblokir sebelum ke LLM%s: %s", catSuffix, msgStr),
			})
			emit(PipelineStep{
				ID:         "llm_inference",
				Title:      "Memproses Inferensi Model AI",
				Status:     "blocked",
				DurationMS: 0,
				Detail:     "Dibatalkan — prompt tidak diteruskan ke model AI",
			})
		}

		savedUser, _ := cp.store.AppendChatMessage(ctx, sess.TenantID, sess.UserID, conv.ID, store.ChatMessageItem{
			Role:            "user",
			Content:         userPrompt,
			AttachmentsJSON: attachmentMeta,
			GuardrailsState: "BLOCK",
			GuardrailsJSON: map[string]any{
				"processing_steps": steps,
			},
			RequestID: gwReqID,
		})
		savedAst, _ := cp.store.AppendChatMessage(ctx, sess.TenantID, sess.UserID, conv.ID, store.ChatMessageItem{
			Role:            "assistant",
			Content:         "Permintaan dihentikan oleh AI Guardrails: " + msgStr,
			AttachmentsJSON: attachmentMeta,
			GuardrailsState: "BLOCK",
			GuardrailsJSON: map[string]any{
				"gateway_error":    gwBody,
				"processing_steps": steps,
			},
			RequestID: gwReqID,
			LatencyMS: int(time.Since(started).Milliseconds()),
		})
		return userMessagePipelineResult{
			HTTPStatus:   http.StatusUnprocessableEntity,
			ErrorCode:    "guardrails_blocked",
			ErrorMessage: msgStr,
			RequestID:    gwReqID,
			UserMessage:  savedUser,
			AssistantMsg: savedAst,
			Attachments:  attachmentMeta,
			Steps:        steps,
		}
	}

	if gwResp.StatusCode != http.StatusOK {
		errObj, _ := gwBody["error"].(map[string]any)
		msgStr, _ := errObj["message"].(string)
		if msgStr == "" {
			msgStr = fmt.Sprintf("AI Gateway returned HTTP %d", gwResp.StatusCode)
		}
		emit(PipelineStep{
			ID:         "input_guardrails",
			Title:      "Input Guardrails, PII Masking & Policy OPA",
			Status:     "done",
			DurationMS: inputMS,
			Detail:     fmt.Sprintf("Pemeriksaan input selesai (%s)", inputDecision),
		})
		emit(PipelineStep{
			ID:         "llm_inference",
			Title:      "Memproses Inferensi Model AI",
			Status:     "error",
			DurationMS: providerMS,
			Detail:     msgStr,
		})
		return userMessagePipelineResult{
			HTTPStatus:   gwResp.StatusCode,
			ErrorCode:    "gateway_error",
			ErrorMessage: msgStr,
			RequestID:    gwReqID,
			Steps:        steps,
		}
	}

	inputStatus := "done"
	inputDetail := fmt.Sprintf("Input aman (%s) · Policy OPA: ALLOW", inputDecision)
	if inputDecision == "MASK" {
		inputStatus = "warning"
		catNote := "PII"
		if len(inputCategories) > 0 {
			catNote = formatGuardrailCategoriesID(inputCategories)
		}
		inputDetail = fmt.Sprintf("Data sensitif disamarkan otomatis sebelum ke LLM (%s) · Policy OPA: MASK", catNote)
	}
	emit(PipelineStep{
		ID:         "input_guardrails",
		Title:      "Input Guardrails, PII Masking & Policy OPA",
		Status:     inputStatus,
		DurationMS: inputMS,
		Detail:     inputDetail,
		Meta: map[string]any{
			"decision":   inputDecision,
			"categories": inputCategories,
		},
	})

	assistantText := ""
	if choices, ok := gwBody["choices"].([]any); ok && len(choices) > 0 {
		if ch0, ok := choices[0].(map[string]any); ok {
			if msgMap, ok := ch0["message"].(map[string]any); ok {
				assistantText, _ = msgMap["content"].(string)
			}
		}
	}
	totalTokens := 0
	promptTokens := 0
	completionTokens := 0
	if usage, ok := gwBody["usage"].(map[string]any); ok {
		if tt, ok := usage["total_tokens"].(float64); ok {
			totalTokens = int(tt)
		}
		if pt, ok := usage["prompt_tokens"].(float64); ok {
			promptTokens = int(pt)
		}
		if ct, ok := usage["completion_tokens"].(float64); ok {
			completionTokens = int(ct)
		}
	}

	routeLabel := modelAlias
	if providerSlug != "" {
		if upstreamModel != "" {
			routeLabel = fmt.Sprintf("%s → %s (%s)", modelAlias, upstreamModel, providerSlug)
		} else {
			routeLabel = fmt.Sprintf("%s (%s)", modelAlias, providerSlug)
		}
	}
	tokenSuffix := ""
	if totalTokens > 0 {
		tokenSuffix = fmt.Sprintf(" · %d token (%d prompt / %d completion)", totalTokens, promptTokens, completionTokens)
	}
	emit(PipelineStep{
		ID:         "llm_inference",
		Title:      "Memproses Inferensi Model AI",
		Status:     "done",
		DurationMS: providerMS,
		Detail:     fmt.Sprintf("Respons dihasilkan oleh %s%s", routeLabel, tokenSuffix),
		Meta: map[string]any{
			"model_alias":       modelAlias,
			"provider_slug":     providerSlug,
			"upstream_model":    upstreamModel,
			"total_tokens":      totalTokens,
			"prompt_tokens":     promptTokens,
			"completion_tokens": completionTokens,
		},
	})

	// Stage 5: Output Guardrails verification
	outputStatus := "done"
	outputDetail := fmt.Sprintf("Output terverifikasi bersih dari kebocoran PII/Secrets (%s)", outputDecision)
	if outputDecision == "MASK" {
		outputStatus = "warning"
		catNote := "PII"
		if len(outputCategories) > 0 {
			catNote = formatGuardrailCategoriesID(outputCategories)
		}
		outputDetail = fmt.Sprintf("Kebocoran data sensitif pada output model otomatis disamarkan (%s)", catNote)
	}
	emit(PipelineStep{
		ID:         "output_guardrails",
		Title:      "Verifikasi Output Guardrails & Anti-Kebocoran",
		Status:     outputStatus,
		DurationMS: outputMS,
		Detail:     outputDetail,
		Meta: map[string]any{
			"decision":   outputDecision,
			"categories": outputCategories,
		},
	})

	// Stage 6: Audit finalize
	totalLatencyMS := int(time.Since(started).Milliseconds())
	emit(PipelineStep{
		ID:         "audit_finalize",
		Title:      "Audit Trail & Pengiriman Respons",
		Status:     "done",
		DurationMS: totalLatencyMS,
		Detail:     fmt.Sprintf("Trace audit tersimpan (%s) · Total waktu %d ms", gwReqID, totalLatencyMS),
		Meta: map[string]any{
			"request_id": gwReqID,
		},
	})

	overallState := overallAttachStatus
	if inputDecision == "MASK" || outputDecision == "MASK" {
		overallState = "MASK"
	}

	sanitizedUserTurn := fullUserTurn
	if trace != nil && trace.ProviderRequest != nil {
		sanitizedUserTurn = extractLastUserMessageFromProviderPayload(trace.ProviderRequest, fullUserTurn)
	}

	savedUserMsg, _ := cp.store.AppendChatMessage(ctx, sess.TenantID, sess.UserID, conv.ID, store.ChatMessageItem{
		Role:            "user",
		Content:         userPrompt,
		AttachmentsJSON: attachmentMeta,
		GuardrailsState: overallState,
		GuardrailsJSON: map[string]any{
			"attachments":       attachmentMeta,
			"sanitized_content": sanitizedUserTurn,
			"input_decision":    inputDecision,
			"input_categories":  inputCategories,
		},
		RequestID: gwReqID,
	})
	savedAstMsg, _ := cp.store.AppendChatMessage(ctx, sess.TenantID, sess.UserID, conv.ID, store.ChatMessageItem{
		Role:            "assistant",
		Content:         assistantText,
		AttachmentsJSON: []any{},
		GuardrailsState: overallState,
		GuardrailsJSON: map[string]any{
			"model":            modelAlias,
			"provider_slug":    providerSlug,
			"upstream_model":   upstreamModel,
			"input_decision":   inputDecision,
			"output_decision":  outputDecision,
			"processing_steps": steps,
		},
		RequestID:   gwReqID,
		LatencyMS:   totalLatencyMS,
		TotalTokens: totalTokens,
	})

	return userMessagePipelineResult{
		HTTPStatus:   http.StatusOK,
		RequestID:    gwReqID,
		UserMessage:  savedUserMsg,
		AssistantMsg: savedAstMsg,
		Attachments:  attachmentMeta,
		Steps:        steps,
	}
}

func (cp *ControlPlane) parseAndValidateChatSend(w http.ResponseWriter, r *http.Request) (*store.UserSessionAuthRecord, *store.ChatConversationItem, string, string, userMessagePipelineInput, bool) {
	reqID := reqIDFromCtx(r.Context())
	sess, _ := userFromContext(r.Context())
	convID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", "invalid conversation UUID", reqID)
		return nil, nil, "", "", userMessagePipelineInput{}, false
	}
	conv, err := cp.store.GetConversation(r.Context(), sess.TenantID, sess.UserID, convID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeAdminError(w, http.StatusNotFound, "not_found", "Conversation not found", reqID)
			return nil, nil, "", "", userMessagePipelineInput{}, false
		}
		writeAdminError(w, http.StatusInternalServerError, "internal_error", "Unable to load conversation", reqID)
		return nil, nil, "", "", userMessagePipelineInput{}, false
	}

	var body userMessagePipelineInput
	if err := decodeLargeJSON(w, r, 16*1024*1024, &body); err != nil {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", err.Error(), reqID)
		return nil, nil, "", "", userMessagePipelineInput{}, false
	}
	if len(body.Attachments) > 5 {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", "Maximum 5 file attachments per message", reqID)
		return nil, nil, "", "", userMessagePipelineInput{}, false
	}
	userPrompt := strings.TrimSpace(body.Content)
	if userPrompt == "" && len(body.Attachments) == 0 {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", "Message content or attachment is required", reqID)
		return nil, nil, "", "", userMessagePipelineInput{}, false
	}
	modelAlias := strings.TrimSpace(body.Model)
	if modelAlias == "" {
		modelAlias = conv.ModelAlias
	}
	if modelAlias == "" {
		modelAlias = "internal-chat"
	}
	return sess, conv, reqID, modelAlias, body, true
}

func (cp *ControlPlane) handleUserSendMessage(w http.ResponseWriter, r *http.Request) {
	sess, conv, reqID, modelAlias, body, ok := cp.parseAndValidateChatSend(w, r)
	if !ok {
		return
	}
	res := cp.executeUserMessagePipeline(r.Context(), sess, conv, reqID, modelAlias, strings.TrimSpace(body.Content), body.Attachments, nil)
	if res.HTTPStatus == http.StatusUnprocessableEntity {
		payload := map[string]any{
			"error": map[string]string{
				"code":    res.ErrorCode,
				"message": res.ErrorMessage,
			},
			"request_id":       res.RequestID,
			"processing_steps": res.Steps,
		}
		if res.GuardrailsMeta != nil {
			payload["guardrails_block"] = res.GuardrailsMeta
		}
		writeJSON(w, http.StatusUnprocessableEntity, payload)
		return
	}
	if res.HTTPStatus != http.StatusOK {
		writeAdminError(w, res.HTTPStatus, res.ErrorCode, res.ErrorMessage, res.RequestID)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"user_message":      res.UserMessage,
		"assistant_message": res.AssistantMsg,
		"attachments":       res.Attachments,
		"processing_steps":  res.Steps,
	})
}

func writeSSEEvent(w http.ResponseWriter, flusher http.Flusher, event string, payload any) {
	b, _ := json.Marshal(payload)
	_, _ = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", event, string(b))
	if flusher != nil {
		flusher.Flush()
	}
}

func (cp *ControlPlane) handleUserSendMessageStream(w http.ResponseWriter, r *http.Request) {
	sess, conv, reqID, modelAlias, body, ok := cp.parseAndValidateChatSend(w, r)
	if !ok {
		return
	}

	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	flusher, _ := w.(http.Flusher)
	if flusher != nil {
		flusher.Flush()
	}

	res := cp.executeUserMessagePipeline(r.Context(), sess, conv, reqID, modelAlias, strings.TrimSpace(body.Content), body.Attachments, func(st PipelineStep) {
		writeSSEEvent(w, flusher, "step", st)
	})

	if res.HTTPStatus == http.StatusUnprocessableEntity {
		payload := map[string]any{
			"error": map[string]string{
				"code":    res.ErrorCode,
				"message": res.ErrorMessage,
			},
			"request_id":        res.RequestID,
			"processing_steps":  res.Steps,
			"user_message":      res.UserMessage,
			"assistant_message": res.AssistantMsg,
		}
		if res.GuardrailsMeta != nil {
			payload["guardrails_block"] = res.GuardrailsMeta
		}
		writeSSEEvent(w, flusher, "blocked", payload)
		return
	}

	if res.HTTPStatus != http.StatusOK {
		writeSSEEvent(w, flusher, "error", map[string]any{
			"error": map[string]string{
				"code":    res.ErrorCode,
				"message": res.ErrorMessage,
			},
			"status":           res.HTTPStatus,
			"request_id":       res.RequestID,
			"processing_steps": res.Steps,
		})
		return
	}

	writeSSEEvent(w, flusher, "done", map[string]any{
		"user_message":      res.UserMessage,
		"assistant_message": res.AssistantMsg,
		"attachments":       res.Attachments,
		"processing_steps":  res.Steps,
		"request_id":        res.RequestID,
	})
}
