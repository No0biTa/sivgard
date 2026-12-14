package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

func (s *PostgresStore) ListPortalUsers(ctx context.Context, tenantID uuid.UUID) ([]PortalUserItem, error) {
	items := []PortalUserItem{}
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT id, tenant_id, username, email, display_name, auth_source, ldap_dn, role, status, last_login_at, created_at
			FROM portal_users
			WHERE tenant_id = $1
			ORDER BY created_at DESC
		`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var u PortalUserItem
			if err := rows.Scan(
				&u.ID, &u.TenantID, &u.Username, &u.Email, &u.DisplayName,
				&u.AuthSource, &u.LDAPDN, &u.Role, &u.Status, &u.LastLoginAt, &u.CreatedAt,
			); err != nil {
				return err
			}
			items = append(items, u)
		}
		return rows.Err()
	})
	return items, err
}

func (s *PostgresStore) CreatePortalUser(ctx context.Context, tenantID uuid.UUID, username, email, displayName, passwordHash, role, actorID string) (*PortalUserItem, error) {
	var u PortalUserItem
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `
			INSERT INTO portal_users (tenant_id, username, email, display_name, auth_source, password_hash, role, status)
			VALUES ($1, $2, $3, $4, 'local', $5, $6, 'active')
			RETURNING id, tenant_id, username, email, display_name, auth_source, ldap_dn, role, status, last_login_at, created_at
		`, tenantID, username, email, displayName, passwordHash, role).Scan(
			&u.ID, &u.TenantID, &u.Username, &u.Email, &u.DisplayName,
			&u.AuthSource, &u.LDAPDN, &u.Role, &u.Status, &u.LastLoginAt, &u.CreatedAt,
		); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `
			INSERT INTO audit_logs (tenant_id, event_id, actor_id, action, target, delivery_status)
			VALUES ($1, $2, $3, 'portal_user.created', $4, 'recorded')
		`, tenantID, "evt_usr_"+uuid.NewString(), actorID, "user:"+username)
		return err
	})
	return &u, err
}

func (s *PostgresStore) UpdatePortalUser(ctx context.Context, tenantID, userID uuid.UUID, displayName, email, passwordHash, role, status, actorID string) (*PortalUserItem, error) {
	var u PortalUserItem
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		var err error
		if passwordHash != "" {
			err = tx.QueryRow(ctx, `
				UPDATE portal_users
				SET display_name = $3, email = $4, password_hash = $5, role = $6, status = $7
				WHERE tenant_id = $1 AND id = $2
				RETURNING id, tenant_id, username, email, display_name, auth_source, ldap_dn, role, status, last_login_at, created_at
			`, tenantID, userID, displayName, email, passwordHash, role, status).Scan(
				&u.ID, &u.TenantID, &u.Username, &u.Email, &u.DisplayName,
				&u.AuthSource, &u.LDAPDN, &u.Role, &u.Status, &u.LastLoginAt, &u.CreatedAt,
			)
		} else {
			err = tx.QueryRow(ctx, `
				UPDATE portal_users
				SET display_name = $3, email = $4, role = $5, status = $6
				WHERE tenant_id = $1 AND id = $2
				RETURNING id, tenant_id, username, email, display_name, auth_source, ldap_dn, role, status, last_login_at, created_at
			`, tenantID, userID, displayName, email, role, status).Scan(
				&u.ID, &u.TenantID, &u.Username, &u.Email, &u.DisplayName,
				&u.AuthSource, &u.LDAPDN, &u.Role, &u.Status, &u.LastLoginAt, &u.CreatedAt,
			)
		}
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `
			INSERT INTO audit_logs (tenant_id, event_id, actor_id, action, target, delivery_status)
			VALUES ($1, $2, $3, 'portal_user.updated', $4, 'recorded')
		`, tenantID, "evt_usru_"+uuid.NewString(), actorID, "user:"+u.Username+"("+status+")")
		return err
	})
	return &u, err
}

func (s *PostgresStore) DeletePortalUser(ctx context.Context, tenantID, userID uuid.UUID, actorID string) error {
	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		var username string
		err := tx.QueryRow(ctx, `
			DELETE FROM portal_users WHERE tenant_id = $1 AND id = $2 RETURNING username
		`, tenantID, userID).Scan(&username)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `
			INSERT INTO audit_logs (tenant_id, event_id, actor_id, action, target, delivery_status)
			VALUES ($1, $2, $3, 'portal_user.deleted', $4, 'recorded')
		`, tenantID, "evt_usrd_"+uuid.NewString(), actorID, "user:"+username)
		return err
	})
}

func (s *PostgresStore) GetPortalUserForLogin(ctx context.Context, tenantID uuid.UUID, username string) (*PortalUserAuthRecord, error) {
	var rec PortalUserAuthRecord
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			SELECT u.id, u.tenant_id, u.username, u.email, u.display_name, u.auth_source, u.ldap_dn,
			       u.role, u.status, u.last_login_at, u.created_at, u.password_hash, t.status
			FROM portal_users u
			JOIN tenants t ON t.id = u.tenant_id
			WHERE u.tenant_id = $1 AND LOWER(u.username) = LOWER($2)
			LIMIT 1
		`, tenantID, username).Scan(
			&rec.User.ID, &rec.User.TenantID, &rec.User.Username, &rec.User.Email,
			&rec.User.DisplayName, &rec.User.AuthSource, &rec.User.LDAPDN, &rec.User.Role,
			&rec.User.Status, &rec.User.LastLoginAt, &rec.User.CreatedAt,
			&rec.PasswordHash, &rec.TenantStatus,
		)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	return &rec, nil
}

func (s *PostgresStore) UpsertLDAPUser(ctx context.Context, tenantID uuid.UUID, username, email, displayName, ldapDN string) (*PortalUserItem, error) {
	var u PortalUserItem
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			INSERT INTO portal_users (tenant_id, username, email, display_name, auth_source, ldap_dn, role, status, last_login_at)
			VALUES ($1, $2, $3, $4, 'ldap', $5, 'user', 'active', NOW())
			ON CONFLICT (tenant_id, username) DO UPDATE SET
				email = CASE WHEN EXCLUDED.email <> '' THEN EXCLUDED.email ELSE portal_users.email END,
				display_name = CASE WHEN EXCLUDED.display_name <> '' THEN EXCLUDED.display_name ELSE portal_users.display_name END,
				ldap_dn = CASE WHEN EXCLUDED.ldap_dn <> '' THEN EXCLUDED.ldap_dn ELSE portal_users.ldap_dn END,
				auth_source = 'ldap',
				last_login_at = NOW()
			RETURNING id, tenant_id, username, email, display_name, auth_source, ldap_dn, role, status, last_login_at, created_at
		`, tenantID, username, email, displayName, ldapDN).Scan(
			&u.ID, &u.TenantID, &u.Username, &u.Email, &u.DisplayName,
			&u.AuthSource, &u.LDAPDN, &u.Role, &u.Status, &u.LastLoginAt, &u.CreatedAt,
		)
		return err
	})
	return &u, err
}

func (s *PostgresStore) CreateUserSession(ctx context.Context, tenantID, userID uuid.UUID, tokenHash string, expiresAt time.Time) error {
	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE portal_users SET last_login_at = NOW() WHERE tenant_id = $1 AND id = $2`, tenantID, userID); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `
			INSERT INTO user_sessions (tenant_id, user_id, token_hash, expires_at)
			VALUES ($1, $2, $3, $4)
		`, tenantID, userID, tokenHash, expiresAt)
		return err
	})
}

func (s *PostgresStore) ResolveUserSession(ctx context.Context, tokenHash string) (*UserSessionAuthRecord, error) {
	var rec UserSessionAuthRecord
	var revokedAt *time.Time
	err := s.pool.QueryRow(ctx, `
		SELECT session_id, tenant_id, user_id, username, email, display_name, auth_source,
		       role, user_status, tenant_status, expires_at, revoked_at
		FROM resolve_user_session_by_hash($1)
	`, tokenHash).Scan(
		&rec.SessionID, &rec.TenantID, &rec.UserID, &rec.Username, &rec.Email,
		&rec.DisplayName, &rec.AuthSource, &rec.Role, &rec.UserStatus, &rec.TenantStatus,
		&rec.ExpiresAt, &revokedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if revokedAt != nil || time.Now().UTC().After(rec.ExpiresAt) || rec.UserStatus != "active" || rec.TenantStatus != "active" {
		return nil, ErrNotFound
	}
	return &rec, nil
}

func (s *PostgresStore) RevokeUserSession(ctx context.Context, tenantID, sessionID uuid.UUID) error {
	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE user_sessions SET revoked_at = NOW() WHERE tenant_id = $1 AND id = $2`, tenantID, sessionID)
		return err
	})
}

func (s *PostgresStore) GetLDAPConfig(ctx context.Context, tenantID uuid.UUID) (*LDAPConfigItem, error) {
	rec, err := s.GetLDAPConfigWithSecret(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	return &rec.Config, nil
}

func (s *PostgresStore) GetLDAPConfigWithSecret(ctx context.Context, tenantID uuid.UUID) (*LDAPConfigSecretRecord, error) {
	rec := &LDAPConfigSecretRecord{
		Config: LDAPConfigItem{
			TenantID:           tenantID,
			Enabled:            false,
			Host:               "ldap.example.local",
			Port:               389,
			InsecureSkipVerify: true,
			BaseDN:             "ou=users,dc=example,dc=local",
			BindDN:             "",
			UserFilter:         "(&(objectClass=user)(|(sAMAccountName=%s)(userPrincipalName=%s)(mail=%s)))",
			DefaultDomain:      "example.local",
			AutoProvision:      true,
			UserType:           "ad",
			SearchSubcontexts:  true,
			DerefAliases:       false,
			UserAttribute:      "samaccountname",
			AttrFirstName:      "givenName",
			AttrLastName:       "sn",
			AttrEmail:          "userPrincipalName,mail",
		},
	}
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			SELECT enabled, host, port, use_tls, start_tls, insecure_skip_verify, base_dn, bind_dn,
			       bind_password_ciphertext, bind_password_last4, user_filter, user_dn_template,
			       default_domain, auto_provision, user_type, search_subcontexts, deref_aliases,
			       user_attribute, attr_first_name, attr_last_name, attr_email, updated_at
			FROM tenant_ldap_configs
			WHERE tenant_id = $1
		`, tenantID).Scan(
			&rec.Config.Enabled, &rec.Config.Host, &rec.Config.Port, &rec.Config.UseTLS,
			&rec.Config.StartTLS, &rec.Config.InsecureSkipVerify, &rec.Config.BaseDN, &rec.Config.BindDN,
			&rec.BindPasswordCiphertext, &rec.Config.BindPasswordLast4, &rec.Config.UserFilter,
			&rec.Config.UserDNTemplate, &rec.Config.DefaultDomain, &rec.Config.AutoProvision,
			&rec.Config.UserType, &rec.Config.SearchSubcontexts, &rec.Config.DerefAliases,
			&rec.Config.UserAttribute, &rec.Config.AttrFirstName, &rec.Config.AttrLastName,
			&rec.Config.AttrEmail, &rec.Config.UpdatedAt,
		)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	})
	rec.Config.HasBindPassword = rec.BindPasswordCiphertext != ""
	return rec, err
}

func (s *PostgresStore) UpdateLDAPConfig(ctx context.Context, tenantID uuid.UUID, in LDAPConfigUpdateInput, actorID string) (*LDAPConfigItem, error) {
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		var curCipher, curLast4 string
		_ = tx.QueryRow(ctx, `SELECT COALESCE(bind_password_ciphertext, ''), COALESCE(bind_password_last4, '') FROM tenant_ldap_configs WHERE tenant_id = $1`, tenantID).Scan(&curCipher, &curLast4)

		cipher := curCipher
		last4 := curLast4
		if in.ClearBindPassword {
			cipher = ""
			last4 = ""
		} else if in.BindPasswordCiphertext != "" {
			cipher = in.BindPasswordCiphertext
			last4 = in.BindPasswordLast4
		}

		if _, err := tx.Exec(ctx, `
			INSERT INTO tenant_ldap_configs (
				tenant_id, enabled, host, port, use_tls, start_tls, insecure_skip_verify,
				base_dn, bind_dn, bind_password_ciphertext, bind_password_last4,
				user_filter, user_dn_template, default_domain, auto_provision,
				user_type, search_subcontexts, deref_aliases, user_attribute,
				attr_first_name, attr_last_name, attr_email, updated_at
			) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, NOW())
			ON CONFLICT (tenant_id) DO UPDATE SET
				enabled = EXCLUDED.enabled,
				host = EXCLUDED.host,
				port = EXCLUDED.port,
				use_tls = EXCLUDED.use_tls,
				start_tls = EXCLUDED.start_tls,
				insecure_skip_verify = EXCLUDED.insecure_skip_verify,
				base_dn = EXCLUDED.base_dn,
				bind_dn = EXCLUDED.bind_dn,
				bind_password_ciphertext = EXCLUDED.bind_password_ciphertext,
				bind_password_last4 = EXCLUDED.bind_password_last4,
				user_filter = EXCLUDED.user_filter,
				user_dn_template = EXCLUDED.user_dn_template,
				default_domain = EXCLUDED.default_domain,
				auto_provision = EXCLUDED.auto_provision,
				user_type = EXCLUDED.user_type,
				search_subcontexts = EXCLUDED.search_subcontexts,
				deref_aliases = EXCLUDED.deref_aliases,
				user_attribute = EXCLUDED.user_attribute,
				attr_first_name = EXCLUDED.attr_first_name,
				attr_last_name = EXCLUDED.attr_last_name,
				attr_email = EXCLUDED.attr_email,
				updated_at = NOW()
		`, tenantID, in.Enabled, in.Host, in.Port, in.UseTLS, in.StartTLS, in.InsecureSkipVerify,
			in.BaseDN, in.BindDN, cipher, last4, in.UserFilter, in.UserDNTemplate, in.DefaultDomain, in.AutoProvision,
			in.UserType, in.SearchSubcontexts, in.DerefAliases, in.UserAttribute, in.AttrFirstName, in.AttrLastName, in.AttrEmail,
		); err != nil {
			return err
		}

		_, err := tx.Exec(ctx, `
			INSERT INTO audit_logs (tenant_id, event_id, actor_id, action, target, delivery_status)
			VALUES ($1, $2, $3, 'tenant.ldap.updated', $4, 'recorded')
		`, tenantID, "evt_ldap_"+uuid.NewString(), actorID, fmt.Sprintf("ldap://%s:%d(enabled=%t)", in.Host, in.Port, in.Enabled))
		return err
	})
	if err != nil {
		return nil, err
	}
	return s.GetLDAPConfig(ctx, tenantID)
}

func (s *PostgresStore) ListConversations(ctx context.Context, tenantID, userID uuid.UUID) ([]ChatConversationItem, error) {
	items := []ChatConversationItem{}
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT id, tenant_id, user_id, title, model_alias, created_at, updated_at
			FROM chat_conversations
			WHERE tenant_id = $1 AND user_id = $2
			ORDER BY updated_at DESC
			LIMIT 100
		`, tenantID, userID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var c ChatConversationItem
			if err := rows.Scan(&c.ID, &c.TenantID, &c.UserID, &c.Title, &c.ModelAlias, &c.CreatedAt, &c.UpdatedAt); err != nil {
				return err
			}
			items = append(items, c)
		}
		return rows.Err()
	})
	return items, err
}

func (s *PostgresStore) CreateConversation(ctx context.Context, tenantID, userID uuid.UUID, title, modelAlias string) (*ChatConversationItem, error) {
	var c ChatConversationItem
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			INSERT INTO chat_conversations (tenant_id, user_id, title, model_alias)
			VALUES ($1, $2, $3, $4)
			RETURNING id, tenant_id, user_id, title, model_alias, created_at, updated_at
		`, tenantID, userID, title, modelAlias).Scan(
			&c.ID, &c.TenantID, &c.UserID, &c.Title, &c.ModelAlias, &c.CreatedAt, &c.UpdatedAt,
		)
	})
	return &c, err
}

func (s *PostgresStore) GetConversation(ctx context.Context, tenantID, userID, convID uuid.UUID) (*ChatConversationItem, error) {
	var c ChatConversationItem
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			SELECT id, tenant_id, user_id, title, model_alias, created_at, updated_at
			FROM chat_conversations
			WHERE tenant_id = $1 AND user_id = $2 AND id = $3
		`, tenantID, userID, convID).Scan(
			&c.ID, &c.TenantID, &c.UserID, &c.Title, &c.ModelAlias, &c.CreatedAt, &c.UpdatedAt,
		)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		return err
	})
	return &c, err
}

func (s *PostgresStore) DeleteConversation(ctx context.Context, tenantID, userID, convID uuid.UUID) error {
	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM chat_conversations WHERE tenant_id = $1 AND user_id = $2 AND id = $3`, tenantID, userID, convID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return nil
	})
}

func (s *PostgresStore) ListChatMessages(ctx context.Context, tenantID, userID, convID uuid.UUID) ([]ChatMessageItem, error) {
	items := []ChatMessageItem{}
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM chat_conversations WHERE tenant_id = $1 AND user_id = $2 AND id = $3)`, tenantID, userID, convID).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			return ErrNotFound
		}
		rows, err := tx.Query(ctx, `
			SELECT id, conversation_id, role, content, attachments_json, guardrails_status,
			       guardrails_detail_json, request_id, latency_ms, total_tokens, created_at
			FROM chat_messages
			WHERE tenant_id = $1 AND conversation_id = $2
			ORDER BY created_at ASC
		`, tenantID, convID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var m ChatMessageItem
			var attRaw, grRaw []byte
			if err := rows.Scan(
				&m.ID, &m.ConversationID, &m.Role, &m.Content, &attRaw,
				&m.GuardrailsState, &grRaw, &m.RequestID, &m.LatencyMS, &m.TotalTokens, &m.CreatedAt,
			); err != nil {
				return err
			}
			_ = json.Unmarshal(attRaw, &m.AttachmentsJSON)
			_ = json.Unmarshal(grRaw, &m.GuardrailsJSON)
			items = append(items, m)
		}
		return rows.Err()
	})
	return items, err
}

func (s *PostgresStore) AppendChatMessage(ctx context.Context, tenantID, userID, convID uuid.UUID, msg ChatMessageItem) (*ChatMessageItem, error) {
	attBytes, err := json.Marshal(msg.AttachmentsJSON)
	if err != nil || string(attBytes) == "null" {
		attBytes = []byte("[]")
	}
	grBytes, err := json.Marshal(msg.GuardrailsJSON)
	if err != nil || string(grBytes) == "null" {
		grBytes = []byte("{}")
	}
	var out ChatMessageItem
	err = s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM chat_conversations WHERE tenant_id = $1 AND user_id = $2 AND id = $3)`, tenantID, userID, convID).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			return ErrNotFound
		}
		var attRaw, grRaw []byte
		if err := tx.QueryRow(ctx, `
			INSERT INTO chat_messages (
				tenant_id, conversation_id, role, content, attachments_json,
				guardrails_status, guardrails_detail_json, request_id, latency_ms, total_tokens
			) VALUES ($1, $2, $3, $4, $5::jsonb, $6, $7::jsonb, $8, $9, $10)
			RETURNING id, conversation_id, role, content, attachments_json, guardrails_status,
			          guardrails_detail_json, request_id, latency_ms, total_tokens, created_at
		`, tenantID, convID, msg.Role, msg.Content, string(attBytes),
			msg.GuardrailsState, string(grBytes), msg.RequestID, msg.LatencyMS, msg.TotalTokens,
		).Scan(
			&out.ID, &out.ConversationID, &out.Role, &out.Content, &attRaw,
			&out.GuardrailsState, &grRaw, &out.RequestID, &out.LatencyMS, &out.TotalTokens, &out.CreatedAt,
		); err != nil {
			return err
		}
		_ = json.Unmarshal(attRaw, &out.AttachmentsJSON)
		_ = json.Unmarshal(grRaw, &out.GuardrailsJSON)

		_, err := tx.Exec(ctx, `UPDATE chat_conversations SET updated_at = NOW() WHERE tenant_id = $1 AND id = $2`, tenantID, convID)
		return err
	})
	return &out, err
}

func (s *PostgresStore) RecordFileGuardrailsBlock(ctx context.Context, tenantID uuid.UUID, requestID, actorID, filename, detectedType string, categories []string, durationMS int) error {
	if len(categories) == 0 {
		categories = []string{"CONFIDENTIAL_DOCUMENT"}
	}
	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		var appID uuid.UUID
		err := tx.QueryRow(ctx, `SELECT id FROM applications WHERE tenant_id = $1 ORDER BY created_at ASC LIMIT 1`, tenantID).Scan(&appID)
		if err == nil {
			var aiReqUUID uuid.UUID
			if err := tx.QueryRow(ctx, `
				INSERT INTO ai_requests (tenant_id, app_id, request_id, model_alias, policy_version, status, http_status, duration_ms)
				VALUES ($1, $2, $3, 'file-guard', 'v1', 'blocked_file', 422, $4)
				RETURNING id
			`, tenantID, appID, requestID, durationMS).Scan(&aiReqUUID); err == nil {
				for _, cat := range categories {
					if _, err := tx.Exec(ctx, `
						INSERT INTO security_events (
							tenant_id, ai_request_id, direction, category, severity, action, scanner_id, scanner_version, decision_id
						) VALUES ($1, $2, 'input', $3, 'critical', 'BLOCK', 'file_guard', 'v1', $4)
					`, tenantID, aiReqUUID, cat, "dec_"+uuid.NewString()); err != nil {
						return err
					}
				}
			} else {
				return err
			}
		}

		if _, err := tx.Exec(ctx, `
			INSERT INTO audit_logs (tenant_id, event_id, actor_id, action, target, delivery_status)
			VALUES ($1, $2, $3, 'file.guardrails.blocked', $4, 'recorded')
		`, tenantID, "evt_fblk_"+uuid.NewString(), actorID, fmt.Sprintf("file=%s,type=%s,cats=%v", filename, detectedType, categories)); err != nil {
			return err
		}

		payload, _ := json.Marshal(map[string]any{
			"event":              "security.block",
			"request_id":         requestID,
			"actor":              actorID,
			"detected_file_type": detectedType,
			"categories":         categories,
			"http_status":        422,
			"timestamp":          time.Now().UTC().Format(time.RFC3339),
		})
		if _, err := tx.Exec(ctx, `
			INSERT INTO outbox (tenant_id, topic, payload_json)
			VALUES ($1, 'security.block', $2::jsonb)
		`, tenantID, string(payload)); err != nil {
			return err
		}
		return nil
	})
}
