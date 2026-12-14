package ldapclient

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

const oidStartTLS = "1.3.6.1.4.1.1466.20037"

type Config struct {
	Enabled            bool
	Host               string
	Port               int
	UseTLS             bool
	StartTLS           bool
	InsecureSkipVerify bool
	BaseDN             string
	BindDN             string
	BindPassword       string
	UserFilter         string
	UserDNTemplate     string
	DefaultDomain      string
	UserType           string // "ad" | "openldap"
	SearchSubcontexts  bool
	DerefAliases       bool
	UserAttribute      string
	AttrFirstName      string
	AttrLastName       string
	AttrEmail          string
}

func splitContexts(baseDN string) []string {
	var out []string
	for _, part := range strings.Split(baseDN, ";") {
		p := strings.TrimSpace(part)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func normalizeHostPort(cfg Config) (string, int, bool, error) {
	raw := strings.TrimSpace(cfg.Host)
	if raw == "" {
		return "", 0, cfg.UseTLS, errors.New("LDAP host is required")
	}
	useTLS := cfg.UseTLS
	if strings.HasPrefix(strings.ToLower(raw), "ldaps://") {
		useTLS = true
		raw = raw[len("ldaps://"):]
	} else if strings.HasPrefix(strings.ToLower(raw), "ldap://") {
		raw = raw[len("ldap://"):]
	}
	raw = strings.TrimRight(raw, "/")
	port := cfg.Port
	if h, pStr, err := net.SplitHostPort(raw); err == nil {
		raw = h
		if port <= 0 {
			if parsed, pErr := strconv.Atoi(pStr); pErr == nil && parsed > 0 {
				port = parsed
			}
		}
	}
	if port <= 0 {
		if useTLS {
			port = 636
		} else {
			port = 389
		}
	}
	return raw, port, useTLS, nil
}

func buildEffectiveFilter(cfg Config, escapedUser string) string {
	filterStr := strings.TrimSpace(cfg.UserFilter)
	if filterStr == "" {
		attr := strings.TrimSpace(cfg.UserAttribute)
		if strings.EqualFold(cfg.UserType, "ad") || attr == "" || strings.EqualFold(attr, "samaccountname") {
			filterStr = "(&(objectClass=user)(|(sAMAccountName=%s)(userPrincipalName=%s)(mail=%s)))"
		} else {
			filterStr = fmt.Sprintf("(|(%s=%%s)(mail=%%s))", attr)
		}
	}
	return strings.ReplaceAll(filterStr, "%s", escapedUser)
}

type UserInfo struct {
	DN          string
	Username    string
	DisplayName string
	Email       string
}

type TestResult struct {
	OK        bool   `json:"ok"`
	Address   string `json:"address"`
	TLSMode   string `json:"tls_mode"`
	LatencyMS int64  `json:"latency_ms"`
	Message   string `json:"message"`
}

func EscapeFilterValue(v string) string {
	var b strings.Builder
	for i := 0; i < len(v); i++ {
		c := v[i]
		switch c {
		case '\\':
			b.WriteString(`\5c`)
		case '*':
			b.WriteString(`\2a`)
		case '(':
			b.WriteString(`\28`)
		case ')':
			b.WriteString(`\29`)
		case '\x00':
			b.WriteString(`\00`)
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

func EscapeDNValue(v string) string {
	var b strings.Builder
	for i := 0; i < len(v); i++ {
		c := v[i]
		switch c {
		case ',', '+', '"', '\\', '<', '>', ';', '=':
			b.WriteByte('\\')
			b.WriteByte(c)
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

func dialLDAP(ctx context.Context, cfg Config) (net.Conn, error) {
	host, port, useTLS, err := normalizeHostPort(cfg)
	if err != nil {
		return nil, err
	}
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	if useTLS {
		tlsCfg := &tls.Config{
			ServerName:         host,
			InsecureSkipVerify: cfg.InsecureSkipVerify, //nolint:gosec
		}
		conn, err := dialer.DialContext(ctx, "tcp", addr)
		if err != nil {
			return nil, fmt.Errorf("connect LDAPS %s: %w", addr, err)
		}
		tconn := tls.Client(conn, tlsCfg)
		if err := tconn.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("LDAPS handshake %s: %w", addr, err)
		}
		return tconn, nil
	}

	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("connect LDAP %s: %w", addr, err)
	}
	if cfg.StartTLS {
		if err := sendStartTLS(conn, 1); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("StartTLS %s: %w", addr, err)
		}
		tlsCfg := &tls.Config{
			ServerName:         host,
			InsecureSkipVerify: cfg.InsecureSkipVerify, //nolint:gosec
		}
		tconn := tls.Client(conn, tlsCfg)
		if err := tconn.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("StartTLS handshake %s: %w", addr, err)
		}
		return tconn, nil
	}
	return conn, nil
}

func TestConnection(ctx context.Context, cfg Config) TestResult {
	started := time.Now()
	host, port, useTLS, hErr := normalizeHostPort(cfg)
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	if hErr != nil {
		return TestResult{OK: false, Address: addr, TLSMode: "plain", Message: hErr.Error()}
	}
	tlsMode := "plain"
	if useTLS {
		tlsMode = "ldaps"
	} else if cfg.StartTLS {
		tlsMode = "starttls"
	}

	conn, err := dialLDAP(ctx, cfg)
	if err != nil {
		return TestResult{
			OK:        false,
			Address:   addr,
			TLSMode:   tlsMode,
			LatencyMS: time.Since(started).Milliseconds(),
			Message:   err.Error(),
		}
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	ctxCount := len(splitContexts(cfg.BaseDN))
	if strings.TrimSpace(cfg.BindDN) != "" {
		if err := simpleBind(conn, 2, cfg.BindDN, cfg.BindPassword); err != nil {
			return TestResult{
				OK:        false,
				Address:   addr,
				TLSMode:   tlsMode,
				LatencyMS: time.Since(started).Milliseconds(),
				Message:   "TCP connected, service bind failed: " + err.Error(),
			}
		}
		return TestResult{
			OK:        true,
			Address:   addr,
			TLSMode:   tlsMode,
			LatencyMS: time.Since(started).Milliseconds(),
			Message:   fmt.Sprintf("Connected and verified service bind DN cleanly (%d search context(s))", ctxCount),
		}
	}

	return TestResult{
		OK:        true,
		Address:   addr,
		TLSMode:   tlsMode,
		LatencyMS: time.Since(started).Milliseconds(),
		Message:   "LDAP TCP/TLS endpoint reachable and accepting connections",
	}
}

func Authenticate(ctx context.Context, cfg Config, username, password string) (*UserInfo, error) {
	u := strings.TrimSpace(username)
	if u == "" || password == "" {
		return nil, errors.New("username and password are required")
	}

	conn, err := dialLDAP(ctx, cfg)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(7 * time.Second))

	msgID := 10
	escaped := EscapeFilterValue(u)

	// Strategy 1: Service account Bind + Search + User DN Bind
	if strings.TrimSpace(cfg.BindDN) != "" {
		if err := simpleBind(conn, msgID, cfg.BindDN, cfg.BindPassword); err != nil {
			return nil, fmt.Errorf("LDAP service bind failed: %w", err)
		}
		msgID++
		filterStr := buildEffectiveFilter(cfg, escaped)
		entry, sErr := searchUserAcrossContexts(conn, &msgID, cfg, filterStr)
		if sErr != nil || entry == nil {
			return nil, errors.New("invalid LDAP username or password")
		}
		if err := simpleBind(conn, msgID, entry.DN, password); err != nil {
			return nil, errors.New("invalid LDAP username or password")
		}
		if entry.DisplayName == "" {
			entry.DisplayName = u
		}
		if entry.Username == "" {
			entry.Username = u
		}
		return entry, nil
	}

	// Strategy 2: Direct Bind (UserDNTemplate, DefaultDomain UPN, or BaseDN RDN candidates)
	candidates := buildCandidateBindDNs(cfg, u)
	var boundDN string
	var bindErr error
	for _, cand := range candidates {
		if err := simpleBind(conn, msgID, cand, password); err == nil {
			boundDN = cand
			msgID++
			break
		} else {
			bindErr = err
			msgID++
		}
	}
	if boundDN == "" {
		if bindErr != nil {
			return nil, errors.New("invalid LDAP username or password")
		}
		return nil, errors.New("unable to resolve LDAP user DN")
	}

	info := &UserInfo{
		DN:          boundDN,
		Username:    u,
		DisplayName: u,
	}
	if strings.Contains(u, "@") {
		info.Email = u
	}

	// Best-effort attribute enrichment after user bind succeeds
	if len(splitContexts(cfg.BaseDN)) > 0 {
		filterStr := buildEffectiveFilter(cfg, escaped)
		if entry, sErr := searchUserAcrossContexts(conn, &msgID, cfg, filterStr); sErr == nil && entry != nil {
			if entry.DN != "" {
				info.DN = entry.DN
			}
			if entry.DisplayName != "" {
				info.DisplayName = entry.DisplayName
			}
			if entry.Email != "" {
				info.Email = entry.Email
			}
		}
	}

	return info, nil
}

func buildCandidateBindDNs(cfg Config, username string) []string {
	if tmpl := strings.TrimSpace(cfg.UserDNTemplate); tmpl != "" {
		if strings.Contains(tmpl, "%s") {
			return []string{strings.ReplaceAll(tmpl, "%s", EscapeDNValue(username))}
		}
		return []string{tmpl}
	}
	if strings.Contains(username, "@") || strings.Contains(username, `\`) || strings.Contains(strings.ToLower(username), "cn=") || strings.Contains(strings.ToLower(username), "uid=") {
		return []string{username}
	}
	var out []string
	if dom := strings.TrimSpace(cfg.DefaultDomain); dom != "" {
		out = append(out, username+"@"+dom)
	}
	for _, base := range splitContexts(cfg.BaseDN) {
		esc := EscapeDNValue(username)
		out = append(out, "uid="+esc+","+base, "cn="+esc+","+base)
	}
	if len(out) == 0 {
		out = append(out, username)
	}
	return out
}

/* -------------------------------------------------------------------------- */
/* Minimal RFC 4511 ASN.1/BER Protocol Helpers                                */
/* -------------------------------------------------------------------------- */

func encodeBERLength(n int) []byte {
	if n < 0x80 {
		return []byte{byte(n)}
	}
	var tmp [8]byte
	i := len(tmp)
	for n > 0 {
		i--
		tmp[i] = byte(n & 0xff)
		n >>= 8
	}
	lenBytes := len(tmp) - i
	out := make([]byte, 1+lenBytes)
	out[0] = 0x80 | byte(lenBytes)
	copy(out[1:], tmp[i:])
	return out
}

func berTLV(tag byte, content []byte) []byte {
	lb := encodeBERLength(len(content))
	out := make([]byte, 0, 1+len(lb)+len(content))
	out = append(out, tag)
	out = append(out, lb...)
	out = append(out, content...)
	return out
}

func berInt(v int) []byte {
	if v == 0 {
		return berTLV(0x02, []byte{0})
	}
	var buf [4]byte
	binary.BigEndian.PutUint32(buf[:], uint32(v))
	b := buf[:]
	for len(b) > 1 && b[0] == 0 && (b[1]&0x80) == 0 {
		b = b[1:]
	}
	return berTLV(0x02, b)
}

func berOctetString(s string) []byte {
	return berTLV(0x04, []byte(s))
}

func berBool(v bool) []byte {
	if v {
		return berTLV(0x01, []byte{0xff})
	}
	return berTLV(0x01, []byte{0x00})
}

func berEnum(v int) []byte {
	return berTLV(0x0a, []byte{byte(v)})
}

func wrapLDAPMessage(msgID int, opTLV []byte) []byte {
	var body bytes.Buffer
	body.Write(berInt(msgID))
	body.Write(opTLV)
	return berTLV(0x30, body.Bytes())
}

func readBERPacket(r io.Reader) ([]byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	var lenBytes []byte
	length := int(hdr[1])
	if length&0x80 != 0 {
		count := length & 0x7f
		if count == 0 || count > 4 {
			return nil, errors.New("invalid BER length")
		}
		lenBytes = make([]byte, count)
		if _, err := io.ReadFull(r, lenBytes); err != nil {
			return nil, err
		}
		length = 0
		for _, b := range lenBytes {
			length = (length << 8) | int(b)
		}
	}
	if length < 0 || length > 4*1024*1024 {
		return nil, errors.New("LDAP packet exceeds max size")
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(r, payload); err != nil {
		return nil, err
	}
	full := make([]byte, 0, 2+len(lenBytes)+len(payload))
	full = append(full, hdr[:]...)
	full = append(full, lenBytes...)
	full = append(full, payload...)
	return full, nil
}

type berNode struct {
	tag  byte
	data []byte
}

func parseBER(raw []byte) (berNode, []byte, error) {
	if len(raw) < 2 {
		return berNode{}, nil, errors.New("truncated BER element")
	}
	tag := raw[0]
	off := 2
	length := int(raw[1])
	if length&0x80 != 0 {
		count := length & 0x7f
		if count == 0 || count > 4 || len(raw) < 2+count {
			return berNode{}, nil, errors.New("invalid BER element length")
		}
		length = 0
		for i := 0; i < count; i++ {
			length = (length << 8) | int(raw[2+i])
		}
		off = 2 + count
	}
	if len(raw) < off+length {
		return berNode{}, nil, errors.New("truncated BER element payload")
	}
	return berNode{tag: tag, data: raw[off : off+length]}, raw[off+length:], nil
}

func parseBERChildren(data []byte) ([]berNode, error) {
	var out []berNode
	rest := data
	for len(rest) > 0 {
		n, next, err := parseBER(rest)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
		rest = next
	}
	return out, nil
}

func decodeBERInt(data []byte) int {
	v := 0
	for _, b := range data {
		v = (v << 8) | int(b)
	}
	return v
}

func simpleBind(conn net.Conn, msgID int, dn, password string) error {
	var req bytes.Buffer
	req.Write(berInt(3))               // LDAP v3
	req.Write(berOctetString(dn))      // name
	req.Write(berTLV(0x80, []byte(password))) // simple auth choice [0]
	pkt := wrapLDAPMessage(msgID, berTLV(0x60, req.Bytes()))
	if _, err := conn.Write(pkt); err != nil {
		return err
	}

	respPkt, err := readBERPacket(conn)
	if err != nil {
		return err
	}
	msg, _, err := parseBER(respPkt)
	if err != nil {
		return err
	}
	parts, err := parseBERChildren(msg.data)
	if err != nil || len(parts) < 2 {
		return errors.New("malformed LDAP bind response")
	}
	op := parts[1]
	if op.tag != 0x61 {
		return fmt.Errorf("unexpected LDAP response tag 0x%x", op.tag)
	}
	fields, err := parseBERChildren(op.data)
	if err != nil || len(fields) < 1 {
		return errors.New("malformed LDAPResult")
	}
	code := decodeBERInt(fields[0].data)
	if code != 0 {
		diag := ""
		if len(fields) >= 3 && len(fields[2].data) > 0 {
			diag = string(fields[2].data)
		}
		return fmt.Errorf("LDAP error %d (%s)", code, diag)
	}
	return nil
}

func sendStartTLS(conn net.Conn, msgID int) error {
	pkt := wrapLDAPMessage(msgID, berTLV(0x77, berTLV(0x80, []byte(oidStartTLS))))
	if _, err := conn.Write(pkt); err != nil {
		return err
	}
	respPkt, err := readBERPacket(conn)
	if err != nil {
		return err
	}
	msg, _, err := parseBER(respPkt)
	if err != nil {
		return err
	}
	parts, err := parseBERChildren(msg.data)
	if err != nil || len(parts) < 2 || parts[1].tag != 0x78 {
		return errors.New("unexpected StartTLS response")
	}
	fields, err := parseBERChildren(parts[1].data)
	if err != nil || len(fields) < 1 {
		return errors.New("malformed StartTLS result")
	}
	if code := decodeBERInt(fields[0].data); code != 0 {
		return fmt.Errorf("StartTLS rejected with code %d", code)
	}
	return nil
}

func encodeLDAPFilter(expr string) ([]byte, error) {
	s := strings.TrimSpace(expr)
	if !strings.HasPrefix(s, "(") || !strings.HasSuffix(s, ")") {
		return nil, fmt.Errorf("invalid LDAP filter: %s", expr)
	}
	inner := strings.TrimSpace(s[1 : len(s)-1])
	if inner == "" {
		return nil, errors.New("empty LDAP filter")
	}
	if inner[0] == '&' || inner[0] == '|' {
		tag := byte(0xA0)
		if inner[0] == '|' {
			tag = 0xA1
		}
		subs, err := splitSubFilters(strings.TrimSpace(inner[1:]))
		if err != nil {
			return nil, err
		}
		var buf bytes.Buffer
		for _, sub := range subs {
			enc, err := encodeLDAPFilter(sub)
			if err != nil {
				return nil, err
			}
			buf.Write(enc)
		}
		return berTLV(tag, buf.Bytes()), nil
	}
	if inner[0] == '!' {
		enc, err := encodeLDAPFilter(strings.TrimSpace(inner[1:]))
		if err != nil {
			return nil, err
		}
		return berTLV(0xA2, enc), nil
	}
	eq := strings.IndexByte(inner, '=')
	if eq <= 0 {
		return nil, fmt.Errorf("invalid filter predicate: %s", inner)
	}
	attr := strings.TrimSpace(inner[:eq])
	val := strings.TrimSpace(inner[eq+1:])
	if val == "*" {
		return berTLV(0x87, []byte(attr)), nil
	}
	var ava bytes.Buffer
	ava.Write(berOctetString(attr))
	ava.Write(berOctetString(val))
	return berTLV(0xA3, ava.Bytes()), nil
}

func splitSubFilters(s string) ([]string, error) {
	var out []string
	depth := 0
	start := -1
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '(':
			if depth == 0 {
				start = i
			}
			depth++
		case ')':
			depth--
			if depth < 0 {
				return nil, errors.New("unbalanced LDAP filter parentheses")
			}
			if depth == 0 && start >= 0 {
				out = append(out, s[start:i+1])
				start = -1
			}
		}
	}
	if depth != 0 || len(out) == 0 {
		return nil, errors.New("unbalanced LDAP subfilters")
	}
	return out, nil
}

func searchUserAcrossContexts(conn net.Conn, msgID *int, cfg Config, filterStr string) (*UserInfo, error) {
	contexts := splitContexts(cfg.BaseDN)
	if len(contexts) == 0 {
		contexts = []string{""}
	}
	scope := 2 // wholeSubtree
	if !cfg.SearchSubcontexts && (cfg.UserType != "" || cfg.UserAttribute != "" || cfg.AttrFirstName != "") {
		scope = 1 // singleLevel
	}
	deref := 0 // neverDerefAliases
	if cfg.DerefAliases {
		deref = 3 // derefAlways
	}

	firstAttr := strings.TrimSpace(cfg.AttrFirstName)
	if firstAttr == "" {
		firstAttr = "givenName"
	}
	lastAttr := strings.TrimSpace(cfg.AttrLastName)
	if lastAttr == "" {
		lastAttr = "sn"
	}
	emailAttrsRaw := strings.TrimSpace(cfg.AttrEmail)
	if emailAttrsRaw == "" {
		emailAttrsRaw = "userPrincipalName,mail"
	}
	var emailAttrOrder []string
	for _, ea := range strings.Split(emailAttrsRaw, ",") {
		t := strings.ToLower(strings.TrimSpace(ea))
		if t != "" {
			emailAttrOrder = append(emailAttrOrder, t)
		}
	}

	var lastErr error
	for _, baseDN := range contexts {
		entry, err := searchOneUserWithOptions(conn, *msgID, baseDN, filterStr, scope, deref, firstAttr, lastAttr, emailAttrOrder)
		*msgID++
		if err != nil {
			lastErr = err
			continue
		}
		if entry != nil {
			return entry, nil
		}
	}
	return nil, lastErr
}

func searchOneUser(conn net.Conn, msgID int, baseDN, filterStr string) (*UserInfo, error) {
	return searchOneUserWithOptions(conn, msgID, baseDN, filterStr, 2, 0, "givenName", "sn", []string{"userprincipalname", "mail"})
}

func searchOneUserWithOptions(
	conn net.Conn,
	msgID int,
	baseDN, filterStr string,
	scope, deref int,
	firstAttr, lastAttr string,
	emailAttrOrder []string,
) (*UserInfo, error) {
	filterBER, err := encodeLDAPFilter(filterStr)
	if err != nil {
		return nil, err
	}
	attrSet := map[string]bool{}
	var attrNames []string
	addAttr := func(a string) {
		k := strings.ToLower(strings.TrimSpace(a))
		if k == "" || attrSet[k] {
			return
		}
		attrSet[k] = true
		attrNames = append(attrNames, strings.TrimSpace(a))
	}
	for _, baseAttr := range []string{"displayName", "cn", "mail", "uid", "sAMAccountName", "userPrincipalName", firstAttr, lastAttr} {
		addAttr(baseAttr)
	}
	for _, ea := range emailAttrOrder {
		addAttr(ea)
	}

	var attrs bytes.Buffer
	for _, a := range attrNames {
		attrs.Write(berOctetString(a))
	}
	var req bytes.Buffer
	req.Write(berOctetString(baseDN))
	req.Write(berEnum(scope))
	req.Write(berEnum(deref))
	req.Write(berInt(2))    // sizeLimit
	req.Write(berInt(10))   // timeLimit
	req.Write(berBool(false))
	req.Write(filterBER)
	req.Write(berTLV(0x30, attrs.Bytes()))

	pkt := wrapLDAPMessage(msgID, berTLV(0x63, req.Bytes()))
	if _, err := conn.Write(pkt); err != nil {
		return nil, err
	}

	firstAttrL := strings.ToLower(firstAttr)
	lastAttrL := strings.ToLower(lastAttr)

	var found *UserInfo
	for {
		respPkt, err := readBERPacket(conn)
		if err != nil {
			return nil, err
		}
		msg, _, err := parseBER(respPkt)
		if err != nil {
			return nil, err
		}
		parts, err := parseBERChildren(msg.data)
		if err != nil || len(parts) < 2 {
			return nil, errors.New("malformed search response")
		}
		op := parts[1]
		if op.tag == 0x64 { // SearchResultEntry
			entryFields, err := parseBERChildren(op.data)
			if err == nil && len(entryFields) >= 2 {
				info := &UserInfo{DN: string(entryFields[0].data)}
				attrMap := map[string]string{}
				attrNodes, _ := parseBERChildren(entryFields[1].data)
				for _, an := range attrNodes {
					kv, _ := parseBERChildren(an.data)
					if len(kv) < 2 {
						continue
					}
					key := strings.ToLower(string(kv[0].data))
					vals, _ := parseBERChildren(kv[1].data)
					if len(vals) == 0 {
						continue
					}
					attrMap[key] = string(vals[0].data)
				}

				fullName := strings.TrimSpace(attrMap[firstAttrL] + " " + attrMap[lastAttrL])
				if fullName != "" {
					info.DisplayName = fullName
				} else if v := attrMap["displayname"]; v != "" {
					info.DisplayName = v
				} else if v := attrMap["cn"]; v != "" {
					info.DisplayName = v
				}

				for _, ek := range emailAttrOrder {
					if v := strings.TrimSpace(attrMap[ek]); v != "" {
						info.Email = v
						break
					}
				}
				if info.Email == "" {
					if v := attrMap["mail"]; v != "" {
						info.Email = v
					} else if v := attrMap["userprincipalname"]; v != "" {
						info.Email = v
					}
				}

				if v := attrMap["samaccountname"]; v != "" {
					info.Username = v
				} else if v := attrMap["uid"]; v != "" {
					info.Username = v
				}

				if found == nil {
					found = info
				}
			}
			continue
		}
		if op.tag == 0x65 { // SearchResultDone
			return found, nil
		}
		if op.tag == 0x73 { // SearchResultReference
			continue
		}
		return found, nil
	}
}
