package ldapclient

import (
	"context"
	"net"
	"strconv"
	"strings"
	"testing"
)

func startMockLDAPServer(t *testing.T, expectedDN, expectedPass string, returnEntry bool) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock ldap: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				for {
					pkt, err := readBERPacket(c)
					if err != nil {
						return
					}
					msg, _, err := parseBER(pkt)
					if err != nil {
						return
					}
					parts, err := parseBERChildren(msg.data)
					if err != nil || len(parts) < 2 {
						return
					}
					msgID := decodeBERInt(parts[0].data)
					op := parts[1]
					switch op.tag {
					case 0x60: // BindRequest
						fields, _ := parseBERChildren(op.data)
						dn := string(fields[1].data)
						pw := string(fields[2].data)
						code := 0
						if dn != expectedDN && dn != "cn=svc,dc=corp,dc=local" {
							code = 49
						} else if dn == expectedDN && pw != expectedPass {
							code = 49
						} else if dn == "cn=svc,dc=corp,dc=local" && pw != "svc-pass" {
							code = 49
						}
						res := berEnum(code)
						res = append(res, berOctetString("")...)
						res = append(res, berOctetString("")...)
						_, _ = c.Write(wrapLDAPMessage(msgID, berTLV(0x61, res)))
					case 0x63: // SearchRequest
						if returnEntry {
							var attrs []byte
							attrs = append(attrs, berTLV(0x30, append(berOctetString("displayName"), berTLV(0x31, berOctetString("Jane Doe"))...))...)
							attrs = append(attrs, berTLV(0x30, append(berOctetString("mail"), berTLV(0x31, berOctetString("jane@corp.local"))...))...)
							entry := append(berOctetString(expectedDN), berTLV(0x30, attrs)...)
							_, _ = c.Write(wrapLDAPMessage(msgID, berTLV(0x64, entry)))
						}
						done := append(berEnum(0), append(berOctetString(""), berOctetString("")...)...)
						_, _ = c.Write(wrapLDAPMessage(msgID, berTLV(0x65, done)))
					}
				}
			}(conn)
		}
	}()
	return ln.Addr().String()
}

func TestLDAPAuthenticateModes(t *testing.T) {
	userDN := "uid=jdoe,ou=users,dc=corp,dc=local"
	addr := startMockLDAPServer(t, userDN, "StrongLDAPPass!", true)
	host, portStr, _ := net.SplitHostPort(addr)
	port, _ := strconv.Atoi(portStr)

	// 1. Test connection probe
	tr := TestConnection(context.Background(), Config{
		Host:         host,
		Port:         port,
		BindDN:       "cn=svc,dc=corp,dc=local",
		BindPassword: "svc-pass",
	})
	if !tr.OK {
		t.Fatalf("expected TestConnection OK, got %+v", tr)
	}

	// 2. Service bind + search + user bind succeeds
	info, err := Authenticate(context.Background(), Config{
		Enabled:      true,
		Host:         host,
		Port:         port,
		BaseDN:       "dc=corp,dc=local",
		BindDN:       "cn=svc,dc=corp,dc=local",
		BindPassword: "svc-pass",
		UserFilter:   "(|(uid=%s)(mail=%s))",
	}, "jdoe", "StrongLDAPPass!")
	if err != nil {
		t.Fatalf("expected LDAP auth success, got %v", err)
	}
	if info.DN != userDN || info.DisplayName != "Jane Doe" || info.Email != "jane@corp.local" {
		t.Fatalf("unexpected user info: %+v", info)
	}

	// 3. Wrong password rejected
	if _, err := Authenticate(context.Background(), Config{
		Enabled: true,
		Host:    host,
		Port:    port,
		BaseDN:  "ou=users,dc=corp,dc=local",
	}, "jdoe", "WrongPass"); err == nil {
		t.Fatalf("expected wrong LDAP password error")
	}

	// 4. Filter injection escaping sanity
	escaped := EscapeFilterValue("admin*)(|(uid=*)")
	if strings.ContainsAny(escaped, "*()") {
		t.Fatalf("expected filter special chars escaped, got %s", escaped)
	}
}

func TestLDAPMoodleADParity(t *testing.T) {
	userDN := "cn=Jane Doe,ou=user accounts,ou=example corp,dc=corp,dc=example,dc=local"
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock ad: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				for {
					pkt, err := readBERPacket(c)
					if err != nil {
						return
					}
					msg, _, _ := parseBER(pkt)
					parts, _ := parseBERChildren(msg.data)
					msgID := decodeBERInt(parts[0].data)
					op := parts[1]
					switch op.tag {
					case 0x60:
						fields, _ := parseBERChildren(op.data)
						dn := string(fields[1].data)
						pw := string(fields[2].data)
						code := 49
						if (dn == "cn=svc-ldap,ou=services,dc=corp,dc=example,dc=local" && pw == "BindPass!") ||
							(dn == userDN && pw == "UserPass!") {
							code = 0
						}
						res := append(berEnum(code), append(berOctetString(""), berOctetString("")...)...)
						_, _ = c.Write(wrapLDAPMessage(msgID, berTLV(0x61, res)))
					case 0x63:
						sFields, _ := parseBERChildren(op.data)
						base := string(sFields[0].data)
						if strings.Contains(base, "ou=user accounts") {
							var attrs []byte
							attrs = append(attrs, berTLV(0x30, append(berOctetString("givenName"), berTLV(0x31, berOctetString("Jane"))...))...)
							attrs = append(attrs, berTLV(0x30, append(berOctetString("sn"), berTLV(0x31, berOctetString("Doe"))...))...)
							attrs = append(attrs, berTLV(0x30, append(berOctetString("userPrincipalName"), berTLV(0x31, berOctetString("jane.doe@example.com"))...))...)
							attrs = append(attrs, berTLV(0x30, append(berOctetString("sAMAccountName"), berTLV(0x31, berOctetString("jane.d"))...))...)
							entry := append(berOctetString(userDN), berTLV(0x30, attrs)...)
							_, _ = c.Write(wrapLDAPMessage(msgID, berTLV(0x64, entry)))
						}
						done := append(berEnum(0), append(berOctetString(""), berOctetString("")...)...)
						_, _ = c.Write(wrapLDAPMessage(msgID, berTLV(0x65, done)))
					}
				}
			}(conn)
		}
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)

	cfg := Config{
		Enabled:           true,
		Host:              "ldap://" + host + "/",
		Port:              port,
		BaseDN:            "ou=contractors,dc=corp,dc=example,dc=local; ou=user accounts,ou=example corp,dc=corp,dc=example,dc=local",
		BindDN:            "cn=svc-ldap,ou=services,dc=corp,dc=example,dc=local",
		BindPassword:      "BindPass!",
		UserType:          "ad",
		SearchSubcontexts: true,
		DerefAliases:      false,
		UserAttribute:     "samaccountname",
		AttrFirstName:     "givenName",
		AttrLastName:      "sn",
		AttrEmail:         "userPrincipalName,mail",
	}

	if tr := TestConnection(context.Background(), cfg); !tr.OK || !strings.Contains(tr.Message, "2 search context(s)") {
		t.Fatalf("expected TestConnection OK with 2 contexts, got %+v", tr)
	}

	info, err := Authenticate(context.Background(), cfg, "jane.d", "UserPass!")
	if err != nil {
		t.Fatalf("expected AD auth OK, got %v", err)
	}
	if info.DisplayName != "Jane Doe" || info.Email != "jane.doe@example.com" || info.Username != "jane.d" {
		t.Fatalf("unexpected mapped AD user info: %+v", info)
	}
}
