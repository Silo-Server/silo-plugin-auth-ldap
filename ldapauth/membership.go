package ldapauth

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"

	pluginv1 "github.com/Silo-Server/silo-plugin-sdk/pkg/pluginproto/silo/plugin/v1"
	"github.com/go-ldap/ldap/v3"
)

// groupMembership builds the complete membership Silo may base access
// decisions on. It returns nil (membership unknown) with the reason when the
// plugin can't stand behind the list: a group with no stable id, or an empty
// result while group data isn't visible, or a list readGroups called
// incomplete. A partial list is never sent, because Silo grants by the first
// matching group. err reports a failed directory search, which a re-check
// answers as UNAVAILABLE.
func (sess *session) groupMembership(groups []directoryGroup, incomplete string) (membership *pluginv1.AuthGroupMembership, reason string, err error) {
	s := sess.settings
	if incomplete != "" {
		return nil, incomplete, nil
	}
	if len(groups) == 0 {
		visible, err := sess.groupDataVisible()
		if err != nil {
			return nil, "", err
		}
		if !visible {
			return nil, "the service account sees no group data", nil
		}
	}
	membership = &pluginv1.AuthGroupMembership{Source: s.groupSource()}
	seen := make(map[string]struct{}, len(groups))
	for _, g := range groups {
		id := g.stableID(s)
		if id == "" {
			return nil, fmt.Sprintf("group %q has no DN, and directory type %q keeps group names unique only within their container", g.rawName, s.Preset), nil
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		membership.Groups = append(membership.Groups, &pluginv1.AuthGroup{Id: id, Name: g.name})
	}
	return membership, "", nil
}

// stableID is the group's id for Silo: its canonical DN, or its raw name on a
// directory whose group names are unique. "" when it has neither.
func (g directoryGroup) stableID(s *Settings) string {
	if g.dn != nil {
		return canonicalDN(g.dn)
	}
	if s.uniqueGroupNames {
		return g.rawName
	}
	return ""
}

// canonicalDN writes a DN so that DNs dnEqualFold treats as equal are
// byte-equal: attribute types and values lowercased (ASCII only, as
// asciiEqualFold compares), multi-valued RDN parts sorted, and values escaped
// per RFC 4514.
func canonicalDN(dn *ldap.DN) string {
	folded := &ldap.DN{RDNs: make([]*ldap.RelativeDN, len(dn.RDNs))}
	for i, rdn := range dn.RDNs {
		attrs := make([]*ldap.AttributeTypeAndValue, len(rdn.Attributes))
		for j, a := range rdn.Attributes {
			attrs[j] = &ldap.AttributeTypeAndValue{Type: asciiLower(a.Type), Value: asciiLower(a.Value)}
		}
		folded.RDNs[i] = &ldap.RelativeDN{Attributes: attrs}
	}
	return folded.String()
}

func asciiLower(s string) string {
	return strings.Map(func(r rune) rune {
		if 'A' <= r && r <= 'Z' {
			return r + 'a' - 'A'
		}
		return r
	}, s)
}

// groupSource fingerprints the group namespace: how groups are read and
// where. Directory URLs, their order and TLS settings are left out, so a
// failover server or a move to ldaps:// doesn't change it.
func (s *Settings) groupSource() string {
	parts := []string{"ldap", s.GroupSource, normalizedDN(s.UserBaseDN)}
	switch s.GroupSource {
	case groupSourceMemberOf:
		parts = append(parts, asciiLower(s.MembershipAttribute))
	case groupSourceSearch:
		parts = append(parts, normalizedDN(s.GroupBaseDN), s.GroupFilter)
	}
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return "ldap:" + hex.EncodeToString(sum[:16])
}

func normalizedDN(value string) string {
	dn, err := ldap.ParseDN(value)
	if err != nil {
		return asciiLower(strings.TrimSpace(value))
	}
	return canonicalDN(dn)
}

var extensibleWildcard = regexp.MustCompile(`:(?:dn:)?[0-9.]+:=\*\)`)

// groupDataVisible reports whether the service account can see group data at
// all, before an empty group list is reported as "in no group".
//
//   - memberOf: some entry under the user base DN shows a membership value.
//     This can't prove the account's own value is readable, which is why
//     group search is the better source for access mapping.
//   - group search: the group filter, with its {dn} and {username}
//     placeholders widened to "*", finds a group under the group base DN.
//     The filter keeps its other conditions, so user entries under a group
//     base DN that defaults to the user base DN don't count.
func (sess *session) groupDataVisible() (bool, error) {
	s := sess.settings
	if s.GroupSource == groupSourceMemberOf {
		attr := s.MembershipAttribute
		entries, err := sess.search(s.UserBaseDN, "("+attr+"=*)", []string{attr}, membershipProbeSize)
		if err != nil {
			return false, fmt.Errorf("membership check: %w", err)
		}
		for _, e := range entries {
			if len(e.GetEqualFoldAttributeValues(attr)) > 0 {
				return true, nil
			}
		}
		return false, nil
	}
	filter := strings.NewReplacer(dnPlaceholder, "*", usernamePlaceholder, "*").Replace(s.GroupFilter)
	// "*" in an extensible match such as Active Directory's nested-group
	// rule (member:1.2.840.113556.1.4.1941:=*) is a literal value, not a
	// presence test, so turn that into (member=*).
	filter = extensibleWildcard.ReplaceAllString(filter, "=*)")
	entries, err := sess.search(s.GroupBaseDN, filter, []string{"1.1"}, 1)
	if err != nil {
		return false, fmt.Errorf("group visibility check: %w", err)
	}
	return len(entries) > 0, nil
}
