package ldapauth

import (
	"context"
	"net/url"
	"slices"
	"strings"
	"testing"

	pluginv1 "github.com/Silo-Server/silo-plugin-sdk/pkg/pluginproto/silo/plugin/v1"
	"github.com/go-ldap/ldap/v3"
)

// noGroupRules turns off the plugin's own allowed and admin groups, so the
// membership checks below are the only group logic that runs.
var noGroupRules = configOverrides{configKeyGroups: {"allowed_groups": nil, "admin_groups": nil}}

func membershipIDs(m *pluginv1.AuthGroupMembership) []string {
	ids := []string{}
	for _, g := range m.GetGroups() {
		ids = append(ids, g.GetId())
	}
	return ids
}

func checkRequiringGroups(t *testing.T, p *Provider, subject string) *pluginv1.CheckAccountResponse {
	t.Helper()
	resp, err := p.CheckAccount(context.Background(), &pluginv1.CheckAccountRequest{ExternalSubject: subject, GroupMembershipRequired: true})
	if err != nil {
		t.Fatalf("CheckAccount returned a gRPC error: %v", err)
	}
	return resp
}

func TestGroupMembershipFromMemberOf(t *testing.T) {
	d := startFakeDirectory(t, fakeLDAPS)
	seedDirectory(d)
	// A differently cased DN names the same group and must give the same id.
	d.setAttr("uid=bob,"+testPeople, "memberOf", "CN=Silo-Users,OU=Groups,DC=example,DC=test", adminsGroupDN)
	p := newTestProvider(t, d, noGroupRules)

	bob := signIn(t, p, "bob", testPasswords["bob"])
	m := bob.GetGroupMembership()
	if m == nil || m.GetSource() == "" {
		t.Fatalf("bob membership = %v, want ids and a source", m)
	}
	if want := []string{"cn=silo-users,ou=groups,dc=example,dc=test", adminsGroupDN}; !slices.Equal(membershipIDs(m), want) {
		t.Fatalf("bob ids = %v, want %v", membershipIDs(m), want)
	}
	if got := wantStatus(t, p, "uuid-bob", checkActive).GetAccount().GetGroupMembership(); !slices.Equal(membershipIDs(got), membershipIDs(m)) {
		t.Fatalf("check ids = %v, sign-in ids = %v", membershipIDs(got), membershipIDs(m))
	}

	// Carol is in no group, and others' memberOf values are visible: a
	// verified empty membership.
	carol := signIn(t, p, "carol", testPasswords["carol"])
	if m := carol.GetGroupMembership(); m == nil || len(m.GetGroups()) != 0 {
		t.Fatalf("carol membership = %v, want present and empty", m)
	}
}

func TestGroupMembershipUnknownWhenGroupDataIsHidden(t *testing.T) {
	d := startFakeDirectory(t, fakeLDAPS)
	seedDirectory(d)
	p := newTestProvider(t, d, noGroupRules)
	d.hideAttr("memberOf")

	carol := signIn(t, p, "carol", testPasswords["carol"])
	if carol.GetExternalSubject() == "" || carol.GetGroupMembership() != nil {
		t.Fatalf("carol = subject %q membership %v, want signed in with membership unknown", carol.GetExternalSubject(), carol.GetGroupMembership())
	}
	// Without the plugin's own rules, a re-check still confirms the account,
	// but not when Silo needs the groups.
	wantStatus(t, p, "uuid-alice", checkActive)
	if resp := checkRequiringGroups(t, p, "uuid-alice"); resp.GetStatus() != checkUnsupported {
		t.Fatalf("required check = %v, want UNSUPPORTED", resp.GetStatus())
	}
}

func TestGroupMembershipFromGroupSearch(t *testing.T) {
	d := startFakeDirectory(t, fakeLDAPS)
	seedDirectory(d)
	p := newTestProvider(t, d, configOverrides{
		configKeyDirectory: {"preset": "openldap"},
		configKeyGroups:    {"base_dn": testGroups, "allowed_groups": nil, "admin_groups": nil},
	})
	if ids := membershipIDs(checkRequiringGroups(t, p, "uuid-alice").GetAccount().GetGroupMembership()); !slices.Equal(ids, []string{usersGroupDN}) {
		t.Fatalf("alice ids = %v", ids)
	}
	// No configured groups to probe: the widened group filter shows group
	// data is visible, so carol's empty list is a real answer.
	if m := checkRequiringGroups(t, p, "uuid-carol").GetAccount().GetGroupMembership(); m == nil || len(m.GetGroups()) != 0 {
		t.Fatalf("carol membership = %v, want present and empty", m)
	}
	d.hideDN(usersGroupDN)
	d.hideDN(adminsGroupDN)
	if resp := checkRequiringGroups(t, p, "uuid-carol"); resp.GetStatus() != checkUnsupported {
		t.Fatalf("carol with groups hidden = %v, want UNSUPPORTED", resp.GetStatus())
	}
}

func TestGroupMembershipNeedsStableIDs(t *testing.T) {
	bare := groupFromDN("silo-users")
	if id := bare.stableID(&Settings{}); id != "" {
		t.Fatalf("bare name on a directory without unique names = %q, want no id", id)
	}
	if id := bare.stableID(&Settings{uniqueGroupNames: true}); id != "silo-users" {
		t.Fatalf("bare name on a directory with unique names = %q", id)
	}

	d := startFakeDirectory(t, fakeLDAPS)
	seedDirectory(d)
	d.setAttr("uid=alice,"+testPeople, "memberOf", usersGroupDN, "silo-extra")
	p := newTestProvider(t, d, noGroupRules)
	// One group without an id makes the whole list unknown, never partial.
	if m := signIn(t, p, "alice", testPasswords["alice"]).GetGroupMembership(); m != nil {
		t.Fatalf("alice membership = %v, want unknown", m)
	}
}

func TestCanonicalDN(t *testing.T) {
	parse := func(s string) *ldap.DN {
		dn, err := ldap.ParseDN(s)
		if err != nil {
			t.Fatal(err)
		}
		return dn
	}
	same := []string{"cn=Gold+uid=g1,OU=Groups,dc=Example", "UID=g1+CN=gold,ou=groups,DC=example"}
	if a, b := canonicalDN(parse(same[0])), canonicalDN(parse(same[1])); a != b {
		t.Fatalf("equal DNs differ: %q vs %q", a, b)
	}
	if !dnEqualFold(parse(same[0]), parse(same[1])) {
		t.Fatal("dnEqualFold disagrees with the test's premise")
	}
	// An escaped comma stays part of the value.
	if a, b := canonicalDN(parse(`cn=a\,b,dc=x`)), canonicalDN(parse(`cn=a,cn=b,dc=x`)); a == b {
		t.Fatalf("different DNs collide: %q", a)
	}
}

func TestGroupSourceIgnoresServersButNotNamespace(t *testing.T) {
	u1, _ := url.Parse("ldaps://dc1.example.test")
	u2, _ := url.Parse("ldap://dc2.example.test")
	base := Settings{GroupSource: groupSourceMemberOf, MembershipAttribute: "memberOf", UserBaseDN: testPeople, URLs: []*url.URL{u1, u2}}
	moved := base
	moved.URLs = []*url.URL{u2, u1}
	moved.StartTLS = true
	moved.UserBaseDN = "OU=People,DC=example,DC=test"
	if base.groupSource() != moved.groupSource() {
		t.Fatal("server order, TLS or DN case changed the group source")
	}
	other := base
	other.UserBaseDN = "ou=people,dc=other,dc=test"
	if base.groupSource() == other.groupSource() {
		t.Fatal("another base DN kept the same group source")
	}
}

func TestGroupMembershipUnknownForRangedMemberOf(t *testing.T) {
	sess := &session{settings: &Settings{GroupSource: groupSourceMemberOf, MembershipAttribute: "memberOf"}}
	// Active Directory sends the first range of a long list under a
	// qualified name; the plain attribute is absent.
	entry := ldap.NewEntry("cn=bob,"+testPeople, map[string][]string{"memberOf;range=0-1499": {usersGroupDN}})
	groups, incomplete, err := sess.readGroups(entry)
	if err != nil || incomplete == "" {
		t.Fatalf("readGroups = %v, %q, %v; want the list marked incomplete", groups, incomplete, err)
	}
	if m, reason, _ := sess.groupMembership(groups, incomplete); m != nil || reason == "" {
		t.Fatalf("membership = %v (%q), want unknown", m, reason)
	}
}

func TestGroupVisibilityProbeWidensExtensibleMatch(t *testing.T) {
	ad := strings.NewReplacer(dnPlaceholder, "*").Replace("(&(objectClass=group)(member:1.2.840.113556.1.4.1941:={dn}))")
	if got := extensibleWildcard.ReplaceAllString(ad, "=*)"); got != "(&(objectClass=group)(member=*))" {
		t.Fatalf("probe filter = %q", got)
	}
}
