package identities

import (
	"testing"

	"github.com/bulwarkid/virtual-fido/webauthn"
)

func TestImportKeepsEachCredentialsRelyingPartyAndUser(t *testing.T) {
	vault := NewIdentityVault()
	vault.NewIdentity(
		&webauthn.PublicKeyCredentialRPEntity{ID: "a.example", Name: "Site A"},
		&webauthn.PublicKeyCrendentialUserEntity{ID: []byte{1}, Name: "alice"})
	vault.NewIdentity(
		&webauthn.PublicKeyCredentialRPEntity{ID: "b.example", Name: "Site B"},
		&webauthn.PublicKeyCrendentialUserEntity{ID: []byte{2}, Name: "bob"})

	restored := NewIdentityVault()
	if err := restored.Import(vault.Export()); err != nil {
		t.Fatal(err)
	}
	if len(restored.CredentialSources) != 2 {
		t.Fatalf("expected 2 credentials, got %d", len(restored.CredentialSources))
	}
	first, second := restored.CredentialSources[0], restored.CredentialSources[1]
	if first.RelyingParty.ID != "a.example" || first.User.Name != "alice" {
		t.Fatalf("first credential became %s/%s", first.RelyingParty.ID, first.User.Name)
	}
	if second.RelyingParty.ID != "b.example" || second.User.Name != "bob" {
		t.Fatalf("second credential became %s/%s", second.RelyingParty.ID, second.User.Name)
	}
	if len(restored.GetMatchingCredentialSources("a.example", nil)) != 1 {
		t.Fatal("credential for a.example can no longer be found after import")
	}
}
