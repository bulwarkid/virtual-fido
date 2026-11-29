package identities

import (
	"testing"

	"github.com/bulwarkid/virtual-fido/webauthn"
)

func TestDeleteIdentityKeepsCreationOrder(t *testing.T) {
	vault := NewIdentityVault()
	newTestIdentity := func(userID byte) *CredentialSource {
		return vault.NewIdentity(
			&webauthn.PublicKeyCredentialRPEntity{ID: "example.com"},
			&webauthn.PublicKeyCrendentialUserEntity{ID: []byte{userID}})
	}
	first := newTestIdentity(1)
	second := newTestIdentity(2)
	third := newTestIdentity(3)

	if !vault.DeleteIdentity(first.ID) {
		t.Fatal("Expected the identity to be deleted")
	}
	if len(vault.CredentialSources) != 2 || vault.CredentialSources[0] != second || vault.CredentialSources[1] != third {
		t.Fatal("Remaining identities must stay in creation order")
	}
	if vault.DeleteIdentity(first.ID) {
		t.Fatal("Deleting a missing identity must report false")
	}
}
