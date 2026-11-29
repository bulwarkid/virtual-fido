package fido_client

import (
	"testing"

	"github.com/bulwarkid/virtual-fido/cose"
	"github.com/bulwarkid/virtual-fido/identities"
	"github.com/bulwarkid/virtual-fido/webauthn"
)

type assertionTestSupport struct {
	saves   int
	actions []ClientAction
	params  []ClientActionRequestParams
}

func (support *assertionTestSupport) SaveData(data []byte) { support.saves++ }
func (support *assertionTestSupport) RetrieveData() []byte { return nil }
func (support *assertionTestSupport) Passphrase() string   { return "passphrase" }
func (support *assertionTestSupport) ApproveClientAction(action ClientAction, params ClientActionRequestParams) bool {
	support.actions = append(support.actions, action)
	support.params = append(support.params, params)
	return true
}

func newAssertionTestClient(t *testing.T) (*DefaultFIDOClient, *assertionTestSupport) {
	t.Helper()
	caKey, err := identities.CreateCAPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	ca, err := identities.CreateSelfSignedCA(caKey)
	if err != nil {
		t.Fatal(err)
	}
	support := &assertionTestSupport{}
	return NewDefaultClient(ca, caKey, [32]byte{}, false, support, support), support
}

func addAssertionTestCredential(t *testing.T, client *DefaultFIDOClient, relyingPartyID string, userID byte) *identities.CredentialSource {
	t.Helper()
	source := client.NewCredentialSource(
		[]webauthn.PublicKeyCredentialParams{{Type: "public-key", Algorithm: cose.COSE_ALGORITHM_ID_ES256}},
		nil,
		&webauthn.PublicKeyCredentialRPEntity{ID: relyingPartyID, Name: relyingPartyID},
		&webauthn.PublicKeyCrendentialUserEntity{ID: []byte{userID}})
	if source == nil {
		t.Fatal("Could not create credential")
	}
	return source
}

func TestListAssertionSourcesNewestFirstWithoutSideEffects(t *testing.T) {
	client, support := newAssertionTestClient(t)
	older := addAssertionTestCredential(t, client, "a.example", 1)
	addAssertionTestCredential(t, client, "b.example", 2)
	newer := addAssertionTestCredential(t, client, "a.example", 3)
	savesBefore := support.saves

	sources := client.ListAssertionSources("a.example", nil)
	if len(sources) != 2 || sources[0] != newer || sources[1] != older {
		t.Fatalf("Expected the two a.example credentials, newest first, got %d", len(sources))
	}
	if older.SignatureCounter != 0 || newer.SignatureCounter != 0 || support.saves != savesBefore {
		t.Fatal("Listing must not advance counters or save")
	}

	allowList := []webauthn.PublicKeyCredentialDescriptor{{Type: "public-key", ID: older.ID}}
	sources = client.ListAssertionSources("a.example", allowList)
	if len(sources) != 1 || sources[0] != older {
		t.Fatalf("Expected only the credential in the allowList, got %d", len(sources))
	}
}

func TestGetAssertionSourceSelectsTheNamedCredential(t *testing.T) {
	client, support := newAssertionTestClient(t)
	older := addAssertionTestCredential(t, client, "a.example", 1)
	newer := addAssertionTestCredential(t, client, "a.example", 2)
	savesBefore := support.saves

	allowList := []webauthn.PublicKeyCredentialDescriptor{{Type: "public-key", ID: newer.ID}}
	selected := client.GetAssertionSource("a.example", allowList)
	if selected != newer {
		t.Fatal("Expected the credential named in the allowList")
	}
	if newer.SignatureCounter != 1 || older.SignatureCounter != 0 {
		t.Fatalf("Only the selected credential's counter advances: %d, %d", newer.SignatureCounter, older.SignatureCounter)
	}
	if support.saves != savesBefore+1 {
		t.Fatal("Selecting a credential must save its new counter")
	}
}

func TestApproveAccountChoicePassesTheAccountCount(t *testing.T) {
	client, support := newAssertionTestClient(t)

	if !client.ApproveAccountChoice("a.example", 3) {
		t.Fatal("Expected approval")
	}
	if len(support.params) != 1 || support.actions[0] != ClientActionFIDOGetAssertion {
		t.Fatalf("Expected one getAssertion approval, got %v", support.actions)
	}
	if support.params[0].RelyingParty != "a.example" || support.params[0].AccountCount != 3 || support.params[0].UserName != "" {
		t.Fatalf("Unexpected approval parameters: %+v", support.params[0])
	}
}
