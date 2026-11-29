package ctap

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"testing"
	"time"

	"github.com/bulwarkid/virtual-fido/crypto"
	"github.com/bulwarkid/virtual-fido/identities"
	"github.com/bulwarkid/virtual-fido/util"
	"github.com/bulwarkid/virtual-fido/webauthn"
	"github.com/fxamacker/cbor/v2"
)

const multiAccountRP = "example.com"

// multiAccountTestClient lists several credentials per relying party and
// counts signatures like a real client.
type multiAccountTestClient struct {
	dummyCTAPClient
	deny           bool
	loginApprovals int
	accountChoices []int
	// pinToken is set to make the client support PIN (user verification).
	pinToken []byte
	// onApprove runs once, while the next account choice waits for approval.
	onApprove func()
}

func (client *multiAccountTestClient) SupportsPIN() bool {
	return client.pinToken != nil
}

func (client *multiAccountTestClient) PINToken() []byte {
	return client.pinToken
}

func (client *multiAccountTestClient) ListAssertionSources(relyingPartyID string, allowList []webauthn.PublicKeyCredentialDescriptor) []*identities.CredentialSource {
	sources := client.vault.GetMatchingCredentialSources(relyingPartyID, allowList)
	newestFirst := make([]*identities.CredentialSource, 0, len(sources))
	for i := len(sources) - 1; i >= 0; i-- {
		newestFirst = append(newestFirst, sources[i])
	}
	return newestFirst
}

func (client *multiAccountTestClient) GetAssertionSource(relyingPartyID string, allowList []webauthn.PublicKeyCredentialDescriptor) *identities.CredentialSource {
	source := client.dummyCTAPClient.GetAssertionSource(relyingPartyID, allowList)
	if source != nil {
		source.SignatureCounter++
	}
	return source
}

func (client *multiAccountTestClient) ApproveAccountLogin(credentialSource *identities.CredentialSource) bool {
	client.loginApprovals++
	return !client.deny
}

func (client *multiAccountTestClient) ApproveAccountChoice(relyingPartyID string, accountCount int) bool {
	if client.onApprove != nil {
		hook := client.onApprove
		client.onApprove = nil
		hook()
	}
	client.accountChoices = append(client.accountChoices, accountCount)
	return !client.deny
}

func (client *multiAccountTestClient) addAccount(relyingPartyID string, userID byte, name string) *identities.CredentialSource {
	return client.vault.NewIdentity(
		&webauthn.PublicKeyCredentialRPEntity{ID: relyingPartyID, Name: relyingPartyID},
		&webauthn.PublicKeyCrendentialUserEntity{ID: []byte{userID}, Name: name, DisplayName: "Display " + name})
}

// singleSourceTestClient hides the optional interfaces of the client it wraps.
type singleSourceTestClient struct {
	CTAPClient
}

func multiAccountClientDataHash() []byte {
	return bytes.Repeat([]byte{0xAB}, 32)
}

func sendAssertionCommand(t *testing.T, server *CTAPServer, command ctapCommand, args map[int]interface{}) (ctapStatusCode, getAssertionResponse) {
	t.Helper()
	message := []byte{byte(command)}
	if args != nil {
		message = append(message, util.MarshalCBOR(args)...)
	}
	result := server.HandleMessage(message)
	status := ctapStatusCode(result[0])
	var response getAssertionResponse
	if status == ctap1ErrSuccess {
		if err := cbor.Unmarshal(result[1:], &response); err != nil {
			t.Fatalf("Could not decode assertion response: %v", err)
		}
	}
	return status, response
}

func getAssertionForTest(t *testing.T, server *CTAPServer, extra map[int]interface{}) (ctapStatusCode, getAssertionResponse) {
	t.Helper()
	args := map[int]interface{}{1: multiAccountRP, 2: multiAccountClientDataHash()}
	for key, value := range extra {
		args[key] = value
	}
	return sendAssertionCommand(t, server, ctapCommandGetAssertion, args)
}

func getNextAssertionForTest(t *testing.T, server *CTAPServer) (ctapStatusCode, getAssertionResponse) {
	t.Helper()
	return sendAssertionCommand(t, server, ctapCommandGetNextAssertion, nil)
}

// checkAssertion verifies the response was signed by the expected credential
// and returns its signature counter.
func checkAssertion(t *testing.T, response getAssertionResponse, expected *identities.CredentialSource) uint32 {
	t.Helper()
	if response.Credential == nil || !bytes.Equal(response.Credential.ID, expected.ID) {
		t.Fatalf("Assertion is not for the expected credential (user %v)", expected.User.Name)
	}
	signed := util.Concat(response.AuthenticatorData, multiAccountClientDataHash())
	if !expected.PrivateKey.Public().Verify(signed, response.Signature) {
		t.Fatalf("Signature does not verify with the key of user %v", expected.User.Name)
	}
	return binary.BigEndian.Uint32(response.AuthenticatorData[33:37])
}

func TestGetAssertionReturnsSeveralAccountsNewestFirst(t *testing.T) {
	client := &multiAccountTestClient{}
	server := NewCTAPServer(client)
	older := client.addAccount(multiAccountRP, 1, "alice")
	client.addAccount("other.example", 2, "carol")
	newer := client.addAccount(multiAccountRP, 3, "bob")

	status, first := getAssertionForTest(t, server, nil)
	if status != ctap1ErrSuccess {
		t.Fatalf("getAssertion failed: 0x%x", status)
	}
	if first.NumberOfCredentials != 2 {
		t.Fatalf("Expected numberOfCredentials 2, got %d", first.NumberOfCredentials)
	}
	if counter := checkAssertion(t, first, newer); counter != 1 {
		t.Fatalf("Expected signature counter 1, got %d", counter)
	}
	if first.User == nil || !bytes.Equal(first.User.ID, []byte{3}) {
		t.Fatalf("Expected the user handle of the newest account, got %+v", first.User)
	}
	if first.User.Name != "" || first.User.DisplayName != "" {
		t.Fatalf("Names must not be returned without user verification: %+v", first.User)
	}
	if len(client.accountChoices) != 1 || client.accountChoices[0] != 2 || client.loginApprovals != 0 {
		t.Fatalf("Expected one approval for 2 accounts, got choices=%v logins=%d", client.accountChoices, client.loginApprovals)
	}

	status, second := getNextAssertionForTest(t, server)
	if status != ctap1ErrSuccess {
		t.Fatalf("getNextAssertion failed: 0x%x", status)
	}
	checkAssertion(t, second, older)
	if second.NumberOfCredentials != 0 {
		t.Fatalf("numberOfCredentials belongs in the first response only, got %d", second.NumberOfCredentials)
	}
	if second.User == nil || !bytes.Equal(second.User.ID, []byte{1}) {
		t.Fatalf("Expected the user handle of the older account, got %+v", second.User)
	}
	if len(client.accountChoices) != 1 {
		t.Fatalf("getNextAssertion must not ask for approval again")
	}

	if status, _ := getNextAssertionForTest(t, server); status != ctap2ErrNotAllowed {
		t.Fatalf("Expected NOT_ALLOWED after the last account, got 0x%x", status)
	}
}

func TestGetNextAssertionWithoutGetAssertion(t *testing.T) {
	server := NewCTAPServer(&multiAccountTestClient{})
	if status, _ := getNextAssertionForTest(t, server); status != ctap2ErrNotAllowed {
		t.Fatalf("Expected NOT_ALLOWED, got 0x%x", status)
	}
}

func TestOtherCommandEndsGetNextAssertionSequence(t *testing.T) {
	client := &multiAccountTestClient{}
	server := NewCTAPServer(client)
	client.addAccount(multiAccountRP, 1, "alice")
	client.addAccount(multiAccountRP, 2, "bob")

	if status, _ := getAssertionForTest(t, server, nil); status != ctap1ErrSuccess {
		t.Fatalf("getAssertion failed: 0x%x", status)
	}
	server.HandleMessage([]byte{byte(ctapCommandGetInfo)})
	if status, _ := getNextAssertionForTest(t, server); status != ctap2ErrNotAllowed {
		t.Fatalf("Expected NOT_ALLOWED after another command, got 0x%x", status)
	}
}

func TestGetNextAssertionTimesOut(t *testing.T) {
	client := &multiAccountTestClient{}
	server := NewCTAPServer(client)
	client.addAccount(multiAccountRP, 1, "alice")
	client.addAccount(multiAccountRP, 2, "bob")

	if status, _ := getAssertionForTest(t, server, nil); status != ctap1ErrSuccess {
		t.Fatalf("getAssertion failed: 0x%x", status)
	}
	server.nextAssertionLock.Lock()
	server.nextAssertion.expires = time.Now().Add(-time.Second)
	server.nextAssertionLock.Unlock()
	if status, _ := getNextAssertionForTest(t, server); status != ctap2ErrNotAllowed {
		t.Fatalf("Expected NOT_ALLOWED after the timeout, got 0x%x", status)
	}
}

func TestGetAssertionSingleAccount(t *testing.T) {
	client := &multiAccountTestClient{}
	server := NewCTAPServer(client)
	account := client.addAccount(multiAccountRP, 1, "alice")

	status, response := getAssertionForTest(t, server, nil)
	if status != ctap1ErrSuccess {
		t.Fatalf("getAssertion failed: 0x%x", status)
	}
	checkAssertion(t, response, account)
	if response.NumberOfCredentials != 0 {
		t.Fatalf("numberOfCredentials must be omitted for one account, got %d", response.NumberOfCredentials)
	}
	if response.User == nil || !bytes.Equal(response.User.ID, []byte{1}) {
		t.Fatalf("Expected the user handle, got %+v", response.User)
	}
	if client.loginApprovals != 1 || len(client.accountChoices) != 0 {
		t.Fatalf("Expected one login approval, got logins=%d choices=%v", client.loginApprovals, client.accountChoices)
	}
	if status, _ := getNextAssertionForTest(t, server); status != ctap2ErrNotAllowed {
		t.Fatalf("Expected NOT_ALLOWED with one account, got 0x%x", status)
	}
}

func TestGetAssertionWithAllowListReturnsOneCredential(t *testing.T) {
	client := &multiAccountTestClient{}
	server := NewCTAPServer(client)
	older := client.addAccount(multiAccountRP, 1, "alice")
	newer := client.addAccount(multiAccountRP, 2, "bob")

	allowList := []webauthn.PublicKeyCredentialDescriptor{{Type: "public-key", ID: older.ID}}
	status, response := getAssertionForTest(t, server, map[int]interface{}{3: allowList})
	if status != ctap1ErrSuccess {
		t.Fatalf("getAssertion failed: 0x%x", status)
	}
	checkAssertion(t, response, older)
	if response.NumberOfCredentials != 0 || response.User != nil {
		t.Fatalf("An allowList request returns one assertion without user: %+v", response)
	}
	if newer.SignatureCounter != 0 {
		t.Fatalf("The other credential's counter must not change, got %d", newer.SignatureCounter)
	}
	if status, _ := getNextAssertionForTest(t, server); status != ctap2ErrNotAllowed {
		t.Fatalf("Expected NOT_ALLOWED after an allowList request, got 0x%x", status)
	}
}

func TestGetAssertionNamesOnlyAfterUserVerification(t *testing.T) {
	client := &multiAccountTestClient{}
	client.pinToken = crypto.RandomBytes(16)
	server := NewCTAPServer(client)
	client.addAccount(multiAccountRP, 1, "alice")
	client.addAccount(multiAccountRP, 2, "bob")

	pinAuth := server.derivePINAuth(client.PINToken(), multiAccountClientDataHash())
	status, first := getAssertionForTest(t, server, map[int]interface{}{6: pinAuth, 7: 1})
	if status != ctap1ErrSuccess {
		t.Fatalf("getAssertion failed: 0x%x", status)
	}
	if first.User == nil || first.User.Name != "bob" || first.User.DisplayName != "Display bob" {
		t.Fatalf("Expected names after user verification, got %+v", first.User)
	}
	status, second := getNextAssertionForTest(t, server)
	if status != ctap1ErrSuccess || second.User == nil || second.User.Name != "alice" {
		t.Fatalf("Expected names in the next assertion too: 0x%x %+v", status, second.User)
	}
}

func TestGetAssertionSingleAccountOmitsNamesAfterUserVerification(t *testing.T) {
	client := &multiAccountTestClient{}
	client.pinToken = crypto.RandomBytes(16)
	server := NewCTAPServer(client)
	client.addAccount(multiAccountRP, 1, "alice")

	pinAuth := server.derivePINAuth(client.PINToken(), multiAccountClientDataHash())
	status, response := getAssertionForTest(t, server, map[int]interface{}{6: pinAuth, 7: 1})
	if status != ctap1ErrSuccess {
		t.Fatalf("getAssertion failed: 0x%x", status)
	}
	if response.User == nil || response.User.Name != "" || response.User.DisplayName != "" {
		t.Fatalf("One account needs only the user handle, got %+v", response.User)
	}
}

func TestDeniedApprovalSignsNothing(t *testing.T) {
	client := &multiAccountTestClient{deny: true}
	server := NewCTAPServer(client)
	first := client.addAccount(multiAccountRP, 1, "alice")
	second := client.addAccount(multiAccountRP, 2, "bob")

	if status, _ := getAssertionForTest(t, server, nil); status != ctap2ErrOperationDenied {
		t.Fatalf("Expected OPERATION_DENIED, got 0x%x", status)
	}
	if first.SignatureCounter != 0 || second.SignatureCounter != 0 {
		t.Fatalf("Counters must not change when the login is denied")
	}
	if status, _ := getNextAssertionForTest(t, server); status != ctap2ErrNotAllowed {
		t.Fatalf("Expected NOT_ALLOWED after a denied login, got 0x%x", status)
	}
}

func TestClientWithoutListerUsesSingleCredential(t *testing.T) {
	inner := &multiAccountTestClient{}
	server := NewCTAPServer(singleSourceTestClient{inner})
	oldest := inner.addAccount(multiAccountRP, 1, "alice")
	inner.addAccount(multiAccountRP, 2, "bob")

	status, response := getAssertionForTest(t, server, nil)
	if status != ctap1ErrSuccess {
		t.Fatalf("getAssertion failed: 0x%x", status)
	}
	// GetAssertionSource of the test client returns the first match.
	checkAssertion(t, response, oldest)
	if response.NumberOfCredentials != 0 {
		t.Fatalf("A client without ListAssertionSources offers one credential, got %d", response.NumberOfCredentials)
	}
	if response.User == nil || !bytes.Equal(response.User.ID, []byte{1}) {
		t.Fatalf("Expected the user handle, got %+v", response.User)
	}
	if status, _ := getNextAssertionForTest(t, server); status != ctap2ErrNotAllowed {
		t.Fatalf("Expected NOT_ALLOWED, got 0x%x", status)
	}
}

func TestOverlappingGetAssertionKeepsTheNewerSequence(t *testing.T) {
	const otherRP = "mail.example"
	client := &multiAccountTestClient{}
	server := NewCTAPServer(client)
	client.addAccount(multiAccountRP, 1, "alice")
	client.addAccount(multiAccountRP, 2, "bob")
	otherOlder := client.addAccount(otherRP, 3, "carol")
	client.addAccount(otherRP, 4, "dave")

	// While the first request waits for approval, a request for another
	// relying party arrives on a different channel and completes.
	client.onApprove = func() {
		args := map[int]interface{}{1: otherRP, 2: multiAccountClientDataHash()}
		status, other := sendAssertionCommand(t, server, ctapCommandGetAssertion, args)
		if status != ctap1ErrSuccess || other.NumberOfCredentials != 2 {
			t.Errorf("Overlapping getAssertion failed: 0x%x, numberOfCredentials %d", status, other.NumberOfCredentials)
		}
	}
	status, first := getAssertionForTest(t, server, nil)
	if status != ctap1ErrSuccess {
		t.Fatalf("getAssertion failed: 0x%x", status)
	}
	if first.NumberOfCredentials != 0 {
		t.Fatalf("A request overtaken by another command must answer with one assertion, got numberOfCredentials %d", first.NumberOfCredentials)
	}

	// The sequence that is still open belongs to the other relying party.
	status, next := getNextAssertionForTest(t, server)
	if status != ctap1ErrSuccess {
		t.Fatalf("getNextAssertion failed: 0x%x", status)
	}
	checkAssertion(t, next, otherOlder)
	otherRPHash := sha256.Sum256([]byte(otherRP))
	if !bytes.Equal(next.AuthenticatorData[:32], otherRPHash[:]) {
		t.Fatal("The next assertion must be for the relying party of the newer request")
	}
}
