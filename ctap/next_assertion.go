package ctap

import (
	"bytes"
	"time"

	"github.com/bulwarkid/virtual-fido/identities"
	"github.com/bulwarkid/virtual-fido/util"
	"github.com/bulwarkid/virtual-fido/webauthn"
)

// AssertionSourceLister can optionally be implemented by a CTAPClient that
// may hold several credentials for one relying party.
//
// ListAssertionSources returns every credential that can answer the request,
// most recently created first, without side effects. The server then calls
// GetAssertionSource with an allowList naming one of them for each assertion
// it signs, which is where the signature counter is advanced.
//
// For clients without it, getAssertion uses the single credential that
// GetAssertionSource returns.
type AssertionSourceLister interface {
	ListAssertionSources(relyingPartyID string, allowList []webauthn.PublicKeyCredentialDescriptor) []*identities.CredentialSource
}

// AccountChoiceApprover can optionally be implemented by a CTAPClient to ask
// for approval when several accounts can sign in to a relying party. The
// platform lets the user pick the account afterwards. Clients without it are
// asked to approve a login with the most recently created account.
type AccountChoiceApprover interface {
	ApproveAccountChoice(relyingPartyID string, accountCount int) bool
}

// getNextAssertionTimeout is how long the platform has to ask for the next
// assertion (CTAP 2.0 section 5.3).
const getNextAssertionTimeout = 30 * time.Second

// pendingAssertions is the state kept between authenticatorGetAssertion and
// authenticatorGetNextAssertion. Only remaining and expires change after it
// is created, and only with nextAssertionLock held.
type pendingAssertions struct {
	relyingPartyID     string
	clientDataHash     []byte
	flags              authDataFlags
	includeUserDetails bool
	// IDs of the credentials not yet returned, in the order to return them.
	remaining [][]byte
	expires   time.Time
}

// getAssertionUser is the user entity in an assertion response. Unlike
// webauthn.PublicKeyCrendentialUserEntity it leaves out empty names, which
// must not be sent unless the user was verified.
type getAssertionUser struct {
	ID          []byte `cbor:"id"`
	Name        string `cbor:"name,omitempty"`
	DisplayName string `cbor:"displayName,omitempty"`
}

// endAssertionSequence discards any getNextAssertion state. It is called for
// every command other than authenticatorGetNextAssertion.
func (server *CTAPServer) endAssertionSequence() {
	server.nextAssertionLock.Lock()
	defer server.nextAssertionLock.Unlock()
	server.nextAssertion = nil
	server.assertionGeneration++
}

func (server *CTAPServer) currentAssertionGeneration() uint64 {
	server.nextAssertionLock.Lock()
	defer server.nextAssertionLock.Unlock()
	return server.assertionGeneration
}

// startAssertionSequence stores the state for authenticatorGetNextAssertion,
// unless a command arrived since generation was read. Commands on different
// CTAPHID channels can overlap while one waits for approval; without this
// check the slower command would replace the state of the one that arrived
// after it.
func (server *CTAPServer) startAssertionSequence(generation uint64, pending *pendingAssertions) bool {
	server.nextAssertionLock.Lock()
	defer server.nextAssertionLock.Unlock()
	if server.assertionGeneration != generation {
		return false
	}
	server.nextAssertion = pending
	return true
}

// abandonAssertionSequence discards pending, unless another sequence has
// replaced it already.
func (server *CTAPServer) abandonAssertionSequence(pending *pendingAssertions) {
	server.nextAssertionLock.Lock()
	defer server.nextAssertionLock.Unlock()
	if server.nextAssertion == pending {
		server.nextAssertion = nil
	}
}

// takeNextAssertion removes and returns the ID of the next credential to
// assert, with the state it belongs to. It returns nil when there is no
// sequence in progress, it is finished, or it has timed out.
func (server *CTAPServer) takeNextAssertion() (*pendingAssertions, []byte) {
	server.nextAssertionLock.Lock()
	defer server.nextAssertionLock.Unlock()
	pending := server.nextAssertion
	if pending == nil || len(pending.remaining) == 0 || time.Now().After(pending.expires) {
		server.nextAssertion = nil
		return nil, nil
	}
	credentialID := pending.remaining[0]
	pending.remaining = pending.remaining[1:]
	pending.expires = time.Now().Add(getNextAssertionTimeout)
	return pending, credentialID
}

// handleGetNextAssertion implements authenticatorGetNextAssertion (CTAP 2.0
// section 5.3). It needs no further user interaction.
func (server *CTAPServer) handleGetNextAssertion() []byte {
	pending, credentialID := server.takeNextAssertion()
	if pending == nil {
		return []byte{byte(ctap2ErrNotAllowed)}
	}
	credentialSource := server.selectAssertionSource(pending.relyingPartyID, credentialID)
	if credentialSource == nil {
		// The credential was removed since authenticatorGetAssertion.
		server.abandonAssertionSequence(pending)
		return []byte{byte(ctap2ErrNotAllowed)}
	}
	response := makeAssertionResponse(pending.relyingPartyID, pending.clientDataHash, pending.flags, credentialSource, true, pending.includeUserDetails)
	ctapLogger.Printf("GET NEXT ASSERTION RESPONSE: %#v\n\n", response)
	return append([]byte{byte(ctap1ErrSuccess)}, util.MarshalCBOR(response)...)
}

// selectAssertionSource asks the client for one specific credential, which
// advances its signature counter. It returns nil if the client no longer has
// that credential.
func (server *CTAPServer) selectAssertionSource(relyingPartyID string, credentialID []byte) *identities.CredentialSource {
	allowList := []webauthn.PublicKeyCredentialDescriptor{{Type: "public-key", ID: credentialID}}
	credentialSource := server.client.GetAssertionSource(relyingPartyID, allowList)
	if credentialSource == nil || !bytes.Equal(credentialSource.ID, credentialID) {
		return nil
	}
	return credentialSource
}

// makeAssertionResponse signs an assertion with the credential.
//
// For a discoverable request the user handle is included, because the relying
// party needs it to find the account. Names are only added when
// includeUserDetails is set.
func makeAssertionResponse(
	relyingPartyID string,
	clientDataHash []byte,
	flags authDataFlags,
	credentialSource *identities.CredentialSource,
	discoverable bool,
	includeUserDetails bool) getAssertionResponse {
	authData := makeAuthData(relyingPartyID, credentialSource, nil, flags)
	signature := credentialSource.PrivateKey.Sign(util.Concat(authData, clientDataHash))
	credentialDescriptor := credentialSource.CTAPDescriptor()
	response := getAssertionResponse{
		Credential:        &credentialDescriptor,
		AuthenticatorData: authData,
		Signature:         signature,
	}
	if discoverable && credentialSource.User != nil {
		user := &getAssertionUser{ID: credentialSource.User.ID}
		if includeUserDetails {
			user.Name = credentialSource.User.Name
			user.DisplayName = credentialSource.User.DisplayName
		}
		response.User = user
	}
	return response
}
