package fido_client

import (
	"bytes"
	"crypto/rand"
	"testing"

	"github.com/bulwarkid/virtual-fido/identities"
)

type memorySupport struct{ data []byte }

func (m *memorySupport) SaveData(data []byte) { m.data = append([]byte(nil), data...) }
func (m *memorySupport) RetrieveData() []byte { return m.data }
func (m *memorySupport) Passphrase() string   { return "passphrase" }
func (m *memorySupport) ApproveClientAction(ClientAction, ClientActionRequestParams) bool {
	return true
}

func newTestClient(t *testing.T, support *memorySupport) *DefaultFIDOClient {
	caKey, err := identities.CreateCAPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	ca, err := identities.CreateSelfSignedCA(caKey)
	if err != nil {
		t.Fatal(err)
	}
	var sealingKey [32]byte
	if _, err := rand.Read(sealingKey[:]); err != nil {
		t.Fatal(err)
	}
	return NewDefaultClient(ca, caKey, sealingKey, false, support, support)
}

func TestNewVaultIsSavedAndSurvivesRestart(t *testing.T) {
	support := &memorySupport{}
	first := newTestClient(t, support)
	if support.data == nil {
		t.Fatal("new vault was not saved on creation")
	}
	sealingKey := append([]byte(nil), first.SealingEncryptionKey()...)
	first.NewAuthenticationCounterId()
	first.NewAuthenticationCounterId()

	restarted := newTestClient(t, support)
	if !bytes.Equal(sealingKey, restarted.SealingEncryptionKey()) {
		t.Fatal("sealing key changed across restart")
	}
	if got := restarted.NewAuthenticationCounterId(); got != 3 {
		t.Fatalf("counter after restart = %d, want 3", got)
	}
}
