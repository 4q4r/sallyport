package nla_test

import (
	"encoding/hex"
	"errors"
	"testing"

	"github.com/4q4r/sallyport/internal/grdp/protocol/nla"
)

func TestEncodeDERTRequest(t *testing.T) {
	ntlm := nla.NewNTLMv2("", "", "")
	result, err := nla.EncodeDERTRequest([]nla.Message{ntlm.GetNegotiateMessage()}, []byte(""), []byte(""))
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(result) != "302fa003020102a12830263024a02204204e544c4d53535000010000003582086000000000000000000000000000000000" {
		t.Error("not equal")
	}
}

type failingMessage struct{ err error }

func (m failingMessage) Serialize() ([]byte, error) { return nil, m.err }

func TestMessageSerializationFailuresPropagate(t *testing.T) {
	fault := errors.New("injected NTLM serialization")
	failing := failingMessage{err: fault}
	good := nla.NewNTLMv2("", "", "").GetNegotiateMessage()
	if data, err := nla.EncodeDERTRequest([]nla.Message{failing}, nil, nil); !errors.Is(err, fault) || data != nil {
		t.Fatalf("DER result %x, %v", data, err)
	}
	for _, msgs := range [][3]nla.Message{{failing, good, good}, {good, failing, good}, {good, good, failing}} {
		if mic, err := nla.MIC(nil, msgs[0], msgs[1], msgs[2]); !errors.Is(err, fault) || mic != nil {
			t.Fatalf("MIC result %x, %v", mic, err)
		}
	}
}
