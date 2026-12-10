package contract

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestPageSerializesExactBytesAndDerivedCount(t *testing.T) {
	data := []byte{0xff, 0xfe, 0, 10, 'x'}
	p := Page{Data: data, PageBytes: 32, Integrity: "pending"}
	b, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	var wire struct {
		Data         string `json:"data"`
		DecodedBytes int64  `json:"decoded_bytes"`
		Encoding     string `json:"encoding"`
	}
	if err := json.Unmarshal(b, &wire); err != nil {
		t.Fatal(err)
	}
	got, err := base64.StdEncoding.Strict().DecodeString(wire.Data)
	if err != nil || !bytes.Equal(got, data) || wire.DecodedBytes != int64(len(data)) || wire.Encoding != "base64" {
		t.Fatalf("invalid byte receipt: %s", b)
	}
	for _, data := range [][]byte{nil, {}} {
		p.Data = data
		b, err = json.Marshal(p)
		if err != nil || !bytes.Contains(b, []byte(`"data":""`)) {
			t.Fatalf("empty bytes not canonical: %s %v", b, err)
		}
	}
}

func TestJobDurationAndTimesAreExplicit(t *testing.T) {
	at := time.Date(2026, 12, 6, 9, 0, 0, 0, time.FixedZone("offset", 3600))
	b, err := json.Marshal(JobInfo{RunTimeout: 30 * time.Second, CreatedAt: at, StartedAt: &at})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(b, []byte(`"run_timeout_seconds":30`)) || bytes.Contains(b, []byte(`"run_timeout"`)) || bytes.Contains(b, []byte(`+01:00`)) || !bytes.Contains(b, []byte(`2026-12-06T08:00:00Z`)) {
		t.Fatalf("wrong duration/time serialization: %s", b)
	}
}

func TestSecretNeverFormatsOrSerializes(t *testing.T) {
	secret := SecretMaterial{Kind: "secret-sentinel", Password: []byte("secret-sentinel"), PrivateKey: []byte("secret-sentinel"), Passphrase: []byte("secret-sentinel"), AgentEndpoint: "secret-sentinel"}
	if _, err := json.Marshal(secret); err == nil {
		t.Error("secret json must fail")
	}
	for _, format := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x"} {
		if got := fmt.Sprintf(format, secret); strings.Contains(got, "secret-sentinel") || strings.Contains(got, "115 101 99") {
			t.Errorf("secret leaked with %s", format)
		}
	}
}

func TestPrivateBindingCannotSerialize(t *testing.T) {
	b := Binding{Target: Target{Host: "secret-sentinel", Trust: TrustPolicy{KnownHostsFile: "secret-sentinel"}}}
	if _, err := json.Marshal(b); err == nil {
		t.Fatal("private binding must deny json")
	}
	for _, format := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
		if got := fmt.Sprintf(format, b); strings.Contains(got, "secret-sentinel") {
			t.Errorf("private binding leaked with %s: %s", format, got)
		}
	}
}

func TestFaultContainsOnlySafeErrorSurface(t *testing.T) {
	for _, value := range []any{Fault{Code: "invalid_argument", Message: "secret-sentinel", Field: "secret_sentinel", Recovery: "secret-sentinel"}, &Fault{Code: "invalid_argument", Message: "secret-sentinel", Field: "secret_sentinel", Recovery: "secret-sentinel"}, ResultInfo{CleanupError: &Fault{Code: "cleanup_failed", Message: "secret-sentinel", Recovery: "secret-sentinel"}}} {
		b, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(b, []byte("secret")) {
			t.Fatalf("fault payload leaked: %s", b)
		}
		for _, format := range []string{"%v", "%+v", "%#v"} {
			if _, ok := value.(ResultInfo); ok {
				continue
			}
			if strings.Contains(fmt.Sprintf(format, value), "secret") {
				t.Fatal("fault format leaked")
			}
		}
	}
	fault := &Fault{Code: "page_not_ready", Ack: &PageAck{Cursor: "registered-token", ReclaimedBytes: 7, Advanced: true}}
	b, err := json.Marshal(fault)
	if err != nil || !bytes.Contains(b, []byte(`"reclaimed_bytes":7`)) {
		t.Fatalf("ack lost: %s %v", b, err)
	}
	var nilFault *Fault
	if got := nilFault.Error(); got != "invalid_argument: invalid argument" {
		t.Fatalf("nil fault unsafe: %s", got)
	}
}

func TestPublicBindingAllowlist(t *testing.T) {
	b := Binding{Owner: Owner{Principal: "secret-sentinel", ServerGeneration: "generation"}, Target: Target{Host: "secret-sentinel", CredentialRef: "secret-sentinel", AllowedPaths: []string{"secret-sentinel"}}, TargetID: "profile", TargetRef: "target"}
	data, err := json.Marshal(publicBinding(b))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte("secret-sentinel")) || !bytes.Contains(data, []byte(`"target_id":"profile"`)) {
		t.Fatalf("bad projection: %s", data)
	}
}

func TestNestedTimesAndInvalidDuration(t *testing.T) {
	at := time.Date(2026, 12, 6, 9, 0, 0, 0, time.FixedZone("offset", 3600))
	for _, v := range []any{ConnectionPage{Items: []ConnectionInfo{{CreatedAt: at}}}, OperationPage{Items: []OperationInfo{{CreatedAt: at, AbsoluteDeadline: at, RunDeadline: &at}}}, TaskPage{Items: []TaskInfo{{CreatedAt: at, StartedAt: &at, CompletedAt: &at}}}, UploadInfo{ExpiresAt: at}, ResultInfo{ExpiresAt: &at}} {
		data, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(data, []byte("+01:00")) {
			t.Fatalf("nested timestamp not utc: %s", data)
		}
	}
	if _, err := json.Marshal(JobInfo{RunTimeout: time.Second + time.Nanosecond}); err == nil {
		t.Fatal("fractional duration silently truncated")
	}
}

func TestRDPReplyAlternatives(t *testing.T) {
	for _, v := range []RDPReply{{}, {Inline: []InlineBlock{}, Operation: &OperationInfo{}}} {
		if _, err := json.Marshal(v); err == nil {
			t.Fatal("ambiguous result accepted")
		}
	}
	if _, err := json.Marshal(RDPReply{Inline: []InlineBlock{}}); err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(RDPReply{Inline: []InlineBlock{}})
	if err != nil || !bytes.Contains(data, []byte(`"inline":[]`)) {
		t.Fatalf("explicit empty inline alternative lost: %s %v", data, err)
	}
}
