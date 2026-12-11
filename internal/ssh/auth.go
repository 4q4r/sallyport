package ssh

import (
	"context"
	"io"
	"net"

	xssh "golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/4q4r/sallyport/internal/contract"
)

// authMethods converts one explicitly selected secret into exactly one SSH
// authentication method. There is no key-name discovery, environment lookup
// or fallback chain: a mismatched kind fails closed.
func authMethods(material contract.SecretMaterial) ([]xssh.AuthMethod, io.Closer, error) {
	switch material.Kind {
	case "ssh_password":
		if len(material.Password) == 0 || len(material.PrivateKey) != 0 || len(material.Passphrase) != 0 || material.AgentEndpoint != "" {
			return nil, nil, fault("credential_not_authorized")
		}
		return []xssh.AuthMethod{xssh.Password(string(material.Password))}, nil, nil
	case "ssh_key":
		if len(material.PrivateKey) == 0 || len(material.Password) != 0 || material.AgentEndpoint != "" {
			return nil, nil, fault("credential_not_authorized")
		}
		var (
			signer xssh.Signer
			err    error
		)
		if len(material.Passphrase) > 0 {
			signer, err = xssh.ParsePrivateKeyWithPassphrase(material.PrivateKey, material.Passphrase)
		} else {
			signer, err = xssh.ParsePrivateKey(material.PrivateKey)
		}
		if err != nil {
			return nil, nil, fault("credential_not_authorized")
		}
		return []xssh.AuthMethod{xssh.PublicKeys(signer)}, nil, nil
	case "ssh_agent":
		if material.AgentEndpoint == "" || len(material.Password) != 0 || len(material.PrivateKey) != 0 || len(material.Passphrase) != 0 {
			return nil, nil, fault("credential_not_authorized")
		}
		conn, err := net.Dial("unix", material.AgentEndpoint)
		if err != nil {
			return nil, nil, fault("credential_not_authorized")
		}
		client := agent.NewClient(conn)
		return []xssh.AuthMethod{xssh.PublicKeysCallback(client.Signers)}, conn, nil
	default:
		return nil, nil, fault("credential_not_authorized")
	}
}

// acquireSecret turns an authorized credential source into one live lease.
func (m *Manager) acquireSecret(ctx context.Context, source contract.CredentialSource) (SecretLease, error) {
	if err := ctx.Err(); err != nil {
		return nil, contextFault(ctx)
	}
	lease, err := m.deps.Credentials.Acquire(ctx, source)
	if err != nil {
		return nil, asFault(err, "credential_not_authorized")
	}
	if lease == nil {
		return nil, fault("credential_not_authorized")
	}
	return lease, nil
}
