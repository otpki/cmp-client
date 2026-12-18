package cmpclient

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"io"

	"github.com/otpki/iogo/crypto/x509"
	"github.com/otpki/otpki-pkg/cmp"
)

// Protection selects password-based MAC or a certificate signature.
// Never supply both.
type Protection struct {
	SharedSecret []byte
	UsePBMAC1    bool
	SignerCert   *x509.Certificate
	SignerKey    crypto.Signer
	ExtraCerts   []*x509.Certificate
}

// Exchange protects a caller-built message and verifies the response. It can be
// used for confirmation, revocation, general messages, or single-step polling.
// The message is updated with its protection algorithm, signature/MAC and certs.
// Protocol status processing remains with the caller; SendRaw bypasses protection
// verification entirely for tests that deliberately violate the protocol.
func (c *Client) Exchange(ctx context.Context, endpoint string, msg *cmp.PKIMessage, protection Protection) (*cmp.PKIMessage, error) {
	raw, err := c.exchange(ctx, endpoint, msg, protection)
	if err != nil {
		return nil, err
	}
	return c.VerifyResponse(msg, raw, protection.SharedSecret)
}

func (c *Client) exchange(ctx context.Context, endpoint string, msg *cmp.PKIMessage, protection Protection) ([]byte, error) {
	if c == nil || msg == nil {
		return nil, fmt.Errorf("missing client or message")
	}
	random := c.Rand
	if random == nil {
		random = rand.Reader
	}
	protect, err := c.protectionFunc(protection, random)
	if err != nil {
		return nil, err
	}
	hc := c.HTTPClient
	if hc == nil {
		hc = defaultHTTPClient()
	}
	return c.sendProtectedMessage(ctx, hc, endpoint, msg, protect)
}

func (c *Client) protectionFunc(protection Protection, random io.Reader) (protectMessageFunc, error) {
	password := len(protection.SharedSecret) > 0
	signature := protection.SignerCert != nil || protection.SignerKey != nil
	if password == signature {
		return nil, fmt.Errorf("select exactly one CMP protection method")
	}
	if protection.UsePBMAC1 && !password {
		return nil, fmt.Errorf("PBMAC1 requires a shared secret")
	}
	if signature && c.ServerCertificate == nil {
		return nil, fmt.Errorf("signature exchange requires ServerCertificate")
	}
	return func(msg *cmp.PKIMessage) error {
		if password {
			if protection.UsePBMAC1 {
				return ApplyPBMAC1Protection(msg, protection.SharedSecret, random)
			}
			return ApplyPBMProtection(msg, protection.SharedSecret, random)
		}
		return ApplySignatureProtection(msg, protection.SignerCert, protection.SignerKey, protection.ExtraCerts...)
	}, nil
}

// DirectoryName encodes a subject/issuer as a CMP directoryName GeneralName.
func DirectoryName(name pkix.Name) (asn1.RawValue, error) {
	der, err := asn1.Marshal(name.ToRDNSequence())
	if err != nil {
		return asn1.RawValue{}, err
	}
	return asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 4, IsCompound: true, Bytes: der}, nil
}
