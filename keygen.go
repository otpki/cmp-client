package cmpclient

import (
	"crypto"
	"encoding/asn1"
	"fmt"

	"github.com/otpki/iogo/crypto/x509"
	"github.com/otpki/otpki-pkg/cmp"
	"github.com/otpki/otpki-pkg/cms"
	"github.com/otpki/otpki-pkg/crmf"
	"github.com/otpki/otpki-pkg/oids"
)

func firstPrivateKey(entries []EnrollmentResponseEntry) crypto.Signer {
	if len(entries) == 0 {
		return nil
	}
	return entries[0].PrivateKey
}

func (c *Client) decryptGeneratedKeys(request *cmp.PKIMessage, result *enrollmentResult, secret []byte, signer crypto.Signer) error {
	expected := map[int]bool{}
	if requests, ok := request.Body.Value.(crmf.CertReqMessages); ok {
		for _, r := range requests {
			expected[r.CertReq.CertReqID] = len(r.CertReq.CertTemplate.PublicKey.SubjectPublicKey.Bytes) == 0
		}
	}
	rep, ok := result.Message.Body.Value.(cmp.CertRepMessage)
	if !ok {
		return nil
	}
	var recipient *cmp.CMPCertificate
	if signer != nil && len(request.ExtraCerts) > 0 {
		// ApplySignatureProtection appends the actual protection certificate.
		recipient = &request.ExtraCerts[len(request.ExtraCerts)-1]
	}

	for i := range result.Responses {
		entry := &result.Responses[i]
		var encrypted asn1.RawValue
		for _, r := range rep.Responses {
			if r.CertReqID == entry.CertReqID {
				encrypted = r.CertifiedKeyPair.PrivateKey
				break
			}
		}
		present := len(encrypted.FullBytes) > 0 || len(encrypted.Bytes) > 0
		if present != expected[entry.CertReqID] {
			return fmt.Errorf("missing or unsolicited generated private key for request %d", entry.CertReqID)
		}
		if !present {
			continue
		}
		// privateKey [0] EXPLICIT contains the version-specific encrypted key.
		if encrypted.Class != asn1.ClassContextSpecific || encrypted.Tag != 0 || !encrypted.IsCompound {
			return fmt.Errorf("invalid privateKey wrapper")
		}
		var choice asn1.RawValue
		if rest, err := asn1.Unmarshal(encrypted.Bytes, &choice); err != nil || len(rest) != 0 || !choice.IsCompound {
			return fmt.Errorf("invalid encrypted private key")
		}

		var decrypter crypto.Decrypter
		var recipientCert *x509.Certificate
		if signer != nil {
			var ok bool
			decrypter, ok = signer.(crypto.Decrypter)
			if !ok || recipient == nil {
				return fmt.Errorf("key delivery requires a decryption credential")
			}
			recipientCert = recipient.Certificate
		}
		if request.Header.Pvno == cmp.VersionCMP2000 {
			if choice.Class != asn1.ClassUniversal || choice.Tag != asn1.TagSequence {
				return fmt.Errorf("CMP v2 requires EncryptedValue")
			}
			key, err := crmf.DecryptPrivateKey(choice.FullBytes, decrypter, entry.Certificate)
			if err != nil {
				return fmt.Errorf("decrypt generated key: %w", err)
			}
			entry.PrivateKey = key
			continue
		}
		if choice.Class != asn1.ClassContextSpecific || choice.Tag != 0 {
			return fmt.Errorf("CMP v3 requires EnvelopedData")
		}
		choice.Class, choice.Tag, choice.FullBytes = asn1.ClassUniversal, asn1.TagSequence, nil
		der, err := asn1.Marshal(choice)
		if err != nil {
			return err
		}
		signed, contentType, err := cms.Decrypt(der, recipientCert, decrypter, secret)
		if err != nil {
			return fmt.Errorf("decrypt generated key: %w", err)
		}
		if !contentType.Equal(oids.OidContentTypeSignedData) {
			clear(signed)
			return fmt.Errorf("generated key is not signedData")
		}
		key, err := cms.VerifyKeyPackage(signed, c.ServerCertificate, entry.Certificate)
		clear(signed)
		if err != nil {
			return fmt.Errorf("verify generated key: %w", err)
		}
		entry.PrivateKey = key
	}
	return nil
}
