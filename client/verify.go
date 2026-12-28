package cmpclient

import (
	"bytes"
	"crypto/hmac"
	"encoding/asn1"
	"fmt"
	"time"

	"github.com/otpki/iogo/crypto/x509"

	"github.com/otpki/otpki-pkg/cmp"
	"github.com/otpki/otpki-pkg/oids"
	"github.com/otpki/otpki-pkg/pkiutil"
)

// VerifyResponse authenticates exact received wire bytes, then checks version,
// transaction ID, recipient nonce, and sender/recipient continuity. A configured
// ServerCertificate requires signature protection, even for PBM requests.
func (c *Client) VerifyResponse(request *cmp.PKIMessage, raw []byte, secret []byte) (*cmp.PKIMessage, error) {
	if c == nil || request == nil {
		return nil, fmt.Errorf("missing client or request")
	}
	response, _, _, err := cmp.DecodePKIMessage(raw)
	if err != nil {
		return nil, fmt.Errorf("decode CMP response: %w", err)
	}
	if response.Protection == nil || len(response.Protection.Bytes) == 0 || response.Protection.BitLength != len(response.Protection.Bytes)*8 {
		return nil, fmt.Errorf("CMP response is missing valid protection")
	}
	alg, present, err := response.Header.ParsedProtectionAlg()
	if err != nil || !present {
		return nil, fmt.Errorf("CMP response has no valid protection algorithm")
	}
	protected, err := cmp.ProtectedPartFromWire(response)
	if err != nil {
		return nil, fmt.Errorf("CMP response protected part: %w", err)
	}
	if c.ServerCertificate != nil {
		cert := c.ServerCertificate
		now := time.Now()
		if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
			return nil, fmt.Errorf("pinned CMP signer certificate is outside its validity period")
		}
		if cert.KeyUsage != 0 && cert.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
			return nil, fmt.Errorf("pinned CMP signer certificate does not permit digital signatures")
		}
		sigAlg, err := pkiutil.SigAlgFromAlgID(alg.Algorithm, &alg.Parameters)
		if err != nil {
			return nil, fmt.Errorf("CMP response signature algorithm: %w", err)
		}
		if err := pkiutil.VerifySignature(cert.PublicKey, sigAlg, protected, response.Protection.Bytes); err != nil {
			return nil, fmt.Errorf("CMP response signature: %w", err)
		}
	} else {
		if len(secret) == 0 {
			return nil, fmt.Errorf("CMP response requires a pinned signer certificate or MAC credentials")
		}
		requestAlg, _, _ := request.Header.ParsedProtectionAlg()
		if requestAlg != nil && requestAlg.Algorithm.Equal(oids.OidPBMAC1) && !alg.Algorithm.Equal(oids.OidPBMAC1) {
			return nil, fmt.Errorf("PBMAC1 response must not downgrade to another protection algorithm")
		}
		var mac []byte
		switch {
		case alg.Algorithm.Equal(oids.OidPasswordBasedMAC):
			var parameters cmp.PBMParameter
			if rest, parseErr := asn1.Unmarshal(alg.Parameters.FullBytes, &parameters); parseErr != nil || len(rest) != 0 {
				return nil, fmt.Errorf("invalid CMP response PBM parameters")
			}
			if len(parameters.Salt) < 8 || len(parameters.Salt) > 1024 {
				return nil, fmt.Errorf("invalid CMP response PBM salt length")
			}
			mac, err = cmp.ComputePBM(secret, protected, parameters, false)
		case alg.Algorithm.Equal(oids.OidPBMAC1):
			var parameters cmp.PBMAC1Params
			if rest, parseErr := asn1.Unmarshal(alg.Parameters.FullBytes, &parameters); parseErr != nil || len(rest) != 0 {
				return nil, fmt.Errorf("invalid CMP response PBMAC1 parameters")
			}
			mac, err = cmp.ComputePBMAC1(secret, protected, parameters, false)
		default:
			return nil, fmt.Errorf("unsupported CMP response MAC algorithm")
		}
		if err != nil {
			return nil, fmt.Errorf("CMP response MAC: %w", err)
		}
		if !hmac.Equal(mac, response.Protection.Bytes) {
			return nil, fmt.Errorf("CMP response MAC mismatch")
		}
	}
	h, r := response.Header, request.Header
	versionError := false
	if response.Body.Type == cmp.BodyTypeError {
		if content, ok := response.Body.Value.(cmp.ErrorMsgContent); ok {
			versionError = content.Status.Status == cmp.PKIStatusRejection && content.Status.FailInfo.At(cmp.FailInfoUnsupportedVersion) != 0
		}
	}
	if (h.Pvno != cmp.VersionCMP2000 && h.Pvno != cmp.VersionCMP2021) || (h.Pvno != r.Pvno && !versionError) {
		return nil, fmt.Errorf("CMP response version mismatch")
	}
	if len(r.TransactionID) == 0 || !bytes.Equal(h.TransactionID, r.TransactionID) {
		return nil, fmt.Errorf("CMP response transaction ID mismatch")
	}
	if len(r.SenderNonce) == 0 || !bytes.Equal(h.RecipNonce, r.SenderNonce) {
		return nil, fmt.Errorf("CMP response recipient nonce mismatch")
	}
	if len(h.SenderNonce) < 16 {
		return nil, fmt.Errorf("CMP response sender nonce too short")
	}
	pairs := [][2]asn1.RawValue{{h.Recipient, r.Sender}}
	switch {
	case c.ServerCertificate != nil:
		sender := asn1.RawValue{
			Class: asn1.ClassContextSpecific, Tag: pkiutil.GeneralNameDirectoryName,
			IsCompound: true, Bytes: c.ServerCertificate.RawSubject,
		}
		pairs = append(pairs, [2]asn1.RawValue{h.Sender, sender})
	case len(h.SenderKID) > 0:
		if senderCommonName(h.Sender) != string(h.SenderKID) {
			return nil, fmt.Errorf("CMP MAC response sender does not match senderKID")
		}
	default:
		pairs = append(pairs, [2]asn1.RawValue{h.Sender, r.Recipient})
	}
	for _, pair := range pairs {
		a, err := asn1.Marshal(pair[0])
		if err != nil {
			return nil, err
		}
		b, err := asn1.Marshal(pair[1])
		if err != nil {
			return nil, err
		}
		if !bytes.Equal(a, b) {
			return nil, fmt.Errorf("CMP response sender/recipient mismatch")
		}
	}
	return response, nil
}
