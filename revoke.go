package cmpclient

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"io"
	"math"

	"github.com/otpki/iogo/crypto/x509"
	"github.com/otpki/otpki-pkg/cmp"
	"github.com/otpki/otpki-pkg/crmf"
	"github.com/otpki/otpki-pkg/oids"
)

type RevocationRequestEntry struct {
	Certificate *x509.Certificate
	// Reason uses the RFC 5280 reason codes; zero omits the reason extension.
	Reason int
}

type RevokeRequest struct {
	URL                        string
	Sender, Recipient          asn1.RawValue
	SenderKID                  []byte
	TransactionID, SenderNonce []byte
	Protection                 Protection
	Certificates               []RevocationRequestEntry
}

type RevokeResponse struct {
	// Statuses correspond to Certificates in request order. Inspect each status:
	// a protocol rejection is a result, not a transport or verification error.
	Statuses []cmp.PKIStatusInfo
	Message  *cmp.PKIMessage
}

// BuildRevokeMessage builds an unprotected revocation request for one or more
// certificates. Use Revoke or Exchange to protect it and authenticate the reply.
func BuildRevokeMessage(request RevokeRequest, random io.Reader) (*cmp.PKIMessage, error) {
	if len(request.Certificates) == 0 {
		return nil, fmt.Errorf("revocation requires at least one certificate")
	}
	if random == nil {
		random = rand.Reader
	}
	transaction, err := randomBytes(request.TransactionID, random)
	if err != nil {
		return nil, err
	}
	nonce, err := randomBytes(request.SenderNonce, random)
	if err != nil {
		return nil, err
	}
	sender := request.Sender
	if len(sender.FullBytes) == 0 && len(sender.Bytes) == 0 && request.Protection.SignerCert != nil {
		sender = asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 4, IsCompound: true, Bytes: request.Protection.SignerCert.RawSubject}
	}
	details := make([]cmp.RevDetails, 0, len(request.Certificates))
	for _, entry := range request.Certificates {
		cert := entry.Certificate
		if cert == nil || cert.SerialNumber == nil || len(cert.RawIssuer) == 0 {
			return nil, fmt.Errorf("revocation requires a certificate with issuer and serial number")
		}
		if entry.Reason < 0 || int64(entry.Reason) > math.MaxInt32 {
			return nil, fmt.Errorf("invalid revocation reason")
		}
		template, err := asn1.Marshal(crmf.CertTemplate{
			SerialNumber: cert.SerialNumber,
			Issuer:       asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 3, IsCompound: true, Bytes: cert.RawIssuer},
		})
		if err != nil {
			return nil, err
		}
		detail := cmp.RevDetails{CertDetails: asn1.RawValue{FullBytes: template}}
		if entry.Reason != 0 {
			reason, err := asn1.Marshal(asn1.Enumerated(entry.Reason))
			if err != nil {
				return nil, err
			}
			detail.CRLEntryDetails = []pkix.Extension{{Id: oids.OidReasonCode, Value: reason}}
		}
		details = append(details, detail)
	}
	return &cmp.PKIMessage{
		Header: cmp.PKIHeader{
			Pvno: 2, Sender: sender, Recipient: request.Recipient,
			SenderKID: cloneBytes(request.SenderKID), TransactionID: transaction, SenderNonce: nonce,
		},
		Body: cmp.PKIBody{Type: cmp.BodyTypeRR, Value: cmp.RevReqContent{Details: details}},
	}, nil
}

// Revoke sends a revocation request and verifies the protected per-certificate
// response. It supports certificate signatures, PBM, and PBMAC1.
func (c *Client) Revoke(ctx context.Context, request RevokeRequest) (*RevokeResponse, error) {
	if c == nil {
		return nil, fmt.Errorf("nil client")
	}
	message, err := BuildRevokeMessage(request, c.Rand)
	if err != nil {
		return nil, err
	}
	response, err := c.Exchange(ctx, request.URL, message, request.Protection)
	if err != nil {
		return nil, err
	}
	if response.Body.Type == cmp.BodyTypeError {
		content, ok := response.Body.Value.(cmp.ErrorMsgContent)
		if !ok {
			return nil, fmt.Errorf("invalid revocation error response")
		}
		return nil, &ProtocolError{Operation: "RR", CertReqID: -1, Status: content.Status, Code: content.ErrorCode}
	}
	content, ok := response.Body.Value.(cmp.RevRepContent)
	if response.Body.Type != cmp.BodyTypeRP || !ok {
		return nil, fmt.Errorf("expected revocation response")
	}
	if len(content.Status) != len(request.Certificates) {
		return nil, fmt.Errorf("revocation response status count does not match request")
	}
	if len(content.RevCerts) > 0 {
		if len(content.RevCerts) != len(request.Certificates) {
			return nil, fmt.Errorf("revocation response certificate count does not match request")
		}
		for i, id := range content.RevCerts {
			cert := request.Certificates[i].Certificate
			if id.SerialNumber == nil || id.SerialNumber.Cmp(cert.SerialNumber) != 0 || id.Issuer.Class != asn1.ClassContextSpecific || id.Issuer.Tag != 4 || !bytes.Equal(id.Issuer.Bytes, cert.RawIssuer) {
				return nil, fmt.Errorf("revocation response certificate does not match request")
			}
		}
	}
	return &RevokeResponse{Statuses: content.Status, Message: response}, nil
}
