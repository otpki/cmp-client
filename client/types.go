package cmpclient

import (
	"crypto"
	"crypto/x509/pkix"
	"encoding/asn1"

	"github.com/otpki/otpki-pkg/cmp"
	"github.com/otpki/otpki-pkg/crmf"

	"github.com/otpki/otpki-pkg/pkiutil"

	"github.com/otpki/iogo/crypto/x509"
)

type IRRequestEntry struct {
	// EncryptionKey selects decryption POP instead of signature POP.
	EncryptionKey crypto.PrivateKey
	// POPMethod defaults to encrypted-certificate POP when EncryptionKey is set.
	POPMethod crmf.SubsequentMessage

	CertReqID  int
	Subject    pkix.Name
	Extensions []pkix.Extension
	PublicKey  pkiutil.SubjectPublicKeyInfo
	SignerKey  crypto.Signer
}

// IRRequest represents an Initialization Request (IR).
type IRRequest struct {
	// OmitSubject signs poposkInput with the authenticated sender instead.
	OmitSubject bool
	// EncryptionKey selects decryption POP instead of signature POP.
	EncryptionKey crypto.PrivateKey
	// POPMethod defaults to encrypted-certificate POP when EncryptionKey is set.
	POPMethod crmf.SubsequentMessage

	// Version defaults to v2, or v3 for server key generation or decryption POP.
	Version int
	// ServerKeyGeneration requests a key using the alias key type instead of a local POP key.
	ServerKeyGeneration bool
	URL                 string

	Sender    asn1.RawValue
	Recipient asn1.RawValue

	Subject    pkix.Name
	Extensions []pkix.Extension
	PublicKey  pkiutil.SubjectPublicKeyInfo

	// Key used for IR POP/signature over the CertRequest.
	SignerKey crypto.Signer

	// Protection selects message authentication independently of the POP key.
	// When set, omit SharedSecret and UsePBMAC1 below.
	Protection Protection

	SharedSecret []byte
	// UsePBMAC1 selects PBKDF2/HMAC protection instead of legacy PasswordBasedMac.
	UsePBMAC1 bool
	SenderKID []byte

	TransactionID []byte
	SenderNonce   []byte

	Requests []IRRequestEntry
}

type EnrollmentResponseEntry struct {
	PrivateKey  crypto.Signer
	CertReqID   int
	Certificate *x509.Certificate
}

// IRResponse represents the result of an IR operation.
type IRResponse struct {
	PrivateKey   crypto.Signer
	Certificate  *x509.Certificate
	Certificates []*x509.Certificate
	Responses    []EnrollmentResponseEntry
	CAPubs       []*x509.Certificate
	RawResponse  []byte
	Message      *cmp.PKIMessage
}

type CRMFRequestEntry struct {
	// EncryptionKey selects decryption POP instead of signature POP.
	EncryptionKey crypto.PrivateKey
	// POPMethod defaults to encrypted-certificate POP when EncryptionKey is set.
	POPMethod crmf.SubsequentMessage

	CertReqID    int
	Subject      pkix.Name
	Extensions   []pkix.Extension
	PublicKey    pkiutil.SubjectPublicKeyInfo
	POPSignerKey crypto.Signer
}

// CRRequest represents a Certification Request (CR) using signature protection
// and signature or decryption proof-of-possession.
type CRRequest struct {
	// OmitSubject signs poposkInput with the authenticated sender instead.
	OmitSubject bool
	// EncryptionKey selects decryption POP instead of signature POP.
	EncryptionKey crypto.PrivateKey
	// POPMethod defaults to encrypted-certificate POP when EncryptionKey is set.
	POPMethod crmf.SubsequentMessage

	// Version defaults to v2, or v3 for server key generation or decryption POP.
	Version             int
	ServerKeyGeneration bool
	URL                 string

	Sender    asn1.RawValue
	Recipient asn1.RawValue

	Subject    pkix.Name
	Extensions []pkix.Extension
	PublicKey  pkiutil.SubjectPublicKeyInfo

	SignerCert   *x509.Certificate
	SignerKey    crypto.Signer
	POPSignerKey crypto.Signer

	ExtraCerts []*x509.Certificate

	SenderKID     []byte
	RecipKID      []byte
	TransactionID []byte
	SenderNonce   []byte
	RecipNonce    []byte

	Requests []CRMFRequestEntry
}

// CRResponse represents the result of a CR operation.
type CRResponse struct {
	PrivateKey   crypto.Signer
	Certificate  *x509.Certificate
	Certificates []*x509.Certificate
	Responses    []EnrollmentResponseEntry
	CAPubs       []*x509.Certificate
	RawResponse  []byte
	Message      *cmp.PKIMessage
}

type (
	KURRequest  = CRRequest
	KURResponse = CRResponse
)

type P10CRRequest struct {
	URL string

	Sender    asn1.RawValue
	Recipient asn1.RawValue

	SignerCert *x509.Certificate
	SignerKey  crypto.Signer

	CSRDER []byte

	ExtraCerts []*x509.Certificate

	SenderKID     []byte
	RecipKID      []byte
	TransactionID []byte
	SenderNonce   []byte
	RecipNonce    []byte
}

type P10CRResponse = CRResponse
