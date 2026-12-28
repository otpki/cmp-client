package cmpclient

import (
	"crypto/rand"
	"crypto/x509/pkix"
	"testing"

	"github.com/otpki/iogo/crypto/x509"

	"github.com/otpki/otpki-pkg/cmp"
	"github.com/stretchr/testify/require"
)

func TestSignatureProtectionIncludesChain(t *testing.T) {
	signer, key := testIdentity(t)
	signer.SubjectKeyId = []byte("signer-key-id")
	issuer, _ := testIdentity(t)
	message := requestForTest(t)
	message.ExtraCerts = []cmp.CMPCertificate{{Raw: issuer.Raw}}
	client := New()
	client.ServerCertificate = signer
	protect, err := client.protectionFunc(Protection{SignerCert: signer, SignerKey: key, ExtraCerts: []*x509.Certificate{issuer, signer}}, nil)
	require.NoError(t, err)
	for range 2 {
		require.NoError(t, protect(message))
		require.Equal(t, signer.RawSubject, message.Header.Sender.Bytes)
		require.Equal(t, signer.SubjectKeyId, message.Header.SenderKID)
		require.Len(t, message.ExtraCerts, 2)
		require.Equal(t, signer.Raw, message.ExtraCerts[0].Raw)
		require.Equal(t, issuer.Raw, message.ExtraCerts[1].Raw)
	}
}

func TestResponseWithUnknownRecipient(t *testing.T) {
	signer, key := testIdentity(t)
	unknown, err := DirectoryName(pkix.Name{})
	require.NoError(t, err)
	for _, method := range []string{"signature", "PBM", "PBMAC1"} {
		t.Run(method, func(t *testing.T) {
			client := New()
			request := requestForTest(t)
			request.Header.Recipient = unknown
			response := responseFor(t, request, cmp.PKIBody{Type: cmp.BodyTypePKIConf})
			if method == "signature" {
				client.ServerCertificate = signer
				require.NoError(t, ApplySignatureProtection(response, signer, key))
			} else {
				response.Header.SenderKID = []byte("shared-secret-id")
				protect := ApplyPBMProtection
				if method == "PBMAC1" {
					protect = ApplyPBMAC1Protection
				}
				require.NoError(t, protect(response, testSecret, rand.Reader))
				require.Equal(t, "shared-secret-id", senderCommonName(response.Header.Sender))
			}
			_, err := client.VerifyResponse(request, mustMarshalClientPKIMessage(t, response), testSecret)
			require.NoError(t, err)
			// A valid signature alone must not hide an inconsistent signer name.
			if method == "signature" {
				response.Header.Sender = unknown
				alg, hash, err := signatureAlgorithm(key)
				require.NoError(t, err)
				require.NoError(t, cmp.SignProtection(response, key, alg, hash, rand.Reader))
				_, err = client.VerifyResponse(request, mustMarshalClientPKIMessage(t, response), testSecret)
				require.Error(t, err)
			}
		})
	}
}
