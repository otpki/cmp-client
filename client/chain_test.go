package cmpclient

import (
	"testing"

	"github.com/otpki/iogo/crypto/x509"

	"github.com/otpki/otpki-pkg/cmp"
	"github.com/stretchr/testify/require"
)

func TestSignatureProtectionIncludesChain(t *testing.T) {
	signer, key := testIdentity(t)
	issuer, _ := testIdentity(t)
	message := requestForTest(t)
	message.ExtraCerts = []cmp.CMPCertificate{{Raw: issuer.Raw}}
	client := New()
	client.ServerCertificate = signer
	protect, err := client.protectionFunc(Protection{SignerCert: signer, SignerKey: key, ExtraCerts: []*x509.Certificate{issuer, signer}}, nil)
	require.NoError(t, err)
	for range 2 {
		require.NoError(t, protect(message))
		require.Len(t, message.ExtraCerts, 2)
		require.Equal(t, signer.Raw, message.ExtraCerts[0].Raw)
		require.Equal(t, issuer.Raw, message.ExtraCerts[1].Raw)
	}
}
