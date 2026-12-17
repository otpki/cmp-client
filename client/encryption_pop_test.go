package cmpclient

import (
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509/pkix"
	"testing"

	"github.com/otpki/otpki-pkg/cmp"
	"github.com/otpki/otpki-pkg/crmf"
	"github.com/otpki/otpki-pkg/pkiutil"
	"github.com/stretchr/testify/require"
)

func TestBuildDecryptionPOPRequests(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	kemKey, err := mlkem.GenerateKey768()
	require.NoError(t, err)
	name, err := DirectoryName(pkix.Name{CommonName: "client"})
	require.NoError(t, err)
	request := IRRequest{Sender: name, Recipient: name, Requests: []IRRequestEntry{
		{CertReqID: 7, Subject: pkix.Name{CommonName: "RSA"}, EncryptionKey: rsaKey, POPMethod: crmf.EncryptedCertificate},
		{CertReqID: 11, Subject: pkix.Name{CommonName: "KEM"}, EncryptionKey: kemKey, POPMethod: crmf.ChallengeResponse},
	}}
	message, err := BuildIRMessage(request, rand.Reader)
	require.NoError(t, err)
	require.Equal(t, cmp.VersionCMP2021, message.Header.Pvno)
	wire, err := cmp.MarshalPKIMessage(message)
	require.NoError(t, err)
	parsed, _, _, err := cmp.DecodePKIMessage(wire)
	require.NoError(t, err)
	messages, ok := parsed.Body.Value.(crmf.CertReqMessages)
	require.True(t, ok)
	require.Len(t, messages, 2)
	for i, entry := range request.Requests {
		require.Equal(t, entry.CertReqID, messages[i].CertReq.CertReqID)
		method, present, err := crmf.SubsequentPOP(messages[i].Popo)
		require.NoError(t, err)
		require.True(t, present)
		require.Equal(t, entry.POPMethod, method)
		_, err = crmf.PublicKey(messages[i].CertReq)
		require.NoError(t, err)
	}
	request.Requests[0].PublicKey, err = pkiutil.SubjectPublicKeyInfoFromPublicKey(kemKey.EncapsulationKey())
	require.NoError(t, err)
	_, err = BuildIRMessage(request, rand.Reader)
	require.ErrorContains(t, err, "request public key does not match POP key")
	request.Requests[0].PublicKey.Algorithm = pkiutil.AlgorithmIdentifier{}
	_, err = BuildIRMessage(request, rand.Reader)
	require.Error(t, err)
	request.Requests[0].PublicKey = pkiutil.SubjectPublicKeyInfo{}
	request.Requests[0].SignerKey = rsaKey
	_, err = BuildIRMessage(request, rand.Reader)
	require.ErrorContains(t, err, "choose signature or decryption POP")
	request.Requests[0].SignerKey = nil
	request.ServerKeyGeneration = true
	_, err = BuildIRMessage(request, rand.Reader)
	require.ErrorContains(t, err, "server key generation must omit")
}
