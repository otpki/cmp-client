package cmpclient

import (
	"encoding/asn1"
	"testing"

	"github.com/otpki/otpki-pkg/cmp"
	"github.com/otpki/otpki-pkg/crmf"
	"github.com/otpki/otpki-pkg/pkiutil"
	"github.com/stretchr/testify/require"
)

func TestOmittedSubjectPOP(t *testing.T) {
	cert, key := testIdentity(t)
	sender, err := DirectoryName(cert.Subject)
	require.NoError(t, err)
	for _, name := range []string{"IR", "CR", "KUR"} {
		t.Run(name, func(t *testing.T) {
			req := CRRequest{OmitSubject: true, Sender: sender, Recipient: sender, SignerCert: cert, SignerKey: key, POPSignerKey: key}
			var message *cmp.PKIMessage
			var err error
			switch name {
			case "IR":
				message, err = BuildIRMessage(IRRequest{OmitSubject: true, Sender: sender, Recipient: sender, SignerKey: key}, nil)
			case "CR":
				message, err = BuildCRMessage(req, nil)
			case "KUR":
				message, err = BuildKURMessage(req, nil)
			}
			require.NoError(t, err)
			wire, err := cmp.MarshalPKIMessage(message)
			require.NoError(t, err)
			message, _, _, err = cmp.DecodePKIMessage(wire)
			require.NoError(t, err)
			requests, ok := message.Body.Value.(crmf.CertReqMessages)
			require.True(t, ok)
			require.Empty(t, requests[0].CertReq.CertTemplate.Subject.FullBytes)
			pop, err := crmf.ParsePOPOSigningKey(requests[0].Popo.Bytes)
			require.NoError(t, err)
			input, err := crmf.ParsePOPOSigningKeyInput(pop.PoposkInput)
			require.NoError(t, err)
			var identity asn1.RawValue
			_, err = asn1.Unmarshal(input.AuthInfo.Bytes, &identity)
			require.NoError(t, err)
			require.Equal(t, sender.Bytes, identity.Bytes)
			signed, err := crmf.SignatureInput(nil, pop.PoposkInput)
			require.NoError(t, err)
			algorithm, err := pkiutil.SigAlgFromAlgID(pop.AlgID.Algorithm, &pop.AlgID.Parameters)
			require.NoError(t, err)
			require.NoError(t, pkiutil.VerifySignature(key.Public(), algorithm, signed, pop.Signature.Bytes))
		})
	}
}
