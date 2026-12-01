package cmpclient

import (
	"encoding/asn1"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/otpki/otpki-pkg/cmp"
	"github.com/otpki/otpki-pkg/crmf"
	"github.com/stretchr/testify/require"
)

func TestRevoke(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"PBM", "PBMAC1", "signature", "wrong status count", "wrong body"} {
		t.Run(mode, func(t *testing.T) {
			cert, key := testIdentity(t)
			name := requestForTest(t).Header.Sender
			protection := Protection{SharedSecret: testSecret, UsePBMAC1: mode == "PBMAC1"}
			client := New()
			if mode == "signature" {
				protection = Protection{SignerCert: cert, SignerKey: key}
				client.ServerCertificate = cert
			}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				wire, err := io.ReadAll(r.Body)
				require.NoError(t, err)
				request, _, _, err := cmp.DecodePKIMessage(wire)
				require.NoError(t, err)
				require.Equal(t, cmp.BodyTypeRR, request.Body.Type)
				content, ok := request.Body.Value.(cmp.RevReqContent)
				require.True(t, ok)
				require.Len(t, content.Details, 2)
				var template crmf.CertTemplate
				_, err = asn1.Unmarshal(content.Details[0].CertDetails.FullBytes, &template)
				require.NoError(t, err)
				require.Equal(t, cert.SerialNumber, template.SerialNumber)
				require.Equal(t, cert.RawIssuer, template.Issuer.Bytes)
				require.Empty(t, content.Details[0].CRLEntryDetails)
				require.Len(t, content.Details[1].CRLEntryDetails, 1)
				body := cmp.PKIBody{Type: cmp.BodyTypeRP, Value: cmp.RevRepContent{Status: []cmp.PKIStatusInfo{{Status: cmp.PKIStatusAccepted}, {Status: cmp.PKIStatusRejection}}}}
				if mode == "wrong status count" {
					body.Value = cmp.RevRepContent{Status: []cmp.PKIStatusInfo{{Status: cmp.PKIStatusAccepted}}}
				}
				if mode == "wrong body" {
					body = cmp.PKIBody{Type: cmp.BodyTypePKIConf}
				}
				response := responseFor(t, request, body)
				switch mode {
				case "signature":
					require.NoError(t, ApplySignatureProtection(response, cert, key))
				case "PBMAC1":
					require.NoError(t, ApplyPBMAC1Protection(response, testSecret, nil))
				default:
					require.NoError(t, ApplyPBMProtection(response, testSecret, nil))
				}
				w.Header().Set("Content-Type", "application/pkixcmp")
				_, _ = w.Write(mustMarshalClientPKIMessage(t, response))
			}))
			defer server.Close()
			result, err := client.Revoke(t.Context(), RevokeRequest{
				URL: server.URL, Sender: name, Recipient: name, Protection: protection,
				Certificates: []RevocationRequestEntry{{Certificate: cert}, {Certificate: cert, Reason: 1}},
			})
			if mode == "wrong status count" || mode == "wrong body" {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Len(t, result.Statuses, 2)
			require.Equal(t, cmp.PKIStatusAccepted, result.Statuses[0].Status)
			require.Equal(t, cmp.PKIStatusRejection, result.Statuses[1].Status)
		})
	}
}
