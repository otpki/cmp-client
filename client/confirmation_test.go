package cmpclient

import (
	"crypto/sha256"
	"encoding/asn1"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otpki/iogo/crypto/x509"
	"github.com/otpki/otpki-pkg/cmp"
	"github.com/otpki/otpki-pkg/oids"
	"github.com/otpki/otpki-pkg/pkiutil"
	"github.com/stretchr/testify/require"
)

func TestEnrollmentCertificateConfirmation(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name                                                            string
		explicit, grant, pbmac1, expired, wrongKey, signature, threeGPP bool
	}{
		{name: "implicit granted", grant: true},
		{name: "implicit declined"},
		{name: "explicit requested", explicit: true},
		{name: "explicit PBMAC1", explicit: true, pbmac1: true},
		{name: "explicit signature", explicit: true, signature: true},
		{name: "3GPP signature", signature: true, threeGPP: true},
		{name: "expired deadline", expired: true},
		{name: "wrong key is rejected", explicit: true, wrongKey: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cert, key := testIdentity(t)
			if tt.wrongKey {
				cert, _ = testIdentity(t)
			}
			vendor, vendorKey := testIdentity(t)
			var calls atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				raw, err := io.ReadAll(r.Body)
				require.NoError(t, err)
				request, _, _, err := cmp.DecodePKIMessage(raw)
				require.NoError(t, err)
				if tt.signature {
					protected, err := cmp.ProtectedPartFromWire(request)
					require.NoError(t, err)
					require.NoError(t, pkiutil.VerifySignature(vendor.PublicKey, x509.ECDSAWithSHA256, protected, request.Protection.Bytes))
				}
				if tt.threeGPP {
					if request.Body.Type != cmp.BodyTypeCertConf {
						require.Equal(t, make([]byte, len(request.Header.SenderNonce)), request.Header.RecipNonce)
					}
					implicit, err := cmp.ImplicitConfirmation(request.Header)
					require.NoError(t, err)
					require.False(t, implicit)
				}
				var response *cmp.PKIMessage
				if request.Body.Type == cmp.BodyTypeCertConf {
					if tt.threeGPP {
						require.Empty(t, request.ExtraCerts)
					} else if tt.signature {
						require.NotEmpty(t, request.ExtraCerts)
					}
					content, ok := request.Body.Value.(cmp.CertConfirmContent)
					require.True(t, ok)
					if tt.wrongKey {
						require.Empty(t, content)
					} else {
						require.Len(t, content, 1)
						expected := sha256.Sum256(cert.Raw)
						require.Equal(t, expected[:], content[0].CertHash)
						require.Equal(t, 0, content[0].CertReqID)
						require.Empty(t, content[0].Status.FullBytes)
					}
					response = responseFor(t, request, cmp.PKIBody{Type: cmp.BodyTypePKIConf})
				} else {
					response = responseFor(t, request, cmp.PKIBody{Type: cmp.BodyTypeIP, Value: cmp.CertRepMessage{
						Responses: []cmp.CertResponse{{
							CertReqID: 0, Status: cmp.PKIStatusInfo{Status: cmp.PKIStatusAccepted},
							CertifiedKeyPair: cmp.CertifiedKeyPair{CertOrEncCert: asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: cert.Raw}},
						}},
					}})
					if !tt.grant {
						deadline := time.Now().Add(time.Minute)
						if tt.expired {
							deadline = time.Now().Add(-time.Minute)
						}
						encoded, err := asn1.MarshalWithParams(deadline, "generalized")
						require.NoError(t, err)
						response.Header.GeneralInfo = []cmp.InfoTypeAndValue{{InfoType: oids.OidCMPConfirmWaitTime, InfoValue: asn1.RawValue{FullBytes: encoded}}}
					}
				}
				protect := ApplyPBMProtection
				if tt.pbmac1 {
					protect = ApplyPBMAC1Protection
				}
				if tt.signature {
					require.NoError(t, ApplySignatureProtection(response, cert, key))
					if tt.threeGPP && response.Body.Type == cmp.BodyTypePKIConf {
						response.ExtraCerts = nil
					}
				} else {
					require.NoError(t, protect(response, testSecret, nil))
				}
				w.Header().Set("Content-Type", "application/pkixcmp")
				_, _ = w.Write(mustMarshalClientPKIMessage(t, response))
			}))
			defer server.Close()
			client := New()
			client.ExplicitConfirmation = tt.explicit
			client.ThreeGPP = tt.threeGPP
			name := requestForTest(t).Header.Sender
			request := IRRequest{URL: server.URL, Sender: name, Recipient: name, SignerKey: key, SharedSecret: testSecret, UsePBMAC1: tt.pbmac1}
			if tt.signature {
				client.ServerCertificate = cert
				request.SharedSecret = nil
				request.Protection = Protection{SignerCert: vendor, SignerKey: vendorKey}
			}
			result, err := client.IR(t.Context(), request)
			if tt.expired {
				require.ErrorContains(t, err, "deadline")
				require.Nil(t, result)
				require.Equal(t, int32(1), calls.Load())
				return
			}
			if tt.wrongKey {
				require.Error(t, err)
				require.Nil(t, result)
				require.Equal(t, int32(2), calls.Load())
				return
			}
			require.NoError(t, err)
			require.Equal(t, cert.Raw, result.Certificate.Raw)
			expectedCalls := int32(2)
			if tt.grant {
				expectedCalls = 1
			}
			require.Equal(t, expectedCalls, calls.Load())
		})
	}
}

func TestPartialIssuanceConfirmsEachDeliveryBeforePolling(t *testing.T) {
	t.Parallel()
	cert, key := testIdentity(t)
	var calls atomic.Int32
	var previousNonce []byte
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		require.NoError(t, err)
		request, _, _, err := cmp.DecodePKIMessage(raw)
		require.NoError(t, err)
		step := calls.Add(1) - 1
		if step > 0 {
			require.Equal(t, previousNonce, request.Header.RecipNonce)
		}
		var body cmp.PKIBody
		switch step {
		case 0, 2:
			expectedType := cmp.BodyTypeIR
			id := 0
			if step == 2 {
				expectedType, id = cmp.BodyTypePollReq, 1
			}
			require.Equal(t, expectedType, request.Body.Type)
			entries := []cmp.CertResponse{{
				CertReqID: id, Status: cmp.PKIStatusInfo{Status: cmp.PKIStatusAccepted},
				CertifiedKeyPair: cmp.CertifiedKeyPair{CertOrEncCert: asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: cert.Raw}},
			}}
			if step == 0 {
				entries = append(entries, cmp.CertResponse{CertReqID: 1, Status: cmp.PKIStatusInfo{Status: cmp.PKIStatusWaiting}})
			}
			body = cmp.PKIBody{Type: cmp.BodyTypeIP, Value: cmp.CertRepMessage{Responses: entries}}
		case 1, 3:
			require.Equal(t, cmp.BodyTypeCertConf, request.Body.Type)
			confirmations, ok := request.Body.Value.(cmp.CertConfirmContent)
			require.True(t, ok)
			require.Len(t, confirmations, 1)
			require.Equal(t, int((step-1)/2), confirmations[0].CertReqID)
			body = cmp.PKIBody{Type: cmp.BodyTypePKIConf}
		default:
			t.Errorf("unexpected extra exchange %d", step)
			return
		}
		response := responseFor(t, request, body)
		previousNonce = response.Header.SenderNonce
		require.NoError(t, ApplyPBMProtection(response, testSecret, nil))
		w.Header().Set("Content-Type", "application/pkixcmp")
		_, _ = w.Write(mustMarshalClientPKIMessage(t, response))
	}))
	defer server.Close()
	client := New()
	client.ExplicitConfirmation = true
	client.PollInterval = time.Millisecond
	result, err := client.IR(t.Context(), IRRequest{
		URL: server.URL, SharedSecret: testSecret,
		Requests: []IRRequestEntry{{CertReqID: 0, SignerKey: key}, {CertReqID: 1, SignerKey: key}},
	})
	require.NoError(t, err)
	require.Len(t, result.Responses, 2)
	require.EqualValues(t, 4, calls.Load())
}
