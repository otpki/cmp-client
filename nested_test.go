package cmpclient

import (
	"bytes"
	"crypto/rand"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/otpki/otpki-pkg/cmp"
	"github.com/otpki/otpki-pkg/pkiutil"
	"github.com/stretchr/testify/require"
)

func TestNestedBatchVerifiesInnerResponses(t *testing.T) {
	for _, mutation := range []string{"none", "duplicate", "wrong nonce", "wrong secret", "missing"} {
		t.Run(mutation, func(t *testing.T) {
			originals := []*cmp.PKIMessage{requestForTest(t), requestForTest(t)}
			originals[1].Header.TransactionID = bytes.Repeat([]byte{3}, 16)
			secrets := [][]byte{[]byte("first"), []byte("second")}
			entries := make([]NestedMessage, len(originals))
			for i, request := range originals {
				require.NoError(t, ApplyPBMProtection(request, secrets[i], rand.Reader))
				entries[i] = NestedMessage{DER: mustMarshalClientPKIMessage(t, request), SharedSecret: secrets[i]}
			}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				raw, err := io.ReadAll(r.Body)
				require.NoError(t, err)
				outer, _, _, err := cmp.DecodePKIMessage(raw)
				require.NoError(t, err)
				content, ok := outer.Body.Value.(cmp.NestedMessageContent)
				require.True(t, ok)
				require.Equal(t, entries[0].DER, content[0])
				replies := make(cmp.NestedMessageContent, 2)
				for i, request := range originals {
					reply := responseFor(t, request, cmp.PKIBody{Type: cmp.BodyTypePKIConf})
					secret := secrets[i]
					if i == 1 {
						switch mutation {
						case "wrong nonce":
							reply.Header.RecipNonce = bytes.Repeat([]byte{9}, 16)
						case "wrong secret":
							secret = []byte("wrong")
						}
					}
					require.NoError(t, ApplyPBMProtection(reply, secret, rand.Reader))
					replies[1-i] = mustMarshalClientPKIMessage(t, reply)
				}
				switch mutation {
				case "duplicate":
					replies[1] = replies[0]
				case "missing":
					replies = replies[:1]
				}
				response := responseFor(t, outer, cmp.PKIBody{Type: cmp.BodyTypeNested, Value: replies})
				require.NoError(t, ApplyPBMProtection(response, testSecret, rand.Reader))
				w.Header().Set("Content-Type", "application/pkixcmp")
				_, _ = w.Write(mustMarshalClientPKIMessage(t, response))
			}))
			defer server.Close()
			replies, err := New().Nested(t.Context(), NestedRequest{
				URL: server.URL, Sender: originals[0].Header.Sender, Recipient: originals[0].Header.Recipient,
				Messages: entries, Protection: Protection{SharedSecret: testSecret},
			})
			if mutation != "none" {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			for i, response := range replies {
				require.Equal(t, originals[i].Header.TransactionID, response.Header.TransactionID)
			}
		})
	}
}

func TestNestedAddedProtection(t *testing.T) {
	cert, key := testIdentity(t)
	inner := requestForTest(t)
	require.NoError(t, ApplyPBMProtection(inner, testSecret, rand.Reader))
	original := mustMarshalClientPKIMessage(t, inner)
	req := NestedRequest{
		Sender: inner.Header.Sender, Recipient: inner.Header.Recipient,
		Messages:   []NestedMessage{{DER: original, SharedSecret: testSecret}},
		Protection: Protection{SignerCert: cert, SignerKey: key}, AddedProtection: true,
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		require.NoError(t, err)
		outer, _, _, err := cmp.DecodePKIMessage(raw)
		require.NoError(t, err)
		require.Equal(t, inner.Header.TransactionID, outer.Header.TransactionID)
		require.Equal(t, inner.Header.SenderNonce, outer.Header.SenderNonce)
		content, ok := outer.Body.Value.(cmp.NestedMessageContent)
		require.True(t, ok)
		require.Equal(t, original, content[0])
		protected, err := cmp.ProtectedPartFromWire(outer)
		require.NoError(t, err)
		algorithm, _, err := outer.Header.ParsedProtectionAlg()
		require.NoError(t, err)
		sigAlg, err := pkiutil.SigAlgFromAlgID(algorithm.Algorithm, &algorithm.Parameters)
		require.NoError(t, err)
		require.NoError(t, pkiutil.VerifySignature(cert.PublicKey, sigAlg, protected, outer.Protection.Bytes))
		response := responseFor(t, inner, cmp.PKIBody{Type: cmp.BodyTypePKIConf})
		require.NoError(t, ApplySignatureProtection(response, cert, key))
		w.Header().Set("Content-Type", "application/pkixcmp")
		_, _ = w.Write(mustMarshalClientPKIMessage(t, response))
	}))
	defer server.Close()
	req.URL = server.URL
	client := New()
	client.ServerCertificate = cert
	replies, err := client.Nested(t.Context(), req)
	require.NoError(t, err)
	require.Len(t, replies, 1)
	require.Equal(t, cmp.BodyTypePKIConf, replies[0].Body.Type)
	req.SenderNonce = bytes.Repeat([]byte{8}, 16)
	_, err = BuildNestedMessage(req, rand.Reader)
	require.Error(t, err)
	req.SenderNonce = nil
	req.AddedProtection = false
	req.TransactionID = inner.Header.TransactionID
	_, err = BuildNestedMessage(req, rand.Reader)
	require.Error(t, err)
	req.TransactionID = nil
	req.Messages = append(req.Messages, req.Messages[0])
	_, err = BuildNestedMessage(req, rand.Reader)
	require.Error(t, err)
}
