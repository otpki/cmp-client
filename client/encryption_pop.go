package cmpclient

import (
	"context"
	"crypto"
	"fmt"
	"io"
	"net/http"

	"github.com/otpki/otpki-pkg/cmp"
	"github.com/otpki/otpki-pkg/crmf"
	"github.com/otpki/otpki-pkg/pkiutil"
)

type popCredential struct {
	Key    crypto.PrivateKey
	Method crmf.SubsequentMessage
}

func encryptionPublicKey(key crypto.PrivateKey) (crypto.PublicKey, error) {
	if private, ok := key.(crypto.Decapsulator); ok {
		return private.Encapsulator(), nil
	}
	if private, ok := key.(crypto.Decrypter); ok {
		return private.Public(), nil
	}
	return nil, fmt.Errorf("POP key must support RSA decryption or ML-KEM decapsulation")
}

func (r IRRequest) encryptionKeys() map[int]popCredential {
	keys := map[int]popCredential{}
	if len(r.Requests) == 0 {
		if r.EncryptionKey != nil {
			keys[0] = popCredential{Key: r.EncryptionKey, Method: r.POPMethod}
		}
	} else {
		for _, entry := range r.Requests {
			if entry.EncryptionKey != nil {
				keys[entry.CertReqID] = popCredential{Key: entry.EncryptionKey, Method: entry.POPMethod}
			}
		}
	}
	return keys
}

func (r CRRequest) encryptionKeys() map[int]popCredential {
	keys := map[int]popCredential{}
	if len(r.Requests) == 0 {
		if r.EncryptionKey != nil {
			keys[0] = popCredential{Key: r.EncryptionKey, Method: r.POPMethod}
		}
	} else {
		for _, entry := range r.Requests {
			if entry.EncryptionKey != nil {
				keys[entry.CertReqID] = popCredential{Key: entry.EncryptionKey, Method: entry.POPMethod}
			}
		}
	}
	return keys
}

func hasIndirectPOP(keys map[int]popCredential) bool {
	for _, key := range keys {
		if key.Method == crmf.EncryptedCertificate {
			return true
		}
	}
	return false
}

func (c *Client) answerPOPChallenge(ctx context.Context, hc *http.Client, url string, random io.Reader, request, response *cmp.PKIMessage, keys map[int]popCredential, secret []byte, protect protectMessageFunc) ([]byte, error) {
	challenges, ok := response.Body.Value.(cmp.POPDecKeyChallContent)
	if !ok || len(challenges) == 0 {
		return nil, fmt.Errorf("invalid POP challenges")
	}
	requests, ok := request.Body.Value.(crmf.CertReqMessages)
	var ids []int
	if ok {
		for _, message := range requests {
			if credential, present := keys[message.CertReq.CertReqID]; present && credential.Method == crmf.ChallengeResponse {
				ids = append(ids, message.CertReq.CertReqID)
			}
		}
	}
	if !ok || len(challenges) != len(ids) {
		return nil, fmt.Errorf("POP challenge count does not match enrollment")
	}
	values := make(cmp.POPDecKeyRespContent, 0, len(challenges))
	var witnessAlgorithm pkiutil.AlgorithmIdentifier
	for i, challenge := range challenges {
		if len(challenge.OWF.Algorithm) == 0 {
			challenge.OWF = witnessAlgorithm
		} else {
			witnessAlgorithm = challenge.OWF
		}
		credential, ok := keys[ids[i]]
		if !ok || credential.Method != crmf.ChallengeResponse {
			return nil, fmt.Errorf("unsolicited POP challenge")
		}
		value, err := cmp.DecryptPOPChallenge(challenge, credential.Key, response.Header.Sender, response.Header.Pvno)
		if err != nil {
			return nil, err
		}
		values = append(values, value)
	}
	header, err := continuationHeader(request.Header, response, random)
	if err != nil {
		return nil, err
	}
	answer := &cmp.PKIMessage{Header: header, Body: cmp.PKIBody{Type: cmp.BodyTypePOPDecResp, Value: values}}
	wire, err := c.sendProtectedMessage(ctx, hc, url, answer, protect)
	if err != nil {
		return nil, err
	}
	if _, err = c.VerifyResponse(answer, wire, secret); err != nil {
		return nil, err
	}
	return wire, nil
}
