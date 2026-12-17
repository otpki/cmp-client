package cmpclient

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/asn1"
	"fmt"
	"io"

	"github.com/otpki/otpki-pkg/cmp"
)

type NestedMessage struct {
	// DER is an already protected PKIMessage, forwarded without re-encoding.
	DER []byte
	// SharedSecret verifies this message's response when no server pin is set.
	SharedSecret []byte
}

type NestedRequest struct {
	URL                                    string
	Version                                int
	Sender, Recipient                      asn1.RawValue
	SenderKID                              []byte
	TransactionID, SenderNonce, RecipNonce []byte
	Messages                               []NestedMessage
	Protection                             Protection
	// AddedProtection wraps one request using its original transaction and nonce.
	// It requires an RA signature and receives an unwrapped response.
	AddedProtection bool
}

func BuildNestedMessage(req NestedRequest, random io.Reader) (*cmp.PKIMessage, error) {
	if len(req.Messages) == 0 || len(req.Messages) > cmp.MaxNestedMessages {
		return nil, fmt.Errorf("nested requires 1 to %d messages", cmp.MaxNestedMessages)
	}
	if random == nil {
		random = rand.Reader
	}
	content := make(cmp.NestedMessageContent, len(req.Messages))
	for i, entry := range req.Messages {
		content[i] = cloneBytes(entry.DER)
	}
	messages, err := content.Messages()
	if err != nil {
		return nil, err
	}
	for i, message := range messages {
		if message.Protection == nil || len(message.Protection.Bytes) == 0 {
			return nil, fmt.Errorf("nested request %d requires its original protection", i)
		}
	}
	first := messages[0]
	version := req.Version
	if version == 0 {
		version = first.Header.Pvno
	}
	header := cmp.PKIHeader{
		Pvno: version, Sender: req.Sender, Recipient: req.Recipient,
		SenderKID: cloneBytes(req.SenderKID), RecipNonce: cloneBytes(req.RecipNonce),
	}
	if req.AddedProtection {
		if len(req.Messages) != 1 || req.Protection.SignerCert == nil || req.Protection.SignerKey == nil || len(req.Protection.SharedSecret) != 0 {
			return nil, fmt.Errorf("added protection requires one message and RA signature credentials")
		}
		if (len(req.TransactionID) != 0 && !bytes.Equal(req.TransactionID, first.Header.TransactionID)) ||
			(len(req.SenderNonce) != 0 && !bytes.Equal(req.SenderNonce, first.Header.SenderNonce)) {
			return nil, fmt.Errorf("added protection must retain the inner transaction ID and senderNonce")
		}
		header.TransactionID = cloneBytes(first.Header.TransactionID)
		header.SenderNonce = cloneBytes(first.Header.SenderNonce)
	} else {
		header.TransactionID, err = randomBytes(req.TransactionID, random)
		if err != nil {
			return nil, err
		}
		header.SenderNonce, err = randomBytes(req.SenderNonce, random)
		if err != nil {
			return nil, err
		}
		for _, message := range messages {
			if bytes.Equal(header.TransactionID, message.Header.TransactionID) {
				return nil, fmt.Errorf("batch transaction ID must differ from inner transactions")
			}
		}
	}
	return &cmp.PKIMessage{Header: header, Body: cmp.PKIBody{Type: cmp.BodyTypeNested, Value: content}}, nil
}

// Nested exchanges an RA envelope and verifies each response against its original
// request and credentials. Results are returned in request order, including any
// individual CMP error responses. It does not perform polling or confirmation.
func (c *Client) Nested(ctx context.Context, req NestedRequest) ([]*cmp.PKIMessage, error) {
	if c == nil {
		return nil, fmt.Errorf("missing client")
	}
	outer, err := BuildNestedMessage(req, c.Rand)
	if err != nil {
		return nil, err
	}
	content, ok := outer.Body.Value.(cmp.NestedMessageContent)
	if !ok {
		return nil, fmt.Errorf("invalid nested request")
	}
	requests, err := content.Messages()
	if err != nil {
		return nil, err
	}
	raw, err := c.exchange(ctx, req.URL, outer, req.Protection)
	if err != nil {
		return nil, err
	}
	if req.AddedProtection {
		response, err := c.VerifyResponse(requests[0], raw, req.Messages[0].SharedSecret)
		if err != nil {
			// Authentication/authorization of the wrapper can fail before the
			// server reaches the inner request; verify that error as the RA.
			outerError, verifyErr := c.VerifyResponse(outer, raw, req.Protection.SharedSecret)
			if verifyErr != nil || outerError.Body.Type != cmp.BodyTypeError {
				return nil, err
			}
			return nil, nestedProtocolError(outerError)
		}
		return []*cmp.PKIMessage{response}, nil
	}
	response, err := c.VerifyResponse(outer, raw, req.Protection.SharedSecret)
	if err != nil {
		return nil, err
	}
	if response.Body.Type == cmp.BodyTypeError {
		return nil, nestedProtocolError(response)
	}
	content, ok = response.Body.Value.(cmp.NestedMessageContent)
	if !ok || response.Body.Type != cmp.BodyTypeNested || len(content) != len(req.Messages) {
		return nil, fmt.Errorf("nested response does not match the request count")
	}
	responses, err := content.Messages()
	if err != nil {
		return nil, err
	}
	byID := make(map[string][]byte, len(responses))
	for _, message := range responses {
		byID[string(message.Header.TransactionID)] = message.WireMessageDER
	}
	results := make([]*cmp.PKIMessage, 0, len(req.Messages))
	for i, request := range requests {
		encoded, found := byID[string(request.Header.TransactionID)]
		if !found {
			return nil, fmt.Errorf("missing nested response transaction")
		}
		message, err := c.VerifyResponse(request, encoded, req.Messages[i].SharedSecret)
		if err != nil {
			return nil, err
		}
		results = append(results, message)
	}
	return results, nil
}

func nestedProtocolError(response *cmp.PKIMessage) error {
	content, ok := response.Body.Value.(cmp.ErrorMsgContent)
	if !ok {
		return fmt.Errorf("invalid nested error response")
	}
	return &ProtocolError{Operation: "nested", CertReqID: -1, Status: content.Status, Code: content.ErrorCode}
}
