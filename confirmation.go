package cmpclient

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/otpki/otpki-pkg/cmp"
)

// BuildCertConfMessage accepts the supplied issued certificates. For negative
// confirmation, set an entry's Status to rejection or omit that entry before
// protecting and sending the message with Exchange.
func BuildCertConfMessage(base cmp.PKIHeader, response *cmp.PKIMessage, certificates []EnrollmentResponseEntry, random io.Reader) (*cmp.PKIMessage, error) {
	if response == nil {
		return nil, fmt.Errorf("missing enrollment response")
	}
	header, err := continuationHeader(base, response, random)
	if err != nil {
		return nil, err
	}
	msg := &cmp.PKIMessage{Header: header}
	content := make(cmp.CertConfirmContent, 0, len(certificates))
	for _, entry := range certificates {
		algorithm, explicit, err := cmp.CertificateHashAlgorithm(entry.Certificate)
		if err != nil {
			return nil, err
		}
		hash, err := cmp.CertificateHash(entry.Certificate, algorithm)
		if err != nil {
			return nil, err
		}
		status := cmp.CertStatus{CertReqID: entry.CertReqID, CertHash: hash}
		if explicit {
			status.HashAlg = algorithm
			msg.Header.Pvno = cmp.VersionCMP2021
		}
		content = append(content, status)
	}
	msg.Body = cmp.PKIBody{Type: cmp.BodyTypeCertConf, Value: content}
	return msg, nil
}

func (c *Client) confirmEnrollment(ctx context.Context, hc *http.Client, url string, random io.Reader, request *cmp.PKIMessage, result *enrollmentResult, secret []byte, protect protectMessageFunc, reject bool) (*cmp.PKIMessage, error) {
	if len(result.Responses) == 0 {
		return result.Message, nil
	}
	implicit, err := cmp.ImplicitConfirmation(result.Message.Header)
	if err != nil {
		return nil, err
	}
	requested, err := cmp.ImplicitConfirmation(request.Header)
	if err != nil {
		return nil, err
	}
	if implicit {
		if !requested {
			return nil, fmt.Errorf("server granted unsolicited implicit confirmation")
		}
		return result.Message, nil
	}
	deadline, err := cmp.ConfirmationDeadline(result.Message.Header)
	if err != nil {
		return nil, err
	}
	if !deadline.IsZero() {
		if !time.Now().Before(deadline) {
			return nil, fmt.Errorf("certificate confirmation deadline has passed")
		}
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, deadline)
		defer cancel()
	}
	certificates := result.Responses
	if reject {
		certificates = nil
	}
	confirmation, err := BuildCertConfMessage(request.Header, result.Message, certificates, random)
	if err != nil {
		return nil, err
	}
	wire, err := c.sendProtectedMessage(ctx, hc, url, confirmation, protect)
	if err != nil {
		return nil, fmt.Errorf("certificate confirmation: %w", err)
	}
	response, err := c.VerifyResponse(confirmation, wire, secret)
	if err != nil {
		return nil, err
	}
	if response.Body.Type == cmp.BodyTypeError {
		content, ok := response.Body.Value.(cmp.ErrorMsgContent)
		if !ok {
			return nil, fmt.Errorf("invalid confirmation error")
		}
		return nil, &ProtocolError{Operation: "certConf", CertReqID: -1, Status: content.Status, Code: content.ErrorCode}
	}
	if response.Body.Type != cmp.BodyTypePKIConf {
		return nil, fmt.Errorf("expected pkiConf after certificate confirmation")
	}
	return response, nil
}
