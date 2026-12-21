package cmpclient

import (
	"context"
	"crypto/rand"
	"fmt"

	cmp "github.com/otpki/otpki-pkg/cmp"
)

func (c *Client) KUR(ctx context.Context, req KURRequest) (*KURResponse, error) {
	if c == nil {
		return nil, fmt.Errorf("nil client")
	}
	if c.ServerCertificate == nil {
		return nil, fmt.Errorf("signature enrollment requires ServerCertificate")
	}
	hc := c.HTTPClient
	if hc == nil {
		hc = defaultHTTPClient()
	}
	rnd := c.Rand
	if rnd == nil {
		rnd = rand.Reader
	}

	msg, err := BuildKURMessage(req, rnd)
	if err != nil {
		return nil, err
	}
	result, err := c.exchangeEnrollment(
		ctx,
		hc,
		req.URL,
		rnd,
		msg,
		cmp.BodyTypeKUP,
		"KUR",
		nil,
		func(msg *cmp.PKIMessage) error {
			return ApplySignatureProtection(msg, req.SignerCert, req.SignerKey, req.ExtraCerts...)
		},
		req.SignerKey,
		req.encryptionKeys(),
	)
	if err != nil {
		return nil, err
	}
	return &KURResponse{
		PrivateKey:   firstPrivateKey(result.Responses),
		Certificate:  result.Certificate,
		Certificates: result.Certificates,
		Responses:    result.Responses,
		CAPubs:       result.CAPubs,
		RawResponse:  result.RawResponse,
		Message:      result.Message,
	}, nil
}
