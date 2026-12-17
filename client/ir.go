package cmpclient

import (
	"context"
	"crypto/rand"
	"fmt"

	cmp "github.com/otpki/otpki-pkg/cmp"
)

// IR performs Initialization Request using MAC or signature protection.
func (c *Client) IR(ctx context.Context, req IRRequest) (*IRResponse, error) {
	if c == nil {
		return nil, fmt.Errorf("nil client")
	}

	hc := c.HTTPClient
	if hc == nil {
		hc = defaultHTTPClient()
	}

	rnd := c.Rand
	if rnd == nil {
		rnd = rand.Reader
	}
	protection := req.Protection
	if len(req.SharedSecret) > 0 || req.UsePBMAC1 {
		if len(protection.SharedSecret) > 0 || protection.UsePBMAC1 || protection.SignerCert != nil || protection.SignerKey != nil {
			return nil, fmt.Errorf("use Protection or SharedSecret/UsePBMAC1, not both")
		}
		protection = Protection{SharedSecret: req.SharedSecret, UsePBMAC1: req.UsePBMAC1}
	}
	protect, err := c.protectionFunc(protection, rnd)
	if err != nil {
		return nil, err
	}

	msg, err := BuildIRMessage(req, rnd)
	if err != nil {
		return nil, err
	}
	result, err := c.exchangeEnrollment(
		ctx,
		hc,
		req.URL,
		rnd,
		msg,
		cmp.BodyTypeIP,
		"IR",
		protection.SharedSecret,
		protect,
		protection.SignerKey,
		req.encryptionKeys(),
	)
	if err != nil {
		return nil, err
	}
	return &IRResponse{
		PrivateKey:   firstPrivateKey(result.Responses),
		Certificate:  result.Certificate,
		Certificates: result.Certificates,
		Responses:    result.Responses,
		CAPubs:       result.CAPubs,
		RawResponse:  result.RawResponse,
		Message:      result.Message,
	}, nil
}
