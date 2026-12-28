package cmpclient

import (
	"crypto/rand"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"io"

	"github.com/otpki/otpki-pkg/pkiutil"

	cmp "github.com/otpki/otpki-pkg/cmp"
	"github.com/otpki/otpki-pkg/oids"
)

func algSHA256() pkiutil.AlgorithmIdentifier {
	return pkiutil.AlgorithmIdentifier{
		Algorithm: oids.OidASN1SHA256,
		Parameters: asn1.RawValue{
			Tag: 5,
		},
	}
}

func algHMACSHA256() pkiutil.AlgorithmIdentifier {
	return pkiutil.AlgorithmIdentifier{
		Algorithm: oids.OidHMACWithSHA256,
		Parameters: asn1.RawValue{
			Tag: 5,
		},
	}
}

func ApplyPBMProtection(msg *cmp.PKIMessage, secret []byte, random io.Reader) error {
	if msg == nil {
		return fmt.Errorf("nil message")
	}
	if len(secret) == 0 {
		return fmt.Errorf("empty PBM secret")
	}

	if err := setMACSender(msg); err != nil {
		return err
	}
	if random == nil {
		random = rand.Reader
	}
	salt := make([]byte, 16)
	if _, err := io.ReadFull(random, salt); err != nil {
		return fmt.Errorf("read PBM salt: %w", err)
	}
	pbm := cmp.PBMParameter{
		Salt:           salt,
		OWF:            algSHA256(),
		IterationCount: 1000,
		MAC:            algHMACSHA256(),
	}

	pbmDER, err := asn1.Marshal(pbm)
	if err != nil {
		return fmt.Errorf("marshal PBMParameter: %w", err)
	}

	alg := pkiutil.AlgorithmIdentifier{
		Algorithm: oids.OidPasswordBasedMAC,
		Parameters: asn1.RawValue{
			FullBytes: pbmDER,
		},
	}

	if err := msg.Header.SetProtectionAlg(alg); err != nil {
		return fmt.Errorf("set protectionAlg: %w", err)
	}

	protectedDER, err := cmp.MarshalProtectedPart(msg)
	if err != nil {
		return fmt.Errorf("marshal protected part: %w", err)
	}

	macValue, err := computePBM(secret, protectedDER, pbm)
	if err != nil {
		return err
	}

	msg.Protection = &asn1.BitString{
		Bytes:     macValue,
		BitLength: len(macValue) * 8,
	}

	return nil
}

func computePBM(secret, data []byte, p cmp.PBMParameter) ([]byte, error) {
	if !p.OWF.Algorithm.Equal(oids.OidASN1SHA256) {
		return nil, fmt.Errorf("unsupported OWF")
	}
	if !p.MAC.Algorithm.Equal(oids.OidHMACWithSHA256) {
		return nil, fmt.Errorf("unsupported MAC")
	}

	return cmp.ComputePBM(secret, data, p, false)
}

// setMACSender keeps the shared-secret identifier in sender and senderKID.
func setMACSender(msg *cmp.PKIMessage) error {
	if len(msg.Header.SenderKID) > 0 {
		if senderCommonName(msg.Header.Sender) == string(msg.Header.SenderKID) {
			return nil
		}
		sender, err := DirectoryName(pkix.Name{CommonName: string(msg.Header.SenderKID)})
		if err != nil {
			return err
		}
		msg.Header.Sender = sender
		return nil
	}
	msg.Header.SenderKID = []byte(senderCommonName(msg.Header.Sender))
	return nil
}

func senderCommonName(sender asn1.RawValue) string {
	var value asn1.RawValue
	der, err := asn1.Marshal(sender)
	if err != nil {
		return ""
	}
	if rest, err := asn1.Unmarshal(der, &value); err != nil || len(rest) != 0 ||
		value.Class != asn1.ClassContextSpecific || value.Tag != pkiutil.GeneralNameDirectoryName || !value.IsCompound {
		return ""
	}
	var rdns pkix.RDNSequence
	if rest, err := asn1.Unmarshal(value.Bytes, &rdns); err == nil && len(rest) == 0 {
		var name pkix.Name
		name.FillFromRDNSequence(&rdns)
		return name.CommonName
	}
	return ""
}
