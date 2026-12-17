package main

import (
	"context"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	cmpclient "github.com/otpki/cmp-client/client"
	"github.com/otpki/otpki-pkg/cmp"
)

func runRevoke(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("revoke", flag.ContinueOnError)
	flags.SetOutput(stderr)
	endpoint := flags.String("url", "", "CMP HTTP(S) endpoint")
	var paths []string
	flags.Func("cert", "certificate to revoke (repeat for multiple certificates)", func(path string) error { paths = append(paths, path); return nil })
	reason := flags.Int("reason", 0, "RFC 5280 revocation reason; defaults to unspecified")
	signerCertPath := flags.String("signer-cert", "", "PEM message-protection certificate")
	signerKeyPath := flags.String("signer-key", "", "PEM message-protection private key")
	serverCertPath := flags.String("server-cert", "", "PEM certificate pin for CMP response signatures")
	secretFile := flags.String("secret-file", "", "file containing exact shared secret bytes")
	secretEnv := flags.String("secret-env", "", "environment variable containing the shared secret")
	pbmac1 := flags.Bool("pbmac1", false, "use PBMAC1 instead of legacy PBM")
	senderKID := flags.String("sender-kid", "", "end-entity login / senderKID for MAC protection")
	recipientName := flags.String("recipient", "", "recipient common name; defaults to server certificate subject")
	insecure := flags.Bool("insecure", false, "skip HTTPS verification; CMP protection verification remains required")
	timeout := flags.Duration("timeout", 30*time.Second, "request deadline")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("unexpected positional arguments")
	}
	if *endpoint == "" || len(paths) == 0 {
		return fmt.Errorf("revoke requires --url and at least one --cert")
	}
	if *timeout <= 0 {
		return fmt.Errorf("--timeout must be positive")
	}
	client := cmpclient.New()
	client.InsecureSkipTLSVerify = *insecure
	request := cmpclient.RevokeRequest{URL: *endpoint, SenderKID: []byte(*senderKID)}
	var err error
	if *serverCertPath != "" {
		client.ServerCertificate, err = readCertificate(*serverCertPath)
		if err != nil {
			return err
		}
	}
	request.Recipient, err = cmpclient.DirectoryName(pkix.Name{CommonName: *recipientName})
	if err != nil {
		return err
	}
	if *recipientName == "" && client.ServerCertificate != nil {
		request.Recipient = asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 4, IsCompound: true, Bytes: client.ServerCertificate.RawSubject}
	}
	mac := *secretFile != "" || *secretEnv != ""
	if mac {
		if (*secretFile != "" && *secretEnv != "") || *signerCertPath != "" || *signerKeyPath != "" {
			return fmt.Errorf("select one shared-secret source or certificate signature protection")
		}
		if *secretFile != "" {
			request.Protection.SharedSecret, err = os.ReadFile(*secretFile) // #nosec G703 -- The CLI user selects the credential file.
		} else {
			request.Protection.SharedSecret = []byte(os.Getenv(*secretEnv))
		}
		if err != nil {
			return err
		}
		if len(request.Protection.SharedSecret) == 0 {
			return fmt.Errorf("empty shared secret")
		}
		request.Protection.UsePBMAC1 = *pbmac1
		request.Sender, err = cmpclient.DirectoryName(pkix.Name{CommonName: *senderKID})
		if err != nil {
			return err
		}
	} else {
		if *pbmac1 {
			return fmt.Errorf("--pbmac1 requires shared-secret protection")
		}
		if *signerCertPath == "" || *signerKeyPath == "" || client.ServerCertificate == nil {
			return fmt.Errorf("signature revocation requires --signer-cert, --signer-key and --server-cert")
		}
		request.Protection.SignerCert, err = readCertificate(*signerCertPath)
		if err != nil {
			return err
		}
		request.Protection.SignerKey, err = readKey(*signerKeyPath)
		if err != nil {
			return err
		}
	}
	for _, path := range paths {
		cert, err := readCertificate(path)
		if err != nil {
			return err
		}
		request.Certificates = append(request.Certificates, cmpclient.RevocationRequestEntry{Certificate: cert, Reason: *reason})
	}
	ctx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()
	result, err := client.Revoke(ctx, request)
	if err != nil {
		return err
	}
	rejected := false
	for i, status := range result.Statuses {
		label := "accepted"
		if status.Status != cmp.PKIStatusAccepted && status.Status != cmp.PKIStatusGrantedWithMods {
			label = "rejected"
			rejected = true
		}
		if _, err := fmt.Fprintf(stdout, "%s: %s\n", request.Certificates[i].Certificate.SerialNumber.String(), label); err != nil {
			return err
		}
	}
	if rejected {
		return fmt.Errorf("one or more revocation requests were rejected")
	}
	return nil
}
