package storage

import (
	"context"
	"fmt"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/acm"
	"github.com/aws/aws-sdk-go-v2/service/acm/types"
	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/port"
)

// AWSACMSink imports the leaf certificate into AWS Certificate Manager (per-region).
type AWSACMSink struct {
	Client ACMCertificateImporter
}

var _ port.CertificateSink = (*AWSACMSink)(nil)

func (s *AWSACMSink) Name() string { return "aws_acm" }

func (s *AWSACMSink) Write(ctx context.Context, requestID uuid.UUID, cert port.StoredCertificate) error {
	if s.Client == nil {
		return fmt.Errorf("acm client required")
	}
	_, err := s.Client.ImportCertificate(ctx, &acm.ImportCertificateInput{
		Certificate:      cert.CertificatePEM,
		CertificateChain: cert.ChainPEM,
		PrivateKey:       cert.PrivateKeyPEM,
		Tags: []types.Tag{{
			Key:   aws.String("cert-herder-request-id"),
			Value: aws.String(requestID.String()),
		}},
	})
	return err
}
