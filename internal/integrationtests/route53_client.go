//go:build integration

package integrationtests

import (
	"context"
	"os"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/route53"
)

const envRoute53Localstack = "CERT_HERDER_INTEGRATION_ROUTE53_LOCALSTACK"

// Route53LocalstackURL returns the Route53 API base URL for LocalStack-backed tests.
// Default is http://127.0.0.1:4566 when unset (matches docker-compose.integration.yml).
func Route53LocalstackURL() string {
	if v := os.Getenv(envRoute53Localstack); v != "" {
		return v
	}
	return "http://127.0.0.1:4566"
}

// NewRoute53ClientForLocalstack returns a Route53 client pointing at LocalStack.
func NewRoute53ClientForLocalstack(ctx context.Context, t *testing.T) *route53.Client {
	t.Helper()
	region := os.Getenv("AWS_REGION")
	if region == "" {
		region = "us-east-1"
	}
	cfg, err := config.LoadDefaultConfig(ctx, config.WithRegion(region))
	if err != nil {
		t.Fatal(err)
	}
	ep := Route53LocalstackURL()
	return route53.NewFromConfig(cfg, func(o *route53.Options) {
		o.BaseEndpoint = aws.String(ep)
	})
}

// NewRoute53ClientForAWS returns a Route53 client using the default AWS endpoint (real Route 53).
func NewRoute53ClientForAWS(ctx context.Context, t *testing.T) *route53.Client {
	t.Helper()
	region := os.Getenv("AWS_REGION")
	if region == "" {
		region = "us-east-1"
	}
	cfg, err := config.LoadDefaultConfig(ctx, config.WithRegion(region))
	if err != nil {
		t.Fatal(err)
	}
	return route53.NewFromConfig(cfg)
}
