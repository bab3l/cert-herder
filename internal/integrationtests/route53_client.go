//go:build integration

package integrationtests

import (
	"context"
	"os"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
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

// AWSConfig returns the default AWS config, for real AWS unless the caller sets an endpoint.
func AWSConfig(ctx context.Context, t *testing.T) aws.Config {
	t.Helper()
	region := os.Getenv("AWS_REGION")
	if region == "" {
		region = "us-east-1"
	}
	cfg, err := config.LoadDefaultConfig(ctx, config.WithRegion(region))
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

// LocalstackConfig returns an AWS config for LocalStack's Route 53.
func LocalstackConfig(ctx context.Context, t *testing.T) aws.Config {
	t.Helper()
	cfg := AWSConfig(ctx, t)
	cfg.BaseEndpoint = aws.String(Route53LocalstackURL())
	return cfg
}
