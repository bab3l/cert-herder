//go:build integration

package dns

import (
	"context"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/route53"
	"github.com/aws/aws-sdk-go-v2/service/route53/types"

	"github.com/cert-herder/cert-herder/internal/integrationtests"
)

func TestIntegration_Route53_PresentTXT(t *testing.T) {
	integrationtests.SkipUnlessEnabled(t)
	integrationtests.RequireTCP(t, "tcp", "127.0.0.1:4566")

	ctx := context.Background()
	cfg, err := config.LoadDefaultConfig(ctx, config.WithRegion("us-east-1"))
	if err != nil {
		t.Fatal(err)
	}
	svc := route53.NewFromConfig(cfg, func(o *route53.Options) {
		o.BaseEndpoint = aws.String("http://127.0.0.1:4566")
	})

	ref := "int-" + time.Now().UTC().Format("20060102150405.000000000")
	out, err := svc.CreateHostedZone(ctx, &route53.CreateHostedZoneInput{
		CallerReference: aws.String(ref),
		Name:            aws.String("int.test."),
	})
	if err != nil {
		t.Fatal(err)
	}
	zoneID := aws.ToString(out.HostedZone.Id)

	solver := &Route53Solver{
		API:        svc,
		HostedZone: zoneID,
	}
	fqdn := "_acme-challenge.x.int.test."
	val := "integration-txt-token"
	if err := solver.Present(ctx, fqdn, val); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = solver.CleanUp(ctx, fqdn, val)
		_, _ = svc.DeleteHostedZone(ctx, &route53.DeleteHostedZoneInput{Id: aws.String(zoneID)})
	})

	if _, err := svc.ListResourceRecordSets(ctx, &route53.ListResourceRecordSetsInput{
		HostedZoneId:    aws.String(zoneID),
		StartRecordName: aws.String(fqdn),
		StartRecordType: types.RRTypeTxt,
		MaxItems:        aws.Int32(5),
	}); err != nil {
		t.Fatal(err)
	}
}
