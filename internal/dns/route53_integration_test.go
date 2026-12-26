//go:build integration

package dns

import (
	"context"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/route53"
	"github.com/aws/aws-sdk-go-v2/service/route53/types"

	"github.com/cert-herder/cert-herder/internal/integrationtests"
)

func TestIntegration_Route53_PresentTXT(t *testing.T) {
	integrationtests.SkipUnlessEnabled(t)
	integrationtests.RequireTCP(t, "tcp", "127.0.0.1:4566")

	ctx := context.Background()
	cfg := integrationtests.LocalstackConfig(ctx, t)
	svc := route53.NewFromConfig(cfg)

	ref := "int-" + time.Now().UTC().Format("20060102150405.000000000")
	out, err := svc.CreateHostedZone(ctx, &route53.CreateHostedZoneInput{
		CallerReference: aws.String(ref),
		Name:            aws.String("int.test."),
	})
	if err != nil {
		t.Fatal(err)
	}
	zoneID := aws.ToString(out.HostedZone.Id)

	solver, err := NewRoute53Solver(cfg, []Route53Zone{{Domain: "int.test", HostedZoneID: zoneID}})
	if err != nil {
		t.Fatal(err)
	}
	fqdn := "_acme-challenge.x.int.test."
	val := "integration-txt-token"
	if err := solver.Present(ctx, fqdn, val); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		if err := solver.CleanUp(cctx, fqdn, val); err != nil {
			t.Errorf("cleanup Route53 TXT %q: %v", fqdn, err)
		}
		if _, err := svc.DeleteHostedZone(cctx, &route53.DeleteHostedZoneInput{Id: aws.String(zoneID)}); err != nil {
			t.Errorf("cleanup DeleteHostedZone %s: %v", zoneID, err)
		}
	})

	want := `"` + val + `"`
	if !route53TXTExists(ctx, t, svc, zoneID, fqdn, want) {
		t.Fatalf("TXT %q with value %s not found in zone %s", fqdn, want, zoneID)
	}
}

func TestIntegration_Route53_CleanUpTXT(t *testing.T) {
	integrationtests.SkipUnlessEnabled(t)
	integrationtests.RequireTCP(t, "tcp", "127.0.0.1:4566")

	ctx := context.Background()
	cfg := integrationtests.LocalstackConfig(ctx, t)
	svc := route53.NewFromConfig(cfg)

	ref := "cleanup-" + time.Now().UTC().Format("20060102150405.000000000")
	out, err := svc.CreateHostedZone(ctx, &route53.CreateHostedZoneInput{
		CallerReference: aws.String(ref),
		Name:            aws.String("cleanup.int.test."),
	})
	if err != nil {
		t.Fatal(err)
	}
	zoneID := aws.ToString(out.HostedZone.Id)

	solver, err := NewRoute53Solver(cfg, []Route53Zone{{Domain: "cleanup.int.test", HostedZoneID: zoneID}})
	if err != nil {
		t.Fatal(err)
	}
	fqdn := "_acme-challenge.x.cleanup.int.test."
	val := "cleanup-token-xyz"

	t.Cleanup(func() {
		cctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		_ = solver.CleanUp(cctx, fqdn, val)
		if _, err := svc.DeleteHostedZone(cctx, &route53.DeleteHostedZoneInput{Id: aws.String(zoneID)}); err != nil {
			t.Errorf("cleanup DeleteHostedZone %s: %v", zoneID, err)
		}
	})

	if err := solver.Present(ctx, fqdn, val); err != nil {
		t.Fatal(err)
	}
	if !route53TXTExists(ctx, t, svc, zoneID, fqdn, `"`+val+`"`) {
		t.Fatal("expected TXT after Present")
	}
	if err := solver.CleanUp(ctx, fqdn, val); err != nil {
		t.Fatalf("CleanUp: %v", err)
	}
	if route53TXTExists(ctx, t, svc, zoneID, fqdn, `"`+val+`"`) {
		t.Fatal("TXT still present after CleanUp")
	}
}

func route53TXTExists(ctx context.Context, t *testing.T, svc *route53.Client, zoneID, fqdn, wantQuoted string) bool {
	t.Helper()
	listOut, err := svc.ListResourceRecordSets(ctx, &route53.ListResourceRecordSetsInput{
		HostedZoneId:    aws.String(zoneID),
		StartRecordName: aws.String(fqdn),
		StartRecordType: types.RRTypeTxt,
		MaxItems:        aws.Int32(10),
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, rs := range listOut.ResourceRecordSets {
		if aws.ToString(rs.Name) != fqdn || rs.Type != types.RRTypeTxt {
			continue
		}
		for _, rr := range rs.ResourceRecords {
			if aws.ToString(rr.Value) == wantQuoted {
				return true
			}
		}
	}
	return false
}
