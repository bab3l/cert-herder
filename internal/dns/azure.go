package dns

import (
	"context"
	"fmt"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/to"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/dns/armdns"

	"github.com/cert-herder/cert-herder/internal/port"
)

// AzureSolver updates TXT records in Azure DNS (armdns).
type AzureSolver struct {
	RecordSets    AzureDNSRecordSets
	ResourceGroup string
	ZoneName      string
}

var _ port.DNS01Solver = (*AzureSolver)(nil)

func (a *AzureSolver) Present(ctx context.Context, fqdn, value string) error {
	if a == nil || a.RecordSets == nil || a.ResourceGroup == "" || a.ZoneName == "" {
		return fmt.Errorf("%w", ErrNotConfigured)
	}
	// Relative record name: strip zone suffix (caller should pass metadata with relative name).
	name, err := relativeRecordName(fqdn, a.ZoneName)
	if err != nil {
		return err
	}
	_, err = a.RecordSets.CreateOrUpdate(ctx, a.ResourceGroup, a.ZoneName, name, armdns.RecordTypeTXT, armdns.RecordSet{
		Properties: &armdns.RecordSetProperties{
			TTL: to.Ptr[int64](60),
			TxtRecords: []*armdns.TxtRecord{{
				Value: []*string{to.Ptr(value)},
			}},
		},
	}, nil)
	return err
}

func (a *AzureSolver) CleanUp(ctx context.Context, fqdn, value string) error {
	if a == nil || a.RecordSets == nil {
		return fmt.Errorf("%w", ErrNotConfigured)
	}
	name, err := relativeRecordName(fqdn, a.ZoneName)
	if err != nil {
		return err
	}
	_, err = a.RecordSets.Delete(ctx, a.ResourceGroup, a.ZoneName, name, armdns.RecordTypeTXT, nil)
	return err
}

func relativeRecordName(fqdn, zone string) (string, error) {
	z := zone
	if len(z) > 0 && z[len(z)-1] != '.' {
		z += "."
	}
	if len(fqdn) > 0 && fqdn[len(fqdn)-1] != '.' {
		fqdn += "."
	}
	if len(fqdn) < len(z) || fqdn[len(fqdn)-len(z):] != z {
		return "", fmt.Errorf("fqdn %q must be under zone %q", fqdn, zone)
	}
	rel := fqdn[:len(fqdn)-len(z)]
	if rel == "" {
		return "@", nil
	}
	if len(rel) > 0 && rel[len(rel)-1] == '.' {
		rel = rel[:len(rel)-1]
	}
	return rel, nil
}
