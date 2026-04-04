package dns

import (
	"context"
	"fmt"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/route53"
	"github.com/aws/aws-sdk-go-v2/service/route53/types"

	"github.com/cert-herder/cert-herder/internal/port"
)

// Route53Solver publishes _acme-challenge TXT records in a hosted zone.
type Route53Solver struct {
	Client     *route53.Client
	HostedZone string
}

var _ port.DNS01Solver = (*Route53Solver)(nil)

func (r *Route53Solver) Present(ctx context.Context, fqdn, value string) error {
	if r == nil || r.Client == nil || r.HostedZone == "" {
		return fmt.Errorf("%w", ErrNotConfigured)
	}
	name := fqdn
	if name == "" {
		return fmt.Errorf("empty fqdn")
	}
	_, err := r.Client.ChangeResourceRecordSets(ctx, &route53.ChangeResourceRecordSetsInput{
		HostedZoneId: aws.String(r.HostedZone),
		ChangeBatch: &types.ChangeBatch{
			Changes: []types.Change{{
				Action: types.ChangeActionUpsert,
				ResourceRecordSet: &types.ResourceRecordSet{
					Name: aws.String(name),
					Type: types.RRTypeTxt,
					TTL:  aws.Int64(60),
					ResourceRecords: []types.ResourceRecord{{
						Value: aws.String(fmt.Sprintf("%q", value)),
					}},
				},
			}},
		},
	})
	return err
}

func (r *Route53Solver) CleanUp(ctx context.Context, fqdn, value string) error {
	if r == nil || r.Client == nil || r.HostedZone == "" {
		return fmt.Errorf("%w", ErrNotConfigured)
	}
	_, err := r.Client.ChangeResourceRecordSets(ctx, &route53.ChangeResourceRecordSetsInput{
		HostedZoneId: aws.String(r.HostedZone),
		ChangeBatch: &types.ChangeBatch{
			Changes: []types.Change{{
				Action: types.ChangeActionDelete,
				ResourceRecordSet: &types.ResourceRecordSet{
					Name: aws.String(fqdn),
					Type: types.RRTypeTxt,
					TTL:  aws.Int64(60),
					ResourceRecords: []types.ResourceRecord{{
						Value: aws.String(fmt.Sprintf("%q", value)),
					}},
				},
			}},
		},
	})
	return err
}
