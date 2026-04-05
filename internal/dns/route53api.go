package dns

import (
	"context"

	"github.com/aws/aws-sdk-go-v2/service/route53"
)

// Route53RecordSetChanges is the subset of route53.Client used by [Route53Solver].
type Route53RecordSetChanges interface {
	ChangeResourceRecordSets(ctx context.Context, params *route53.ChangeResourceRecordSetsInput, optFns ...func(*route53.Options)) (*route53.ChangeResourceRecordSetsOutput, error)
}

var _ Route53RecordSetChanges = (*route53.Client)(nil)
