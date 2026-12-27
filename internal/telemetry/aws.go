package telemetry

import (
	"context"
	"slices"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsmiddleware "github.com/aws/aws-sdk-go-v2/aws/middleware"
	"github.com/aws/smithy-go/middleware"
	"go.opentelemetry.io/otel/attribute"
)

// AWS returns cfg changed so that every call is recorded. The official otelaws would also do it, but
// depends on the SDKs of services that are not used here.
func AWS(cfg aws.Config) aws.Config {
	cfg.APIOptions = append(slices.Clone(cfg.APIOptions), func(s *middleware.Stack) error {
		return s.Initialize.Add(middleware.InitializeMiddlewareFunc("telemetry", awsCall), middleware.After)
	})
	return cfg
}

func awsCall(ctx context.Context, in middleware.InitializeInput, next middleware.InitializeHandler) (middleware.InitializeOutput, middleware.Metadata, error) {
	service, operation := awsmiddleware.GetServiceID(ctx), awsmiddleware.GetOperationName(ctx)
	target := strings.ToLower(strings.ReplaceAll(service, " ", ""))
	ctx, end := Request(ctx, target, operation, attribute.String("rpc.system.name", "aws-api"), attribute.String("rpc.method", service+"/"+operation))
	out, metadata, err := next.HandleInitialize(ctx, in)
	end(err)
	return out, metadata, err
}
