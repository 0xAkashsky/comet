package authn

import (
	"context"
	"errors"

	"google.golang.org/grpc/metadata"
)

type tenantKey struct{}

// TenantFrom returns the tenant the interceptor attached after verifying the caller's token.
func TenantFrom(ctx context.Context) (int64, error) {
	if v, ok := ctx.Value(tenantKey{}).(int64); ok {
		return v, nil
	}
	if _, ok := metadata.FromIncomingContext(ctx); !ok {
		return 0, errors.New("unauthenticated")
	}
	return 0, errors.New("no tenant")
}
