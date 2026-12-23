package server

import (
	"context"
	"database/sql"

	ordersv1 "acme/orders/gen/ordersv1"
	"acme/orders/internal/authn"
)

type OrdersServer struct {
	ordersv1.UnimplementedOrdersServer
	DB *sql.DB
}

func (s *OrdersServer) GetOrder(ctx context.Context, req *ordersv1.GetOrderRequest) (*ordersv1.Order, error) {
	tenant, err := authn.TenantFrom(ctx)
	if err != nil {
		return nil, err
	}
	row := s.DB.QueryRowContext(ctx, "SELECT id, tenant_id, status FROM orders WHERE id = $1 AND tenant_id = $2", req.Id, tenant)
	order := &ordersv1.Order{}
	if err := row.Scan(&order.Id, &order.TenantId, &order.Status); err != nil {
		return nil, err
	}
	return order, nil
}

func (s *OrdersServer) CancelOrder(ctx context.Context, req *ordersv1.CancelOrderRequest) (*ordersv1.CancelOrderResponse, error) {
	if _, err := authn.TenantFrom(ctx); err != nil {
		return nil, err
	}
	_, err := s.DB.ExecContext(ctx, "UPDATE orders SET status = 'cancelled', reason = $2 WHERE id = $1", req.Id, req.Reason)
	if err != nil {
		return nil, err
	}
	return &ordersv1.CancelOrderResponse{Cancelled: true}, nil
}
