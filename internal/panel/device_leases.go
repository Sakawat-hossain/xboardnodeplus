package panel

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"
	"xboardplus.local/node/internal/admission"
)

func (c *Client) deviceLease(ctx context.Context, op string, lease admission.Lease) (time.Duration, bool, error) {
	payload := map[string]interface{}{"user_id": lease.UserID, "ip": lease.IP, "lease_id": lease.ID}
	c.injectAuth(payload)
	data, err := json.Marshal(payload)
	if err != nil {
		return 0, false, err
	}
	resp, err := c.doRequestContext(ctx, "POST", "/api/v2/server/device/"+op, data, "")
	if err != nil {
		return 0, false, err
	}
	defer drainAndClose(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return 0, false, fmt.Errorf("device lease %s: status %d", op, resp.StatusCode)
	}
	var result struct {
		Allowed bool `json:"allowed"`
		TTL     int  `json:"ttl_seconds"`
	}
	if err = json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return 0, false, err
	}
	return time.Duration(result.TTL) * time.Second, result.Allowed, nil
}
func (c *Client) Claim(ctx context.Context, l admission.Lease) (time.Duration, bool, error) {
	return c.deviceLease(ctx, "claim", l)
}
func (c *Client) Renew(ctx context.Context, l admission.Lease) (time.Duration, bool, error) {
	return c.deviceLease(ctx, "renew", l)
}
func (c *Client) Release(ctx context.Context, l admission.Lease) error {
	_, _, err := c.deviceLease(ctx, "release", l)
	return err
}

func (c *Client) RenewMany(ctx context.Context, leases []admission.Lease) (time.Duration, map[string]bool, error) {
	payload := map[string]interface{}{"leases": leases}
	c.injectAuth(payload)
	data, err := json.Marshal(payload)
	if err != nil {
		return 0, nil, err
	}
	resp, err := c.doRequestContext(ctx, "POST", "/api/v2/server/device/renew-batch", data, "")
	if err != nil {
		return 0, nil, err
	}
	defer drainAndClose(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return 0, nil, fmt.Errorf("lease batch: status %d", resp.StatusCode)
	}
	var result struct {
		Allowed map[string]bool `json:"allowed"`
		TTL     int             `json:"ttl_seconds"`
	}
	if err = json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return 0, nil, err
	}
	return time.Duration(result.TTL) * time.Second, result.Allowed, nil
}
