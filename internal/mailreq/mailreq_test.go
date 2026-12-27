package mailreq

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/iRavenIO/heimdall/internal/memstore"
	"github.com/iRavenIO/odin/pkg/queue"
	"github.com/iRavenIO/odin/pkg/testkit"
	"github.com/stretchr/testify/require"
)

func TestMailRequest_HoldsNoPlainAddress(t *testing.T) {
	ctx := context.Background()
	clk := testkit.Clock(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	q := testkit.Queue("tnt_1", clk)
	s := Sender{Queue: q, Sealer: memstore.Sealer{}, Clock: clk}
	const address = "Ann@Example.com"
	require.NoError(t, s.Send(ctx, queue.Actor{}, Mail{Template: VerifyEmail, Address: address, Lang: "en",
		Data: map[string]string{"link": "https://x/verify?token=abc"}}))
	require.NoError(t, s.Send(ctx, queue.Actor{Kind: "user", ID: "usr_1"}, Mail{Template: SignInCode, User: "usr_1",
		Data: map[string]string{"code": "123456", "client_name": "App"}}))
	sent := q.Sent(Subject)
	require.Len(t, sent, 2)
	all, err := json.Marshal(sent)
	require.NoError(t, err)
	require.NotContains(t, string(all), address)
	require.NotContains(t, string(all), "ann@example.com")
	require.Contains(t, string(all), "address_sealed")
	require.Contains(t, string(all), "mlr_")
	require.Contains(t, string(all), "2026-01-01T00:10:00.000Z")

	link := map[string]string{"link": "l"}
	for name, m := range map[string]Mail{
		"no recipient":       {Template: VerifyEmail, Data: link},
		"two recipients":     {Template: VerifyEmail, User: "usr_1", Address: address, Data: link},
		"an address as user": {Template: VerifyEmail, User: address, Data: link},
		"unknown template":   {Template: "draupnir/x", User: "usr_1", Data: link},
		"a variable more":    {Template: VerifyEmail, User: "usr_1", Data: map[string]string{"link": "l", "email": address}},
		"a variable less":    {Template: VerifyEmail, User: "usr_1"},
		"address in data":    {Template: VerifyEmail, Address: address, Data: map[string]string{"link": "https://x/?a=ann@example.com"}},
	} {
		require.Error(t, s.Send(ctx, queue.Actor{}, m), name)
	}
	require.Len(t, q.Sent(Subject), 2)
}
