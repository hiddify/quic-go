package http3

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

// What one read of the socket brings has to fit, or a tunnel in datagrams loses packets on a line that loses none.
func TestH_StreamKeepsABurstOfDatagrams(t *testing.T) {
	stream := &stateTrackingStream{hasData: make(chan struct{}, 1)}
	for i := range byte(128) {
		stream.enqueueDatagram([]byte{i})
	}
	for i := range byte(128) {
		require.NotEmpty(t, stream.queue, "only %d were kept", i)
		datagram, err := stream.ReceiveDatagram(context.Background())
		require.NoError(t, err)
		require.Equal(t, []byte{i}, datagram)
	}
}
