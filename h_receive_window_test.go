package quic

import (
	"context"
	"testing"
	"time"

	"github.com/sagernet/quic-go/internal/monotime"
	"github.com/sagernet/quic-go/internal/protocol"
	"github.com/sagernet/quic-go/internal/utils"
	"github.com/sagernet/quic-go/internal/wire"
)

type hTestWindows struct {
	extra int64
	full  bool // no memory for Extra
	open  map[StreamID]bool
}

func (w *hTestWindows) Received(id StreamID, _ int64) {
	if w.open == nil {
		w.open = make(map[StreamID]bool)
	}
	w.open[id] = true
}
func (w *hTestWindows) Read(StreamID, int64, time.Duration) int64 { return 0 }
func (w *hTestWindows) Debt() (int64, bool)                       { return 0, false }
func (w *hTestWindows) Extra(n int64) bool {
	if w.full {
		return false
	}
	w.extra += n
	return true
}
func (w *hTestWindows) Last(StreamID)    {}
func (w *hTestWindows) Done(id StreamID) { delete(w.open, id) }
func (w *hTestWindows) Close()           {}

func hLimitedConn(t *testing.T, windows HReceiveWindows, window protocol.ByteCount) *Conn {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	c := &Conn{
		ctx: ctx, hWindows: windows, hFirstWindow: 256 << 10, perspective: protocol.PerspectiveClient,
		config: populateConfig(&Config{}), rttStats: utils.NewRTTStats(), logger: utils.DefaultLogger,
	}
	c.peerParams.Store(&wire.TransportParameters{})
	c.connFlowController = newConnectionFlowController(window, window, nil, c.rttStats, c.logger)
	c.connFlowController.hConn, c.connFlowController.hLimited, c.connFlowController.hWatched = c, true, true
	c.streamsMap = newStreamsMap(ctx, hNoSender{}, func(wire.Frame) {}, c.newFlowController, 1, 1, false, protocol.PerspectiveClient)
	c.streamsMap.HandleTransportParameters(&wire.TransportParameters{MaxBidiStreamNum: 100})
	return c
}

func hTestStream(t *testing.T, c *Conn) *Stream {
	t.Helper()
	stream, err := c.streamsMap.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	return stream
}

func hSend(t *testing.T, stream *Stream, offset, n int, fin bool) {
	t.Helper()
	frame := &wire.StreamFrame{StreamID: stream.StreamID(), Offset: protocol.ByteCount(offset), Data: make([]byte, n), Fin: fin}
	if err := stream.receiveStr.handleStreamFrame(frame, monotime.Now()); err != nil {
		t.Fatal(err)
	}
}

func hShortWaits(t *testing.T) {
	paused, short := hPausedAfter, hShortAfter
	hPausedAfter, hShortAfter = 50*time.Millisecond, 50*time.Millisecond
	t.Cleanup(func() { hPausedAfter, hShortAfter = paused, short })
}

// Only an app that has something to read and leaves it is paused: not one whose data waits for a lost packet,
// and not one that waited long for what came just now.
func TestH_PausedIsWhatCouldBeRead(t *testing.T) {
	hShortWaits(t)
	c := hLimitedConn(t, &hTestWindows{}, 16<<20)
	lost, quiet, left, finished := hTestStream(t, c), hTestStream(t, c), hTestStream(t, c), hTestStream(t, c)
	for _, stream := range []*Stream{lost, quiet} {
		hSend(t, stream, 0, 1000, false)
		if n, err := stream.Read(make([]byte, 1000)); n != 1000 || err != nil {
			t.Fatal(n, err)
		}
	}
	hSend(t, lost, 2000, 100_000, false) // 1000 bytes before it are missing
	hSend(t, left, 0, 100_000, false)
	hSend(t, finished, 0, 50_000, true)
	time.Sleep(2 * hShortAfter)
	hSend(t, quiet, 1000, 100_000, false)
	paused := c.hPaused(1<<20, true, 0, 0)
	if len(paused) != 2 || paused[0] != left.receiveStr || paused[1] != finished.receiveStr {
		t.Fatalf("%d streams are paused", len(paused))
	}
	hSend(t, lost, 1000, 1000, false) // from now on it can be read
	if n := len(c.hPaused(1<<20, true, 0, 0)); n != 2 {
		t.Fatalf("%d streams are paused, of which one just got its data", n)
	}
}

// Streams are ended for the others: not when there are none, nor for a window full of what a lost packet holds up.
func TestH_PausedAreEndedForOthersOnly(t *testing.T) {
	hShortWaits(t)
	const size = 1 << 20
	for _, test := range []struct {
		name                 string
		paused, lost, finish int
		other                bool
		want                 int
	}{
		{name: "nobody else", paused: 700_000},
		{name: "another", paused: 700_000, other: true, want: 1},
		{name: "finished ones", finish: 700_000, other: true, want: 1},
		{name: "a lost packet", paused: 100_000, lost: 700_000, other: true},
	} {
		c := hLimitedConn(t, &hTestWindows{}, size)
		waits := 0
		for i, n := range []int{test.paused, test.lost, test.finish} {
			if n == 0 {
				continue
			}
			stream := hTestStream(t, c)
			stream.receiveStr.flowController.receiveWindow = size
			offset := 0
			if i == 1 {
				offset = 1000
			}
			hSend(t, stream, offset, n, i == 2)
			waits += offset + n
		}
		if test.other {
			hTestStream(t, c)
		}
		time.Sleep(2 * hPausedAfter)
		paused := c.hPaused(0, false, protocol.ByteCount(waits), size)
		if len(paused) != test.want {
			t.Errorf("%s: %d ended, want %d", test.name, len(paused), test.want)
		}
		for _, stream := range paused {
			stream.CancelRead(0)
		}
		if n := len(c.hPaused(0, false, protocol.ByteCount(waits), size)); n != 0 {
			t.Errorf("%s: %d more ended, before the peer could answer", test.name, n)
		}
	}
}

// What waits is known until it was read, also when the peer is done with the stream.
func TestH_FinishedStreamsCountUntilRead(t *testing.T) {
	windows := &hTestWindows{}
	c := hLimitedConn(t, windows, 16<<20)
	stream := hTestStream(t, c)
	hSend(t, stream, 0, 1000, true)
	if len(windows.open) != 1 {
		t.Fatal("forgotten while its data waits")
	}
	if n, _ := stream.Read(make([]byte, 600)); n != 600 || len(windows.open) != 1 {
		t.Fatal("forgotten while some of its data waits")
	}
	if n, _ := stream.Read(make([]byte, 600)); n != 400 || len(windows.open) != 0 {
		t.Fatal("not forgotten once all was read")
	}
	stream = hTestStream(t, c)
	hSend(t, stream, 0, 1000, false)
	stream.CancelRead(0)
	if len(windows.open) != 0 {
		t.Fatal("a cancelled stream holds nothing")
	}
	stream = hTestStream(t, c)
	hSend(t, stream, 0, 1000, false)
	c.streamsMap.ResetFor0RTT()
	if len(windows.open) != 0 {
		t.Fatal("a closed stream holds nothing")
	}
}

// The window grows once for being full, not once more for every packet until the peer is told.
func TestH_ExtraOncePerShortage(t *testing.T) {
	windows := &hTestWindows{}
	c := hLimitedConn(t, windows, 16<<20)
	flow := c.connFlowController
	arrive := func(n protocol.ByteCount) {
		if err := flow.IncrementHighestReceived(n, monotime.Now()); err != nil {
			t.Fatal(err)
		}
	}
	arrive(14<<20 + 1)
	for range 20 {
		arrive(1200)
	}
	if windows.extra != hExtraStep {
		t.Fatalf("%d MB taken", windows.extra>>20)
	}
	if flow.GetWindowUpdate(monotime.Now()) != 17<<20 {
		t.Fatal("the peer is not told")
	}
}

// With nothing left of the connection's window, all that is read is given back at once.
func TestH_NothingReadIsKeptBack(t *testing.T) {
	c := hLimitedConn(t, &hTestWindows{full: true}, 16<<20)
	flow := c.connFlowController
	arrive := func(n protocol.ByteCount) {
		if err := flow.IncrementHighestReceived(n, monotime.Now()); err != nil {
			t.Fatal(err)
		}
	}
	arrive(16<<20 - 1000)
	flow.AddBytesRead(100)
	arrive(1000)
	if offset := flow.GetWindowUpdate(monotime.Now()); offset != 16<<20+100 {
		t.Fatalf("the peer may send up to %d", offset)
	}
}
