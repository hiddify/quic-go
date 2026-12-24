package quic

import (
	"bytes"
	"errors"
	"io"
	"math/rand"
	"testing"

	"github.com/sagernet/quic-go/internal/monotime"
	"github.com/sagernet/quic-go/internal/protocol"
	"github.com/sagernet/quic-go/internal/utils"
	"github.com/sagernet/quic-go/internal/wire"
)

// hFrame is a frame of n bytes in the buffer of a whole packet, as it is parsed. held counts the buffers.
func hPush(t *testing.T, s *frameSorter, all []byte, from, n int, held *int) {
	t.Helper()
	data := append(make([]byte, 0, protocol.MaxPacketBufferSize), all[from:from+n]...)
	*held++
	given := false
	err := s.Push(data, protocol.ByteCount(from), func() {
		if given {
			t.Fatal("a buffer was given back twice")
		}
		given = true
		*held--
		clear(data[:cap(data)]) // another frame uses it
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestH_QueuedFramesShareTheirBuffers(t *testing.T) {
	all := make([]byte, 1<<20)
	rand.New(rand.NewSource(1)).Read(all)
	s, held := newFrameSorter(), 0
	s.hPacked = true
	for at := 0; at < len(all); at += 512 {
		hPush(t, s, all, at, 512, &held)
	}
	if most := len(all)/protocol.MaxPacketBufferSize + 2; held > most {
		t.Fatalf("%d buffers for 1 MB, %d are enough", held, most)
	}
	s.hClear()
	if held != 0 {
		t.Fatalf("%d buffers kept", held)
	}
}

// Any order, overlap, repeat and reader gets the same bytes, and every buffer comes back once.
func TestH_QueuedFramesKeepTheirBytes(t *testing.T) {
	for seed := range int64(300) {
		random := rand.New(rand.NewSource(seed))
		all := make([]byte, 60_000)
		random.Read(all)
		s, held := newFrameSorter(), 0
		s.hPacked = true
		var got []byte
		read := func() {
			_, data, done := s.Pop()
			got = append(got, data...)
			if done != nil {
				done()
			}
		}
		type part struct{ from, n int }
		var parts []part
		for at := 0; at < len(all); {
			n := min(1+random.Intn(1400), len(all)-at)
			parts = append(parts, part{at, n})
			if random.Intn(4) == 0 { // sent again, cut differently
				from := max(0, at-random.Intn(2000))
				parts = append(parts, part{from, min(1+random.Intn(1452), len(all)-from)})
			}
			at += n
		}
		for i := range parts { // a few places out of order
			if random.Intn(5) == 0 {
				j := min(len(parts)-1, i+random.Intn(12))
				parts[i], parts[j] = parts[j], parts[i]
			}
		}
		for _, p := range parts {
			hPush(t, s, all, p.from, p.n, &held)
			if random.Intn(3) == 0 {
				read()
			}
		}
		for s.HasMoreData() {
			before := len(got)
			read()
			if len(got) == before {
				t.Fatalf("seed %d: stuck at %d", seed, before)
			}
		}
		if !bytes.Equal(got, all) {
			t.Fatalf("seed %d: other bytes, %d of %d", seed, len(got), len(all))
		}
		if held != 0 {
			t.Fatalf("seed %d: %d buffers kept", seed, held)
		}
	}
}

type hNoSender struct{ streamSender }

func (hNoSender) onHasConnectionData()                                                {}
func (hNoSender) onHasStreamControlFrame(protocol.StreamID, streamControlFrameGetter) {}
func (hNoSender) onStreamCompleted(protocol.StreamID)                                 {}

func TestH_EndedStreamsLetGoOfTheirData(t *testing.T) {
	closed := errors.New("closed")
	for name, end := range map[string]func(*ReceiveStream){
		"cancelled": func(s *ReceiveStream) { s.CancelRead(0) },
		"reset": func(s *ReceiveStream) {
			if err := s.handleResetStreamFrame(&wire.ResetStreamFrame{StreamID: 0, FinalSize: 100_000}, monotime.Now()); err != nil {
				t.Fatal(err)
			}
		},
		"connection closed": func(s *ReceiveStream) { s.closeForShutdown(closed) },
	} {
		t.Run(name, func(t *testing.T) {
			rtt := utils.NewRTTStats()
			connection := newConnectionFlowController(1<<20, 1<<20, nil, rtt, utils.DefaultLogger)
			s := newReceiveStream(0, hNoSender{}, newStreamFlowController(0, connection, 1<<20, 1<<20, 0, rtt, utils.DefaultLogger))
			for at := range 100 {
				if err := s.handleStreamFrame(&wire.StreamFrame{Offset: protocol.ByteCount(at * 1000), Data: make([]byte, 1000), Fin: at == 99}, monotime.Now()); err != nil {
					t.Fatal(err)
				}
			}
			if n, err := s.Read(make([]byte, 1500)); n != 1500 || err != nil { // leaves half a frame
				t.Fatal(n, err)
			}
			end(s)
			if s.frameQueue.HasMoreData() || s.currentFrame != nil {
				t.Fatal("it still holds what nobody can read")
			}
			for range 2 {
				if n, err := s.Read(make([]byte, 1500)); n != 0 || err == nil || err == io.EOF {
					t.Fatal("reads on:", n, err)
				}
			}
			// what is on its way still comes
			if err := s.handleStreamFrame(&wire.StreamFrame{Offset: 1000, Data: make([]byte, 1000)}, monotime.Now()); err != nil {
				t.Fatal(err)
			}
			if s.frameQueue.HasMoreData() {
				t.Fatal("it stores more")
			}
		})
	}
}
