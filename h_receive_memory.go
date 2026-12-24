package quic

import "github.com/sagernet/quic-go/internal/protocol"

// hDrop lets go of the data that waits, once nobody is to read it any more: the stream was cancelled, reset or
// closed with its connection. Its reader may hold on to the stream for long after: an app that reads nothing
// kept megabytes of an ended stream. It needs the mutex.
func (s *ReceiveStream) hDrop() {
	if !s.cancelledLocally && !s.isRemoteCancellationEffective() && s.closeForShutdownErr == nil {
		return
	}
	if s.currentFrame != nil { // else its buffer was given back already
		if s.currentFrameDone != nil {
			s.currentFrameDone()
		}
		s.currentFrame, s.currentFrameDone, s.currentFrameIsLast, s.readPosInFrame = nil, nil, false, 0
	}
	s.frameQueue.hClear()
	s.hReadable = 0
	if s.flowController != nil {
		s.flowController.hEnd() // no longer memory
	}
}

// hClear gives back what waits. Nothing may be pushed after it.
func (s *frameSorter) hClear() {
	queue := s.queue
	s.queue = nil
	for _, entry := range queue {
		if entry.DoneCb != nil {
			entry.DoneCb()
		}
	}
}

// hPack moves data that arrived in order into what is left of the buffer before it, if that still waits. A
// frame keeps the buffer of a whole packet, however little it carries: when the packets are shared by many
// streams, what waits took twice its size. It returns what is left of data, moved to the front of its buffer.
func (s *frameSorter) hPack(data []byte, start protocol.ByteCount) ([]byte, protocol.ByteCount) {
	last, ok := s.queue[s.hLast]
	if !ok || s.hLast+protocol.ByteCount(len(last.Data)) != start {
		return data, start
	}
	n := min(len(data), cap(last.Data)-len(last.Data))
	if n == 0 {
		return data, start
	}
	last.Data = append(last.Data, data[:n]...)
	s.queue[s.hLast] = last
	return append(data[:0], data[n:]...), start + protocol.ByteCount(n)
}
