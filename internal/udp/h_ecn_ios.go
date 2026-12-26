//go:build ios

package udp

// connectedECN is whether a connected socket may send ECN marks. In a Network Extension on iOS 15.8 the first sendmsg
// with an IP_TOS control message is reported as sent and disconnects the socket: every write after it fails with
// EPIPE, so no QUIC connection over a connected socket was made (hysteria2, TUIC, HTTP/3). Newer versions were not
// tried; what ECN brings is not worth finding out on users' devices.
const connectedECN = false
